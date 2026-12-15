package eval

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"os"
	"path/filepath"

	"github.com/kubeseek-project/kubeseek/contracts/checks"
	"github.com/kubeseek-project/kubeseek/server/internal/bundle"
	"github.com/kubeseek-project/kubeseek/server/internal/snapshot"
	"github.com/kubeseek-project/kubeseek/server/internal/source"
	"github.com/kubeseek-project/kubeseek/server/internal/store"
)

// Complete takes a runner's uploaded result after checking it: every part
// is a known result file within the size limits, the report and the
// recommendation are bound to the sealed input, and the digest names the
// objects from that input. Only then are the files kept and the
// evaluation marked succeeded.
func (m *Manager) Complete(id string, mr *multipart.Reader) error {
	e, err := m.st.Get(id)
	if err != nil {
		return err
	}
	if e.State != store.Running {
		return ErrFinished
	}
	dir := m.st.Dir(id)
	tmp, err := os.MkdirTemp(dir, "upload-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)

	sums := map[string]string{}
	var total int64
	for {
		p, err := mr.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return invalid("reading the upload: %v", err)
		}
		name := p.FormName()
		if !bundle.Known(name) {
			p.Close()
			return invalid("unknown result file %q", name)
		}
		if _, dup := sums[name]; dup {
			p.Close()
			return invalid("result file %q sent twice", name)
		}
		n, sum, err := save(filepath.Join(tmp, name), p, m.limits.MaxFileBytes)
		p.Close()
		if err != nil {
			return err
		}
		total += n
		if total > m.limits.MaxTotalBytes {
			return invalid("the result is larger than %d bytes", m.limits.MaxTotalBytes)
		}
		sums[name] = sum
	}
	for _, name := range bundle.Required {
		if _, ok := sums[name]; !ok {
			return invalid("result file %s is missing", name)
		}
	}

	// the report is computed from the sealed input
	rep, err := topLevel(filepath.Join(tmp, bundle.Report), "format", "snapshot_sha256", "supplement_sha256")
	if err != nil {
		return invalid("%s: %v", bundle.Report, err)
	}
	if err := bound(rep, "kubeseek.scenario-report.v1", e); err != nil {
		return invalid("%s: %v", bundle.Report, err)
	}
	// the recommendation is computed from that report and input
	if _, ok := sums[bundle.Recommendations]; ok {
		rec, err := topLevel(filepath.Join(tmp, bundle.Recommendations), "format", "report_sha256", "snapshot_sha256", "supplement_sha256")
		if err != nil {
			return invalid("%s: %v", bundle.Recommendations, err)
		}
		if err := bound(rec, "kubeseek.action-recommendations.v1", e); err != nil {
			return invalid("%s: %v", bundle.Recommendations, err)
		}
		if got, _ := rec["report_sha256"].(string); got != sums[bundle.Report] {
			return invalid("%s: report_sha256 %q is not the uploaded report's %s", bundle.Recommendations, got, sums[bundle.Report])
		}
	}
	if _, err := topLevel(filepath.Join(tmp, bundle.Connections)); err != nil {
		return invalid("%s: %v", bundle.Connections, err)
	}
	dg, err := readDigest(filepath.Join(tmp, bundle.Digest), m.limits.MaxFileBytes)
	if err != nil {
		return invalid("%s: %v", bundle.Digest, err)
	}
	if dg.Format != "kubeseek.report-digest.v1" {
		return invalid("%s: format %q, want kubeseek.report-digest.v1", bundle.Digest, dg.Format)
	}
	if !dg.ObjectNames || dg.SnapshotMismatch {
		return invalid("%s: object names are not from the evaluation's snapshot", bundle.Digest)
	}
	// the posture checks are computed from the same input and linked to the
	// uploaded report
	var chk *checks.Results
	if _, ok := sums[bundle.Checks]; ok {
		b, err := os.ReadFile(filepath.Join(tmp, bundle.Checks))
		if err != nil {
			return err
		}
		if chk, err = checks.Parse(b); err != nil {
			return invalid("%s: %v", bundle.Checks, err)
		}
		if err := checksBound(chk, e, sums[bundle.Report]); err != nil {
			return invalid("%s: %v", bundle.Checks, err)
		}
	}
	var info bundle.Info
	if b, err := os.ReadFile(filepath.Join(tmp, bundle.RunnerInfo)); err != nil {
		return err
	} else if err := json.Unmarshal(b, &info); err != nil {
		return invalid("%s: %v", bundle.RunnerInfo, err)
	}

	summary := summarize(dg, sums[bundle.Recommendations] != "")
	if chk != nil {
		summary.Checks = SummarizeChecks(chk)
	}
	// the trend's path severities; a recommendation that does not read only
	// leaves them out (it was checked above to be bound to the report)
	if _, ok := sums[bundle.Recommendations]; ok {
		if b, err := readLimited(filepath.Join(tmp, bundle.Recommendations), m.limits.MaxFileBytes); err == nil {
			if counts, err := pathsBySeverity(dg, b); err == nil {
				summary.PathsBySeverity = counts
			}
		}
	}
	// the asset count for the dashboard's trend; a snapshot that does not
	// read only leaves it out
	if snap, err := snapshot.Read(filepath.Join(dir, source.SnapshotFile), m.limits.MaxFileBytes); err == nil {
		n := snap.Count()
		summary.Assets = &n
	}
	sb, _ := json.Marshal(summary)

	m.mu.Lock()
	defer m.mu.Unlock()
	cur, err := m.st.Get(id)
	if err != nil {
		return err
	}
	if cur.State != store.Running {
		return ErrFinished
	}
	for name := range sums {
		if err := os.Rename(filepath.Join(tmp, name), filepath.Join(dir, name)); err != nil {
			return err
		}
	}
	t := m.now()
	cur.State, cur.Phase, cur.FinishedAt, cur.TokenSHA256, cur.Error = store.Succeeded, "", &t, "", ""
	cur.ReportSHA256, cur.Summary, cur.Warnings = sums[bundle.Report], sb, info.Warnings
	if err := m.st.Update(cur); err != nil {
		return err
	}
	if m.current != nil && m.current.id == id {
		m.current.done = true
	}
	return nil
}

// save writes r to path, at most max bytes, and returns its size and
// SHA-256.
func save(path string, r io.Reader, max int64) (int64, string, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return 0, "", err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(r, max+1))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return 0, "", invalid("reading %s: %v", filepath.Base(path), err)
	}
	if n > max {
		return 0, "", invalid("%s is larger than %d bytes", filepath.Base(path), max)
	}
	return n, hex.EncodeToString(h.Sum(nil)), nil
}

// bound checks a document's format and its binding to the evaluation's
// sealed input. A missing supplement is null in the document.
func bound(doc map[string]any, format string, e *store.Evaluation) error {
	if got, _ := doc["format"].(string); got != format {
		return fmt.Errorf("format %q, want %s", got, format)
	}
	if got, _ := doc["snapshot_sha256"].(string); got != e.SnapshotSHA256 {
		return fmt.Errorf("snapshot_sha256 %q is not the evaluation's snapshot %s", got, e.SnapshotSHA256)
	}
	sup, isStr := doc["supplement_sha256"].(string)
	switch {
	case e.SupplementSHA256 == "" && doc["supplement_sha256"] != nil:
		return fmt.Errorf("supplement_sha256 is set but the evaluation has no supplement")
	case e.SupplementSHA256 != "" && (!isStr || sup != e.SupplementSHA256):
		return fmt.Errorf("supplement_sha256 %v is not the evaluation's supplement %s", doc["supplement_sha256"], e.SupplementSHA256)
	}
	return nil
}

// topLevel reads the named top-level string or null members of a JSON
// object without holding the rest of it, and checks that the whole file
// is one JSON object.
func topLevel(path string, keys ...string) (map[string]any, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	dec := json.NewDecoder(f)
	dec.UseNumber()
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil, errors.New("not a JSON object")
	}
	want := map[string]bool{}
	for _, k := range keys {
		want[k] = true
	}
	out := map[string]any{}
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return nil, err
		}
		k, _ := t.(string)
		if want[k] {
			var v any
			if err := dec.Decode(&v); err != nil {
				return nil, err
			}
			out[k] = v
			continue
		}
		if err := skip(dec); err != nil {
			return nil, err
		}
	}
	if _, err := dec.Token(); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("data after the JSON object")
	}
	return out, nil
}

// skip reads one JSON value token by token.
func skip(dec *json.Decoder) error {
	depth := 0
	for {
		t, err := dec.Token()
		if err != nil {
			return err
		}
		switch t {
		case json.Delim('{'), json.Delim('['):
			depth++
		case json.Delim('}'), json.Delim(']'):
			depth--
		}
		if depth == 0 {
			return nil
		}
	}
}

// Digest is the part of `scenario-engine digest` the server reads.
type Digest struct {
	Format           string `json:"format"`
	ObjectNames      bool   `json:"object_names"`
	SnapshotMismatch bool   `json:"snapshot_mismatch"`
	ClusterID        string `json:"cluster_id"`
	Paths            []struct {
		Scenario string `json:"scenario"`
		Path     string `json:"path"`
		Value    string `json:"value"`
	} `json:"paths"`
}

func readDigest(path string, max int64) (*Digest, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var d Digest
	if err := json.NewDecoder(io.LimitReader(f, max)).Decode(&d); err != nil {
		return nil, err
	}
	return &d, nil
}

// Summary is an evaluation's summary numbers.
type Summary struct {
	Paths           map[string]int `json:"paths"` // TRUE, FALSE, UNKNOWN
	Scenarios       int            `json:"scenarios"`
	Recommendations bool           `json:"recommendations"`
	// TRUE paths by the recommendation's impact severity (PathSeverities);
	// absent without a recommendation
	PathsBySeverity map[string]int `json:"paths_by_severity,omitempty"`
	Assets          *int           `json:"assets,omitempty"` // objects in the snapshot, Events left out
	Checks          *ChecksSummary `json:"checks,omitempty"` // posture checks, when checks.json came
}

func summarize(d *Digest, rec bool) Summary {
	s := Summary{Paths: map[string]int{"TRUE": 0, "FALSE": 0, "UNKNOWN": 0}, Recommendations: rec}
	seen := map[string]bool{}
	for _, p := range d.Paths {
		s.Paths[p.Value]++
		if !seen[p.Scenario] {
			seen[p.Scenario] = true
			s.Scenarios++
		}
	}
	return s
}
