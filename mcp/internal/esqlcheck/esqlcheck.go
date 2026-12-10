// Package esqlcheck is a differential test for the ES|QL compiler: it loads a
// build's replay corpus into a real Elasticsearch, runs every compiled query
// and compares the hits with what the reference evaluator matched.
package esqlcheck

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/fields"
)

// Case mirrors mcp.ESQLCase (kept separate so the checker has no build deps).
type Case struct {
	RuleID    string   `json:"rule_id"`
	Kind      string   `json:"kind"`
	Query     string   `json:"query"`
	GroupBy   []string `json:"group_by,omitempty"`
	Expect    []string `json:"expect"`
	Warnings  []string `json:"warnings,omitempty"`
	Telemetry string   `json:"telemetry,omitempty"` // "runtime": Falco alert index
}

// Result is one query's outcome.
type Result struct {
	RuleID    string   `json:"rule_id"`
	Kind      string   `json:"kind"`
	Pass      bool     `json:"pass"`
	Divergent bool     `json:"known_divergence"`
	Expected  int      `json:"expected"`
	Got       int      `json:"got"`
	Missing   []string `json:"missing,omitempty"`
	Extra     []string `json:"extra,omitempty"`
	Error     string   `json:"error,omitempty"`
	Query     string   `json:"query,omitempty"`
}

// Report is the check result.
type Report struct {
	Format    string `json:"format"`
	ESVersion string `json:"elasticsearch_version"`
	Documents int    `json:"documents"`
	// RuntimeDocuments is the size of the runtime (Falco alert) corpus.
	RuntimeDocuments int `json:"runtime_documents,omitempty"`
	RuntimeCases     int `json:"runtime_cases,omitempty"`
	RuntimePassed    int `json:"runtime_passed,omitempty"`
	// ChainDocuments counts the replayed workload chains (audit + runtime).
	ChainDocuments int      `json:"chain_documents,omitempty"`
	ChainCases     int      `json:"chain_cases,omitempty"`
	ChainPassed    int      `json:"chain_passed,omitempty"`
	Cases          int      `json:"cases"`
	Passed         int      `json:"passed"`
	Failed         int      `json:"failed"`
	Divergent      int      `json:"known_divergences"`
	Errors         int      `json:"query_errors"`
	Results        []Result `json:"results"`
}

// OK reports whether the compiler agreed with the evaluator everywhere,
// except mismatches on queries that carry a multi-valued-field warning
// (those count as known divergences unless strict).
func (r *Report) OK(strict bool) bool {
	if r.Failed > 0 || r.Errors > 0 {
		return false
	}
	return !strict || r.Divergent == 0
}

// Options configure the check.
type Options struct {
	URL   string // e.g. http://elasticsearch:9200
	Index string
	// RuntimeIndex receives the runtime corpus as falcosidekick-shaped
	// documents (default kubeseek-ci-falco).
	RuntimeIndex string
	// ChainAuditIndex and ChainRuntimeIndex receive the replayed workload
	// chains (defaults kubeseek-ci-chain-audit, kubeseek-ci-chain-falco).
	ChainAuditIndex   string
	ChainRuntimeIndex string
	Dir               string // build output directory
	Username          string
	Password          string
	APIKey            string
	Client            *http.Client
}

type client struct {
	o Options
	h *http.Client
}

func (c *client) do(ctx context.Context, method, path string, body []byte, ctype string) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(c.o.URL, "/")+path, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	if ctype == "" {
		ctype = "application/json"
	}
	req.Header.Set("Content-Type", ctype)
	switch {
	case c.o.APIKey != "":
		req.Header.Set("Authorization", "ApiKey "+c.o.APIKey)
	case c.o.Username != "":
		req.SetBasicAuth(c.o.Username, c.o.Password)
	}
	resp, err := c.h.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	return resp.StatusCode, b, err
}

// WaitReady polls the cluster until it answers or the context ends.
func WaitReady(ctx context.Context, o Options) error {
	c := &client{o: o, h: httpClient(o)}
	for {
		code, _, err := c.do(ctx, http.MethodGet, "/_cluster/health?wait_for_status=yellow&timeout=5s", nil, "")
		if err == nil && code == 200 {
			return nil
		}
		select {
		case <-ctx.Done():
			if err == nil {
				err = fmt.Errorf("status %d", code)
			}
			return fmt.Errorf("elasticsearch at %s not ready: %w", o.URL, err)
		case <-time.After(2 * time.Second):
		}
	}
}

func httpClient(o Options) *http.Client {
	if o.Client != nil {
		return o.Client
	}
	return &http.Client{Timeout: 60 * time.Second}
}

// Run loads the corpus and checks every case.
func Run(ctx context.Context, o Options) (*Report, error) {
	if o.Index == "" {
		o.Index = "kubeseek-ci-audit"
	}
	c := &client{o: o, h: httpClient(o)}
	rep := &Report{Format: "kubeseek.esql-check.v1", Results: []Result{}}
	code, b, err := c.do(ctx, http.MethodGet, "/", nil, "")
	if err != nil || code != 200 {
		return nil, fmt.Errorf("GET /: %d %v %s", code, err, trim(b))
	}
	var info struct {
		Version struct {
			Number string `json:"number"`
		} `json:"version"`
	}
	_ = json.Unmarshal(b, &info)
	rep.ESVersion = info.Version.Number

	if o.RuntimeIndex == "" {
		o.RuntimeIndex = "kubeseek-ci-falco"
	}
	n, err := loadIndex(ctx, c, o.Index, filepath.Join(o.Dir, "corpus"), auditDoc)
	if err != nil {
		return nil, err
	}
	rep.Documents = n
	if _, err := os.Stat(filepath.Join(o.Dir, "runtime", "corpus", "attack.ndjson")); err == nil {
		k, err := loadIndex(ctx, c, o.RuntimeIndex, filepath.Join(o.Dir, "runtime", "corpus"), runtimeDoc)
		if err != nil {
			return nil, err
		}
		rep.RuntimeDocuments = k
	}
	if o.ChainAuditIndex == "" {
		o.ChainAuditIndex = "kubeseek-ci-chain-audit"
	}
	if o.ChainRuntimeIndex == "" {
		o.ChainRuntimeIndex = "kubeseek-ci-chain-falco"
	}
	if _, err := os.Stat(filepath.Join(o.Dir, "chains", "corpus", "audit", "attack.ndjson")); err == nil {
		k, err := loadIndex(ctx, c, o.ChainAuditIndex, filepath.Join(o.Dir, "chains", "corpus", "audit"), auditDoc)
		if err != nil {
			return nil, err
		}
		j, err := loadIndex(ctx, c, o.ChainRuntimeIndex, filepath.Join(o.Dir, "chains", "corpus", "runtime"), runtimeDoc)
		if err != nil {
			return nil, err
		}
		rep.ChainDocuments = k + j
	}
	cb, err := os.ReadFile(filepath.Join(o.Dir, "esql", "cases.json"))
	if err != nil {
		return nil, err
	}
	var cases []Case
	if err := json.Unmarshal(cb, &cases); err != nil {
		return nil, fmt.Errorf("cases.json: %w", err)
	}
	for _, cs := range cases {
		res := check(ctx, c, cs)
		rep.Cases++
		switch cs.Telemetry {
		case "runtime":
			rep.RuntimeCases++
			if res.Pass {
				rep.RuntimePassed++
			}
		case "chain":
			rep.ChainCases++
			if res.Pass {
				rep.ChainPassed++
			}
		}
		switch {
		case res.Error != "":
			rep.Errors++
		case res.Pass:
			rep.Passed++
		case res.Divergent:
			rep.Divergent++
		default:
			rep.Failed++
		}
		rep.Results = append(rep.Results, res)
	}
	return rep, nil
}

var indexMapping = `{"settings":{"number_of_shards":1,"number_of_replicas":0,"index.mapping.total_fields.limit":10000},
"mappings":{"date_detection":false,"numeric_detection":false,
"dynamic_templates":[{"strings":{"match_mapping_type":"string","mapping":{"type":"keyword","ignore_above":4096}}}],
"properties":{"@timestamp":{"type":"date"}}}}`

// loadIndex recreates one index and loads attack.ndjson and benign.ndjson
// from dir into it.
func loadIndex(ctx context.Context, c *client, index, dir string, doc docFunc) (int, error) {
	if _, _, err := c.do(ctx, http.MethodDelete, "/"+index, nil, ""); err != nil {
		return 0, err
	}
	if code, b, err := c.do(ctx, http.MethodPut, "/"+index, []byte(indexMapping), ""); err != nil || code >= 300 {
		return 0, fmt.Errorf("create index %s: %d %v %s", index, code, err, trim(b))
	}
	n := 0
	for _, f := range []string{"attack.ndjson", "benign.ndjson"} {
		if _, err := os.Stat(filepath.Join(dir, f)); err != nil && f == "benign.ndjson" {
			continue // replayed chains have no benign file of their own
		}
		k, err := load(ctx, c, index, filepath.Join(dir, f), doc)
		if err != nil {
			return n, err
		}
		n += k
	}
	if code, b, err := c.do(ctx, http.MethodPost, "/"+index+"/_refresh", nil, ""); err != nil || code >= 300 {
		return n, fmt.Errorf("refresh %s: %d %v %s", index, code, err, trim(b))
	}
	return n, nil
}

// docFunc turns one corpus line into an Elasticsearch document.
type docFunc func(line []byte) (map[string]any, error)

// auditDoc wraps an audit event the way the Elastic Kubernetes integration does.
func auditDoc(line []byte) (map[string]any, error) {
	var l struct {
		Event map[string]any `json:"event"`
	}
	if err := json.Unmarshal(line, &l); err != nil {
		return nil, err
	}
	ts, _ := l.Event["requestReceivedTimestamp"].(string)
	return map[string]any{"@timestamp": ts, "kubernetes": map[string]any{"audit": l.Event}}, nil
}

// runtimeDoc wraps a runtime event the way falcosidekick does (output_fields).
func runtimeDoc(line []byte) (map[string]any, error) {
	var l struct {
		ID    string         `json:"id"`
		Time  string         `json:"timestamp"`
		Event map[string]any `json:"event"`
	}
	d := json.NewDecoder(bytes.NewReader(line))
	d.UseNumber()
	if err := d.Decode(&l); err != nil {
		return nil, err
	}
	return map[string]any{"@timestamp": l.Time, "kubeseek_event_id": l.ID, "output_fields": l.Event}, nil
}

func load(ctx context.Context, c *client, index, path string, doc docFunc) (int, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 8<<20)
	var buf bytes.Buffer
	n, batch := 0, 0
	flush := func() error {
		if batch == 0 {
			return nil
		}
		code, b, err := c.do(ctx, http.MethodPost, "/_bulk", buf.Bytes(), "application/x-ndjson")
		if err != nil || code >= 300 {
			return fmt.Errorf("bulk: %d %v %s", code, err, trim(b))
		}
		var r struct {
			Errors bool `json:"errors"`
			Items  []map[string]struct {
				Error json.RawMessage `json:"error"`
			} `json:"items"`
		}
		if err := json.Unmarshal(b, &r); err != nil {
			return err
		}
		if r.Errors {
			for _, it := range r.Items {
				for _, v := range it {
					if len(v.Error) > 0 {
						return fmt.Errorf("bulk item rejected: %s", trim(v.Error))
					}
				}
			}
		}
		buf.Reset()
		batch = 0
		return nil
	}
	head := []byte(`{"index":{"_index":` + mustJSON(index) + `}}` + "\n")
	for sc.Scan() {
		d, err := doc(sc.Bytes())
		if err != nil {
			return n, fmt.Errorf("%s: %w", path, err)
		}
		buf.Write(head)
		buf.WriteString(mustJSON(d))
		buf.WriteByte('\n')
		n++
		batch++
		if batch == 1000 {
			if err := flush(); err != nil {
				return n, err
			}
		}
	}
	if err := sc.Err(); err != nil {
		return n, err
	}
	return n, flush()
}

func check(ctx context.Context, c *client, cs Case) Result {
	res := Result{RuleID: cs.RuleID, Kind: cs.Kind, Expected: len(cs.Expect)}
	body := mustJSON(map[string]any{"query": cs.Query})
	code, b, err := c.do(ctx, http.MethodPost, "/_query?format=json", []byte(body), "")
	if err != nil || code >= 300 {
		res.Error = fmt.Sprintf("%d %v %s", code, err, trim(b))
		res.Query = cs.Query
		return res
	}
	var r struct {
		Columns []struct {
			Name string `json:"name"`
		} `json:"columns"`
		Values [][]any `json:"values"`
	}
	if err := json.Unmarshal(b, &r); err != nil {
		res.Error = err.Error()
		return res
	}
	col := "kubernetes.audit.auditID"
	if cs.Telemetry == "runtime" {
		col = "kubeseek_event_id"
	} else if cs.Telemetry == "chain" && len(cs.GroupBy) > 0 {
		col = cs.GroupBy[0]
	} else if cs.Kind == "correlation" && len(cs.GroupBy) > 0 {
		col = "kubernetes.audit." + cs.GroupBy[0]
		if f, ok := fields.Lookup(cs.GroupBy[0]); ok {
			col = "kubernetes.audit." + strings.ReplaceAll(f.Path, "[]", "")
		}
	}
	idx := -1
	for i, cl := range r.Columns {
		if cl.Name == col {
			idx = i
		}
	}
	if idx < 0 {
		res.Error = "result has no column " + col
		res.Query = cs.Query
		return res
	}
	got := map[string]bool{}
	for _, row := range r.Values {
		if idx < len(row) {
			if s, ok := row[idx].(string); ok {
				if cs.Kind == "correlation" {
					s = strings.ToLower(s)
				}
				got[s] = true
			}
		}
	}
	want := map[string]bool{}
	for _, e := range cs.Expect {
		want[e] = true
		if !got[e] {
			res.Missing = append(res.Missing, e)
		}
	}
	for g := range got {
		if !want[g] {
			res.Extra = append(res.Extra, g)
		}
	}
	sort.Strings(res.Missing)
	sort.Strings(res.Extra)
	res.Got = len(got)
	res.Pass = len(res.Missing) == 0 && len(res.Extra) == 0
	if !res.Pass {
		res.Divergent = len(cs.Warnings) > 0
		res.Query = cs.Query
		if len(res.Missing) > 20 {
			res.Missing = append(res.Missing[:20], fmt.Sprintf("… %d more", len(res.Missing)-20))
		}
		if len(res.Extra) > 20 {
			res.Extra = append(res.Extra[:20], fmt.Sprintf("… %d more", len(res.Extra)-20))
		}
	}
	return res
}

// Markdown renders the report for a merge request.
func Markdown(r *Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "## ES|QL differential check (Elasticsearch %s)\n\n", r.ESVersion)
	fmt.Fprintf(&b, "%d queries over %d replayed audit events: %d agree with the reference evaluator, %d disagree, %d known multi-valued divergences, %d query errors.\n\n", r.Cases, r.Documents, r.Passed, r.Failed, r.Divergent, r.Errors)
	if r.RuntimeCases > 0 {
		fmt.Fprintf(&b, "Runtime: %d of %d queries over %d Falco alert documents agree.\n\n", r.RuntimePassed, r.RuntimeCases, r.RuntimeDocuments)
	}
	if r.ChainCases > 0 {
		fmt.Fprintf(&b, "Workload chains: %d of %d cross-index queries (audit + Falco, %d replayed chain documents) agree.\n\n", r.ChainPassed, r.ChainCases, r.ChainDocuments)
	}
	n := 0
	for _, x := range r.Results {
		if x.Pass {
			continue
		}
		if n == 25 {
			b.WriteString("- …\n")
			break
		}
		n++
		kind := "mismatch"
		if x.Error != "" {
			kind = "error: " + x.Error
		} else if x.Divergent {
			kind = "known divergence"
		}
		if len(kind) > 300 {
			kind = kind[:300] + "…"
		}
		fmt.Fprintf(&b, "- `%s` (%s) expected %d, got %d — %s\n", x.RuleID, x.Kind, x.Expected, x.Got, strings.ReplaceAll(kind, "\n", " "))
	}
	return b.String()
}

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func trim(b []byte) string {
	s := string(b)
	if len(s) > 600 {
		s = s[:600] + "…"
	}
	return s
}
