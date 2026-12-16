// Package runner is kubeseek-runner: inside the evaluation Job (or as a
// local child process) it downloads the sealed input from the server,
// evaluates it with `kubeseek scan DIR` (report, HTML report and action
// recommendation), adds the dashboard's digest and connections from
// scenario-engine and uploads the result. It needs no Kubernetes access.
package runner

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/kubeseek-project/kubeseek/server/internal/bundle"
	"github.com/kubeseek-project/kubeseek/server/internal/source"
	"github.com/kubeseek-project/kubeseek/server/internal/tools"
)

// Config is one runner run.
type Config struct {
	Server       string // base URL of the server, without a trailing slash
	EvaluationID string
	Token        string
	Work         string // working directory; "" makes a temporary one
	Timeout      string // kubeseek scan --timeout; "" or "0" for no limit
	Workers      int    // kubeseek scan --workers; 0 for the engine's default
	// Report is an existing scenario-engine report to use instead of
	// evaluating (kubeseek-server import). The server still checks that it
	// is bound to the sealed input; its .summary.txt and .progress.jsonl next
	// to it come along when present. kubeseek scan cannot take a report, so
	// an import makes the HTML report with scenario-engine, and the
	// recommendation with action-recommendation unless Recommendations
	// (or the one next to the report) was made from it.
	Report string
	// Checks is an existing checks.json to use instead of running
	// scenario-engine check (kubeseek-server import --checks). It must be
	// bound to the same input and report; the server checks that.
	Checks string
	// Recommendations is the action-recommendations.json made with the
	// imported report (kubeseek-server import --recommendations; without it
	// the one next to the report, when there is one). It is taken as it is, so
	// the criteria the CLI scan was given stand; one made from another report
	// is left aside and action-recommendation runs with its defaults.
	Recommendations string
	Tools           tools.Finder
	Client          *http.Client
	Log             io.Writer // tool output; nil discards it
}

// Phases the runner reports. An evaluation goes input, engine (kubeseek
// scan: the engine, the HTML report and the recommendation), checks, digest,
// upload; an import also reports recommend.
const (
	PhaseInput     = "input"
	PhaseEngine    = "engine"
	PhaseChecks    = "checks"
	PhaseDigest    = "digest"
	PhaseRecommend = "recommend"
	PhaseUpload    = "upload"
)

// Event is what the runner posts to the server's events endpoint.
type Event struct {
	Phase    string    `json:"phase,omitempty"`
	Error    string    `json:"error,omitempty"`
	Progress *Progress `json:"progress,omitempty"`
}

// Progress is the engine's path count, read from its progress file.
type Progress struct {
	CompletedPaths int `json:"completed_paths"`
	TotalPaths     int `json:"total_paths"`
}

// ProgressEvery is how often the runner reads the engine's progress file.
var ProgressEvery = 2 * time.Second

// lastProgress is the newest path count in the tail of the engine's
// progress file (report.json.progress.jsonl), or nil when it has none yet.
// Only the last 256 KiB are read: lines are appended and a path's line
// can be long, but the count is on every line.
func lastProgress(file string) *Progress {
	f, err := os.Open(file)
	if err != nil {
		return nil
	}
	defer f.Close()
	const tail = 256 << 10
	if st, err := f.Stat(); err == nil && st.Size() > tail {
		if _, err := f.Seek(st.Size()-tail, io.SeekStart); err != nil {
			return nil
		}
	}
	b, err := io.ReadAll(f)
	if err != nil {
		return nil
	}
	lines := strings.Split(string(b), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		var p struct {
			Completed *int `json:"completed_paths"`
			Total     *int `json:"total_paths"`
		}
		if json.Unmarshal([]byte(lines[i]), &p) == nil && p.Completed != nil && p.Total != nil && *p.Total > 0 && *p.Completed >= 0 && *p.Completed <= *p.Total {
			return &Progress{CompletedPaths: *p.Completed, TotalPaths: *p.Total}
		}
	}
	return nil
}

// watchProgress sends the engine's path count whenever it changes, until
// ctx ends. A failed send is not an error of the run: the next one may pass.
func (c Config) watchProgress(ctx context.Context, file string) {
	t := time.NewTicker(ProgressEvery)
	defer t.Stop()
	var sent Progress
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if p := lastProgress(file); p != nil && *p != sent {
				if c.post(ctx, Event{Progress: p}) == nil {
					sent = *p
				}
			}
		}
	}
}

// Run evaluates one evaluation. On a failure it reports the error to the
// server before returning it.
func Run(ctx context.Context, c Config) (err error) {
	if c.Client == nil {
		c.Client = &http.Client{}
	}
	if c.Log == nil {
		c.Log = io.Discard
	}
	dir := c.Work
	if dir == "" {
		d, err := os.MkdirTemp("", "kubeseek-runner-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(d)
		dir = d
	}
	defer func() {
		if err != nil && ctx.Err() == nil {
			_ = c.post(context.Background(), Event{Error: err.Error()})
		}
	}()
	info := bundle.Info{Warnings: []string{}, Seconds: map[string]float64{}}
	step := func(name string, f func() error) error {
		start := time.Now()
		e := f()
		info.Seconds[name] = time.Since(start).Seconds()
		return e
	}

	if err := c.post(ctx, Event{Phase: PhaseInput}); err != nil {
		return err
	}
	snapshot := filepath.Join(dir, source.SnapshotFile)
	supplement := filepath.Join(dir, source.SupplementFile)
	if err := step(PhaseInput, func() error { return c.download(ctx, "snapshot", snapshot) }); err != nil {
		return err
	}
	hasSupplement := true
	if err := c.download(ctx, "supplement", supplement); errors.Is(err, errNoInput) {
		hasSupplement = false
	} else if err != nil {
		return err
	}

	if err := c.post(ctx, Event{Phase: PhaseEngine}); err != nil {
		return err
	}
	report := filepath.Join(dir, bundle.Report)
	if c.Report != "" {
		if err := step(PhaseEngine, func() error { return importReport(c.Report, report) }); err != nil {
			return err
		}
		info.Warnings = append(info.Warnings, "imported report: scenario-engine was not run for this evaluation")
	} else {
		timeout := c.Timeout
		if timeout == "" {
			timeout = "0"
		}
		// the report, report.html and action-recommendations.json go into
		// dir, next to the input (scan DIR)
		args := []string{"scan", dir, "--html", "--timeout", timeout}
		if c.Workers > 0 {
			args = append(args, "--workers", strconv.Itoa(c.Workers))
		}
		watch, stop := context.WithCancel(ctx)
		go c.watchProgress(watch, report+".progress.jsonl")
		tap := &warnings{w: c.Log}
		err := step(PhaseEngine, func() error { return c.Tools.Run(ctx, tools.CLI, args, nil, tap) })
		stop()
		if err != nil {
			return err
		}
		// a recommendation that failed leaves the report standing: kubeseek
		// scan warns and goes on
		info.Warnings = append(info.Warnings, tap.lines...)
		if _, err := os.Stat(filepath.Join(dir, bundle.Recommendations)); err != nil && len(tap.lines) == 0 {
			info.Warnings = append(info.Warnings, "no action recommendation")
		}
	}

	if err := c.post(ctx, Event{Phase: PhaseChecks}); err != nil {
		return err
	}
	_ = step(PhaseChecks, func() error {
		if w := c.checks(ctx, dir, report, snapshot, supplement, hasSupplement); w != "" {
			info.Warnings = append(info.Warnings, w)
		}
		return nil
	})

	if err := c.post(ctx, Event{Phase: PhaseDigest}); err != nil {
		return err
	}
	if err := step(PhaseDigest, func() error {
		var digest bytes.Buffer
		if err := c.Tools.Run(ctx, tools.Engine, []string{"digest", "--report", report, "--snapshot", snapshot}, &digest, c.Log); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, bundle.Digest), digest.Bytes(), 0o600); err != nil {
			return err
		}
		if err := c.Tools.Run(ctx, tools.Engine, []string{"connections", "--report", report, "--out", filepath.Join(dir, bundle.Connections)}, nil, c.Log); err != nil {
			return err
		}
		if c.Report == "" {
			return nil // kubeseek scan wrote report.html
		}
		return c.Tools.Run(ctx, tools.Engine, []string{"html", "--report", report, "--snapshot", snapshot, "--out", filepath.Join(dir, bundle.HTML)}, nil, c.Log)
	}); err != nil {
		return err
	}

	if c.Report != "" {
		if err := c.post(ctx, Event{Phase: PhaseRecommend}); err != nil {
			return err
		}
		w, taken := c.importRecommendations(report, filepath.Join(dir, bundle.Recommendations))
		if w != "" {
			info.Warnings = append(info.Warnings, w)
		}
		if !taken {
			rargs := []string{"--report", report, "--snapshot", snapshot, "--out", filepath.Join(dir, bundle.Recommendations)}
			if hasSupplement {
				rargs = append(rargs, "--supplement", supplement)
			}
			if err := step(PhaseRecommend, func() error { return c.Tools.Run(ctx, tools.Recommend, rargs, nil, c.Log) }); err != nil {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				// as kubeseek scan: the report stands without the recommendation
				info.Warnings = append(info.Warnings, "no action recommendation: "+err.Error())
				_ = os.Remove(filepath.Join(dir, bundle.Recommendations))
			}
		}
	}

	if err := c.post(ctx, Event{Phase: PhaseUpload}); err != nil {
		return err
	}
	b, _ := json.Marshal(info)
	if err := os.WriteFile(filepath.Join(dir, bundle.RunnerInfo), b, 0o600); err != nil {
		return err
	}
	return c.upload(ctx, dir)
}

// Frameworks are the frameworks whose controls the engine decides for the
// dashboard' mapping view (server/docs/design.md 12.5.6).
var Frameworks = "isms-p,nist-800-53"

// checks writes checks.json into dir: the given file of an import, or
// scenario-engine check on the evaluation's input and report. The runner
// runs check itself rather than take a checks.json kubeseek scan wrote, so
// the framework results are always those of Frameworks, whatever a scan
// asked for.
// A failure leaves the evaluation standing without checks, as a failed
// recommendation does (12.2); the returned warning says why.
func (c Config) checks(ctx context.Context, dir, report, snapshot, supplement string, hasSupplement bool) string {
	out := filepath.Join(dir, bundle.Checks)
	_ = os.Remove(out)
	if c.Checks != "" {
		if err := copyFile(c.Checks, out); err != nil {
			return "no posture checks: " + err.Error()
		}
		return "imported posture checks: scenario-engine check was not run for this evaluation"
	}
	args := []string{"check", "--snapshot", snapshot, "--report", report, "--frameworks", Frameworks, "--out", out}
	if hasSupplement {
		args = append(args, "--supplement", supplement)
	}
	if err := c.Tools.Run(ctx, tools.Engine, args, nil, c.Log); err != nil {
		_ = os.Remove(out)
		if ctx.Err() != nil {
			return ""
		}
		return "no posture checks: " + err.Error()
	}
	return ""
}

var errNoInput = errors.New("no such input")

// warnings passes kubeseek's standard error on to w and keeps its
// "Warning: " lines (tools.Run writes one line per Write).
type warnings struct {
	w     io.Writer
	lines []string
}

func (t *warnings) Write(p []byte) (int, error) {
	if v, ok := strings.CutPrefix(strings.TrimRight(string(p), "\r\n"), "Warning: "); ok {
		t.lines = append(t.lines, v)
	}
	return t.w.Write(p)
}

// importReport copies an existing report, and its summary and progress
// files when they sit next to it, to the result's report path.
// importRecommendations copies the recommendation made with the imported
// report into to. ok says it was taken; the warning says so, or why one given
// or found was left aside.
func (c Config) importRecommendations(report, to string) (warning string, ok bool) {
	from := c.Recommendations
	if from == "" {
		from = filepath.Join(filepath.Dir(c.Report), bundle.Recommendations)
		if _, err := os.Stat(from); err != nil {
			return "", false
		}
	}
	var rec struct {
		ReportSHA256 string `json:"report_sha256"`
	}
	b, err := os.ReadFile(from)
	if err == nil {
		err = json.Unmarshal(b, &rec)
	}
	if err != nil {
		return "imported action recommendation left aside: " + err.Error(), false
	}
	sum, err := fileSHA256(report)
	if err != nil {
		return "imported action recommendation left aside: " + err.Error(), false
	}
	if rec.ReportSHA256 != sum {
		return "imported action recommendation left aside: it was made from another report", false
	}
	if err := os.WriteFile(to, b, 0o600); err != nil {
		return "imported action recommendation left aside: " + err.Error(), false
	}
	return "imported action recommendation: action-recommendation was not run for this evaluation", true
}

func fileSHA256(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func importReport(from, to string) error {
	if err := copyFile(from, to); err != nil {
		return fmt.Errorf("report: %w", err)
	}
	for _, ext := range []string{".summary.txt", ".progress.jsonl"} {
		if err := copyFile(from+ext, to+ext); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("report%s: %w", ext, err)
		}
	}
	return nil
}

func copyFile(from, to string) error {
	in, err := os.Open(from)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(to, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

func (c Config) url(p string) string {
	return c.Server + "/internal/v1/evaluations/" + c.EvaluationID + p
}

func (c Config) do(req *http.Request) (*http.Response, error) {
	req.Header.Set("Authorization", "Bearer "+c.Token)
	return c.Client.Do(req)
}

// serverError reads the server's {"error": {"code", "message"}}.
func serverError(resp *http.Response) error {
	var e struct {
		Error struct{ Code, Message string } `json:"error"`
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if json.Unmarshal(b, &e) == nil && e.Error.Code != "" {
		return fmt.Errorf("server: %s: %s (HTTP %d)", e.Error.Code, e.Error.Message, resp.StatusCode)
	}
	return fmt.Errorf("server: HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(b)))
}

func (c Config) post(ctx context.Context, ev Event) error {
	b, _ := json.Marshal(ev)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url("/events"), bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return serverError(resp)
	}
	return nil
}

func (c Config) download(ctx context.Context, name, to string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.url("/input/"+name), nil)
	if err != nil {
		return err
	}
	resp, err := c.do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound && name == "supplement" {
		return errNoInput
	}
	if resp.StatusCode != http.StatusOK {
		return serverError(resp)
	}
	f, err := os.OpenFile(to, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(f, resp.Body); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// upload sends every result file in dir as one multipart request.
func (c Config) upload(ctx context.Context, dir string) error {
	pr, pw := io.Pipe()
	mw := multipart.NewWriter(pw)
	go func() {
		err := func() error {
			for _, name := range append(append([]string{}, bundle.Required...), bundle.Optional...) {
				f, err := os.Open(filepath.Join(dir, name))
				if errors.Is(err, os.ErrNotExist) {
					continue
				}
				if err != nil {
					return err
				}
				w, err := mw.CreateFormFile(name, name)
				if err == nil {
					_, err = io.Copy(w, f)
				}
				f.Close()
				if err != nil {
					return err
				}
			}
			return mw.Close()
		}()
		pw.CloseWithError(err)
	}()
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, c.url("/result"), pr)
	if err != nil {
		pr.Close()
		return err
	}
	req.Header.Set("Content-Type", mw.FormDataContentType())
	resp, err := c.do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return serverError(resp)
	}
	return nil
}
