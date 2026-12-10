package api_test

import (
	"bytes"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/kubeseek-project/kubeseek/server/internal/api"
	"github.com/kubeseek-project/kubeseek/server/internal/eval"
	"github.com/kubeseek-project/kubeseek/server/internal/runner"
	"github.com/kubeseek-project/kubeseek/server/internal/store"
	"github.com/kubeseek-project/kubeseek/server/internal/tools"
)

func TestEvaluation(t *testing.T) {
	e := newEnv(t, "ok", tools.Finder{}, "", "")
	id := e.start()
	ev := e.wait(id, time.Minute)
	if ev.State != store.Succeeded {
		t.Fatalf("state %s: %s", ev.State, ev.Error)
	}
	if ev.ClusterID != clusterName || ev.SnapshotSHA256 == "" || ev.ReportSHA256 == "" || ev.Trigger != store.Manual {
		t.Errorf("evaluation fields: %+v", ev)
	}
	var sum eval.Summary
	if err := json.Unmarshal(ev.Summary, &sum); err != nil || sum.Paths["TRUE"] != 1 || sum.Paths["UNKNOWN"] != 1 ||
		sum.Paths["FALSE"] != 1 || sum.Scenarios != 3 || !sum.Recommendations {
		t.Errorf("summary %s (%v)", ev.Summary, err)
	}

	resp, b := e.do("GET", "/api/v1/evaluations/"+id+"/paths?value=true", nil)
	if resp.StatusCode != 200 {
		t.Fatalf("paths: %d %s", resp.StatusCode, b)
	}
	var paths struct {
		Paths []map[string]any           `json:"paths"`
		Names map[string]json.RawMessage `json:"names"`
	}
	_ = json.Unmarshal(b, &paths)
	if len(paths.Paths) != 1 || paths.Paths[0]["scenario"] != "KubeSeek-001" {
		t.Errorf("TRUE paths: %s", b)
	}
	if _, ok := paths.Names["u-web"]; !ok || len(paths.Names) != 1 {
		t.Errorf("names of the TRUE path: %s", b)
	}
	if resp, b := e.do("GET", "/api/v1/evaluations/"+id+"/paths/kubeseek-002/1", nil); resp.StatusCode != 200 ||
		!strings.Contains(string(b), `"UNKNOWN"`) {
		t.Errorf("one path: %d %s", resp.StatusCode, b)
	}
	if resp, _ := e.do("GET", "/api/v1/evaluations/"+id+"/paths/KubeSeek-002/9", nil); resp.StatusCode != 404 {
		t.Errorf("unknown path: %d", resp.StatusCode)
	}
	if resp, _ := e.do("GET", "/api/v1/evaluations/"+id+"/paths?value=maybe", nil); resp.StatusCode != 400 {
		t.Errorf("bad value filter: %d", resp.StatusCode)
	}
	if resp, b := e.do("GET", "/api/v1/evaluations/"+id+"/recommendations", nil); resp.StatusCode != 200 ||
		!strings.Contains(string(b), "kubeseek.action-recommendations.v1") {
		t.Errorf("recommendations: %d %s", resp.StatusCode, b)
	}
	if resp, b := e.do("GET", "/api/v1/evaluations/"+id+"/files/report.json.summary.txt", nil); resp.StatusCode != 200 ||
		string(b) != "summary\n" {
		t.Errorf("summary file: %d %q", resp.StatusCode, b)
	}
	if resp, _ := e.do("GET", "/api/v1/evaluations/"+id+"/files/snapshot.json", nil); resp.StatusCode != 403 {
		t.Errorf("snapshot download is off by default: %d", resp.StatusCode)
	}
	if resp, _ := e.do("GET", "/api/v1/evaluations/"+id+"/files/..%2Fkubeseek.db", nil); resp.StatusCode != 404 {
		t.Errorf("file outside the list: %d", resp.StatusCode)
	}
	if resp, b := e.do("GET", "/api/v1/evaluations", nil); resp.StatusCode != 200 || !strings.Contains(string(b), id) {
		t.Errorf("list: %d %s", resp.StatusCode, b)
	}
	if resp, _ := e.do("POST", "/api/v1/evaluations/"+id+"/cancel", nil); resp.StatusCode != 409 {
		t.Errorf("cancel a finished evaluation: %d", resp.StatusCode)
	}
	if resp, _ := e.do("DELETE", "/api/v1/evaluations/"+id, nil); resp.StatusCode != 204 {
		t.Errorf("delete: %d", resp.StatusCode)
	}
	if resp, _ := e.do("GET", "/api/v1/evaluations/"+id, nil); resp.StatusCode != 404 {
		t.Errorf("after delete: %d", resp.StatusCode)
	}
	if _, err := os.Stat(e.st.Dir(id)); !os.IsNotExist(err) {
		t.Errorf("files left after delete: %v", err)
	}
	if resp, b := e.do("GET", "/api/v1/audit", nil); resp.StatusCode != 200 ||
		!strings.Contains(string(b), "evaluation.start") || !strings.Contains(string(b), "evaluation.delete") {
		t.Errorf("audit: %d %s", resp.StatusCode, b)
	}
}

func TestFailures(t *testing.T) {
	for _, c := range []struct{ mode, msg string }{
		{"engine-fails", "the engine broke"},
		{"wrong-snapshot", "snapshot_sha256"},
		{"wrong-report", "report_sha256"},
	} {
		t.Run(c.mode, func(t *testing.T) {
			e := newEnv(t, c.mode, tools.Finder{}, "", "")
			ev := e.wait(e.start(), time.Minute)
			if ev.State != store.Failed || !strings.Contains(ev.Error, c.msg) {
				t.Errorf("state %s, error %q; want FAILED with %q", ev.State, ev.Error, c.msg)
			}
			if ev.ReportSHA256 != "" {
				t.Errorf("a refused result was kept: %+v", ev)
			}
		})
	}
	t.Run("recommend-fails", func(t *testing.T) {
		e := newEnv(t, "recommend-fails", tools.Finder{}, "", "")
		id := e.start()
		ev := e.wait(id, time.Minute)
		if ev.State != store.Succeeded || len(ev.Warnings) != 1 || !strings.Contains(ev.Warnings[0], "broken") {
			t.Fatalf("the report stands with a warning: %+v", ev)
		}
		if resp, b := e.do("GET", "/api/v1/evaluations/"+id+"/recommendations", nil); resp.StatusCode != 404 ||
			!strings.Contains(string(b), "no_recommendations") {
			t.Errorf("recommendations: %d %s", resp.StatusCode, b)
		}
	})
	t.Run("bad-input", func(t *testing.T) {
		bad := t.TempDir() + "/snapshot.json"
		_ = os.WriteFile(bad, []byte(`{"format":"nope"}`), 0o600)
		e := newEnv(t, "ok", tools.Finder{}, bad, "")
		ev := e.wait(e.start(), time.Minute)
		if ev.State != store.Failed || !strings.Contains(ev.Error, "not a valid snapshot") {
			t.Errorf("state %s, error %q", ev.State, ev.Error)
		}
	})
}

func TestRequests(t *testing.T) {
	e := newEnv(t, "ok", tools.Finder{}, "", "")
	if resp, _ := e.do("POST", "/api/v1/evaluations", nil, "Origin", "http://evil.example"); resp.StatusCode != 403 {
		t.Errorf("cross-origin start: %d", resp.StatusCode)
	}
	if resp, _ := e.do("GET", "/api/v1/evaluations/nope", nil); resp.StatusCode != 404 {
		t.Errorf("bad id: %d", resp.StatusCode)
	}
	if resp, b := e.do("GET", "/api/v1/nope", nil); resp.StatusCode != 404 || !bytes.Contains(b, []byte(`"not_found"`)) {
		t.Errorf("unknown path: %d %s", resp.StatusCode, b)
	}
	// The dashboard's static files, beside the API.
	if resp, b := e.do("GET", "/", nil); resp.StatusCode != 200 || !bytes.Contains(b, []byte("<title>dashboard</title>")) ||
		resp.Header.Get("X-Frame-Options") != "DENY" || resp.Header.Get("Cache-Control") != "no-cache" {
		t.Errorf("dashboard: %d %v %s", resp.StatusCode, resp.Header, b)
	}
	if resp, _ := e.do("GET", "/", nil); !strings.Contains(resp.Header.Get("Content-Security-Policy"), "script-src 'self'") ||
		!strings.Contains(resp.Header.Get("Content-Security-Policy"), "frame-ancestors 'none'") {
		t.Errorf("dashboard CSP: %q", resp.Header.Get("Content-Security-Policy"))
	}
	// DNS rebinding: a page whose name resolves to the server sends its own
	// name as Host and as Origin, which the Origin check alone lets through.
	_, port, _ := net.SplitHostPort(e.srv.Listener.Addr().String())
	for _, h := range []string{"evil.example:" + port, "evil.example", "localhost.evil.example:" + port} {
		for _, m := range []string{"GET", "POST"} {
			if resp, b := e.do(m, "/api/v1/evaluations", nil, "Host", h, "Origin", "http://"+h); resp.StatusCode != 403 || !bytes.Contains(b, []byte(`"host_not_allowed"`)) {
				t.Errorf("%s with host %q: %d %s", m, h, resp.StatusCode, b)
			}
		}
	}
	if resp, _ := e.do("GET", "/", nil, "Host", "evil.example:"+port); resp.StatusCode != 403 {
		t.Errorf("dashboard with a foreign host: %d", resp.StatusCode)
	}
	for _, h := range []string{"localhost:" + port, "LOCALHOST.:" + port, "app.localhost:" + port, "127.0.0.1:" + port, "[::1]:" + port, "10.1.2.3:" + port} {
		if resp, b := e.do("GET", "/api/v1/status", nil, "Host", h); resp.StatusCode != 200 {
			t.Errorf("host %q: %d %s", h, resp.StatusCode, b)
		}
	}
	named := httptest.NewServer(api.New(api.Config{AllowedHosts: []string{"KubeSeek-Server.kubeseek.svc."}}))
	defer named.Close()
	for h, want := range map[string]int{"kubeseek-server.kubeseek.svc:8080": 404, "kubeseek-server.kubeseek.svc.evil.example": 403} {
		req, _ := http.NewRequest("GET", named.URL+"/api/v1/nope", nil)
		req.Host = h
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("--allowed-host, host %q: %d, want %d", h, resp.StatusCode, want)
		}
	}
	if resp, _ := e.do("GET", "/assets/x.js", nil); resp.Header.Get("Cache-Control") != "public, max-age=31536000, immutable" {
		t.Errorf("hashed asset cache: %v", resp.Header)
	}
	if resp, _ := e.do("POST", "/index.html", nil); resp.StatusCode != 405 {
		t.Errorf("dashboard write: %d", resp.StatusCode)
	}
	if resp, _ := e.do("GET", "/internal/v1/nope", nil); resp.StatusCode != 404 {
		t.Errorf("unknown internal path: %d", resp.StatusCode)
	}
	resp, b := e.do("PUT", "/api/v1/settings", strings.NewReader(`{"auto":false,"quiet_period_seconds":5,"min_interval_seconds":60}`),
		"Content-Type", "application/json")
	if resp.StatusCode != 200 {
		t.Fatalf("settings: %d %s", resp.StatusCode, b)
	}
	if got := e.m.Settings(); got.Auto || got.QuietPeriodSeconds != 5 {
		t.Errorf("settings not applied: %+v", got)
	}
	if resp, _ := e.do("PUT", "/api/v1/settings", strings.NewReader(`{"auto":true,"quiet_period_seconds":-1,"min_interval_seconds":60}`), "Content-Type", "application/json"); resp.StatusCode != 400 {
		t.Errorf("bad settings: %d", resp.StatusCode)
	}
	if resp, _ := e.do("PUT", "/api/v1/settings", strings.NewReader(`{"auto":true}`), "Content-Type", "application/json"); resp.StatusCode != 400 {
		t.Errorf("partial settings: %d", resp.StatusCode)
	}
	if got := e.m.Settings(); got.QuietPeriodSeconds != 5 || got.MinIntervalSeconds != 60 {
		t.Errorf("refused settings changed the stored ones: %+v", got)
	}
	if resp, _ := e.do("PUT", "/api/v1/settings", strings.NewReader(`{"auto":true,"extra":1}`), "Content-Type", "application/json"); resp.StatusCode != 400 {
		t.Errorf("unknown settings field: %d", resp.StatusCode)
	}
	if resp, _ := e.do("POST", "/internal/v1/observation/notify", strings.NewReader(`{"changes":3}`)); resp.StatusCode != 401 {
		t.Errorf("notify without token: %d", resp.StatusCode)
	}
	if resp, _ := e.do("POST", "/internal/v1/observation/notify", strings.NewReader(`{"changes":3}`), "Authorization", "Bearer collector-secret"); resp.StatusCode != 204 {
		t.Errorf("notify: %d", resp.StatusCode)
	}
	if n, _ := e.m.Pending(); n != 3 {
		t.Errorf("pending changes %d, want 3", n)
	}
	if resp, b := e.do("GET", "/api/v1/scenarios", nil); resp.StatusCode != 200 || !strings.Contains(string(b), "KubeSeek-001") {
		t.Errorf("scenarios: %d %s", resp.StatusCode, b)
	}
	if resp, b := e.do("GET", "/api/v1/status", nil); resp.StatusCode != 200 || !bytes.Contains(b, []byte(`"pending_changes":3`)) {
		t.Errorf("status: %d %s", resp.StatusCode, b)
	}
}

// TestAutomatic: changes the collector reports start an evaluation once
// the quiet period passed.
func TestAutomatic(t *testing.T) {
	e := newEnv(t, "ok", tools.Finder{}, "", "")
	if err := e.m.SetSettings(eval.Settings{Auto: true, QuietPeriodSeconds: 0, MinIntervalSeconds: 0}); err != nil {
		t.Fatal(err)
	}
	e.m.Notify(2)
	deadline := time.Now().Add(time.Minute)
	for time.Now().Before(deadline) {
		list, _ := e.st.List(10, "")
		if len(list) == 1 {
			ev := e.wait(list[0].ID, time.Minute)
			if ev.Trigger != store.Auto || ev.State != store.Succeeded {
				t.Errorf("automatic evaluation: %+v", ev)
			}
			if n, _ := e.m.Pending(); n != 0 {
				t.Errorf("pending after the evaluation: %d", n)
			}
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("no automatic evaluation")
}

// TestProgress: while the engine runs, the evaluation carries its path count
// from the engine's progress file; once finished it carries none.
func TestProgress(t *testing.T) {
	every := runner.ProgressEvery
	runner.ProgressEvery = 20 * time.Millisecond
	t.Cleanup(func() { runner.ProgressEvery = every })
	e := newEnv(t, "progress", tools.Finder{}, "", "")
	id := e.start()
	seen := false
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline) && !seen; time.Sleep(20 * time.Millisecond) {
		_, b := e.do("GET", "/api/v1/evaluations/"+id, nil)
		var ev store.Evaluation
		_ = json.Unmarshal(b, &ev)
		if ev.Finished() {
			break
		}
		if p := ev.Progress; p != nil {
			if p.CompletedPaths != 1 || p.TotalPaths != 2 || ev.Phase != "engine" {
				t.Fatalf("progress %+v in phase %q", *p, ev.Phase)
			}
			_, lb := e.do("GET", "/api/v1/evaluations", nil)
			var list struct{ Evaluations []store.Evaluation }
			_ = json.Unmarshal(lb, &list)
			if len(list.Evaluations) != 1 || list.Evaluations[0].Progress == nil {
				t.Fatalf("the list leaves out the running evaluation's progress: %s", lb)
			}
			seen = true
		}
	}
	if !seen {
		t.Fatal("no progress while the engine ran")
	}
	if ev := e.wait(id, time.Minute); ev.State != store.Succeeded || ev.Progress != nil {
		t.Fatalf("finished: %s %+v", ev.State, ev.Progress)
	}
	if resp, b := e.do("GET", "/api/v1/evaluations/"+id, nil); resp.StatusCode != 200 || strings.Contains(string(b), "progress") {
		t.Errorf("finished evaluation: %d %s", resp.StatusCode, b)
	}
}

// TestRunnerAuth: the internal API answers only the running evaluation's
// runner.
func TestRunnerAuth(t *testing.T) {
	e := newEnv(t, "ok", tools.Finder{}, "", "")
	id := e.start()
	e.wait(id, time.Minute)
	for _, p := range []string{"/input/snapshot", "/input/supplement"} {
		if resp, _ := e.do("GET", "/internal/v1/evaluations/"+id+p, nil); resp.StatusCode != 401 {
			t.Errorf("%s without token: %d", p, resp.StatusCode)
		}
	}
	if resp, _ := e.do("PUT", "/internal/v1/evaluations/"+id+"/result", strings.NewReader("x"), "Authorization", "Bearer "+strings.Repeat("a", 64)); resp.StatusCode != 401 {
		t.Errorf("result with a wrong token: %d", resp.StatusCode)
	}
}
