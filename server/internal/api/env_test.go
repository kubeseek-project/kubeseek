package api_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/kubeseek-project/kubeseek/server/internal/api"
	"github.com/kubeseek-project/kubeseek/server/internal/eval"
	"github.com/kubeseek-project/kubeseek/server/internal/launch"
	"github.com/kubeseek-project/kubeseek/server/internal/runner"
	"github.com/kubeseek-project/kubeseek/server/internal/source"
	"github.com/kubeseek-project/kubeseek/server/internal/store"
	"github.com/kubeseek-project/kubeseek/server/internal/tools"
)

type env struct {
	t   *testing.T
	srv *httptest.Server
	m   *eval.Manager
	st  *store.Store
}

// newEnv starts a server whose runner runs in-process. With an empty
// finder the tools are the fake ones in mode.
func newEnv(t *testing.T, mode string, finder tools.Finder, snapshot, supplement string) *env {
	t.Helper()
	return newEnvReport(t, mode, finder, snapshot, supplement, "")
}

// newEnvReport is newEnv whose runner imports report instead of running
// the engine when report is not "".
func newEnvReport(t *testing.T, mode string, finder tools.Finder, snapshot, supplement, report string) *env {
	t.Helper()
	if finder.Getenv == nil {
		t.Setenv(fakeEnv, mode)
		self, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		finder = tools.Finder{Getenv: func(string) string { return self }}
	}
	if snapshot == "" {
		snapshot = sampleSnap
	}
	abs := func(p string) string {
		if p == "" {
			return ""
		}
		a, err := filepath.Abs(p)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	srv := httptest.NewUnstartedServer(nil)
	launcher := launch.Func(func(ctx context.Context, s launch.Spec) error {
		return runner.Run(ctx, runner.Config{Server: s.ServerURL, EvaluationID: s.EvaluationID, Token: s.Token,
			Work: t.TempDir(), Tools: finder, Report: report})
	})
	m, err := eval.New(eval.Config{Store: st, Source: source.Files{Snapshot: abs(snapshot), Supplement: abs(supplement)},
		Launcher: launcher, ServerURL: "http://" + srv.Listener.Addr().String()})
	if err != nil {
		t.Fatal(err)
	}
	dash := t.TempDir()
	if err := os.WriteFile(filepath.Join(dash, "index.html"), []byte("<!doctype html><title>dashboard</title>"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dash, "assets"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dash, "assets", "x.js"), []byte("export {};"), 0o644); err != nil {
		t.Fatal(err)
	}
	srv.Config.Handler = api.New(api.Config{Version: "test", Store: st, Manager: m, Source: "files", Tools: finder,
		CollectorToken: "collector-secret", Dashboard: dash})
	srv.Start()
	t.Cleanup(func() { m.Close(); srv.Close() })
	return &env{t: t, srv: srv, m: m, st: st}
}

func (e *env) do(method, path string, body io.Reader, hdr ...string) (*http.Response, []byte) {
	e.t.Helper()
	req, err := http.NewRequest(method, e.srv.URL+path, body)
	if err != nil {
		e.t.Fatal(err)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		if hdr[i] == "Host" {
			req.Host = hdr[i+1] // net/http sends req.Host, not a Host header
			continue
		}
		req.Header.Set(hdr[i], hdr[i+1])
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, b
}

func (e *env) start() string {
	e.t.Helper()
	resp, b := e.do("POST", "/api/v1/evaluations", nil)
	if resp.StatusCode != http.StatusAccepted {
		e.t.Fatalf("start: %d %s", resp.StatusCode, b)
	}
	var ev store.Evaluation
	if err := json.Unmarshal(b, &ev); err != nil {
		e.t.Fatal(err)
	}
	return ev.ID
}

// wait polls until the evaluation has finished and the manager is idle.
func (e *env) wait(id string, limit time.Duration) *store.Evaluation {
	e.t.Helper()
	deadline := time.Now().Add(limit)
	for time.Now().Before(deadline) {
		ev, err := e.st.Get(id)
		if err != nil {
			e.t.Fatal(err)
		}
		if ev.Finished() && e.m.Busy() == "" {
			return ev
		}
		time.Sleep(20 * time.Millisecond)
	}
	e.t.Fatalf("evaluation %s did not finish", id)
	return nil
}
