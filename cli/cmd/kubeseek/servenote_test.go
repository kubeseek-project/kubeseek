package main

import (
	"bufio"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// TestMCPServeLocalDashboard: without a server in the cluster, kubeseek mcp
// serve reads the dashboard on this computer (kubeseek serve) that scans the
// same cluster and answers; another cluster's, or one that does not answer,
// leaves it to the results on this computer.
func TestMCPServeLocalDashboard(t *testing.T) {
	const server = "https://127.0.0.1:6443"
	dash := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/status" {
			w.Write([]byte(`{}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer dash.Close()
	gone := httptest.NewServer(http.NotFoundHandler())
	goneURL := gone.URL
	gone.Close()

	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	run := func(t *testing.T, notes []serveNote, args ...string) (result, []string) {
		t.Helper()
		dir := t.TempDir()
		cfg := filepath.Join(dir, "cfg")
		kc := filepath.Join(dir, "kubeconfig")
		y := "apiVersion: v1\nkind: Config\ncurrent-context: prod\ncontexts:\n- name: prod\n  context:\n    cluster: c\n    user: u\nclusters:\n- name: c\n  cluster:\n    server: " + server + "\nusers:\n- name: u\n  user:\n    token: t\n"
		if err := os.WriteFile(kc, []byte(y), 0o600); err != nil {
			t.Fatal(err)
		}
		a := &app{getenv: func(k string) string {
			if k == "KUBESEEK_CONFIG_DIR" {
				return cfg
			}
			return ""
		}}
		dirNotes, _ := a.serveNotes()
		if err := os.MkdirAll(dirNotes, 0o700); err != nil {
			t.Fatal(err)
		}
		for i, n := range notes {
			b, _ := json.Marshal(n)
			if err := os.WriteFile(filepath.Join(dirNotes, string(rune('a'+i))+".json"), b, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		mcpLog := filepath.Join(dir, "mcp.log")
		r := runAppWith(t, "", "", func(a *app) {
			get := a.getenv
			a.getenv = func(k string) string {
				switch k {
				case toolEnv[mcpTool]:
					return self
				case toolEnv[kubectlTool]:
					return self
				case "LOCALAPPDATA", "HOME", "XDG_CACHE_HOME":
					return filepath.Join(dir, "cache")
				case "KUBESEEK_CONFIG_DIR":
					return cfg
				case "KUBECONFIG":
					return kc
				}
				return get(k)
			}
			a.toolEnv = append(a.toolEnv, fakeMCPLogEnv+"="+mcpLog, fakeKubectlEnv+"=nodash", fakeKubectlLogEnv+"="+filepath.Join(dir, "kubectl.log"))
		}, args...)
		var run []string
		if f, err := os.Open(mcpLog); err == nil {
			sc := bufio.NewScanner(f)
			if sc.Scan() {
				json.Unmarshal(sc.Bytes(), &run)
			}
			f.Close()
		}
		return r, run
	}

	// the same cluster's dashboard: its address
	r, args := run(t, []serveNote{{URL: goneURL, Server: server}, {URL: dash.URL, Server: server}}, "mcp", "serve")
	if r.code != exitOK || argAfter(args, "--server") != dash.URL {
		t.Fatalf("exit %d args %v\n%s", r.code, args, r.stderr)
	}
	wantIn(t, "stderr", r.stderr, "results from the dashboard on this computer (kubeseek serve, "+dash.URL+")")
	// --source server takes it too
	if r, args = run(t, []serveNote{{URL: dash.URL, Server: server}}, "mcp", "serve", "--source", "server"); r.code != exitOK || argAfter(args, "--server") != dash.URL {
		t.Fatalf("--source server: exit %d args %v\n%s", r.code, args, r.stderr)
	}
	// another cluster's, one that does not answer, a saved collection's:
	// the results on this computer
	r, args = run(t, []serveNote{{URL: dash.URL, Server: "https://10.9.9.9:6443"}, {URL: goneURL, Server: server}, {URL: dash.URL}}, "mcp", "serve")
	if r.code != exitOK || slices.Contains(args, "--server") {
		t.Fatalf("no dashboard of this cluster: exit %d args %v\n%s", r.code, args, r.stderr)
	}
	wantIn(t, "stderr", r.stderr, "reading results on this computer", "start kubeseek serve for this cluster and restart the client")
	if r, _ = run(t, nil, "mcp", "serve", "--source", "server"); r.code != exitRuntime {
		t.Fatalf("--source server without any: exit %d\n%s", r.code, r.stderr)
	}
}

// TestServeNote: kubeseek serve leaves the note while it runs and takes it
// away after.
func TestServeNote(t *testing.T) {
	cfg := t.TempDir()
	a := &app{getenv: func(k string) string {
		if k == "KUBESEEK_CONFIG_DIR" {
			return cfg
		}
		return ""
	}}
	done := a.noteServe("http://127.0.0.1:18080", "https://127.0.0.1:6443", "data")
	b, err := os.ReadFile(filepath.Join(cfg, "serve", "18080.json"))
	if err != nil {
		t.Fatal(err)
	}
	var n serveNote
	if json.Unmarshal(b, &n) != nil || n.URL != "http://127.0.0.1:18080" || n.Server != "https://127.0.0.1:6443" || !filepath.IsAbs(n.Data) || n.PID != os.Getpid() {
		t.Fatalf("note %s", b)
	}
	done()
	if _, err := os.Stat(filepath.Join(cfg, "serve")); !os.IsNotExist(err) {
		t.Fatalf("the notes folder stays: %v", err)
	}
}
