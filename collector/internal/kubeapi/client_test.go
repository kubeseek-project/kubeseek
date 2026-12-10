package kubeapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// The test binary doubles as an exec credential plugin: with
// KUBESEEK_TEST_EXEC_PLUGIN set it prints an ExecCredential and exits.
func TestMain(m *testing.M) {
	if tok := os.Getenv("KUBESEEK_TEST_EXEC_PLUGIN"); tok != "" {
		var info map[string]any
		_ = json.Unmarshal([]byte(os.Getenv("KUBERNETES_EXEC_INFO")), &info)
		if spec, _ := info["spec"].(map[string]any); spec["interactive"] != false {
			fmt.Fprintln(os.Stderr, "plugin run interactively")
			os.Exit(3)
		}
		// each run issues a new token: <tok>-<pid>
		fmt.Printf(`{"apiVersion":"client.authentication.k8s.io/v1","kind":"ExecCredential","status":{"token":"%s-%d","expirationTimestamp":"%s"}}`,
			tok, os.Getpid(), time.Now().Add(time.Hour).UTC().Format(time.RFC3339))
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func writeKubeconfig(t *testing.T, server, user string, extraCluster string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config")
	doc := fmt.Sprintf(`apiVersion: v1
kind: Config
current-context: test
clusters:
- name: c
  cluster:
    server: %s
%s
contexts:
- name: test
  context: {cluster: c, user: u}
users:
- name: u
  user:
%s
`, server, extraCluster, user)
	if err := os.WriteFile(p, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestTokenAndGetOnly(t *testing.T) {
	var auth atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("method %s", r.Method)
		}
		auth.Store(r.Header.Get("Authorization"))
		w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()
	kc := writeKubeconfig(t, srv.URL, "    token: secret-token", "")
	c, err := New(Options{Kubeconfig: kc})
	if err != nil {
		t.Fatal(err)
	}
	body, err := c.Get(context.Background(), "/version", "")
	if err != nil || string(body) != `{"ok":true}` {
		t.Fatalf("get: %v %s", err, body)
	}
	if auth.Load() != "Bearer secret-token" {
		t.Fatalf("authorization %v", auth.Load())
	}
	for _, bad := range []string{"version", "//evil/x", "/api/../secrets", "/api v1"} {
		if _, err := c.Get(context.Background(), bad, ""); err == nil {
			t.Errorf("path %q accepted", bad)
		}
	}
}

func TestRedirectNotFollowed(t *testing.T) {
	var hits atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
	}))
	defer other.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/steal", http.StatusFound)
	}))
	defer srv.Close()
	c, err := New(Options{Kubeconfig: writeKubeconfig(t, srv.URL, "    token: t", "")})
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Get(context.Background(), "/api", "")
	var se *StatusError
	if !errors.As(err, &se) || se.Code != http.StatusFound {
		t.Fatalf("redirect: %v", err)
	}
	if hits.Load() != 0 {
		t.Fatal("redirect target was contacted")
	}
}

func TestInsecureRefused(t *testing.T) {
	kc := writeKubeconfig(t, "https://example.invalid", "    token: t", "    insecure-skip-tls-verify: true")
	if _, err := New(Options{Kubeconfig: kc}); err == nil || !strings.Contains(err.Error(), "insecure-skip-tls-verify") {
		t.Fatalf("insecure kubeconfig accepted: %v", err)
	}
	if _, err := New(Options{Kubeconfig: kc, AllowInsecureTLS: true}); err != nil {
		t.Fatalf("explicit override refused: %v", err)
	}
	if _, err := New(Options{Kubeconfig: writeKubeconfig(t, "http://10.0.0.1:6443", "    token: t", "")}); err == nil {
		t.Fatal("plain http to a remote server accepted")
	}
}

func TestUnsupportedCredentials(t *testing.T) {
	for _, u := range []string{"    auth-provider: {name: gcp}", "    username: a\n    password: b"} {
		if _, err := New(Options{Kubeconfig: writeKubeconfig(t, "https://example.invalid", u, "")}); err == nil {
			t.Errorf("credential %q accepted", u)
		}
	}
}

func TestExecPluginRefreshOn401(t *testing.T) {
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a := r.Header.Get("Authorization")
		seen = append(seen, a)
		if len(seen) == 1 {
			w.WriteHeader(http.StatusUnauthorized)
			w.Write([]byte(`{"kind":"Status","reason":"Unauthorized"}`))
			return
		}
		w.Write([]byte(`{}`))
	}))
	defer srv.Close()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	user := fmt.Sprintf(`    exec:
      apiVersion: client.authentication.k8s.io/v1
      command: %q
      env:
      - {name: KUBESEEK_TEST_EXEC_PLUGIN, value: tok}`, exe)
	c, err := New(Options{Kubeconfig: writeKubeconfig(t, srv.URL, user, "")})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Get(context.Background(), "/api", ""); err != nil {
		t.Fatal(err)
	}
	if len(seen) != 2 || !strings.HasPrefix(seen[0], "Bearer tok-") || seen[0] == seen[1] {
		t.Fatalf("tokens %v: want a refreshed token on the retry", seen)
	}
}
