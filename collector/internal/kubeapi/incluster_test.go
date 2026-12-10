package kubeapi

import (
	"context"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// tokenServer accepts only the bearer token it currently holds and records
// every Authorization header it saw.
type tokenServer struct {
	mu   sync.Mutex
	want string
	seen []string
}

func (s *tokenServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := r.Header.Get("Authorization")
	s.seen = append(s.seen, a)
	if a != "Bearer "+s.want {
		w.WriteHeader(http.StatusUnauthorized)
		w.Write([]byte(`{"kind":"Status","reason":"Unauthorized"}`))
		return
	}
	w.Write([]byte(`{}`))
}

// podEnv is a Pod's service account mount for srv (token and ca.crt) and
// the environment the kubelet gives the container.
func podEnv(t *testing.T, srv *httptest.Server, token string, extra map[string]string) (dir string, getenv func(string) string) {
	t.Helper()
	dir = t.TempDir()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(filepath.Join(dir, "ca.crt"), ca, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "token"), []byte(token+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	host, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	env := map[string]string{"KUBERNETES_SERVICE_HOST": host, "KUBERNETES_SERVICE_PORT": port}
	for k, v := range extra {
		env[k] = v
	}
	return dir, func(k string) string { return env[k] }
}

func TestInClusterServiceAccount(t *testing.T) {
	ts := &tokenServer{want: "sa-token"}
	srv := httptest.NewTLSServer(ts)
	defer srv.Close()
	dir, getenv := podEnv(t, srv, "sa-token", nil)
	c, err := New(Options{getenv: getenv, serviceAccountDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	name, server := c.Target()
	if name != "in-cluster" || server != "https://"+srv.Listener.Addr().String() {
		t.Fatalf("target %q %q", name, server)
	}
	// the CA from ca.crt verifies the server; the token is sent
	if _, err := c.Get(context.Background(), "/version", ""); err != nil {
		t.Fatal(err)
	}
	if len(ts.seen) != 1 || ts.seen[0] != "Bearer sa-token" {
		t.Fatalf("authorization %v", ts.seen)
	}
}

func TestInClusterServerIPv6(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "token"), []byte("x"), 0o600)
	os.WriteFile(filepath.Join(dir, "ca.crt"), []byte("ca"), 0o600)
	env := map[string]string{"KUBERNETES_SERVICE_HOST": "fd00:10:96::1", "KUBERNETES_SERVICE_PORT": "443"}
	r, ok, err := inCluster(func(k string) string { return env[k] }, dir)
	if !ok || err != nil || r.cluster.Server != "https://[fd00:10:96::1]:443" {
		t.Fatalf("ipv6: %v %v %+v", ok, err, r)
	}
}

func TestInClusterDetection(t *testing.T) {
	dir := t.TempDir()
	env := map[string]string{"KUBERNETES_SERVICE_HOST": "10.96.0.1", "KUBERNETES_SERVICE_PORT": "443"}
	getenv := func(k string) string { return env[k] }
	// no token file: not a Pod with a service account
	if _, ok, err := inCluster(getenv, dir); ok || err != nil {
		t.Fatalf("no token: ok=%v err=%v", ok, err)
	}
	// no service variables: not in a Pod
	os.WriteFile(filepath.Join(dir, "token"), []byte("x"), 0o600)
	if _, ok, _ := inCluster(func(string) string { return "" }, dir); ok {
		t.Fatal("detected without KUBERNETES_SERVICE_HOST")
	}
	// a token without the CA is refused, not sent unverified
	if _, ok, err := inCluster(getenv, dir); !ok || err == nil || !strings.Contains(err.Error(), "CA") {
		t.Fatalf("missing ca.crt: ok=%v err=%v", ok, err)
	}
}

func TestInClusterPriority(t *testing.T) {
	ts := &tokenServer{want: "sa-token"}
	srv := httptest.NewTLSServer(ts)
	defer srv.Close()
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer other.Close()
	kc := writeKubeconfig(t, other.URL, "    token: kc-token", "")

	// --kubeconfig wins over the service account
	dir, getenv := podEnv(t, srv, "sa-token", nil)
	c, err := New(Options{Kubeconfig: kc, getenv: getenv, serviceAccountDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	if name, server := c.Target(); name != "test" || server != other.URL {
		t.Fatalf("--kubeconfig: %q %q", name, server)
	}
	// so does KUBECONFIG
	dir, getenv = podEnv(t, srv, "sa-token", map[string]string{"KUBECONFIG": kc})
	if c, err = New(Options{getenv: getenv, serviceAccountDir: dir}); err != nil {
		t.Fatal(err)
	}
	if name, _ := c.Target(); name != "test" {
		t.Fatalf("KUBECONFIG: %q", name)
	}
	// --context selects a kubeconfig context: in a Pod without one it is an error
	dir, getenv = podEnv(t, srv, "sa-token", nil)
	if _, err := New(Options{Context: "test", getenv: getenv, serviceAccountDir: dir}); err == nil || !strings.Contains(err.Error(), "--context") {
		t.Fatalf("--context in-cluster: %v", err)
	}
}

func TestTokenFileReadAgainOn401(t *testing.T) {
	ts := &tokenServer{want: "old"}
	srv := httptest.NewTLSServer(ts)
	defer srv.Close()
	dir, getenv := podEnv(t, srv, "old", nil)
	c, err := New(Options{getenv: getenv, serviceAccountDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Get(context.Background(), "/api", ""); err != nil {
		t.Fatal(err)
	}
	// the kubelet rotates the token; the server stops accepting the old one
	os.WriteFile(filepath.Join(dir, "token"), []byte("new\n"), 0o600)
	ts.mu.Lock()
	ts.want = "new"
	ts.mu.Unlock()
	if _, err := c.Get(context.Background(), "/api", ""); err != nil {
		t.Fatalf("after rotation: %v (seen %v)", err, ts.seen)
	}
	want := []string{"Bearer old", "Bearer old", "Bearer new"}
	if strings.Join(ts.seen, ",") != strings.Join(want, ",") {
		t.Fatalf("tokens %v, want %v", ts.seen, want)
	}
	// a rejected token that the file does not replace stays rejected after one retry
	ts.mu.Lock()
	ts.want, ts.seen = "other", nil
	ts.mu.Unlock()
	if _, err := c.Get(context.Background(), "/api", ""); err == nil || len(ts.seen) != 2 {
		t.Fatalf("still rejected: %v %v", err, ts.seen)
	}
}

func TestKubeconfigTokenFileReadAgainOn401(t *testing.T) {
	ts := &tokenServer{want: "new"}
	srv := httptest.NewServer(ts)
	defer srv.Close()
	kc := writeKubeconfig(t, srv.URL, "    tokenFile: token", "")
	tok := filepath.Join(filepath.Dir(kc), "token") // relative to the kubeconfig
	os.WriteFile(tok, []byte("old"), 0o600)
	c, err := New(Options{Kubeconfig: kc})
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(tok, []byte("new"), 0o600)
	if _, err := c.Get(context.Background(), "/api", ""); err != nil {
		t.Fatalf("get: %v (seen %v)", err, ts.seen)
	}
	if strings.Join(ts.seen, ",") != "Bearer old,Bearer new" {
		t.Fatalf("tokens %v", ts.seen)
	}
}
