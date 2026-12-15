package kubeapi

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The context's default namespace is where a reader limited to some
// namespaces is read when nothing else names one.
func TestContextNamespace(t *testing.T) {
	kc := writeKubeconfig(t, "https://127.0.0.1:6443", "    token: t", "")
	b, _ := os.ReadFile(kc)
	withNS := strings.Replace(string(b), "context: {cluster: c, user: u}", "context: {cluster: c, user: u, namespace: team-c}", 1)
	if err := os.WriteFile(kc, []byte(withNS), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := New(Options{Kubeconfig: kc})
	if err != nil {
		t.Fatal(err)
	}
	if c.Namespace() != "team-c" {
		t.Fatalf("namespace %q", c.Namespace())
	}
	plain, err := New(Options{Kubeconfig: writeKubeconfig(t, "https://127.0.0.1:6443", "    token: t", "")})
	if err != nil {
		t.Fatal(err)
	}
	if plain.Namespace() != "" {
		t.Fatalf("namespace %q without one in the context", plain.Namespace())
	}
	var none *Client
	if none.Namespace() != "" {
		t.Fatal("nil client")
	}
}

func TestInClusterNamespace(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "token"), []byte("x"), 0o600)
	os.WriteFile(filepath.Join(dir, "ca.crt"), []byte("ca"), 0o600)
	os.WriteFile(filepath.Join(dir, "namespace"), []byte("kubeseek\n"), 0o600)
	env := map[string]string{"KUBERNETES_SERVICE_HOST": "10.96.0.1", "KUBERNETES_SERVICE_PORT": "443"}
	r, ok, err := inCluster(func(k string) string { return env[k] }, dir)
	if !ok || err != nil || r.namespace != "kubeseek" {
		t.Fatalf("in-cluster namespace: %v %v %+v", ok, err, r)
	}
}
