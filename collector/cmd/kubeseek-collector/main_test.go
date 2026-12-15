package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kubeseek-project/kubeseek/collector/internal/collect/fakeapi"
	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

// TestCollectOverTLS runs the command end to end against the fake API over
// HTTPS with a bearer token from a kubeconfig, and checks that the engine
// accepts the files it writes.
func TestCollectOverTLS(t *testing.T) {
	api := fakeapi.Cluster()
	var badAuth, nonGet int
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-token" {
			badAuth++
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.Method != http.MethodGet {
			nonGet++
		}
		api.ServeHTTP(w, r)
	}))
	defer srv.Close()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	dir := t.TempDir()
	kc := filepath.Join(dir, "kubeconfig")
	cfg := "apiVersion: v1\nkind: Config\ncurrent-context: test\n" +
		"clusters:\n- name: c\n  cluster:\n    server: " + srv.URL + "\n    certificate-authority-data: " + base64.StdEncoding.EncodeToString(ca) + "\n" +
		"users:\n- name: u\n  user:\n    token: test-token\n" +
		"contexts:\n- name: test\n  context:\n    cluster: c\n    user: u\n"
	if err := os.WriteFile(kc, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	snapPath, supPath := filepath.Join(dir, "snapshot.json"), filepath.Join(dir, "supplement.json")
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{"collect", "--kubeconfig", kc, "--out", snapPath, "--supplement-out", supPath, "--page-size", "1"},
		&stdout, &stderr, nil)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	if badAuth != 0 || nonGet != 0 {
		t.Fatalf("requests without the token: %d, non-GET: %d", badAuth, nonGet)
	}
	var summary map[string]any
	if err := json.Unmarshal(stdout.Bytes(), &summary); err != nil || summary["cluster_id"] != "k8s:ns-ks" {
		t.Fatalf("summary %q: %v", stdout.String(), err)
	}
	read := func(p string) map[string]any {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range fakeapi.Leaks {
			if strings.Contains(string(b), s) {
				t.Errorf("%s contains withheld value %q", filepath.Base(p), s)
			}
		}
		v, err := wire.Decode(b, wire.Limits{})
		if err != nil {
			t.Fatal(err)
		}
		return v.(map[string]any)
	}
	snap, err := observation.ParseSnapshot(read(snapPath))
	if err != nil {
		t.Fatalf("engine rejects the snapshot: %v", err)
	}
	// The snapshot records the API server it read (collect-aws
	// matches the EKS endpoint against it later)
	if got := snapshotAPIServer(snap); got != srv.URL {
		t.Fatalf("collector.api_server = %q, want %q", got, srv.URL)
	}
	sup, err := observation.ParseSupplement(read(supPath))
	if err != nil {
		t.Fatalf("engine rejects the supplement: %v", err)
	}
	if err := observation.Bind(snap, sup); err != nil {
		t.Fatalf("engine cannot bind: %v", err)
	}
	if os.Getenv("KUBESEEK_COLLECT_DUMP") != "" {
		for _, p := range []string{snapPath, supPath} {
			b, _ := os.ReadFile(p)
			_ = os.WriteFile(filepath.Join(os.Getenv("KUBESEEK_COLLECT_DUMP"), filepath.Base(p)), b, 0o600)
		}
	}
}

// TestTarget: target names the context and server without a request.
func TestTarget(t *testing.T) {
	kc := filepath.Join(t.TempDir(), "kubeconfig")
	cfg := "apiVersion: v1\nkind: Config\ncurrent-context: prod\n" +
		"clusters:\n- name: c\n  cluster:\n    server: https://10.0.0.1:6443/\n" +
		"users:\n- name: u\n  user:\n    token: t\n" +
		"contexts:\n- name: prod\n  context:\n    cluster: c\n    user: u\n"
	if err := os.WriteFile(kc, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	if code := run(context.Background(), []string{"target", "--kubeconfig", kc}, &out, &errb, nil); code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	var got struct {
		Context, Server string
		Credential      map[string]string
	}
	if err := json.Unmarshal(out.Bytes(), &got); err != nil || got.Context != "prod" || got.Server != "https://10.0.0.1:6443" ||
		got.Credential["kind"] != "token" || strings.Contains(out.String(), `"t"`) {
		t.Fatalf("target %q: %v", out.String(), err)
	}
	if code := run(context.Background(), []string{"target", "--kubeconfig", kc, "--context", "none"}, &out, &errb, nil); code != 1 {
		t.Errorf("unknown context: exit %d, want 1", code)
	}
}

// TestCheckCommand: check prints the version and the kinds; a kubeconfig
// that cannot be read fails.
func TestCheckCommand(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run(context.Background(), []string{"check"}, &out, &errb, fakeapi.Cluster()); code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	var got struct {
		Version string
		Kinds   []struct{ Kind, State string }
	}
	if err := json.Unmarshal(out.Bytes(), &got); err != nil || got.Version == "" || len(got.Kinds) == 0 {
		t.Fatalf("check %q: %v", out.String(), err)
	}
	if code := run(context.Background(), []string{"check", "--kubeconfig", filepath.Join(t.TempDir(), "none")}, &out, &errb, nil); code != 1 {
		t.Errorf("no kubeconfig: exit %d, want 1", code)
	}
	if code := run(context.Background(), []string{"check", "--timeout", "1ms"}, &out, &errb, fakeapi.Cluster()); code != 2 {
		t.Errorf("short timeout: exit %d, want 2", code)
	}
}

func TestUsageErrors(t *testing.T) {
	for _, args := range [][]string{
		nil, {"get"}, {"collect"}, {"collect", "--out", "a.json"},
		{"collect", "--out", "a.json", "--supplement-out", "a.json"},
		{"collect", "--out", "a.json", "--supplement-out", "b.json", "--page-size", "0"},
		{"collect", "--out", "a.json", "--supplement-out", "b.json", "extra"},
		{"collect", "--out", "a.json", "--supplement-out", "b.json", "--exclude-self"}, // no self env
		{"collect", "--out", "a.json", "--supplement-out", "b.json", "--namespaces", "default,Team_A"},
	} {
		var out, errb bytes.Buffer
		if code := run(context.Background(), args, &out, &errb, fakeapi.Cluster()); code != 2 {
			t.Errorf("%v: exit %d, want 2", args, code)
		}
	}
}

// TestSelfFromEnv: the Pod's own namespace and ServiceAccount come from
// KUBESEEK_SELF_NAMESPACE and KUBESEEK_SELF_SERVICE_ACCOUNT (both or
// neither) and end up in the snapshot's collector.self.
func TestSelfFromEnv(t *testing.T) {
	for _, c := range []struct {
		ns, sa string
		code   int
		self   bool
	}{{"", "", 0, false}, {"kubeseek", "kubeseek", 0, true}, {"kubeseek", "", 2, false}, {"", "kubeseek", 2, false}} {
		t.Setenv("KUBESEEK_SELF_NAMESPACE", c.ns)
		t.Setenv("KUBESEEK_SELF_SERVICE_ACCOUNT", c.sa)
		dir := t.TempDir()
		snapPath := filepath.Join(dir, "s.json")
		args := []string{"collect", "--out", snapPath, "--supplement-out", filepath.Join(dir, "p.json")}
		var out, errb bytes.Buffer
		if code := run(context.Background(), args, &out, &errb, fakeapi.Cluster()); code != c.code {
			t.Fatalf("%q/%q: exit %d, want %d: %s", c.ns, c.sa, code, c.code, errb.String())
		}
		if c.code != 0 {
			continue
		}
		raw, err := os.ReadFile(snapPath)
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Collector struct {
				Self *struct {
					Namespace      string `json:"namespace"`
					ServiceAccount string `json:"service_account"`
				} `json:"self"`
			} `json:"collector"`
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		if got := doc.Collector.Self != nil; got != c.self {
			t.Fatalf("%q/%q: collector.self present %v", c.ns, c.sa, got)
		}
		if c.self && (doc.Collector.Self.Namespace != c.ns || doc.Collector.Self.ServiceAccount != c.sa) {
			t.Errorf("collector.self %+v", *doc.Collector.Self)
		}
	}
}

// TestExcludeSelf: with the self env, --exclude-self records the exclusion.
func TestExcludeSelf(t *testing.T) {
	t.Setenv("KUBESEEK_SELF_NAMESPACE", "default")
	t.Setenv("KUBESEEK_SELF_SERVICE_ACCOUNT", "default")
	dir := t.TempDir()
	snapPath := filepath.Join(dir, "s.json")
	args := []string{"collect", "--out", snapPath, "--supplement-out", filepath.Join(dir, "p.json"), "--exclude-self"}
	var out, errb bytes.Buffer
	if code := run(context.Background(), args, &out, &errb, fakeapi.Cluster()); code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	raw, err := os.ReadFile(snapPath)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Collector struct {
			Self struct {
				Handling string         `json:"handling"`
				Excluded map[string]int `json:"excluded"`
			} `json:"self"`
		} `json:"collector"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	// fakeapi.Cluster runs Pod default/app as default/default
	if s := doc.Collector.Self; s.Handling != "excluded" || s.Excluded["Pod"] != 1 || s.Excluded["ServiceAccount"] != 1 {
		t.Errorf("collector.self %+v", s)
	}
}

// TestNamespacesFlag: a reader allowed only in default, with neither the
// Namespace list nor kube-system readable, is read in the namespaces
// --namespaces names; the summary counts the partial collections and the
// progress events name the namespace being read.
func TestNamespacesFlag(t *testing.T) {
	f := fakeapi.Cluster()
	f.Forbid = func(p string) bool {
		return p != "/api/v1/namespaces/kube-system" && !strings.Contains(p, "/namespaces/default/")
	}
	dir := t.TempDir()
	args := []string{"collect", "--out", filepath.Join(dir, "s.json"), "--supplement-out", filepath.Join(dir, "p.json"),
		"--namespaces", " default ,,", "--progress-json"}
	var out, errb bytes.Buffer
	if code := run(context.Background(), args, &out, &errb, f); code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	var sum struct {
		ClusterID string `json:"cluster_id"`
		Partial   int    `json:"collections_partial"`
	}
	if err := json.Unmarshal(out.Bytes(), &sum); err != nil || sum.Partial == 0 || sum.ClusterID != "k8s:ns-ks" {
		t.Fatalf("summary %s: %v", out.String(), err)
	}
	if !strings.Contains(errb.String(), `"namespace":"default"`) {
		t.Errorf("no per-namespace progress: %s", errb.String())
	}
}

// TestProgressJSON: --progress-json writes one event per collection before
// it is read and a last one when all are read; without it stderr is empty.
func TestProgressJSON(t *testing.T) {
	for _, on := range []bool{false, true} {
		dir := t.TempDir()
		args := []string{"collect", "--out", filepath.Join(dir, "s.json"), "--supplement-out", filepath.Join(dir, "p.json")}
		if on {
			args = append(args, "--progress-json")
		}
		var out, errb bytes.Buffer
		if code := run(context.Background(), args, &out, &errb, fakeapi.Cluster()); code != 0 {
			t.Fatalf("exit %d: %s", code, errb.String())
		}
		if !on {
			if errb.Len() != 0 {
				t.Errorf("stderr without --progress-json: %q", errb.String())
			}
			continue
		}
		lines := strings.Split(strings.TrimSpace(errb.String()), "\n")
		type ev struct {
			Phase, Kind          string
			Done, Total, Objects int
		}
		var evs []ev
		for _, l := range lines {
			var e ev
			if err := json.Unmarshal([]byte(l), &e); err != nil {
				t.Fatalf("not JSON: %q", l)
			}
			evs = append(evs, e)
		}
		last := evs[len(evs)-1]
		if len(evs) < 2 || last.Phase != "collected" || last.Done != last.Total || last.Objects == 0 {
			t.Fatalf("last event %+v of %d", last, len(evs))
		}
		for i, e := range evs[:len(evs)-1] {
			if e.Phase != "collecting" || e.Done != i || e.Kind == "" || e.Total != last.Total {
				t.Errorf("event %d: %+v", i, e)
			}
		}
	}
}
