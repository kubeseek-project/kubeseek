package native

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

var fake string

func TestMain(m *testing.M) {
	// a host without Go (Linux checks on another host) passes a prebuilt
	// testdata/fakehelper for its platform
	if p := os.Getenv("KUBESEEK_FAKE_HELPER"); p != "" {
		fake = p
		os.Exit(m.Run())
	}
	dir, err := os.MkdirTemp("", "fakehelper")
	if err != nil {
		panic(err)
	}
	fake = filepath.Join(dir, "fakehelper")
	if runtime.GOOS == "windows" {
		fake += ".exe"
	}
	cmd := exec.Command("go", "build", "-o", fake, "./testdata/fakehelper")
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		panic(err)
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

func helper(t *testing.T) *Helper {
	sha, err := FileSHA256(fake)
	if err != nil {
		t.Fatal(err)
	}
	return &Helper{ID: "fake", Path: fake, SHA256: sha, OS: runtime.GOOS, Arch: runtime.GOARCH}
}

func call(t *testing.T, mode, protocol string, req map[string]any) (*Exchange, error) {
	t.Setenv("FAKE_MODE", mode)
	return Call(context.Background(), helper(t), protocol, req)
}

func TestQueryExchange(t *testing.T) {
	req := QueryRequest("q1", "describe", nil)
	x, err := call(t, "query", ProtocolHelperQuery, req)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := CheckQueryResponse(x, "q1", "describe"); err != nil {
		t.Fatal(err)
	}
	if _, err := CheckQueryResponse(x, "q2", "describe"); err == nil {
		t.Fatal("response bound to another request id accepted")
	}
	x, err = call(t, "query-badsha", ProtocolHelperQuery, req)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := CheckQueryResponse(x, "q1", "describe"); err == nil {
		t.Fatal("request_sha256 mismatch accepted")
	}
}

func TestEvaluatorExchange(t *testing.T) {
	cp := &Capability{ID: "c", ResponseLibrary: []string{"lib/v1"}}
	x, err := call(t, "evaluator", ProtocolEvaluator, map[string]any{"operation": "image-reference"})
	if err != nil {
		t.Fatal(err)
	}
	a, err := CheckEvaluatorResponse(x, cp)
	if err != nil || !a.Supported || a.Allowed == nil || !*a.Allowed {
		t.Fatalf("answer %+v %v", a, err)
	}
	x, _ = call(t, "evaluator-unsupported", ProtocolEvaluator, map[string]any{"operation": "x"})
	if a, err := CheckEvaluatorResponse(x, cp); err != nil || a.Supported || a.Allowed != nil {
		t.Fatalf("unsupported answer must stay undecided: %+v %v", a, err)
	}
	x, _ = call(t, "evaluator-otherlib", ProtocolEvaluator, map[string]any{"operation": "x"})
	if _, err := CheckEvaluatorResponse(x, cp); err == nil {
		t.Fatal("unregistered library accepted")
	}
}

func TestTransportFaults(t *testing.T) {
	cases := map[string]error{
		"truncated": ErrTruncated,
		"huge":      ErrResponseTooLarge,
		"fail":      ErrFailed,
		"notjson":   ErrBadResponse,
	}
	for mode, want := range cases {
		if _, err := call(t, mode, ProtocolLegacy, map[string]any{"mode": "x"}); !errors.Is(err, want) {
			t.Errorf("%s: got %v want %v", mode, err, want)
		}
	}
	// request size limit
	big := map[string]any{"mode": "x", "pad": strings.Repeat("a", 3<<20)}
	if _, err := call(t, "evaluator", ProtocolEvaluator, big); !errors.Is(err, ErrRequestTooLarge) {
		t.Errorf("oversized evaluator request: %v", err)
	}
	// parent deadline is propagated and the child is reaped
	t.Setenv("FAKE_MODE", "sleep")
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := Call(ctx, helper(t), ProtocolLegacy, map[string]any{"mode": "x"}); !errors.Is(err, ErrTimeout) {
		t.Errorf("sleeping helper: %v", err)
	}
	if time.Since(start) > 5*time.Second {
		t.Error("helper was not killed at the parent deadline")
	}
	// identity check right before start
	h := helper(t)
	h.SHA256 = strings.Repeat("0", 64)
	if _, err := Call(context.Background(), h, ProtocolLegacy, map[string]any{}); !errors.Is(err, ErrIdentity) {
		t.Errorf("wrong identity: %v", err)
	}
}

func TestVersionsAndSelection(t *testing.T) {
	for in, ok := range map[string]bool{"1.36.6": true, "v1.36.0": true, "v1.36.7": false, "1.36.6-rc.1": false, "1.36.6+meta": false, "1.35.10": false} {
		v, err := ParseVersion(in)
		if err != nil {
			t.Fatal(err)
		}
		r := VersionRange{Min: Version{Major: 1, Minor: 36}, Max: Version{Major: 1, Minor: 36, Patch: 6}}
		if r.Covers(v) != ok {
			t.Errorf("%s covered=%v", in, !ok)
		}
	}
	if _, err := ParseVersion("1.36"); err == nil {
		t.Error("incomplete version accepted")
	}
	h := &Helper{ID: "h", OS: "linux", Arch: "amd64", Capabilities: []*Capability{{
		ID: "c", Operation: "mode/x", Component: "apiserver", RequestPhases: []string{"proposal"},
		Versions: []VersionRange{{Min: Version{Major: 1, Minor: 36}, Max: Version{Major: 1, Minor: 36, Patch: 6}}},
	}}}
	reg := &Registry{Helpers: []*Helper{h}}
	v, _ := ParseVersion("1.36.6")
	if s, why := reg.Select(Query{Operation: "mode/x", Component: "apiserver", Version: v, OS: "linux", Arch: "amd64", Phase: "proposal"}); s == nil {
		t.Fatalf("selection failed: %s", why)
	}
	cases := map[string]Query{
		NoEvaluator:      {Operation: "mode/y", Component: "apiserver", Version: v, OS: "linux", Arch: "amd64"},
		PlatformMismatch: {Operation: "mode/x", Component: "apiserver", Version: v, OS: "windows", Arch: "amd64"},
		VersionUncovered: {Operation: "mode/x", Component: "apiserver", Version: Version{Major: 1, Minor: 37, Patch: 2}, OS: "linux", Arch: "amd64"},
		PhaseUnsupported: {Operation: "mode/x", Component: "apiserver", Version: v, OS: "linux", Arch: "amd64", Phase: "admitted"},
	}
	for want, q := range cases {
		if s, why := reg.Select(q); s != nil || why != want {
			t.Errorf("%s: got %v %s", want, s, why)
		}
	}
	// kubelet query must not pick an apiserver capability
	if s, _ := reg.Select(Query{Operation: "mode/x", Component: "kubelet", Version: v, OS: "linux", Arch: "amd64"}); s != nil {
		t.Error("component binding ignored")
	}
}

func TestRegistryPathEscape(t *testing.T) {
	dir := t.TempDir()
	sha, _ := FileSHA256(fake)
	for _, rel := range []string{"../x", "/etc/passwd"} {
		body := `{"schema_version":"kubeseek/helper-registry/v1","helpers":[{"id":"h","artifact":{"path":"` + rel + `","sha256":"` + sha + `","host_os":"linux","host_arch":"amd64"},"source_manifest":{"path":"a","sha256":"` + sha + `"},"audit_manifest":{"path":"a","sha256":"` + sha + `"},"metadata_source":"static-audit","protocols":["legacy-jsonl-v1"],"capabilities":[]}]}`
		p := filepath.Join(dir, "registry.json")
		_ = os.WriteFile(p, []byte(body), 0o600)
		if _, err := LoadRegistry(p); err == nil {
			t.Errorf("artifact path %s accepted", rel)
		}
	}
}
