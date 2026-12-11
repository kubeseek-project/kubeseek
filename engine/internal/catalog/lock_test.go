package catalog

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/wire"
	"github.com/kubeseek-project/kubeseek/engine/internal/contract"
)

// KubeSeek-064..071 are built-in: registered as builtin refs (no ext: refs),
// selected by DEFAULT_382 after the first 372 paths, and the built-in
// controller catalog comes pinned by the source lock.
func TestDefinitions064To071AreBuiltin(t *testing.T) {
	c, err := Load(nil)
	if err != nil {
		t.Fatalf("the embedded catalog must load: %v", err)
	}
	for _, id := range []string{"KubeSeek-064", "KubeSeek-065", "KubeSeek-066", "KubeSeek-067", "KubeSeek-068", "KubeSeek-069", "KubeSeek-070", "KubeSeek-071"} {
		d := c.ByRef["builtin:"+id]
		if d == nil || d.Namespace != "builtin" || d.Profile != "builtin" {
			t.Fatalf("%s is not a built-in definition", id)
		}
	}
	for _, d := range c.Definitions {
		if strings.HasPrefix(d.Ref, "ext:") {
			t.Fatalf("ext ref %s", d.Ref)
		}
	}
	if got := c.Default[372].String(); got != "builtin:KubeSeek-064/p001" {
		t.Fatalf("first KubeSeek-064..071 path at 372: %s", got)
	}
	if got := c.Default[len(c.Default)-1].String(); got != "builtin:KubeSeek-071/p001" {
		t.Fatalf("last default path: %s", got)
	}
	if b, _ := contract.Policy(ControllerCatalogFile); len(c.ControllerCatalog) == 0 || string(c.ControllerCatalog) != string(b) {
		t.Fatal("built-in controller catalog not loaded")
	}
	// DEFAULT_372 is not a selection mode
	sp := filepath.Join(t.TempDir(), "sel.json")
	if err := os.WriteFile(sp, []byte(`{"mode":"DEFAULT_372"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := c.ResolveSelection(sp); err == nil || !strings.Contains(err.Error(), "unknown mode") {
		t.Fatalf("DEFAULT_372 selection: %v", err)
	}
}

// The source lock pins every built-in file: a changed or an unpinned file
// fails, as does a pinned file that is not embedded or another lock format.
func TestSourceLock(t *testing.T) {
	files := map[string][]byte{"scope.json": []byte("a"), "definitions/KubeSeek-064.yaml": []byte("b")}
	lock := func(format string, pins map[string]string) []byte {
		m := map[string]any{}
		for k, v := range pins {
			m[k] = v
		}
		b, err := wire.Indented(map[string]any{"format": format, "files": m})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	const f = "kubeseek.builtin-source-lock.v1"
	ok := map[string]string{"scope.json": wire.SHA256Hex([]byte("a")), "definitions/KubeSeek-064.yaml": wire.SHA256Hex([]byte("b"))}
	if err := VerifySourceLock(lock(f, ok), files); err != nil {
		t.Fatalf("matching lock: %v", err)
	}
	if err := VerifySourceLock(lock("kubeseek.ext-source-lock.v1", ok), files); err == nil {
		t.Fatal("another lock format must fail")
	}
	bad := map[string]string{"scope.json": wire.SHA256Hex([]byte("a")), "definitions/KubeSeek-064.yaml": wire.SHA256Hex([]byte("x"))}
	if err := VerifySourceLock(lock(f, bad), files); err == nil || !strings.Contains(err.Error(), "source_lock_mismatch") {
		t.Fatalf("changed file: %v", err)
	}
	if err := VerifySourceLock(lock(f, map[string]string{"scope.json": ok["scope.json"]}), files); err == nil {
		t.Fatal("an unpinned definition must fail")
	}
	extra := map[string]string{"scope.json": ok["scope.json"], "definitions/KubeSeek-064.yaml": ok["definitions/KubeSeek-064.yaml"], "definitions/KubeSeek-099.yaml": "00"}
	if err := VerifySourceLock(lock(f, extra), files); err == nil {
		t.Fatal("a pinned file that is not embedded must fail")
	}
}

// The embedded lock matches every embedded built-in file.
func TestEmbeddedSourceLock(t *testing.T) {
	defs, err := contract.Definitions()
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{}
	for _, n := range LockFiles {
		b, err := contract.Policy(n)
		if err != nil {
			t.Fatal(err)
		}
		files[n] = b
	}
	for _, d := range defs {
		files["definitions/"+d.Name] = d.Bytes
	}
	checks, err := contract.CheckFiles()
	if err != nil {
		t.Fatal(err)
	}
	for name, b := range checks {
		files[name] = b
	}
	if len(defs) != 60 {
		t.Fatalf("%d built-in definitions", len(defs))
	}
	lock, _ := contract.Policy("source-lock.json")
	if err := VerifySourceLock(lock, files); err != nil {
		t.Fatal(err)
	}
}

// The definition schemas take any letter-led prefix before the number, so
// renumbering scenarios needs no schema change; the number part stays.
func TestScenarioIDPrefix(t *testing.T) {
	raw := string(sampleCase(t))
	for _, id := range []string{"KubeSeek-900", "CUSTOM-900", "Abc9-0001"} {
		if err := ValidateDefinition([]byte(strings.ReplaceAll(raw, "CUSTOM-900", id))); err != nil {
			t.Errorf("%s rejected: %v", id, err)
		}
	}
	for _, id := range []string{"KubeSeek-90", "9KS-900", "Kube_Seek-900", "KubeSeek900"} {
		if err := ValidateDefinition([]byte(strings.ReplaceAll(raw, "CUSTOM-900", id))); err == nil {
			t.Errorf("%s accepted", id)
		}
	}
}
