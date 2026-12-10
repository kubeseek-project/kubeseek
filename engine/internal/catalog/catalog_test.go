package catalog

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBuiltinCounts(t *testing.T) {
	c, err := Load(nil)
	if err != nil {
		t.Fatal(err)
	}
	if n := countNS(c, "builtin"); n != 60 {
		t.Fatalf("definitions %d", n)
	}
	if n := c.DeclaredPaths("builtin"); n != 468 {
		t.Fatalf("declared paths %d", n)
	}
	if n := len(c.Default); n != 382 {
		t.Fatalf("default paths %d", n)
	}
	s, err := c.ResolveSelection("")
	if err != nil || s.Mode != "DEFAULT_382" || len(s.Keys) != 382 {
		t.Fatalf("default selection %v %v", s, err)
	}
	// KubeSeek-015/p006 is excluded from the default contract (and absent from
	// the reused YAML); it must never appear in DEFAULT_382.
	seen := map[string]bool{}
	for _, k := range c.Default {
		if k.String() == "builtin:KubeSeek-015/p006" {
			t.Fatal("KubeSeek-015/p006 must not be in the default selection")
		}
		if seen[k.String()] {
			t.Fatalf("duplicate default key %s", k)
		}
		seen[k.String()] = true
	}
	if c.Default[0].String() != "builtin:KubeSeek-001/p001" {
		t.Fatalf("default order must follow scope.json, first key %s", c.Default[0])
	}
}

func TestConditionArgumentIsData(t *testing.T) {
	raw := sampleCase(t)
	body := strings.Replace(string(raw), "        op: eq\n", "        op: eq\n        condition: Ready\n", 1)
	if err := ValidateDefinition([]byte(body)); err != nil {
		t.Fatalf("a check argument named condition must not be treated as a reference: %v", err)
	}
	bad := strings.Replace(string(raw), "    requires:\n      check: field.compare\n      with:\n        field: configured\n        object:\n          configured: true\n        op: eq\n        value: true\n",
		"    requires:\n      condition: c99\n", 1)
	if bad == string(raw) {
		t.Fatal("negative case not constructed")
	}
	if err := ValidateDefinition([]byte(bad)); err == nil {
		t.Fatal("reference to an undefined condition accepted")
	}
	if err := ValidateDefinition([]byte(string(raw) + "---\n: : bad\n")); err == nil {
		t.Fatal("malformed trailing YAML accepted")
	}
}

func writeFile(t *testing.T, dir, name, body string) string {
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func sampleCase(t *testing.T) []byte {
	raw, err := os.ReadFile("../../../validation/sample/cases/CUSTOM-900.yaml")
	if err != nil {
		t.Skip("sample cases unavailable")
	}
	return raw
}

func TestUserDefinitionsAndSelection(t *testing.T) {
	raw := sampleCase(t)
	dir := t.TempDir()
	writeFile(t, dir, "CUSTOM-900.yaml", string(raw))
	writeFile(t, dir, "broken.yaml", "schema_version: '2.2'\nid: X\n")
	bad := strings.Replace(string(raw), "use: inspect", "use: missing_action", 1)
	bad = strings.Replace(bad, "id: CUSTOM-900", "id: CUSTOM-905", 1)
	writeFile(t, dir, "CUSTOM-905.yaml", bad)
	c, err := Load([]string{dir})
	if err != nil {
		t.Fatal(err)
	}
	if c.ByRef["user:CUSTOM-900:user"] == nil {
		t.Fatal("user definition not registered")
	}
	if len(c.Diagnostics) != 2 {
		t.Fatalf("expected 2 isolated registration errors, got %+v", c.Diagnostics)
	}
	sel := writeFile(t, dir, "sel.json", `{"mode":"KEYS","keys":[{"definition_ref":"user:CUSTOM-900:user","path_id":"p001"},{"definition_ref":"user:CUSTOM-900:user","path_id":"p001"}]}`)
	s, err := c.ResolveSelection(sel)
	if err != nil || len(s.Keys) != 1 {
		t.Fatalf("duplicate key should count once: %v %v", s, err)
	}
	for _, body := range []string{
		`{"mode":"KEYS","keys":[{"definition_ref":"user:CUSTOM-999:user","path_id":"p001"}]}`,
		`{"mode":"KEYS","keys":[{"definition_ref":"user:CUSTOM-900:user","path_id":"p404"}]}`,
		`{"mode":"DEFAULT_382","extra":1}`,
		`{"mode":"KEYS","keys":[{"definition_ref":"user:CUSTOM-900:user","path_id":"p001","x":1}]}`,
		`{"mode":"NOPE"}`,
	} {
		p := writeFile(t, dir, "bad.json", body)
		if _, err := c.ResolveSelection(p); err == nil {
			t.Fatalf("selection accepted: %s", body)
		}
	}
	auto, err := c.ResolveSelection("")
	if err != nil || auto.Mode != "AUTO_CONFIGURED" || len(auto.Keys) != 383 {
		t.Fatalf("auto configured: %v %d", err, len(auto.Keys))
	}
}
