package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckCriteria(t *testing.T) {
	example := filepath.Join("..", "..", "examples", "criteria.example.json")
	bad := filepath.Join(t.TempDir(), "bad.json")
	if err := os.WriteFile(bad, []byte(`{"format": "kubeseek.recommend.criteria.v1", "criteria": [{"id": "RISK", "kind": "lexicographic"}]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		args []string
		code int
	}{
		{[]string{"--check-criteria", example}, 0},
		{[]string{"--check-criteria", example, "--select", "EASE"}, 0},
		{[]string{"--check-criteria", example, "--select", "least-change"}, 0},
		{[]string{"--check-criteria", example, "--select", "nope"}, 2},
		{[]string{"--check-criteria", bad}, 2},
		{[]string{"--check-criteria", filepath.Join(t.TempDir(), "missing.json")}, 2},
	}
	for _, c := range cases {
		if got := run(c.args); got != c.code {
			t.Errorf("%v: exit %d, want %d", c.args, got, c.code)
		}
	}
	// kubeseek scan tells a refused file by these message prefixes
	prefixes := []struct{ path, sel, prefix string }{
		{bad, "", "criteria_invalid:"},
		{filepath.Join(t.TempDir(), "missing.json"), "", "criteria_invalid:"},
		{example, "nope", "unknown_criterion:"},
	}
	for _, p := range prefixes {
		if _, err := checkCriteriaFile(p.path, p.sel); err == nil || !strings.HasPrefix(err.Error(), p.prefix) {
			t.Errorf("%s %q: err %v, want prefix %s", p.path, p.sel, err, p.prefix)
		}
	}
}
