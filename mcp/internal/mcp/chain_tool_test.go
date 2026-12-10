package mcp

import (
	"strings"
	"testing"
)

func TestChainTool(t *testing.T) {
	s, _ := newTestServer(t)
	out, isErr := call(t, s, "kubeseek_attack_chains", map[string]any{"scenario_id": "KubeSeek-022", "include_sigma": true})
	if isErr {
		t.Fatalf("tool error: %v", out)
	}
	sum := out["summary"].(map[string]any)
	if sum["cross_telemetry_rules"].(float64) < 1 || sum["decoys_fired"].(float64) != 0 || sum["valid_rules"] != sum["rules"] {
		t.Fatalf("summary: %v", sum)
	}
	if sum["recall"].(float64) < 0.5 || sum["token_joined_steps"].(float64) < 1 {
		t.Fatalf("summary: %v", sum)
	}
	rules := out["rules"].([]any)
	r := rules[0].(map[string]any)
	y := r["sigma_yaml"].(string)
	if !strings.Contains(y, "group-by:\n    - workload") || !strings.Contains(y, "kubeseek.workload.runtime") {
		t.Fatalf("chain sigma:\n%s", y)
	}
	qs := r["queries"].([]any)
	if len(qs) != 3 {
		t.Fatalf("want one query per SIEM, got %d", len(qs))
	}
	for _, q := range qs {
		qq := q.(map[string]any)
		if !strings.Contains(qq["query"].(string), "ks_entity") {
			t.Fatalf("%s query lacks the entity column", qq["target"])
		}
	}
	if err := callErr(t, s, "kubeseek_attack_chains", map[string]any{}); err == nil {
		t.Fatal("scenario_id is required")
	}
}
