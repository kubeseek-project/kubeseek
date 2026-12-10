package mcp

import (
	"strings"
	"testing"
)

func TestRuntimeTool(t *testing.T) {
	s, _ := newTestServer(t)
	out, isErr := call(t, s, "kubeseek_runtime_rules", map[string]any{"target_siems": []string{"elastic"}, "include_sigma": true})
	if isErr {
		t.Fatalf("tool error: %v", out)
	}
	sum, _ := out["summary"].(map[string]any)
	if sum == nil || sum["steps_runtime"].(float64) < 5 || sum["valid_rules"] != sum["rules"] {
		t.Fatalf("summary: %v", sum)
	}
	rules, _ := out["rules"].([]any)
	keys := map[string]bool{}
	for _, r := range rules {
		m := r.(map[string]any)
		keys[m["key"].(string)] = true
		if !strings.Contains(m["sigma_yaml"].(string), "service: falco") || len(m["queries"].([]any)) != 1 {
			t.Fatalf("rule %v", m["key"])
		}
	}
	for _, k := range []string{"read_provided_token", "use_token_for_api", "export_read_data", "obtain_host_control"} {
		if !keys[k] {
			t.Errorf("missing runtime rule %s (have %v)", k, keys)
		}
	}
	if !strings.Contains(out["falco_rules_yaml"].(string), "- rule: \"KubeSeek - ") {
		t.Fatal("no Falco rules")
	}
	blind, _ := out["blind_steps"].([]any)
	found := false
	for _, b := range blind {
		if b.(map[string]any)["action"] == "unmapped_custom" {
			found = true
		}
	}
	if !found {
		t.Fatalf("unmapped_custom should stay blind: %v", blind)
	}
	if err := callErr(t, s, "kubeseek_runtime_rules", map[string]any{"path_id": "p001"}); err == nil {
		t.Fatal("path_id without scenario_id must be rejected")
	}
}

func TestRuntimeResources(t *testing.T) {
	s, _ := newTestServer(t)
	for _, uri := range []string{"kubeseek://catalog/runtime", "kubeseek://fields/runtime", "kubeseek://profiles/elastic/elastic-falcosidekick", "kubeseek://profiles/elastic/elastic-k8s-integration"} {
		if _, err := readText(t, s, uri); err != nil {
			t.Fatalf("%s: %v", uri, err)
		}
	}
	txt, _ := readText(t, s, "kubeseek://profiles/elastic/elastic-falcosidekick")
	if !strings.Contains(txt, `"proc.name": "output_fields.proc.name"`) || strings.Contains(txt, "objectRef") {
		t.Fatalf("runtime profile maps runtime fields only: %s", txt[:300])
	}
}
