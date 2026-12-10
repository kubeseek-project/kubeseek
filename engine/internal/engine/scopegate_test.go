package engine

import "testing"

// KubeSeek-017/p001 and KubeSeek-041/p001,
// p002 reach the API from outside the cluster and carry the
// API_NETWORK_SCOPE gate like the other external API paths.
func TestAPINetworkScopeGate(t *testing.T) {
	plan, err := LoadModelPlan()
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range [][2]string{{"KubeSeek-017", "p001"}, {"KubeSeek-041", "p001"}, {"KubeSeek-041", "p002"}} {
		if !plan.ScopeGates(k[0], k[1])["API_NETWORK_SCOPE"] {
			t.Errorf("%s/%s: API_NETWORK_SCOPE not registered", k[0], k[1])
		}
	}
	if !plan.ScopeGates("KubeSeek-017", "p001")["MATCHING_OPAQUE_ADMISSION"] {
		t.Error("KubeSeek-017/p001 keeps its admission gate")
	}
}

// Every built-in path carries the ASSUMED_ADMISSION_ALLOW scope gate; the
// policy extension no-deny assumption UNCOLLECTED_POLICY_EXTENSION_NO_DENY
// is a VULNERABLE core default, given where the path keeps within two core
// kinds.
func TestAssumptionApprovals(t *testing.T) {
	plan, err := LoadModelPlan()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []*ModelPlan{plan} {
		paths, _ := p.Doc["paths"].([]any)
		withNoDeny := 0
		for _, x := range paths {
			m, _ := x.(map[string]any)
			id, pid := m["id"].(string), m["path_id"].(string)
			if !p.ScopeGates(id, pid)["ASSUMED_ADMISSION_ALLOW"] {
				t.Errorf("%s/%s: ASSUMED_ADMISSION_ALLOW gate missing", id, pid)
			}
			g, v := p.CoreDefaults(id, pid, "GENERAL"), p.CoreDefaults(id, pid, "VULNERABLE")
			if g["UNCOLLECTED_POLICY_EXTENSION_NO_DENY"] {
				t.Errorf("%s/%s: the no-deny assumption is VULNERABLE only", id, pid)
			}
			if len(v) > 2 {
				t.Errorf("%s/%s: %d core kinds", id, pid, len(v))
			}
			if v["UNCOLLECTED_POLICY_EXTENSION_NO_DENY"] {
				withNoDeny++
			} else if len(v) < 2 {
				t.Errorf("%s/%s: room for the no-deny assumption but not given", id, pid)
			}
		}
		if withNoDeny == 0 {
			t.Error("no path carries the no-deny assumption")
		}
	}
}
