package engine

import "testing"

// --models selects the configuration models: NONE, GENERAL, VULNERABLE or
// AUTO (both).
func TestResolveModels(t *testing.T) {
	plan := &ModelPlan{Doc: map[string]any{}, Digest: "d"}
	cases := map[string][]string{
		"NONE":       {"none"},
		"GENERAL":    {"general-v1"},
		"VULNERABLE": {"vulnerable-v1"},
		"AUTO":       {"general-v1", "vulnerable-v1"},
		"":           {"general-v1", "vulnerable-v1"},
	}
	for flag, want := range cases {
		got, err := ResolveModels(flag, plan)
		if err != nil || len(got) != len(want) {
			t.Fatalf("%q: %v %v", flag, got, err)
		}
		for i, p := range got {
			if p.ID != want[i] {
				t.Errorf("%q: profile %d is %s, want %s", flag, i, p.ID, want[i])
			}
		}
	}
	if v, _ := ResolveModels("VULNERABLE", plan); v[0].Kind != "VULNERABLE" || v[0].Inherits != "general-v1" {
		t.Errorf("vulnerable alone must keep inheriting the general defaults: %+v", v[0])
	}
	if _, err := ResolveModels("BOTH", plan); err == nil {
		t.Error("an unknown value must be rejected")
	}
	if _, err := ResolveModels("GENERAL", nil); err == nil {
		t.Error("a configuration model needs the model plan")
	}
}

// The model plan assigns only kinds it declares, at most two core defaults
// per path, and names the scope.json it was made for; built-in paths read
// it, user paths none.
func TestModelPlanValidation(t *testing.T) {
	p, err := LoadModelPlan()
	if err != nil {
		t.Fatalf("the embedded plan must load: %v", err)
	}
	if p.For("builtin") != p || p.For("user") != nil || p.For("ext") != nil {
		t.Fatal("plan per namespace")
	}
	cores, gates := p.Doc["core_defaults"], p.Doc["scope_gates"]
	path := func(general, vulnerable, gates2 []any) *ModelPlan {
		return &ModelPlan{Doc: map[string]any{"scope_sha256": "s", "core_defaults": cores, "scope_gates": gates, "paths": []any{map[string]any{"id": "KubeSeek-064", "path_id": "p001",
			"general_core_defaults": general, "vulnerable_core_defaults": vulnerable, "scope_gate_keys": gates2}}}}
	}
	ok := path([]any{}, []any{"HOST_ROOT_CAPABILITY"}, []any{"STANDARD_API_CONNECTIVITY"})
	if err := ok.validate("s"); err != nil {
		t.Fatalf("approved kinds: %v", err)
	}
	if err := ok.validate("other"); err == nil {
		t.Error("a plan for another scope.json must fail")
	}
	if err := path([]any{}, []any{"CALICO_NO_DENY"}, []any{}).validate("s"); err == nil {
		t.Error("an unapproved core default must fail")
	}
	if err := path([]any{}, []any{}, []any{"NO_SUCH_GATE"}).validate("s"); err == nil {
		t.Error("an unknown scope gate must fail")
	}
	if err := path([]any{"STATIC_POD_CONFIG"}, []any{"HOST_ROOT_CAPABILITY", "HOST_WRITE_ACCESS"}, []any{}).validate("s"); err == nil {
		t.Error("three core defaults must fail")
	}
	if n := len(p.Doc["paths"].([]any)); n != 382 {
		t.Errorf("%d plan paths", n)
	}
}

// An assumption's category is the plan's (core default, then scope gate),
// else the engine's own, else UNCLASSIFIED; the plan wins over the engine.
func TestAssumptionCategory(t *testing.T) {
	plan := &ModelPlan{Doc: map[string]any{
		"core_defaults": map[string]any{"HOST_FILE_EXISTS": map[string]any{"category": "VULNERABLE"},
			"PSA_EXEMPTION": map[string]any{"category": "GENERAL"}},
		"scope_gates": map[string]any{"TOKEN_MODEL_GATE": map[string]any{"category": "GUARD"},
			"webhook_control_alternatives": map[string]any{"category": "ENTRY"}},
	}}
	for name, want := range map[string]string{
		"HOST_FILE_EXISTS": "VULNERABLE", "TOKEN_MODEL_GATE": "GUARD", "webhook_control_alternatives": "ENTRY",
		"PSA_EXEMPTION": "GENERAL", "ATTACKER_CONTROLLED_EXTERNAL_RECEIVER": "ATTACKER",
		"PSA_CONFIGURATION_DEFAULT": "GENERAL", "EKS_AUTHORIZER_CHAIN_DEFAULT": "GENERAL", "NOT_DECLARED": CategoryUnclassified,
		"EKS_AWS_AUTH_HONORED": "GENERAL", "EKS_ANONYMOUS_HEALTH_ONLY": "GENERAL",
		"EKS_ADMISSION_PLUGINS_DEFAULT": "GENERAL",
	} {
		if got := plan.AssumptionCategory(name); got != want {
			t.Errorf("%s: %s, want %s", name, got, want)
		}
	}
	var none *ModelPlan
	if got := none.AssumptionCategory("PSA_EXEMPTION"); got != "VULNERABLE" {
		t.Errorf("no plan, engine assumption: %s", got)
	}
	if got := none.AssumptionCategory("EKS_AUTHORIZER_CHAIN_DEFAULT"); got != "GENERAL" {
		t.Errorf("no plan, EKS assumption: %s", got)
	}
	if got := none.AssumptionCategory("HOST_FILE_EXISTS"); got != CategoryUnclassified {
		t.Errorf("no plan, plan assumption: %s", got)
	}
	// the embedded plan gives every kind it declares a category
	real, err := LoadModelPlan()
	if err != nil {
		t.Fatal(err)
	}
	for _, sec := range []string{"core_defaults", "scope_gates"} {
		for name := range real.Doc[sec].(map[string]any) {
			if c := real.AssumptionCategory(name); c == CategoryUnclassified {
				t.Errorf("%s %s has no category", sec, name)
			}
		}
	}
}
