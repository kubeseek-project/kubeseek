package engine

import (
	"fmt"

	"github.com/kubeseek-project/kubeseek/contracts/wire"
	"github.com/kubeseek-project/kubeseek/engine/internal/contract"
	"github.com/kubeseek-project/kubeseek/engine/internal/operators"
)

// ModelProfile is one evaluation model applied to a path.
type ModelProfile struct {
	ID               string
	Kind             string // NONE, GENERAL, VULNERABLE
	PlanDigest       string
	EligibleDefaults map[string]any
	Inherits         string
}

// Short renders the candidate-level profile reference.
func (m ModelProfile) Short() map[string]any {
	return map[string]any{"id": m.ID, "kind": m.Kind, "model_plan_digest": m.PlanDigest}
}

// Wire renders the model-level profile.
func (m ModelProfile) Wire() map[string]any {
	out := m.Short()
	ed := m.EligibleDefaults
	if ed == nil {
		ed = map[string]any{}
	}
	out["eligible_defaults"] = ed
	return out
}

// ModelPlan is the embedded, approved model declaration.
type ModelPlan struct {
	Doc    map[string]any
	Digest string
}

// LoadModelPlan reads the embedded model-plan.json. Its paths may only use
// core default and scope gate kinds it declares, at most two core defaults
// per path (the approval rule), and it must name the scope.json it was made
// for.
func LoadModelPlan() (*ModelPlan, error) {
	raw, err := contract.Policy("model-plan.json")
	if err != nil {
		return nil, err
	}
	v, err := wire.Decode(raw, wire.Limits{})
	if err != nil {
		return nil, err
	}
	scope, err := contract.Policy("scope.json")
	if err != nil {
		return nil, fmt.Errorf("scope_missing: %v", err)
	}
	p := &ModelPlan{Doc: v.(map[string]any), Digest: wire.SHA256Hex(raw)}
	if err := p.validate(wire.SHA256Hex(scope)); err != nil {
		return nil, err
	}
	return p, nil
}

// validate checks the plan's paths against its own declared kinds.
func (p *ModelPlan) validate(scopeSHA string) error {
	if s, _ := p.Doc["scope_sha256"].(string); s != scopeSHA {
		return fmt.Errorf("model_plan_invalid: scope_sha256 %q does not match scope.json %s", s, scopeSHA)
	}
	cores, _ := p.Doc["core_defaults"].(map[string]any)
	gates, _ := p.Doc["scope_gates"].(map[string]any)
	paths, _ := p.Doc["paths"].([]any)
	for _, x := range paths {
		m, _ := x.(map[string]any)
		key := fmt.Sprint(m["id"], "/", m["path_id"])
		union := map[string]bool{}
		for _, f := range []string{"general_core_defaults", "vulnerable_core_defaults"} {
			l, _ := m[f].([]any)
			for _, g := range l {
				k, _ := g.(string)
				if _, ok := cores[k]; !ok {
					return fmt.Errorf("model_plan_invalid: %s uses unapproved core default %q", key, k)
				}
				union[k] = true
			}
		}
		if len(union) > 2 {
			return fmt.Errorf("model_plan_invalid: %s uses %d core defaults (at most 2)", key, len(union))
		}
		l, _ := m["scope_gate_keys"].([]any)
		for _, g := range l {
			k, _ := g.(string)
			if _, ok := gates[k]; !ok {
				return fmt.Errorf("model_plan_invalid: %s uses unknown scope gate %q", key, k)
			}
		}
	}
	return nil
}

// For returns the plan that declares the paths of a definition namespace:
// the built-in plan for builtin, none for user definitions.
func (p *ModelPlan) For(namespace string) *ModelPlan {
	if p != nil && namespace == "builtin" {
		return p
	}
	return nil
}

// ResolveModels maps the --models flag to profiles: NONE (no assumptions),
// GENERAL (general-v1 only), VULNERABLE (vulnerable-v1 only; it still
// inherits the general defaults) or AUTO (both, the default).
func ResolveModels(flag string, plan *ModelPlan) ([]ModelProfile, error) {
	if flag == "NONE" {
		return []ModelProfile{{ID: "none", Kind: "NONE"}}, nil
	}
	switch flag {
	case "", "AUTO", "GENERAL", "VULNERABLE":
	default:
		return nil, fmt.Errorf("unsupported --models value %q (use AUTO, GENERAL, VULNERABLE or NONE)", flag)
	}
	if plan == nil {
		return nil, fmt.Errorf("model_plan_unavailable")
	}
	general := ModelProfile{ID: "general-v1", Kind: "GENERAL", PlanDigest: plan.Digest}
	vulnerable := ModelProfile{ID: "vulnerable-v1", Kind: "VULNERABLE", PlanDigest: plan.Digest, Inherits: "general-v1"}
	switch flag {
	case "GENERAL":
		return []ModelProfile{general}, nil
	case "VULNERABLE":
		return []ModelProfile{vulnerable}, nil
	}
	return []ModelProfile{general, vulnerable}, nil
}

// ScopeGates returns the scope gate keys of a path in the model plan.
func (p *ModelPlan) ScopeGates(id, pathID string) map[string]bool {
	out := map[string]bool{}
	if p == nil {
		return out
	}
	paths, _ := p.Doc["paths"].([]any)
	for _, x := range paths {
		m, _ := x.(map[string]any)
		if m["id"] == id && m["path_id"] == pathID {
			l, _ := m["scope_gate_keys"].([]any)
			for _, g := range l {
				out[g.(string)] = true
			}
		}
	}
	return out
}

// CoreDefaults returns the approved core assumption kinds of a path for a
// model kind: general-v1 uses the general defaults, vulnerable-v1 inherits
// them and adds its own.
func (p *ModelPlan) CoreDefaults(id, pathID, kind string) map[string]bool {
	out := map[string]bool{}
	if p == nil || kind == "NONE" {
		return out
	}
	paths, _ := p.Doc["paths"].([]any)
	for _, x := range paths {
		m, _ := x.(map[string]any)
		if m["id"] != id || m["path_id"] != pathID {
			continue
		}
		add := func(key string) {
			if l, ok := m[key].([]any); ok {
				for _, g := range l {
					out[g.(string)] = true
				}
			}
		}
		add("general_core_defaults")
		if kind == "VULNERABLE" {
			add("vulnerable_core_defaults")
		}
	}
	return out
}

// CategoryUnclassified is the category of an assumption neither the model
// plan nor the engine declares (a user scenario's own, for example).
const CategoryUnclassified = "UNCLASSIFIED"

// AssumptionCategory is the category of an assumption a result used: the
// one its core default or scope gate declares in the plan (GENERAL,
// VULNERABLE, GUARD or ENTRY), else the engine's own (operators), else
// UNCLASSIFIED. A nil plan reads only the engine's own.
func (p *ModelPlan) AssumptionCategory(name string) string {
	if p != nil {
		for _, sec := range []string{"core_defaults", "scope_gates"} {
			m, _ := p.Doc[sec].(map[string]any)
			if d, ok := m[name].(map[string]any); ok {
				if c, ok := d["category"].(string); ok && c != "" {
					return c
				}
			}
		}
	}
	if c, ok := operators.EngineAssumptionCategory(name); ok {
		return c
	}
	return CategoryUnclassified
}
