package catalog

import (
	"testing"

	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/fields"
)

// Every field the built-in catalog emits must exist in the telemetry profile,
// otherwise validation rejects the generated rule on real definitions.
func TestBuiltinFieldsInProfile(t *testing.T) {
	c := Builtin()
	check := func(where, f string) {
		if f == "" {
			return
		}
		if _, ok := fields.Lookup(f); !ok {
			t.Errorf("%s: field %q is not in the profile (did you mean %q?)", where, f, fields.Suggest(f))
		}
	}
	for _, group := range []map[string]*Entry{c.Actions, c.Operations} {
		for name, e := range group {
			for _, am := range e.AnyOf {
				for _, m := range am.Matches {
					check(name+"/any_of/"+am.Name, m.Field)
				}
			}
			for _, m := range e.Match {
				check(name+"/match", m.Field)
			}
			for _, f := range e.ScopeFields {
				check(name+"/scope_fields", f)
			}
			for _, h := range e.TuningHints {
				check(name+"/tuning_hints/"+h.ID, h.Field)
			}
		}
	}
}

func TestRequestBlockAndNone(t *testing.T) {
	c := Builtin()
	e := c.Actions["discover_permissions"]
	r := e.RequestFor(nil)
	if r == nil || !r.HasAPI || r.Subresource != "" {
		t.Fatalf("request block not synthesized: %+v", r)
	}
	if vals, src, ok := e.Default("resource", r.Resource); !ok || src != "catalog-request" || len(vals) != 2 {
		t.Fatalf("resource from request block: %v %q %v", vals, src, ok)
	}
	w := c.Actions["control_webhook"]
	if vals, src, ok := w.Default("subresource", "$bindings.proposal.subresource"); !ok || vals != nil || src != "catalog-default (none)" {
		t.Fatalf("explicit none subresource: %v %q %v", vals, src, ok)
	}
	if c.Actions["build_and_run_local_image"].Observability != NotObservable {
		t.Fatal("runtime action should be NOT_OBSERVABLE")
	}
	if _, err := Load([]byte("format: kubeseek.catalog.v1\nactions:\n  x:\n    observability: NOT_OBSERVABLE\n")); err == nil {
		t.Fatal("NOT_OBSERVABLE without reason must be rejected")
	}
}
