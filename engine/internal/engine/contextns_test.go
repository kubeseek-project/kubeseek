package engine

import (
	"testing"

	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
)

// The exception namespace is the selected request's namespace; a
// normal (other) namespace is each other namespace of the state, a choice
// of the step. With no other namespace, the check over it is an
// empty-domain F and its negation stays F (no candidate), not a vacuous T.
func TestContextNamespaces(t *testing.T) {
	oc := daemonsetCluster(t, "n1")
	g := graphEval(t, oc, "KubeSeek-014", "p002")
	scope := func() (*actionScope, *candidateRun) {
		c := &candidateRun{e: g.e, choices: map[string]any{}, stepOut: map[string]map[string]any{}}
		s := &actionScope{c: c, stepID: "s01", action: "a", doc: map[string]any{},
			states:   map[string]any{"before": g.e.currentState()},
			requests: map[string]any{"selected": map[string]any{"verb": "create", "resource": "pods", "namespace": "app"}},
			reqDecl:  map[string]any{}, inProgress: map[string]bool{}, bindings: map[string]any{}, checks: map[string]*evaluate.Result{}}
		return s, c
	}
	s, c := scope()
	if got := s.resolve("$context.exception_namespace.resource_ref.name"); got != "app" {
		t.Fatalf("exception namespace: %v", got)
	}
	if got := s.resolve("$context.normal_namespace.resource_ref.name"); got != "default" {
		t.Fatalf("normal namespace: %v", got)
	}
	if len(c.siblings) != 0 {
		t.Fatalf("one other namespace, no sibling: %d", len(c.siblings))
	}
	// no other namespace: an empty domain
	s, _ = scope()
	s.requests["selected"] = map[string]any{"verb": "create", "resource": "pods", "namespace": "app"}
	s.c.choices["s01.context.other_namespace"] = emptyDomain{Key: "s01.context.other_namespace", Source: "resources.Namespace"}
	if _, empty := s.resolve("$context.other_namespace").(emptyDomain); !empty {
		t.Fatal("the stored empty domain is the value")
	}
	empty := evaluate.Decided(false, "binding_domain_empty:resources.Namespace", nil)
	wrapped := evaluate.Combine([]*evaluate.Result{evaluate.Decided(true, "x", nil), empty}, true, nil)
	if r := negate(wrapped); r.Value != evaluate.False {
		t.Fatalf("NOT of an empty-domain F stays F, got %s %s", r.Value.Letter(), r.Reason)
	}
	if r := negate(evaluate.Decided(false, "admission_denied", nil)); r.Value != evaluate.True {
		t.Fatal("an ordinary F negates to T")
	}
}
