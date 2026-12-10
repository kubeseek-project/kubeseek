package engine

import (
	"testing"

	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
)

// A row index is reused across lineages of a before state only
// when the request shapes of its rows' proposals are the same. A generator
// input that changes the proposals' requests keys the index apart
// (change_role_binding names the changed subject); one that enters
// the proposal body only (modify_bound_role's goal request) does not, since
// the index forms the RBAC fields of the requests only.
func TestRowIndexKeyedByGeneratorInputs(t *testing.T) {
	scope := func(goal string) *actionScope {
		return &actionScope{c: &candidateRun{e: &pathEval{}}, stepID: "s02", action: "modify_bound_role",
			doc: map[string]any{"inputs": map[string]any{"goal_request": map[string]any{}, "changed_subject": map[string]any{}, "state": map[string]any{}}},
			inputs: map[string]any{
				"goal_request":    map[string]any{"verb": "get", "resource": "secrets", "name": goal},
				"changed_subject": map[string]any{"resource_ref": map[string]any{"kind": "ServiceAccount", "name": "a"}},
			}}
	}
	pdecl := map[string]any{"from": "context.action_proposals", "where": []any{
		map[string]any{"field": "action", "eq": "modify_bound_role"}}}
	if a, b := scope("one").generatorInputKey(pdecl), scope("two").generatorInputKey(pdecl); a != b {
		t.Fatalf("a body input must not key the index apart: %q %q", a, b)
	}
	// change_role_binding's generator reads the changed subject's reference
	binding := func(name string, extra any) *actionScope {
		s := scope("one")
		s.action = "change_role_binding"
		s.inputs["changed_subject"] = map[string]any{"resource_ref": map[string]any{"kind": "ServiceAccount", "name": name}, "groups": extra}
		return s
	}
	rb := map[string]any{"from": "context.action_proposals", "where": []any{map[string]any{"field": "action", "eq": "change_role_binding"}}}
	if x, y := binding("a", nil).generatorInputKey(rb), binding("b", nil).generatorInputKey(rb); x == "" || x == y {
		t.Fatalf("changed subjects must key the index apart: %q", x)
	}
	if x, y := binding("a", nil).generatorInputKey(rb), binding("a", []any{"g"}).generatorInputKey(rb); x != y {
		t.Fatalf("only the subject reference keys the index: %q %q", x, y)
	}
	other := map[string]any{"from": "facts.rbac_memberships"}
	if k := scope("one").generatorInputKey(other); k != "" {
		t.Fatalf("a non-proposal binding reads no generator inputs: %q", k)
	}
}

// Proposals asked for their request shape (row pruning) get the
// shape-only stand-in for a body input and never resolve it: resolving the
// goal request would bind it before the target row is chosen, so every goal
// request would become a sibling of a candidate whose target domain is
// empty (over a million evaluations for KubeSeek-012 on a large cluster).
func TestShapeOnlyHintsDoNotResolveBodyInputs(t *testing.T) {
	s := &actionScope{c: &candidateRun{e: &pathEval{hostReaders: map[string]bool{}}}, stepID: "s02", action: "modify_bound_role", inProgress: map[string]bool{},
		inputs:   map[string]any{},
		withDecl: map[string]any{"goal_request": "$bindings.goal_request"},
		doc:      map[string]any{"inputs": map[string]any{"goal_request": map[string]any{}}}}
	pdecl := map[string]any{"from": "context.action_proposals", "where": []any{map[string]any{"field": "action", "eq": "modify_bound_role"}}}
	s.shapeOnly = true
	h := hintsOf(pdecl, s)
	if h["$inputs.goal_request"] != facts.ShapeOnly {
		t.Fatalf("shape-only hint: %v", h["$inputs.goal_request"])
	}
	if _, resolved := s.inputs["goal_request"]; resolved {
		t.Fatal("the goal request must not be resolved for the request shape")
	}
}
