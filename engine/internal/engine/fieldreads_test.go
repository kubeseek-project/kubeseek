package engine

import (
	"testing"

	"github.com/kubeseek-project/kubeseek/engine/internal/operators"
)

// An operation that names the request fields it decided on is
// narrowed to the reads of those fields. The impersonation filter authorizes
// the headers only, so a denial covers every follow-up (goal) request of the
// same headers (KubeSeek-006: one evaluation per impersonation target, not one
// per target and goal request).
func TestRequestFieldReadsNarrowDependsOn(t *testing.T) {
	c := &candidateRun{e: &pathEval{}, inputReads: map[string]map[string]string{
		"s01.goal_request": {"path.goal_request": "g1"},
	}}
	s := &actionScope{c: c, stepID: "s01", inProgress: map[string]bool{}, requests: map[string]any{},
		bindings: map[string]any{"proposal": map[string]any{"subject": map[string]any{"username": "alice"}, "groups": []any{}}},
		inputs:   map[string]any{"goal_request": map[string]any{"verb": "create", "resource": "pods", "subresource": "exec"}},
		reqDecl: map[string]any{"selected": map[string]any{
			"operation":            "IMPERSONATE_REQUEST",
			"impersonated_subject": "$bindings.proposal.subject",
			"groups":               "$bindings.proposal.groups",
			"followup_request":     "$inputs.goal_request",
		}}}
	with := map[string]any{"request": "$requests.selected"}
	whole := c.push()
	req, _ := s.request("selected").(map[string]any)
	c.pop()
	if req == nil || req["followup_request"] == nil || req["fingerprint"] == nil {
		t.Fatalf("the request resolves field by field to the same value: %v", req)
	}
	if _, ok := whole["path.goal_request"]; !ok {
		t.Fatalf("the whole request reads the goal request: %v", whole)
	}
	argReads := map[string]map[string]string{"request": whole}
	head := s.dependsOnReads("request.impersonated_subject", with, argReads)
	if _, ok := head["s01.proposal"]; !ok {
		t.Fatalf("a header field reads the proposal: %v", head)
	}
	if _, ok := head["path.goal_request"]; ok {
		t.Fatalf("a header field must not read the goal request: %v", head)
	}
	if r := s.dependsOnReads("request.optional_fields", with, argReads); len(r) != 0 {
		t.Fatalf("an undeclared field reads nothing: %v", r)
	}
	if r := s.dependsOnReads("request", with, argReads); len(r) != len(whole) {
		t.Fatalf("an undotted name keeps the argument's reads: %v", r)
	}
	// a request given by a path into it keeps the argument's reads
	if r := s.dependsOnReads("request.impersonated_subject", map[string]any{"request": "$requests.selected.body"}, argReads); len(r) != len(whole) {
		t.Fatalf("only a whole request is narrowed by field: %v", r)
	}
	// the impersonation check names the headers, never the follow-up request
	res := operators.Call(nil, "rbac.impersonation_allowed", map[string]any{})
	for _, d := range res.DependsOn {
		if d == "request" || d == "request.followup_request" {
			t.Fatalf("the impersonation check depends on %q", d)
		}
	}
	if len(res.DependsOn) == 0 {
		t.Fatal("the impersonation check must name its arguments")
	}
}
