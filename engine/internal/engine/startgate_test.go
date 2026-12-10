package engine

import (
	"testing"

	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
)

// KubeSeek-012's first step is a permission query (discovery.target_known,
// method API_QUERY), decided by rbac.allowed of the operator for a list of
// RoleBindings (one namespace) or ClusterRoleBindings, or a
// SelfSubjectRulesReview create, in an ALL. The start
// gate reads the query shapes from the target binding's rows; an operator
// that may list neither anywhere (no other authorizer may allow) fails every
// candidate of the step, and one that may list RoleBindings in one namespace
// passes the gate.
func TestStartGatePermissionQueries(t *testing.T) {
	role := synObj("rbac.authorization.k8s.io/v1", "Role", "app", "binding-reader", map[string]any{"rules": []any{
		map[string]any{"apiGroups": []any{"rbac.authorization.k8s.io"}, "resources": []any{"rolebindings"}, "verbs": []any{"list"}}}}, nil)
	rb := synObj("rbac.authorization.k8s.io/v1", "RoleBinding", "app", "reader", map[string]any{
		"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "binding-reader"},
		"subjects": []any{map[string]any{"kind": "ServiceAccount", "name": "reader", "namespace": "app"}}}, nil)
	ns := synObj("v1", "Namespace", "", "app", map[string]any{}, nil)
	oc := synSnapshot(t, synKinds, ns, role, rb)
	g := graphEval(t, oc, "KubeSeek-012", "p001")
	gate := g.e.gateSpec()
	if !gate.applicable || gate.entryInput != "operator" {
		t.Fatalf("the permission query step is gated: %+v", gate)
	}
	want := map[rbacTriple]bool{{"list", "rbac.authorization.k8s.io", "clusterrolebindings", ""}: true, {"list", "rbac.authorization.k8s.io", "rolebindings", ""}: true,
		{"create", "authorization.k8s.io", "selfsubjectrulesreviews", ""}: true}
	if len(gate.triples) != len(want) {
		t.Fatalf("query shapes: %v", gate.triples)
	}
	for _, tr := range gate.triples {
		if !want[tr] {
			t.Fatalf("query shape %v", tr)
		}
	}
	sa := func(name string) map[string]any {
		return map[string]any{"resource_ref": map[string]any{"kind": "ServiceAccount", "namespace": "app", "name": name}}
	}
	cand := func(op any) *candidateRun {
		return &candidateRun{e: g.e, choices: map[string]any{"entry": map[string]any{"operator": op}}}
	}
	r := cand(sa("nobody")).startRefutation()
	if r == nil || r.Value != evaluate.False || r.Reason != "start_capability_not_held" {
		t.Fatalf("an operator without any binding list permission: %+v", r)
	}
	if r := cand(sa("reader")).startRefutation(); r != nil {
		t.Fatalf("an operator that may list RoleBindings in one namespace passes: %+v", r)
	}
	masters := map[string]any{"username": "admin", "groups": []any{"system:masters"}}
	if r := cand(masters).startRefutation(); r != nil {
		t.Fatalf("system:masters is allowed by its own authorizer: %+v", r)
	}
	// a later step's before state may be hypothetical: the step gate does not
	// read the observed query rows
	if sg := g.e.stepGateFor("discover_permissions"); sg.applicable {
		t.Fatalf("the step gate must not take the observed query shapes: %+v", sg)
	}
}
