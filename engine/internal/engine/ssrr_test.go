package engine

import (
	"strings"
	"testing"

	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
)

// basicUser is the bootstrap ClusterRole system:basic-user and its binding
// to every authenticated user: SelfSubjectAccessReview and
// SelfSubjectRulesReview create.
func basicUser() []any {
	return []any{
		roleRow("ClusterRole", "", "system:basic-user",
			rbacRule("authorization.k8s.io", "selfsubjectaccessreviews", "create"),
			rbacRule("authorization.k8s.io", "selfsubjectrulesreviews", "create")),
		synObj("rbac.authorization.k8s.io/v1", "ClusterRoleBinding", "", "system:basic-user", map[string]any{
			"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "system:basic-user"},
			"subjects": []any{map[string]any{"kind": "Group", "apiGroup": "rbac.authorization.k8s.io", "name": "system:authenticated"}}}, nil),
	}
}

// KubeSeek-012 p001: an operator that may not list any binding learns
// the role bound to it from a SelfSubjectRulesReview when its own rule on
// roles names that role (resourceNames). With escalate it adds the Secret
// rule to that role and reads the Secret. A permission query is not only a
// binding list, so the start gate does not refute the operator
// (F start_capability_not_held). A rule on every role name tells no name:
// without a binding list the path stays F.
func TestSelfSubjectRulesReviewNamesRole(t *testing.T) {
	named := map[string]any{"apiGroups": []any{"rbac.authorization.k8s.io"}, "resources": []any{"roles"},
		"resourceNames": []any{"reader"}, "verbs": []any{"get", "patch", "update", "escalate"}}
	unnamed := rbacRule("rbac.authorization.k8s.io", "roles", "get", "patch", "update", "escalate")
	run := func(search string, rule any) *PathRun {
		oc := roleEditClusterWith(t, synKinds, basicUser(), rule)
		return runBuiltinOpt(t, oc, "KubeSeek-012", "p001", Options{Search: search})
	}
	// the operator passes the review step; no role is known to change
	noRoleKnown := func(pr *PathRun) bool {
		for _, m := range stepOutcomes(pr) {
			for k := range m {
				if strings.HasPrefix(k, "s02:modify_bound_role=F:binding_domain_empty:facts.rbac_memberships") {
					return true
				}
			}
		}
		return false
	}
	for _, search := range []string{SearchGraph, SearchEnumerate} {
		pr := run(search, named)
		if pr.Result.Value != evaluate.True {
			t.Errorf("%s, role named in the operator's rule: want T, got %s; %v", search, pr.Result.Value.Letter(), stepOutcomes(pr))
		}
		pr = run(search, unnamed)
		if pr.Result.Value != evaluate.False {
			t.Errorf("%s, no role named: want F, got %s; %v", search, pr.Result.Value.Letter(), stepOutcomes(pr))
		}
		if search == SearchEnumerate && !noRoleKnown(pr) {
			t.Errorf("%s: the review is open to every authenticated user; F comes from no role being known: %v", search, stepOutcomes(pr))
		}
	}
}
