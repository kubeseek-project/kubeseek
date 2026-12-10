package engine

import (
	"strings"
	"testing"

	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
)

// The role bound to the operator is an aggregated ClusterRole. The
// aggregation controller rewrites its rules, so only an update that removes
// the aggregationRule lasts, and the API server allows that change only with
// escalate or full authority (clusterrole policybased storage). The change
// is decided, not left U.
func TestAggregatedClusterRoleChange(t *testing.T) {
	agg := func(editor ...any) *PathRun {
		extra := []any{
			synObj("rbac.authorization.k8s.io/v1", "ClusterRole", "", "agg-view", map[string]any{
				"rules": []any{rbacRule("", "configmaps", "list")},
				"aggregationRule": map[string]any{"clusterRoleSelectors": []any{
					map[string]any{"matchLabels": map[string]any{"example.com/aggregate-to-view": "true"}}}}}, nil),
			synObj("rbac.authorization.k8s.io/v1", "ClusterRole", "", "contrib", map[string]any{
				"rules": []any{rbacRule("", "configmaps", "list")}}, map[string]any{"example.com/aggregate-to-view": "true"}),
			saBinding("ClusterRoleBinding", "", "agg-view", "ClusterRole", "agg-view", "app", "editor"),
			roleRow("ClusterRole", "", "editor-cluster", editor...),
			saBinding("ClusterRoleBinding", "", "editor-cluster", "ClusterRole", "editor-cluster", "app", "editor"),
		}
		oc := roleEditClusterWith(t, synKinds, extra, rbacRule("rbac.authorization.k8s.io", "rolebindings", "list"))
		return runBuiltin(t, oc, "KubeSeek-004", "p001")
	}
	list := []any{rbacRule("rbac.authorization.k8s.io", "clusterrolebindings", "list"), rbacRule("rbac.authorization.k8s.io", "rolebindings", "list")}
	edit := rbacRule("rbac.authorization.k8s.io", "clusterroles", "patch", "update")
	undecided := func(pr *PathRun) bool {
		for _, m := range stepOutcomes(pr) {
			for k := range m {
				if strings.Contains(k, "aggregated_clusterrole_rules_managed_by_controller") {
					return true
				}
			}
		}
		return false
	}
	// patch and update only: neither escalate nor full authority, so the
	// aggregated role cannot be changed (rules_not_held)
	pr := agg(append(list, edit)...)
	if pr.Result.Value != evaluate.False || undecided(pr) || stepOutcomes(pr)["general-v1"]["s01:modify_bound_role=F:rules_not_held"] == 0 {
		t.Errorf("edit only: want F by rules_not_held, got %s; %v", pr.Result.Value.Letter(), stepOutcomes(pr))
	}
	// escalate lets the change through
	pr = agg(append(list, rbacRule("rbac.authorization.k8s.io", "clusterroles", "patch", "update", "escalate"))...)
	if pr.Result.Value != evaluate.True || undecided(pr) {
		t.Errorf("escalate: want T, got %s; %v", pr.Result.Value.Letter(), stepOutcomes(pr))
	}
}
