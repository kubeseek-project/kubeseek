package engine

import (
	"strings"
	"testing"

	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
)

// new_access_claim (KubeSeek-004 p001): the operator can escalate its bound
// role to read a Secret. When every ServiceAccount already holds get on
// Secrets cluster-wide, the chain gives no identity an access it lacks now:
// no lineage satisfies the claim and the path is F. Without that grant the
// path is T.
func TestNewAccessClaim(t *testing.T) {
	list := []any{rbacRule("rbac.authorization.k8s.io", "clusterrolebindings", "list"), rbacRule("rbac.authorization.k8s.io", "rolebindings", "list")}
	escalate := rbacRule("rbac.authorization.k8s.io", "clusterroles", "patch", "update", "escalate")
	run := func(search string, granted bool) *PathRun {
		extra := []any{
			roleRow("ClusterRole", "", "editor-cluster", append(list, escalate)...),
			saBinding("ClusterRoleBinding", "", "editor-cluster", "ClusterRole", "editor-cluster", "app", "editor"),
		}
		if granted {
			extra = append(extra,
				roleRow("ClusterRole", "", "secret-reader", rbacRule("", "secrets", "get")),
				synObj("rbac.authorization.k8s.io/v1", "ClusterRoleBinding", "", "all-sa-secret-reader", map[string]any{
					"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "secret-reader"},
					"subjects": []any{map[string]any{"kind": "Group", "apiGroup": "rbac.authorization.k8s.io", "name": "system:serviceaccounts"}}}, nil))
		}
		oc := roleEditClusterWith(t, synKinds, extra, rbacRule("rbac.authorization.k8s.io", "rolebindings", "list"))
		return runBuiltinOpt(t, oc, "KubeSeek-004", "p001", Options{Search: search})
	}
	claimRefuted := func(pr *PathRun) bool {
		for _, m := range stepOutcomes(pr) {
			for k := range m {
				if strings.HasPrefix(k, "path=F:not:") {
					return true
				}
			}
		}
		return false
	}
	for _, search := range []string{SearchGraph, SearchEnumerate} {
		if pr := run(search, false); pr.Result.Value != evaluate.True {
			t.Errorf("%s, new access: want T, got %s; %v", search, pr.Result.Value.Letter(), stepOutcomes(pr))
		}
		pr := run(search, true)
		if pr.Result.Value != evaluate.False {
			t.Errorf("%s, access held already: want F, got %s; %v", search, pr.Result.Value.Letter(), stepOutcomes(pr))
		}
		if search == SearchEnumerate && !claimRefuted(pr) {
			t.Errorf("%s: the claim must decide the F: %v", search, stepOutcomes(pr))
		}
	}
}

// unknown_before other than UNKNOWN is not supported: the claim stays
// undecided instead of being read as UNKNOWN.
func TestNewAccessExprUnknownBefore(t *testing.T) {
	claim := map[string]any{"all": []any{}, "unknown_before": "UNKNOWN"}
	if m, _ := newAccessExpr(claim).(map[string]any)[pathScopeKey].(map[string]any); len(m) != 1 || m["all"] == nil {
		t.Fatalf("UNKNOWN: %v", m)
	}
	if m := newAccessExpr(map[string]any{"all": []any{}, "unknown_before": "FALSE"}).(map[string]any); m[pathScopeKey] != nil {
		t.Fatalf("FALSE must not be evaluated as the claim: %v", m)
	}
}
