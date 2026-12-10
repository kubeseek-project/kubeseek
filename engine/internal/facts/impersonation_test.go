package facts

import "testing"

// Impersonation targets are the ServiceAccounts, the users and groups
// bindings name, and system:masters; a group is impersonated with a user
// header (each named user, or a generated one).
func TestImpersonationTargets(t *testing.T) {
	crb := rbacObj("ClusterRoleBinding", "", "ops", map[string]any{
		"roleRef": map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "edit"},
		"subjects": []any{map[string]any{"kind": "User", "name": "alice"}, map[string]any{"kind": "Group", "name": "ops"},
			map[string]any{"kind": "Group", "name": "system:authenticated"}}})
	env := roleContext(t, obj("ServiceAccount", "app", "web", map[string]any{}), crb)
	rows := impersonationRequests(env).Rows
	kinds := map[string]int{}
	for _, r := range rows {
		kinds[strOf(get(r, "resource_ref", "kind"))+":"+strOf(get(r, "resource_ref", "name"))]++
	}
	for _, want := range []string{"ServiceAccount:web", "User:alice", "Group:ops", "Group:system:masters"} {
		if kinds[want] != 1 {
			t.Errorf("missing target %s: %v", want, kinds)
		}
	}
	if kinds["Group:system:authenticated"] != 0 {
		t.Error("a group the authenticator adds is not a target")
	}
	g := impersonateSubject(env, map[string]any{"kind": "Group", "name": "ops"})
	if len(g.Rows) != 2 || get(g.Rows[0], "subject", "username") != "alice" || get(g.Rows[1], "subject", "username") != impersonatorUser {
		t.Fatalf("group proposals: %+v", g.Rows)
	}
	sa := impersonateSubject(env, map[string]any{"kind": "ServiceAccount", "namespace": "app", "name": "web"})
	if len(sa.Rows) != 1 || get(sa.Rows[0], "subject", "username") != "system:serviceaccount:app:web" {
		t.Fatalf("ServiceAccount proposal: %+v", sa.Rows)
	}
}
