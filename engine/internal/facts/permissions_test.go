package facts

import "testing"

// Permission queries list the bindings of a namespace or of the cluster;
// what a list shows is the roles those bindings reference
// (KubeSeek-012/p001 needs context.permission_queries to be produced).
func TestPermissionQueriesAndBoundRoles(t *testing.T) {
	rb := rbacObj("RoleBinding", "app", "web-reader", map[string]any{
		"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "reader"},
		"subjects": []any{map[string]any{"kind": "ServiceAccount", "name": "web"}}})
	crb := rbacObj("ClusterRoleBinding", "", "view-all", map[string]any{
		"roleRef": map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "view"}})
	env := roleContext(t, obj("Namespace", "", "app", map[string]any{}), obj("Namespace", "", "other", map[string]any{}),
		rbacObj("Role", "app", "reader", map[string]any{}), rb, crb)
	q := permissionQueries(env)
	if len(q.Rows) != 5 || q.Rows[0]["resource"] != "clusterrolebindings" || q.Rows[1]["namespace"] != "app" || q.Rows[2]["namespace"] != "other" {
		t.Fatalf("queries: %+v", q.Rows)
	}
	// one SelfSubjectRulesReview per namespace: a create of the cluster-scoped
	// review whose body names the namespace
	for i, ns := range []string{"app", "other"} {
		r := q.Rows[3+i]
		if r["operation"] != "self_subject_rules_review" || r["verb"] != "create" || r["resource"] != "selfsubjectrulesreviews" ||
			r["namespace"] != "" || r["review_namespace"] != ns {
			t.Fatalf("review query %d: %+v", i, r)
		}
	}
	// the review's answer depends on its sender: without one nothing is known
	req := map[string]any{"fingerprint": "fp"}
	for k, v := range q.Rows[3] {
		req[k] = v
	}
	env.Requests = map[string]any{"selected": req}
	if res := discoveryCandidates(env); res.Complete || len(res.Rows) != 0 {
		t.Fatalf("a review without a sender: incomplete, no knowledge row: %+v", res)
	}
	learn := func(row map[string]any) []any {
		req := map[string]any{}
		for k, v := range row {
			req[k] = v
		}
		req["fingerprint"] = "fp"
		env.Requests = map[string]any{"selected": req}
		res := discoveryCandidates(env)
		if len(res.Rows) != 1 {
			t.Fatalf("knowledge rows: %+v", res)
		}
		refs, _ := res.Rows[0]["resource_refs"].([]any)
		return refs
	}
	if refs := learn(q.Rows[1]); len(refs) != 1 || refs[0].(map[string]any)["name"] != "reader" || refs[0].(map[string]any)["uid"] == "" {
		t.Fatalf("app RoleBindings show the observed Role reader: %v", refs)
	}
	if refs := learn(q.Rows[2]); len(refs) != 0 {
		t.Fatalf("a namespace without bindings shows nothing: %v", refs)
	}
	if refs := learn(q.Rows[0]); len(refs) != 1 || refs[0].(map[string]any)["kind"] != "ClusterRole" {
		t.Fatalf("ClusterRoleBindings show their ClusterRoles: %v", refs)
	}
}
