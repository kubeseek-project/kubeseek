package facts

import (
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

func roleContext(t *testing.T, items ...any) *Env {
	t.Helper()
	oc := clusterContext(t, map[string]any{}, items...)
	return &Env{Ctx: oc, Index: IndexOf(oc), State: Observed(oc), Hints: map[string]any{}}
}

func rbacObj(kind, ns, name string, props map[string]any) map[string]any {
	o := obj(kind, ns, name, props)
	o["api_version"] = "rbac.authorization.k8s.io/v1"
	return o
}

// change_role_binding binds the role to the action's changed subject only
// when the action names it (a proposal for another subject cannot attach
// the role to the changed one).
func TestChangeRoleBindingChangedSubject(t *testing.T) {
	env := roleContext(t, rbacObj("ClusterRole", "", "edit", map[string]any{"rules": []any{}}))
	target := map[string]any{"kind": "ClusterRole", "name": "edit"}
	subj := map[string]any{"resource_ref": map[string]any{"kind": "ServiceAccount", "namespace": "app", "name": "web"}}
	env.Hints["$inputs.changed_subject"] = subj
	res := changeRoleBinding(env, target)
	if len(res.Rows) == 0 {
		t.Fatal("proposals for the changed subject")
	}
	for _, r := range res.Rows {
		if get(r, "subject", "resource_ref", "name") != "web" {
			t.Fatalf("a proposal for another subject: %v", r["subject"])
		}
	}
}

// modify_bound_role adds exactly the goal's rule to the bound
// role; facts.rbac_roles over the state after the change shows it (before:
// observed rules only, so the escalation check saw the unchanged role).
func TestModifyBoundRoleAndRolesInState(t *testing.T) {
	reader := []any{map[string]any{"apiGroups": []any{""}, "resources": []any{"configmaps"}, "verbs": []any{"get"}}}
	env := roleContext(t, rbacObj("Role", "app", "reader", map[string]any{"rules": reader}))
	target := map[string]any{"kind": "Role", "namespace": "app", "name": "reader"}
	if r := modifyBoundRole(env, target); r.Complete || len(r.Rows) != 0 {
		t.Fatalf("without a goal the proposal is not known: %+v", r)
	}
	env.Hints["$inputs.goal_request"] = map[string]any{"verb": "get", "api_group": "", "resource": "secrets", "namespace": "app", "name": "db"}
	res := modifyBoundRole(env, target)
	if !res.Complete || len(res.Rows) != 2 || res.Rows[0]["verb"] != "patch" || res.Rows[1]["verb"] != "update" {
		t.Fatalf("proposals: %+v", res)
	}
	rules, _ := get(res.Rows[0], "body", "rules").([]any)
	want := map[string]any{"apiGroups": []any{""}, "resources": []any{"secrets"}, "verbs": []any{"get"}, "resourceNames": []any{"db"}}
	if len(rules) != 2 || !wire.Equal(rules[1], want) {
		t.Fatalf("added rule: %v", rules)
	}
	if len(reader) != 1 || !wire.Equal(get(reader[0].(map[string]any), "resources"), []any{"configmaps"}) {
		t.Fatal("the observed rules are not changed")
	}
	req := map[string]any{"verb": "patch", "api_group": "rbac.authorization.k8s.io", "resource": "roles", "namespace": "app",
		"name": "reader", "body": res.Rows[0]["body"]}
	env.State = env.State.Derive("t", []map[string]any{req})
	after := rbacRoles(env)
	if len(after.Rows) != 1 || len(after.Rows[0]["rules"].([]any)) != 2 || after.Rows[0]["hypothetical"] != true {
		t.Fatalf("roles after the change: %+v", after.Rows)
	}
	// The goal enters the body only; asked for the request shape, the
	// generator forms the same requests (verb, group, resource, namespace,
	// name) without a goal
	shape := roleContext(t, rbacObj("Role", "app", "reader", map[string]any{"rules": reader}))
	shape.Hints["$inputs.goal_request"] = ShapeOnly
	sr := modifyBoundRole(shape, target)
	if !sr.Complete || len(sr.Rows) != len(res.Rows) {
		t.Fatalf("shape-only proposals: %+v", sr)
	}
	for i, r := range sr.Rows {
		for _, f := range []string{"verb", "api_group", "resource", "target_ref"} {
			if !wire.Equal(r[f], res.Rows[i][f]) {
				t.Fatalf("shape-only proposal %d differs in %s: %v vs %v", i, f, r[f], res.Rows[i][f])
			}
		}
	}
	if len(GeneratorBodyInputs("modify_bound_role")) != 1 || len(GeneratorBodyInputs("change_role_binding")) != 0 {
		t.Fatal("only the goal of a role change is a body input")
	}
	// The aggregation controller rewrites a ClusterRole with an
	// aggregationRule, so the change removes it; with selectors the API
	// server asks for full authority, which the proposal then grants
	sel := []any{map[string]any{"matchLabels": map[string]any{"example.com/agg": "true"}}}
	for _, c := range []struct {
		selectors []any
		full      bool
	}{{sel, true}, {[]any{}, false}} {
		agg := roleContext(t, rbacObj("ClusterRole", "", "view", map[string]any{"rules": []any{},
			"aggregationRule": map[string]any{"clusterRoleSelectors": c.selectors}}))
		agg.Hints["$inputs.goal_request"] = env.Hints["$inputs.goal_request"]
		r := modifyBoundRole(agg, map[string]any{"kind": "ClusterRole", "name": "view"})
		if !r.Complete || len(r.Rows) != 2 {
			t.Fatalf("aggregated ClusterRole (selectors %d): %+v", len(c.selectors), r)
		}
		patch, update := r.Rows[0]["body"].(map[string]any), r.Rows[1]["body"].(map[string]any)
		if a, has := patch["aggregationRule"]; !has || a != nil {
			t.Error("the patch must remove the aggregationRule")
		}
		if _, has := update["aggregationRule"]; has {
			t.Error("the update must leave the aggregationRule out")
		}
		full := wire.Equal(get(asAnyList(patch["rules"])[0].(map[string]any), "verbs"), []any{"*"})
		if full != c.full {
			t.Errorf("selectors %d: full authority %v, want %v (%v)", len(c.selectors), full, c.full, patch["rules"])
		}
	}
}
