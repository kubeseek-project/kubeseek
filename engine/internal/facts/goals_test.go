package facts

import "testing"

// Goal requests per scenario id — the administrative wildcard request,
// one read per observed Secret (as complete as the Secret collection), one
// exec per running Pod; an unknown scenario id is not an empty domain.
func TestGoalRequests(t *testing.T) {
	oc := clusterContext(t, map[string]any{},
		obj("Secret", "app", "db", map[string]any{}),
		obj("Pod", "app", "web", map[string]any{"spec": map[string]any{"nodeName": "n1"}}))
	env := &Env{Ctx: oc, Index: IndexOf(oc), State: Observed(oc)}
	produce := func(id string) Result {
		env.Hints = map[string]any{"scenario_id": id}
		return goalRequests(env)
	}
	admin := produce("KubeSeek-001")
	if !admin.Complete || len(admin.Rows) != 1 || admin.Rows[0]["verb"] != "*" || admin.Rows[0]["resource"] != "*" ||
		admin.Rows[0]["capability_class"] != "ADMIN_API_OPERATION" {
		t.Fatalf("admin goal: %+v", admin)
	}
	secret := produce("KubeSeek-004")
	if len(secret.Rows) != 1 || secret.Rows[0]["verb"] != "get" || secret.Rows[0]["resource"] != "secrets" ||
		secret.Rows[0]["namespace"] != "app" || secret.Rows[0]["name"] != "db" || secret.Rows[0]["scenario_id"] != "KubeSeek-004" {
		t.Fatalf("secret goal: %+v", secret.Rows)
	}
	if secret.Complete {
		t.Fatal("the Secret collection is not listed as complete: the goal domain is incomplete")
	}
	exec := produce("KubeSeek-006")
	if !exec.Complete || len(exec.Rows) != 1 || exec.Rows[0]["subresource"] != "exec" || exec.Rows[0]["name"] != "web" {
		t.Fatalf("exec goal: %+v", exec)
	}
	if u := produce("KubeSeek-999"); u.Complete {
		t.Fatal("an unknown scenario id is not a complete empty domain")
	}
	// an id the table does not name, filtered by a known capability class,
	// gets that effect's rows under its own id (scenario renumbering)
	env.Hints = map[string]any{"scenario_id": "Renamed-001", "capability_class": "ADMIN_API_OPERATION"}
	renamed := goalRequests(env)
	if !renamed.Complete || len(renamed.Rows) != 1 || renamed.Rows[0]["verb"] != "*" || renamed.Rows[0]["scenario_id"] != "Renamed-001" ||
		renamed.Rows[0]["capability_class"] != "ADMIN_API_OPERATION" {
		t.Fatalf("renamed admin goal: %+v", renamed)
	}
	env.Hints = map[string]any{"scenario_id": "Renamed-001", "capability_class": "NO_SUCH_EFFECT"}
	if u := goalRequests(env); u.Complete || len(u.Rows) != 0 {
		t.Fatal("an unknown id with an unknown class is not a complete empty domain")
	}
}

// Secrets RBAC cannot tell apart (same namespace, named by no rule's
// resourceNames) are one goal; a named one is its own.
func TestGoalClasses(t *testing.T) {
	role := rbacObj("Role", "app", "one", map[string]any{"rules": []any{map[string]any{"apiGroups": []any{""},
		"resources": []any{"secrets"}, "verbs": []any{"get"}, "resourceNames": []any{"named"}}}})
	env := roleContext(t, obj("Secret", "app", "a", map[string]any{}), obj("Secret", "app", "b", map[string]any{}),
		obj("Secret", "app", "named", map[string]any{}), obj("Secret", "other", "c", map[string]any{}), role)
	env.Hints = map[string]any{"scenario_id": "KubeSeek-005"}
	rows := goalRequests(env).Rows
	got := map[string]any{}
	for _, r := range rows {
		got[strOf(r["namespace"])+"/"+strOf(r["name"])] = r["equivalent_objects"]
	}
	if len(rows) != 3 || got["app/a"] != 2 || got["app/named"] != 1 || got["other/c"] != 1 {
		t.Fatalf("classes: %v", got)
	}
}
