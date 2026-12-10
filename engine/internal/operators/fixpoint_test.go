package operators

import (
	"strings"
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
)

// fixContext: web's secret reads are granted twice in app (its RoleBinding
// and a ClusterRoleBinding of its namespace group), once elsewhere.
func fixContext(t *testing.T) *observation.Context {
	cols := map[string]any{}
	for _, k := range []string{"Role", "ClusterRole", "RoleBinding", "ClusterRoleBinding", "ServiceAccount", "Pod"} {
		cols["K8S::x::"+k] = map[string]any{"status": "COMPLETE", "count": wire.NewInt(0), "reason": nil}
	}
	res := []any{
		row("ServiceAccount", "app", "web", map[string]any{}),
		row("Role", "app", "reader", map[string]any{"rules": []any{rule([]any{""}, []any{"secrets"}, []any{"get"})}}),
		row("RoleBinding", "app", "web-reader", map[string]any{
			"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "reader"},
			"subjects": []any{map[string]any{"kind": "ServiceAccount", "name": "web"}}}),
		row("ClusterRole", "", "secret-reader", map[string]any{"rules": []any{rule([]any{""}, []any{"secrets"}, []any{"get"})}}),
		row("ClusterRoleBinding", "", "app-secret-readers", map[string]any{
			"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "secret-reader"},
			"subjects": []any{map[string]any{"kind": "Group", "name": "system:serviceaccounts:app"}}}),
		row("ClusterRoleBinding", "", "nodes-read-secrets", map[string]any{
			"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "secret-reader"},
			"subjects": []any{map[string]any{"kind": "Group", "name": "system:nodes"}}}),
		row("ClusterRole", "", "binder", map[string]any{"rules": []any{rule([]any{"rbac.authorization.k8s.io"}, []any{"rolebindings"}, []any{"create"})}}),
		row("ClusterRoleBinding", "", "all-binders", map[string]any{
			"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "binder"},
			"subjects": []any{map[string]any{"kind": "Group", "name": "system:serviceaccounts:app"}}}),
	}
	doc := map[string]any{"format": "kubeseek.snapshot.v1", "snapshot_id": "s", "cluster_id": "c", "collected_at": "x",
		"sources": map[string]any{}, "resources": map[string]any{}, "datasets": authModes(),
		"inventory": map[string]any{"collections": cols, "resources": res}}
	if _, err := wire.Seal(doc); err != nil {
		t.Fatal(err)
	}
	snap, err := observation.ParseSnapshot(doc)
	if err != nil {
		t.Fatal(err)
	}
	return &observation.Context{Snapshot: snap, SnapshotSHA: snap.SHA256, ContextSHA: snap.SHA256}
}

func enablerKeys(r *evaluate.Result) []string {
	var out []string
	for _, e := range r.EnablerList() {
		out = append(out, e.Key)
	}
	return out
}

// A granted request's fix point names every observed binding that grants it
// (removing one alone leaves the other), none when a grant is a change of
// the state, and none when RBAC did not decide.
func TestRBACFixPointNamesEveryGrant(t *testing.T) {
	oc := fixContext(t)
	env := testEnv{oc}
	st := facts.Observed(oc)
	sa := map[string]any{"username": "system:serviceaccount:app:web", "groups": []any{"system:serviceaccounts", "system:serviceaccounts:app", "system:authenticated"}}
	get := map[string]any{"verb": "get", "api_group": "", "resource": "secrets", "namespace": "app", "name": "db"}
	r := Call(env, "rbac.allowed", map[string]any{"subject": sa, "request": get, "state": st})
	want := "RBAC_GRANT|ClusterRoleBinding//app-secret-readers,RoleBinding/app/web-reader"
	if got := enablerKeys(r); r.Value != evaluate.True || len(got) != 1 || got[0] != want {
		t.Fatalf("both grants: %s %v", r.Value.Letter(), got)
	}
	if e := r.EnablerList()[0]; len(e.Objects) != 2 || e.Request != "get secrets in app" || e.Fix == "" {
		t.Fatalf("enabler: %+v", e)
	}
	// the graph node does not see enablers: same node id with or without
	g1, g2 := evaluate.NewGraph(false), evaluate.NewGraph(false)
	plain := r.Clone()
	plain.Enablers = nil
	if g1.Intern(r) != g2.Intern(plain) {
		t.Fatal("enablers changed the result node id")
	}
	get["namespace"] = "other"
	r = Call(env, "rbac.allowed", map[string]any{"subject": sa, "request": get, "state": st})
	if got := enablerKeys(r); len(got) != 1 || got[0] != "RBAC_GRANT|ClusterRoleBinding//app-secret-readers" {
		t.Fatalf("one grant: %v", got)
	}
	// a hypothetical RoleBinding grants it as well: removing the observed
	// one would not deny it, so this check has no fix point of its own
	create := map[string]any{"verb": "create", "api_group": "rbac.authorization.k8s.io", "resource": "rolebindings", "namespace": "other", "name": "x",
		"body": map[string]any{"metadata": map[string]any{"name": "x", "namespace": "other"},
			"roleRef":  map[string]any{"kind": "ClusterRole", "name": "binder"},
			"subjects": []any{map[string]any{"kind": "ServiceAccount", "name": "web", "namespace": "app"}}}}
	after := st.Derive("t", []map[string]any{create})
	again := map[string]any{"verb": "create", "api_group": "rbac.authorization.k8s.io", "resource": "rolebindings", "namespace": "other"}
	r = Call(env, "rbac.allowed", map[string]any{"subject": sa, "request": again, "state": after})
	if r.Value != evaluate.True || len(r.EnablerList()) != 0 {
		t.Fatalf("hypothetical grant: %s %v", r.Value.Letter(), enablerKeys(r))
	}
	r = Call(env, "rbac.allowed", map[string]any{"subject": sa, "request": again, "state": st})
	if got := enablerKeys(r); len(got) != 1 || !strings.Contains(got[0], "all-binders") {
		t.Fatalf("observed only: %v", got)
	}
	// system:masters is allowed by its own authorizer: no binding to fix
	masters := map[string]any{"username": "admin-cert", "groups": []any{"system:masters", "system:authenticated"}}
	if r = Call(env, "rbac.allowed", map[string]any{"subject": masters, "request": get, "state": st}); len(r.EnablerList()) != 0 {
		t.Fatalf("system:masters: %v", enablerKeys(r))
	}
	// the Node authorizer may allow a node's request: removing RBAC grants
	// would not deny it
	v := ViewOf(oc, st)
	node, _ := SubjectOf(map[string]any{"username": "system:node:n1", "groups": []any{"system:nodes", "system:authenticated"}})
	nreq := Request{Verb: "get", Resource: "secrets", Namespace: "app"}
	if len(v.AuthorizeAll(node, nreq)) != 1 {
		t.Fatal("the node's RBAC grant is missing")
	}
	if en := rbacEnabler(oc, v, node, nreq); en != nil {
		t.Fatalf("node subject: %v", en)
	}
}
