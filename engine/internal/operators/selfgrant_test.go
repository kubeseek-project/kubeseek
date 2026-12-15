package operators

import (
	"fmt"
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

// selfGrantContext: boss may bind cluster-admin cluster-wide; binder may
// bind any ClusterRole in app (cluster-admin among them); narrow may bind
// reader, reader2 and held in ops, and already holds held's rules there;
// plain may create bindings but bind nothing.
func selfGrantContext(t *testing.T) *observation.Context {
	t.Helper()
	cols := map[string]any{}
	for _, k := range []string{"Role", "ClusterRole", "RoleBinding", "ClusterRoleBinding", "ServiceAccount", "Namespace"} {
		cols["K8S::x::"+k] = map[string]any{"status": "COMPLETE", "count": wire.NewInt(0), "reason": nil}
	}
	rbac := []any{"rbac.authorization.k8s.io"}
	ref := func(kind, name string) map[string]any {
		return map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": kind, "name": name}
	}
	sa := func(ns, name string) []any {
		return []any{map[string]any{"kind": "ServiceAccount", "namespace": ns, "name": name}}
	}
	res := []any{
		row("Namespace", "", "app", map[string]any{}), row("Namespace", "", "ops", map[string]any{}),
		row("ServiceAccount", "app", "boss", map[string]any{}), row("ServiceAccount", "app", "binder", map[string]any{}),
		row("ServiceAccount", "ops", "narrow", map[string]any{}), row("ServiceAccount", "ops", "plain", map[string]any{}),
		row("ClusterRole", "", "cluster-admin", map[string]any{"rules": []any{rule([]any{"*"}, []any{"*"}, []any{"*"})}}),
		row("ClusterRole", "", "reader", map[string]any{"rules": []any{rule([]any{""}, []any{"secrets"}, []any{"get"})}}),
		row("ClusterRole", "", "reader2", map[string]any{"rules": []any{rule([]any{""}, []any{"secrets", "configmaps"}, []any{"get"})}}),
		row("ClusterRole", "", "held", map[string]any{"rules": []any{rule([]any{""}, []any{"pods"}, []any{"list"})}}),
		// boss: create ClusterRoleBindings, bind cluster-admin
		row("ClusterRole", "", "boss", map[string]any{"rules": []any{
			rule(rbac, []any{"clusterrolebindings"}, []any{"create"}), rule(rbac, []any{"clusterroles"}, []any{"bind"}, "cluster-admin")}}),
		row("ClusterRoleBinding", "", "boss", map[string]any{"roleRef": ref("ClusterRole", "boss"), "subjects": sa("app", "boss")}),
		// binder: in app, create RoleBindings and bind every ClusterRole
		row("Role", "app", "binder", map[string]any{"rules": []any{
			rule(rbac, []any{"rolebindings"}, []any{"create"}), rule(rbac, []any{"clusterroles"}, []any{"bind"})}}),
		row("RoleBinding", "app", "binder", map[string]any{"roleRef": ref("Role", "binder"), "subjects": sa("app", "binder")}),
		// narrow: in ops, create RoleBindings, bind three roles, list Pods
		row("Role", "ops", "narrow", map[string]any{"rules": []any{
			rule(rbac, []any{"rolebindings"}, []any{"create"}), rule(rbac, []any{"clusterroles"}, []any{"bind"}, "reader", "reader2", "held"),
			rule([]any{""}, []any{"pods"}, []any{"list"})}}),
		row("RoleBinding", "ops", "narrow", map[string]any{"roleRef": ref("Role", "narrow"), "subjects": sa("ops", "narrow")}),
		// plain: create RoleBindings in ops only
		row("Role", "ops", "plain", map[string]any{"rules": []any{rule(rbac, []any{"rolebindings"}, []any{"create"})}}),
		row("RoleBinding", "ops", "plain", map[string]any{"roleRef": ref("Role", "plain"), "subjects": sa("ops", "plain")}),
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

// The reduced self grants: the cluster admin alone; one namespace admin
// for every role bindable in its namespace; a role covered by another and
// a role already held are dropped; nothing for a ServiceAccount that binds
// nothing.
func TestSelfGrants(t *testing.T) {
	oc := selfGrantContext(t)
	grants, ok := SelfGrants(oc)
	if !ok {
		t.Fatal("the RBAC view is complete")
	}
	var got []string
	for _, g := range grants {
		got = append(got, fmt.Sprintf("%s/%s %q %s/%s admin=%v nsadmin=%v", g.SANamespace, g.SAName, g.Namespace, g.RoleKind, g.RoleName, g.Admin, g.NamespaceAdmin))
	}
	want := []string{
		`app/binder "app" ClusterRole/cluster-admin admin=false nsadmin=true`,
		`app/boss "" ClusterRole/cluster-admin admin=true nsadmin=false`,
		`ops/narrow "ops" ClusterRole/reader2 admin=false nsadmin=false`,
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("grants:\n%v\nwant\n%v", got, want)
	}
	// the binding the grant creates names the role and the ServiceAccount
	req := grants[0].Request("b")
	body := req["body"].(map[string]any)
	if req["resource"] != "rolebindings" || req["namespace"] != "app" || body["kind"] != "RoleBinding" ||
		body["roleRef"].(map[string]any)["name"] != "cluster-admin" || grants[0].Actor() != "system:serviceaccount:app:binder" {
		t.Fatalf("request: %v", req)
	}
	if k, _ := grants[1].Binding("b"); k != "ClusterRoleBinding" {
		t.Fatalf("boss binds cluster-wide: %s", k)
	}
}
