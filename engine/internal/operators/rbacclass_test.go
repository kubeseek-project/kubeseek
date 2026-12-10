package operators

import (
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
)

func classContext(t *testing.T, modes bool, skip map[string]bool, rows ...any) *observation.Context {
	cols := map[string]any{}
	for _, k := range []string{"Role", "ClusterRole", "RoleBinding", "ClusterRoleBinding", "ServiceAccount", "Pod"} {
		if !skip[k] {
			cols["K8S::x::"+k] = map[string]any{"status": "COMPLETE", "count": wire.NewInt(0), "reason": nil}
		}
	}
	ds := map[string]any{}
	if modes {
		ds = authModes()
	}
	doc := map[string]any{"format": "kubeseek.snapshot.v1", "snapshot_id": "s", "cluster_id": "c", "collected_at": "x",
		"sources": map[string]any{}, "resources": map[string]any{}, "datasets": ds,
		"inventory": map[string]any{"collections": cols, "resources": rows}}
	if _, err := wire.Seal(doc); err != nil {
		t.Fatal(err)
	}
	snap, err := observation.ParseSnapshot(doc)
	if err != nil {
		t.Fatal(err)
	}
	return &observation.Context{Snapshot: snap, SnapshotSHA: snap.SHA256, ContextSHA: snap.SHA256}
}

// Soundness conditions of the namespace- and name-independent RBAC denial
// class.
func TestRBACDeniedEverywhere(t *testing.T) {
	web := Subject{User: "system:serviceaccount:app:web", Groups: []string{"system:serviceaccounts", "system:serviceaccounts:app", "system:authenticated"},
		SANS: "app", SAName: "web"}
	deploy := Request{Verb: "create", APIGroup: "apps", Resource: "deployments", Namespace: "app", Name: "x"}
	sa := row("ServiceAccount", "app", "web", map[string]any{})
	bindWeb := func(kind, ns, name, roleKind, role string) map[string]any {
		return row(kind, ns, name, map[string]any{
			"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": roleKind, "name": role},
			"subjects": []any{map[string]any{"kind": "ServiceAccount", "name": "web", "namespace": "app"}}})
	}
	reader := row("Role", "app", "reader", map[string]any{"rules": []any{rule([]any{""}, []any{"secrets"}, []any{"get"})}})
	readerRB := bindWeb("RoleBinding", "app", "reader", "Role", "reader")

	// (f) no rule of any binding may match: one class
	oc := classContext(t, true, nil, sa, reader, readerRB)
	st := facts.Observed(oc)
	if !RBACDeniedEverywhere(oc, st, web, deploy) {
		t.Fatal("denied in every namespace must form a class")
	}
	// (a) a binding created by an earlier step changes the state: in the
	// derived state the shape is allowed, so no class
	deployer := row("ClusterRole", "", "deployer", map[string]any{"rules": []any{rule([]any{"apps"}, []any{"deployments"}, []any{"create"})}})
	oc = classContext(t, true, nil, sa, reader, readerRB, deployer)
	st = facts.Observed(oc)
	create := map[string]any{"verb": "create", "api_group": "rbac.authorization.k8s.io", "resource": "rolebindings", "namespace": "ops", "name": "grant",
		"body": map[string]any{"metadata": map[string]any{"name": "grant", "namespace": "ops"},
			"roleRef":  map[string]any{"kind": "ClusterRole", "name": "deployer"},
			"subjects": []any{map[string]any{"kind": "ServiceAccount", "name": "web", "namespace": "app"}}}}
	after := st.Derive("bind", []map[string]any{create})
	if !RBACDeniedEverywhere(oc, st, web, deploy) || RBACDeniedEverywhere(oc, after, web, deploy) {
		t.Fatal("the class must be decided in the step's own before state")
	}
	// (b) authorization modes not observed
	oc = classContext(t, false, nil, sa, reader, readerRB)
	if RBACDeniedEverywhere(oc, facts.Observed(oc), web, deploy) {
		t.Error("unobserved authorization modes: no class")
	}
	// (c) a node identity's request the Node authorizer decides
	oc = classContext(t, true, nil, sa)
	node := Subject{User: "system:node:n1", Groups: []string{"system:nodes", "system:authenticated"}}
	if RBACDeniedEverywhere(oc, facts.Observed(oc), node, Request{Verb: "get", Resource: "secrets", Namespace: "app", Name: "db"}) {
		t.Error("Node authorizer request: no class")
	}
	if !RBACDeniedEverywhere(oc, facts.Observed(oc), node, deploy) {
		t.Error("a request the Node authorizer never allows still forms a class")
	}
	// (d) a resourceNames-restricted grant in one namespace
	named := row("Role", "ops", "one", map[string]any{"rules": []any{rule([]any{"apps"}, []any{"deployments"}, []any{"create"}, "agent")}})
	oc = classContext(t, true, nil, sa, named, bindWeb("RoleBinding", "ops", "one", "Role", "one"))
	if RBACDeniedEverywhere(oc, facts.Observed(oc), web, deploy) {
		t.Error("a name-restricted grant somewhere: no class")
	}
	// (e) ClusterRoles not collected; an aggregated ClusterRole without
	// observed rules; a hypothetical aggregation target
	oc = classContext(t, true, map[string]bool{"ClusterRole": true}, sa)
	if RBACDeniedEverywhere(oc, facts.Observed(oc), web, deploy) {
		t.Error("incomplete RBAC collection: no class")
	}
	agg := row("ClusterRole", "", "admin", map[string]any{"aggregationRule": map[string]any{"clusterRoleSelectors": []any{}}})
	oc = classContext(t, true, nil, sa, agg)
	if RBACDeniedEverywhere(oc, facts.Observed(oc), web, deploy) {
		t.Error("aggregated ClusterRole without observed rules: no class")
	}
	// a hypothetical ClusterRole labelled for an observed aggregated
	// ClusterRole bound to web adds its rules there
	edit := row("ClusterRole", "", "edit", map[string]any{"rules": []any{},
		"aggregationRule": map[string]any{"clusterRoleSelectors": []any{map[string]any{"matchLabels": map[string]any{"rbac.authorization.k8s.io/aggregate-to-edit": "true"}}}}})
	oc = classContext(t, true, nil, sa, edit, bindWeb("RoleBinding", "app", "edit", "ClusterRole", "edit"))
	st = facts.Observed(oc)
	labelled := st.Derive("agg", []map[string]any{{"verb": "create", "api_group": "rbac.authorization.k8s.io", "resource": "clusterroles", "name": "extra",
		"body": map[string]any{"metadata": map[string]any{"name": "extra", "labels": map[string]any{"rbac.authorization.k8s.io/aggregate-to-edit": "true"}},
			"rules": []any{rule([]any{"apps"}, []any{"deployments"}, []any{"create"})}}}})
	if !RBACDeniedEverywhere(oc, st, web, deploy) || RBACDeniedEverywhere(oc, labelled, web, deploy) {
		t.Error("aggregation: the labelled ClusterRole's rules must reach the aggregated role in the derived state")
	}
	if r := authorize(testEnv{oc}, labelled, web, deploy, "request"); r.Value.Letter() != "T" {
		t.Errorf("aggregated rule must authorize: %s %s", r.Value.Letter(), r.Reason)
	}
	// the aggregation controller recomputes the union — deleting or
	// emptying a ClusterRole the aggregated role selects takes its rules out
	deployRule := rule([]any{"apps"}, []any{"deployments"}, []any{"create"})
	extra := row("ClusterRole", "", "extra", map[string]any{"rules": []any{deployRule}})
	extra["labels"] = map[string]any{"rbac.authorization.k8s.io/aggregate-to-edit": "true"}
	aggEdit := row("ClusterRole", "", "edit", map[string]any{"rules": []any{deployRule},
		"aggregationRule": map[string]any{"clusterRoleSelectors": []any{map[string]any{"matchLabels": map[string]any{"rbac.authorization.k8s.io/aggregate-to-edit": "true"}}}}})
	oc = classContext(t, true, nil, sa, aggEdit, extra, bindWeb("RoleBinding", "app", "edit", "ClusterRole", "edit"))
	if r := authorize(testEnv{oc}, facts.Observed(oc), web, deploy, "request"); r.Value.Letter() != "T" {
		t.Fatalf("observed aggregated rule: %s", r.Reason)
	}
	gone := facts.Observed(oc).Derive("del", []map[string]any{{"verb": "delete", "api_group": "rbac.authorization.k8s.io", "resource": "clusterroles", "name": "extra"}})
	if r := authorize(testEnv{oc}, gone, web, deploy, "request"); r.Value.Letter() != "F" {
		t.Errorf("deleted contributor: the aggregated role loses its rule: %s %s", r.Value.Letter(), r.Reason)
	}
	emptied := facts.Observed(oc).Derive("patch", []map[string]any{{"verb": "patch", "api_group": "rbac.authorization.k8s.io", "resource": "clusterroles", "name": "extra",
		"body": map[string]any{"rules": []any{}}}})
	if r := authorize(testEnv{oc}, emptied, web, deploy, "request"); r.Value.Letter() != "F" {
		t.Errorf("emptied contributor: %s %s", r.Value.Letter(), r.Reason)
	}
	// rules written to the aggregated role itself do not last, unless the
	// same change removes the aggregationRule
	secretRule := rule([]any{""}, []any{"secrets"}, []any{"get"})
	secretGet := Request{Verb: "get", Resource: "secrets", Namespace: "app", Name: "x"}
	cr := func(body map[string]any) facts.State {
		return facts.Observed(oc).Derive("z6", []map[string]any{{"verb": "patch", "api_group": "rbac.authorization.k8s.io", "resource": "clusterroles", "name": "edit", "body": body}})
	}
	if r := authorize(testEnv{oc}, cr(map[string]any{"rules": []any{deployRule, secretRule}}), web, secretGet, "request"); r.Value.Letter() != "F" {
		t.Errorf("rules patched into an aggregated role are rewritten: %s %s", r.Value.Letter(), r.Reason)
	}
	if r := authorize(testEnv{oc}, cr(map[string]any{"aggregationRule": nil, "rules": []any{deployRule, secretRule}}), web, secretGet, "request"); r.Value.Letter() != "T" {
		t.Errorf("aggregation removed with the rules: %s %s", r.Value.Letter(), r.Reason)
	}
	if r := authorize(testEnv{oc}, cr(map[string]any{"aggregationRule": map[string]any{"clusterRoleSelectors": []any{}}}), web, deploy, "request"); r.Value.Letter() != "F" {
		t.Errorf("an aggregationRule without selectors aggregates nothing: %s %s", r.Value.Letter(), r.Reason)
	}
	// system:masters is always allowed
	if RBACDeniedEverywhere(oc, facts.Observed(oc), Subject{User: "admin", Groups: []string{"system:masters"}}, deploy) {
		t.Error("system:masters: no class")
	}
}
