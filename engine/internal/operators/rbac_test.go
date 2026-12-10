package operators

import (
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
)

func rule(groups, resources, verbs []any, names ...any) map[string]any {
	r := map[string]any{"apiGroups": groups, "resources": resources, "verbs": verbs}
	if len(names) > 0 {
		r["resourceNames"] = names
	}
	return r
}

func TestRuleMatching(t *testing.T) {
	cases := []struct {
		rule map[string]any
		req  Request
		want bool
	}{
		{rule([]any{""}, []any{"pods"}, []any{"get"}), Request{Verb: "get", Resource: "pods"}, true},
		{rule([]any{""}, []any{"pods"}, []any{"get"}), Request{Verb: "get", Resource: "pods", Subresource: "exec"}, false},
		{rule([]any{""}, []any{"pods/exec"}, []any{"create"}), Request{Verb: "create", Resource: "pods", Subresource: "exec"}, true},
		{rule([]any{""}, []any{"*/status"}, []any{"update"}), Request{Verb: "update", Resource: "pods", Subresource: "status"}, true},
		{rule([]any{"*"}, []any{"*"}, []any{"*"}), Request{Verb: "delete", APIGroup: "apps", Resource: "deployments"}, true},
		{rule([]any{""}, []any{"secrets"}, []any{"get"}, "a"), Request{Verb: "get", Resource: "secrets", Name: "a"}, true},
		{rule([]any{""}, []any{"secrets"}, []any{"get"}, "a"), Request{Verb: "get", Resource: "secrets", Name: "b"}, false},
		{rule([]any{""}, []any{"secrets"}, []any{"create"}, "a"), Request{Verb: "create", Resource: "secrets"}, false},
		{rule([]any{"apps"}, []any{"deployments"}, []any{"get"}), Request{Verb: "get", Resource: "deployments"}, false},
	}
	for i, c := range cases {
		if got := ruleAllows(c.rule, c.req); got != c.want {
			t.Errorf("case %d: got %v", i, got)
		}
	}
}

func row(kind, ns, name string, props map[string]any) map[string]any {
	api := "rbac.authorization.k8s.io/v1"
	switch kind {
	case "ServiceAccount", "Pod", "Namespace", "Node", "ConfigMap":
		api = "v1"
	case "NetworkPolicy":
		api = "networking.k8s.io/v1"
	case "CustomResourceDefinition":
		api = "apiextensions.k8s.io/v1"
	}
	return map[string]any{"api_version": api, "kind": kind, "namespace": ns, "name": name, "uid": kind + "-" + ns + "-" + name,
		"resource_version": "1", "id": "x", "type": "K8S::" + kind, "properties": props, "source_refs": []any{"x"},
		"snapshot_id": "s", "execution_verified": false, "labels": map[string]any{}, "owner_references": []any{}, "observation_status": "KNOWN"}
}

func testContext(t *testing.T) *observation.Context {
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

type testEnv struct{ oc *observation.Context }

func (e testEnv) ModelID() string               { return "none" }
func (e testEnv) ContextSHA() string            { return e.oc.ContextSHA }
func (e testEnv) StateID(any) string            { return "" }
func (e testEnv) Context() *observation.Context { return e.oc }

func call(t *testing.T, env Env, op string, args map[string]any) string {
	r := Call(env, op, args)
	return r.Value.Letter() + ":" + r.Reason
}

func TestRBACAllowedAndHypotheticalBinding(t *testing.T) {
	oc := testContext(t)
	env := testEnv{oc}
	st := facts.Observed(oc)
	sa := map[string]any{"username": "system:serviceaccount:app:web", "groups": []any{"system:serviceaccounts", "system:serviceaccounts:app", "system:authenticated"}}
	get := map[string]any{"verb": "get", "api_group": "", "resource": "secrets", "namespace": "app", "name": "db"}
	if got := call(t, env, "rbac.allowed", map[string]any{"subject": sa, "request": get, "state": st}); got != "T:request_rbac_granted" {
		t.Fatal(got)
	}
	get["namespace"] = "other"
	if got := call(t, env, "rbac.allowed", map[string]any{"subject": sa, "request": get, "state": st}); got != "F:request_rbac_denied" {
		t.Fatalf("RoleBinding must not grant outside its namespace: %s", got)
	}
	// group-granted create of a RoleBinding, then the hypothetical state
	// grants the bound role in the other namespace
	create := map[string]any{"verb": "create", "api_group": "rbac.authorization.k8s.io", "resource": "rolebindings", "namespace": "other", "name": "x",
		"body": map[string]any{"metadata": map[string]any{"name": "x", "namespace": "other"},
			"roleRef":  map[string]any{"kind": "ClusterRole", "name": "binder"},
			"subjects": []any{map[string]any{"kind": "ServiceAccount", "name": "web", "namespace": "app"}}}}
	if got := call(t, env, "rbac.allowed", map[string]any{"subject": sa, "request": create, "state": st}); got != "T:request_rbac_granted" {
		t.Fatal(got)
	}
	after := st.Derive("t", []map[string]any{create})
	again := map[string]any{"verb": "create", "api_group": "rbac.authorization.k8s.io", "resource": "rolebindings", "namespace": "other"}
	if got := call(t, env, "rbac.allowed", map[string]any{"subject": sa, "request": again, "state": after}); got != "T:request_rbac_granted" {
		t.Fatalf("hypothetical binding not visible: %s", got)
	}
	// the observed state stays unchanged (state isolation)
	if v := ViewOf(oc, st); v.get("RoleBinding/other/x") != nil {
		t.Fatal("hypothetical change leaked into the observed state")
	}
	held := call(t, env, "rbac.rules_held", map[string]any{"actor": sa, "state": st, "namespace": "app",
		"proposal": []any{rule([]any{""}, []any{"secrets"}, []any{"get", "list"})}})
	if held != "F:rules_not_held" {
		t.Fatalf("escalation check: %s", held)
	}
	// system:masters is allowed by the API server's privileged
	// group authorizer and skips the escalation check, bindings or not
	masters := map[string]any{"username": "admin-cert", "groups": []any{"system:masters", "system:authenticated"}}
	get["namespace"] = "other"
	if got := call(t, env, "rbac.allowed", map[string]any{"subject": masters, "request": get, "state": st}); got != "T:request_system_masters" {
		t.Fatalf("system:masters: %s", got)
	}
	if got := call(t, env, "rbac.rules_held", map[string]any{"actor": masters, "state": st, "namespace": "app",
		"proposal": []any{rule([]any{"*"}, []any{"*"}, []any{"*"})}}); got != "T:rules_held_system_masters" {
		t.Fatalf("system:masters escalation: %s", got)
	}
	edit := call(t, env, "rbac.binding_edit_legal", map[string]any{"state": st, "request": map[string]any{
		"verb": "patch", "resource": "rolebindings", "namespace": "app", "name": "web-reader",
		"body": map[string]any{"roleRef": map[string]any{"kind": "ClusterRole", "name": "admin"}}}})
	if edit != "F:roleref_immutable" {
		t.Fatalf("roleRef change must be illegal: %s", edit)
	}
}

// The start gate relies on AllowsAnywhere never being stricter than
// Authorize: whenever some concrete request is allowed, the relaxed test
// must allow its (verb, group, resource) too.
func TestAllowsAnywhereOverApproximates(t *testing.T) {
	oc := testContext(t)
	v := ViewOf(oc, facts.Observed(oc))
	sa, _ := SubjectOf("system:serviceaccount:app:web")
	other, _ := SubjectOf("system:serviceaccount:else:x")
	reqs := []Request{
		{Verb: "get", Resource: "secrets", Namespace: "app", Name: "db"},
		{Verb: "get", Resource: "secrets", Namespace: "other"},
		{Verb: "create", APIGroup: "rbac.authorization.k8s.io", Resource: "rolebindings", Namespace: "zzz"},
		{Verb: "delete", Resource: "pods", Namespace: "app"},
	}
	for _, s := range []Subject{sa, other} {
		for _, r := range reqs {
			if v.Authorize(s, r) != nil && !v.AllowsAnywhere(s, r.Verb, r.APIGroup, r.Resource, r.Subresource) {
				t.Fatalf("relaxed test stricter than RBAC for %+v %+v", s, r)
			}
		}
	}
	if v.AllowsAnywhere(other, "get", "", "secrets", "") {
		t.Fatal("unbound subject must not be allowed")
	}
	if !v.AllowsAnywhere(sa, "get", "", "secrets", "") {
		t.Fatal("namespace-scoped grant must count anywhere")
	}
}

func modesContext(t *testing.T, modes string) *observation.Context {
	ds := map[string]any{}
	if modes != "" {
		ds["components.process_arguments"] = map[string]any{"items": []any{map[string]any{
			"labels": map[string]any{"component": "kube-apiserver"}, "resolution": map[string]any{"status": "resolved"},
			"values": map[string]any{"authorization-mode": modes}}}}
	}
	doc := map[string]any{"format": "kubeseek.snapshot.v1", "snapshot_id": "s", "cluster_id": "c", "collected_at": "x",
		"sources": map[string]any{}, "resources": map[string]any{}, "datasets": ds,
		"inventory": map[string]any{"collections": map[string]any{}, "resources": []any{}}}
	if _, err := wire.Seal(doc); err != nil {
		t.Fatal(err)
	}
	snap, err := observation.ParseSnapshot(doc)
	if err != nil {
		t.Fatal(err)
	}
	return &observation.Context{Snapshot: snap, SnapshotSHA: snap.SHA256, ContextSHA: snap.SHA256}
}

// An RBAC grant counts only when RBAC is in the observed authorizer
// chain; a Webhook before it may deny; without RBAC the grant authorizes
// nothing.
func TestRBACGrantFollowsAuthorizerChain(t *testing.T) {
	ctx := func(modes string) *observation.Context {
		cols := map[string]any{}
		for _, k := range []string{"Role", "ClusterRole", "RoleBinding", "ClusterRoleBinding"} {
			cols["K8S::x::"+k] = map[string]any{"status": "COMPLETE", "count": wire.NewInt(0), "reason": nil}
		}
		cr := row("ClusterRole", "", "reader", map[string]any{"rules": []any{rule([]any{""}, []any{"secrets"}, []any{"get"})}})
		crb := row("ClusterRoleBinding", "", "reader", map[string]any{"roleRef": map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "reader"},
			"subjects": []any{map[string]any{"kind": "User", "name": "alice"}}})
		doc := map[string]any{"format": "kubeseek.snapshot.v1", "snapshot_id": "s", "cluster_id": "c", "collected_at": "x",
			"sources": map[string]any{}, "resources": map[string]any{}, "datasets": map[string]any{"components.process_arguments": map[string]any{"items": []any{map[string]any{
				"labels": map[string]any{"component": "kube-apiserver"}, "resolution": map[string]any{"status": "resolved"},
				"values": map[string]any{"authorization-mode": modes}}}}},
			"inventory": map[string]any{"collections": cols, "resources": []any{cr, crb}}}
		if _, err := wire.Seal(doc); err != nil {
			t.Fatal(err)
		}
		snap, err := observation.ParseSnapshot(doc)
		if err != nil {
			t.Fatal(err)
		}
		return &observation.Context{Snapshot: snap, SnapshotSHA: snap.SHA256, ContextSHA: snap.SHA256}
	}
	req := map[string]any{"verb": "get", "api_group": "", "resource": "secrets", "namespace": "app", "name": "db"}
	check := func(modes string) string {
		oc := ctx(modes)
		r := rbacAllowed(testEnv{oc}, map[string]any{"subject": "alice", "request": req, "state": facts.Observed(oc)})
		return r.Value.Letter()
	}
	if got := check("Node,RBAC"); got != "T" {
		t.Errorf("Node,RBAC: %s", got)
	}
	if got := check("Webhook,RBAC"); got != "U" {
		t.Errorf("Webhook before RBAC: %s", got)
	}
	if got := check("Node"); got != "F" {
		t.Errorf("no RBAC: %s", got)
	}
}

// An RBAC denial is not decisive where another authorizer may allow.
func TestNonRBACMayAllow(t *testing.T) {
	node := Subject{User: "system:node:n1", Groups: []string{"system:nodes", "system:authenticated"}}
	user := Subject{User: "alice", Groups: []string{"system:authenticated"}}
	cases := []struct {
		name, modes          string
		subj                 Subject
		verb, group, res, sb string
		want                 bool
	}{
		{"node secret get, modes unobserved", "", node, "get", "", "secrets", "", true},
		{"node secret get, Node mode", "Node,RBAC", node, "get", "", "secrets", "", true},
		{"node secret create, Node mode", "Node,RBAC", node, "create", "", "secrets", "", false},
		{"node secret get, RBAC only", "RBAC", node, "get", "", "secrets", "", false},
		{"node deployment create", "Node,RBAC", node, "create", "apps", "deployments", "", false},
		{"node pod patch", "Node,RBAC", node, "patch", "", "pods", "", false},
		{"node mirror pod create", "Node,RBAC", node, "create", "", "pods", "", true},
		{"node token request", "Node,RBAC", node, "create", "", "serviceaccounts", "token", true},
		{"node pods any subresource patch", "Node,RBAC", node, "patch", "", "pods", Wildcard, true},
		{"node audience verb", "Node,RBAC", node, "request-serviceaccounts-token-audience", "", "", "", false},
		{"user, Webhook mode", "Node,RBAC,Webhook", user, "get", "", "secrets", "", true},
		{"user, Node and RBAC", "Node,RBAC", user, "get", "", "secrets", "", false},
		{"user, modes unobserved", "", user, "get", "", "secrets", "", true},
		{"node deployment, modes unobserved", "", node, "create", "apps", "deployments", "", true},
	}
	for _, c := range cases {
		if got, why := NonRBACMayAllow(modesContext(t, c.modes), c.subj, c.verb, c.group, c.res, c.sb); got != c.want {
			t.Errorf("%s: got %v (%s), want %v", c.name, got, why, c.want)
		}
	}
}

// authModes is the observed kube-apiserver --authorization-mode of the
// fixtures (Node,RBAC): without it an RBAC denial is not decisive.
func authModes() map[string]any {
	return map[string]any{"components.process_arguments": map[string]any{"items": []any{map[string]any{
		"labels": map[string]any{"component": "kube-apiserver"}, "resolution": map[string]any{"status": "resolved"},
		"values": map[string]any{"authorization-mode": "Node,RBAC"}}}}}
}
