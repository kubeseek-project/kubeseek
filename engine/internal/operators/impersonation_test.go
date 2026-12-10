package operators

import (
	"testing"

	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
)

// A rule restricted by resourceNames does not allow a create (the
// authorizer sees no name for a collection request); a subresource create
// names its object.
func TestResourceNamesDoNotAllowCreate(t *testing.T) {
	rule := map[string]any{"apiGroups": []any{""}, "resources": []any{"pods", "pods/exec"}, "verbs": []any{"create", "get"},
		"resourceNames": []any{"web"}}
	if ruleAllows(rule, Request{Verb: "create", Resource: "pods", Namespace: "app", Name: "web"}) {
		t.Error("create of pods with resourceNames")
	}
	if !ruleAllows(rule, Request{Verb: "create", Resource: "pods", Subresource: "exec", Namespace: "app", Name: "web"}) {
		t.Error("pods/exec on the named Pod")
	}
	if !ruleAllows(rule, Request{Verb: "get", Resource: "pods", Namespace: "app", Name: "web"}) {
		t.Error("get of the named Pod")
	}
}

// The impersonation check authorizes the headers of the request (the
// impersonated user or ServiceAccount, each group), not the actor itself,
// and the identity taken on is the user the API server acts as.
func TestImpersonationHeadersAndSubject(t *testing.T) {
	oc := testContext(t)
	env := testEnv{oc}
	role := map[string]any{"verb": "create", "api_group": "rbac.authorization.k8s.io", "resource": "clusterroles", "name": "impersonator",
		"body": map[string]any{"metadata": map[string]any{"name": "impersonator"}, "rules": []any{
			map[string]any{"apiGroups": []any{""}, "resources": []any{"users"}, "verbs": []any{"impersonate"}, "resourceNames": []any{"alice"}},
			map[string]any{"apiGroups": []any{""}, "resources": []any{"groups"}, "verbs": []any{"impersonate"}, "resourceNames": []any{"ops"}}}}}
	bind := map[string]any{"verb": "create", "api_group": "rbac.authorization.k8s.io", "resource": "clusterrolebindings", "name": "web-impersonates",
		"body": map[string]any{"metadata": map[string]any{"name": "web-impersonates"},
			"roleRef":  map[string]any{"kind": "ClusterRole", "name": "impersonator"},
			"subjects": []any{map[string]any{"kind": "ServiceAccount", "name": "web", "namespace": "app"}}}}
	st := facts.Observed(oc).Derive("t", []map[string]any{role, bind})
	actor := map[string]any{"username": "system:serviceaccount:app:web", "groups": []any{}}
	check := func(user string, groups []any) string {
		req := map[string]any{"operation": "IMPERSONATE_REQUEST", "impersonated_subject": map[string]any{"username": user},
			"groups": groups, "extra": map[string]any{}, "optional_fields": map[string]any{"uid": ""}}
		return call(t, env, "rbac.impersonation_allowed", map[string]any{"actor": actor, "subject": actor, "request": req, "state": st})[:1]
	}
	if got := check("alice", []any{"ops"}); got != "T" {
		t.Errorf("alice with ops: %s", got)
	}
	if got := check("alice", []any{"admins"}); got != "F" {
		t.Errorf("a group the actor may not impersonate: %s", got)
	}
	if got := check("system:serviceaccount:app:db", []any{}); got != "F" {
		t.Errorf("a ServiceAccount user is checked on serviceaccounts: %s", got)
	}
	// the identity the API server acts as
	s, ok := ImpersonatedSubject(map[string]any{"impersonated_subject": map[string]any{"username": "alice"}, "groups": []any{"ops"}})
	if !ok || s.User != "alice" || !has(s.Groups, "ops") || !has(s.Groups, "system:authenticated") || len(s.Groups) != 2 {
		t.Fatalf("user with a group: %+v", s)
	}
	sa, _ := ImpersonatedSubject(map[string]any{"impersonated_subject": map[string]any{"username": "system:serviceaccount:app:db"}, "groups": []any{}})
	if sa.SAName != "db" || !has(sa.Groups, "system:serviceaccounts:app") || !has(sa.Groups, "system:authenticated") {
		t.Fatalf("ServiceAccount without group headers: %+v", sa)
	}
	id := map[string]any{"resource_ref": map[string]any{"kind": "User", "name": "alice"},
		"authentication": map[string]any{"mode": "IMPERSONATION", "original_identity": actor,
			"request": map[string]any{"impersonated_subject": map[string]any{"username": "alice"}, "groups": []any{"ops"}}}}
	if got, ok := SubjectOf(id); !ok || got.User != "alice" || !has(got.Groups, "ops") {
		t.Fatalf("SubjectOf an impersonated identity: %+v", got)
	}
}
