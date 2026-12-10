package facts

import "testing"

// KubeSeek-011: a created ServiceAccount is a candidate of the state after the
// create, a resources.ServiceAccount row of that state and a target of a
// TokenRequest.
func TestCreatedServiceAccountChain(t *testing.T) {
	env := roleContext(t, obj("Namespace", "", "app", map[string]any{}), obj("ServiceAccount", "app", "kubeseek-sa", map[string]any{}))
	p := createServiceAccount(env, map[string]any{"kind": "Namespace", "name": "app"})
	if !p.Complete || len(p.Rows) != 1 || p.Rows[0]["name"] != "kubeseek-sa-2" {
		t.Fatalf("proposal avoids an existing name: %+v", p.Rows)
	}
	req := map[string]any{"verb": "create", "api_group": "", "resource": "serviceaccounts", "namespace": "app",
		"name": p.Rows[0]["name"], "body": p.Rows[0]["body"], "fingerprint": "fp"}
	after := &Env{Ctx: env.Ctx, Index: env.Index, State: env.State.Derive("t", []map[string]any{req}),
		Requests: map[string]any{"selected": req}, Hints: map[string]any{}}
	c := serviceAccountCandidates(after)
	if !c.Complete || len(c.Rows) != 1 || c.Rows[0]["request_fingerprint"] != "fp" {
		t.Fatalf("candidate: %+v", c)
	}
	ref, _ := c.Rows[0]["resource_ref"].(map[string]any)
	if ref["name"] != "kubeseek-sa-2" || ref["uid"] != "" {
		t.Fatalf("candidate ref: %v", ref)
	}
	res := resourcesOf(after, "ServiceAccount")
	found := false
	for _, r := range res.Rows {
		if get(r, "resource_ref", "name") == "kubeseek-sa-2" && r["hypothetical"] == true {
			found = true
		}
	}
	if !found {
		t.Fatalf("resources.ServiceAccount of the state after: %+v", res.Rows)
	}
	if obs := resourcesOf(env, "ServiceAccount"); len(obs.Rows) != 1 {
		t.Fatalf("the observed state is unchanged: %+v", obs.Rows)
	}
	if tok := issueSAToken(after, ref); !tok.Complete || len(tok.Rows) != 1 {
		t.Fatalf("token request for the created ServiceAccount: %+v", tok)
	}
}

// KubeSeek-011: the creator chooses the name. A binding to an absent
// ServiceAccount and resourceNames on serviceaccounts/token make those
// names proposals of their own (the generic name alone would miss the
// chain); existing names, other namespaces and unrelated rules add nothing.
func TestCreateServiceAccountReferencedNames(t *testing.T) {
	env := roleContext(t, obj("Namespace", "", "app", map[string]any{}),
		obj("ServiceAccount", "app", "taken", map[string]any{}),
		obj("RoleBinding", "app", "rb", map[string]any{"roleRef": map[string]any{"kind": "Role", "name": "r"},
			"subjects": []any{map[string]any{"kind": "ServiceAccount", "name": "report-client", "namespace": "app"},
				map[string]any{"kind": "ServiceAccount", "name": "taken", "namespace": "app"},
				map[string]any{"kind": "ServiceAccount", "name": "elsewhere", "namespace": "other"}}}),
		obj("Role", "app", "issuer", map[string]any{"rules": []any{
			map[string]any{"apiGroups": []any{""}, "resources": []any{"serviceaccounts/token"}, "verbs": []any{"create"}, "resourceNames": []any{"token-target"}},
			map[string]any{"apiGroups": []any{""}, "resources": []any{"configmaps"}, "verbs": []any{"get"}, "resourceNames": []any{"cm"}}}}),
		obj("Role", "other", "foreign", map[string]any{"rules": []any{
			map[string]any{"apiGroups": []any{""}, "resources": []any{"serviceaccounts"}, "verbs": []any{"get"}, "resourceNames": []any{"foreign-name"}}}}))
	p := createServiceAccount(env, map[string]any{"kind": "Namespace", "name": "app"})
	var got []string
	for _, r := range p.Rows {
		got = append(got, strOf(r["name"]))
	}
	want := []string{"kubeseek-sa", "report-client", "token-target"}
	if !p.Complete || len(got) != len(want) {
		t.Fatalf("proposals: got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("proposals: got %v, want %v", got, want)
		}
	}
	// the created ServiceAccount row says its name is referenced (the merge
	// key keeps it concrete); a generic name is not
	for i, name := range []string{"report-client", "kubeseek-sa"} {
		req := map[string]any{"verb": "create", "api_group": "", "resource": "serviceaccounts", "namespace": "app",
			"name": name, "body": p.Rows[map[string]int{"report-client": 1, "kubeseek-sa": 0}[name]]["body"], "fingerprint": "fp"}
		after := &Env{Ctx: env.Ctx, Index: env.Index, State: env.State.Derive("t", []map[string]any{req}),
			Requests: map[string]any{"selected": req}, Hints: map[string]any{}}
		c := serviceAccountCandidates(after)
		if len(c.Rows) != 1 || (c.Rows[0]["name_referenced"] == true) != (i == 0) {
			t.Fatalf("%s: candidate %+v", name, c.Rows)
		}
	}
}
