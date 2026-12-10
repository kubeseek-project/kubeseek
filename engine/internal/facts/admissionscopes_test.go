package facts

import "testing"

// KubeSeek-038: the namespace scope of a policy binding that leaves
// namespaces out; a binding without its own selector takes the policy's;
// a scope selecting every namespace is not an exception. A workload
// proposal relying on a scope names it, one variant per scope.
func TestAdmissionNamespaceScopes(t *testing.T) {
	vap := func(name string, sel any) map[string]any {
		o := obj("ValidatingAdmissionPolicy", "", name, map[string]any{"spec": map[string]any{"matchConstraints": map[string]any{"namespaceSelector": sel}}})
		o["api_version"] = "admissionregistration.k8s.io/v1"
		return o
	}
	bind := func(name, policy string, sel any) map[string]any {
		mr := map[string]any{}
		if sel != nil {
			mr["namespaceSelector"] = sel
		}
		o := obj("ValidatingAdmissionPolicyBinding", "", name, map[string]any{"spec": map[string]any{"policyName": policy, "matchResources": mr}})
		o["api_version"] = "admissionregistration.k8s.io/v1"
		return o
	}
	enforced := map[string]any{"matchLabels": map[string]any{"policy": "enforced"}}
	env := roleContext(t, vap("guard", map[string]any{}), vap("scoped", enforced),
		bind("own-selector", "guard", enforced), bind("policy-selector", "scoped", nil), bind("all", "guard", map[string]any{}))
	res := admissionNamespaceScopes(env)
	names := map[string]bool{}
	for _, r := range res.Rows {
		names[strOf(get(r, "resource_ref", "name"))] = true
	}
	if len(res.Rows) != 2 || !names["own-selector"] || !names["policy-selector"] {
		t.Fatalf("scopes: %+v", res.Rows)
	}
	props := withExceptionScopes(env, Complete(map[string]any{"action": "create_workload", "name": "w"}))
	if len(props.Rows) != 2 || props.Rows[0]["exception_binding_ref"] == nil || props.Rows[0]["name"] != "w" {
		t.Fatalf("proposal variants: %+v", props.Rows)
	}
}
