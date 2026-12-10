package operators

import (
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
)

// NodeRestriction limits a node identity's Pod status updates to the
// Pods bound to its own node; a binding whose validationActions are not
// collected may deny.
func TestStatusAdmissionNodeAndActions(t *testing.T) {
	oc := admissionContext(t)
	pod := &observation.Resource{Ref: observation.ResourceRef{Kind: "Pod", Namespace: "lab", Name: "web"},
		Properties: map[string]any{"spec": map[string]any{"nodeName": "n1"}}}
	rw := &statusRewrite{pod: pod, verb: "update"}
	node := func(n string) map[string]any {
		return map[string]any{"username": "system:node:" + n, "groups": []any{"system:nodes", "system:authenticated"}}
	}
	if r := statusAdmission(testEnv{oc}, oc, rw, node("n2")); r.Value != evaluate.False || r.Reason != "node_restriction_pod_of_other_node" {
		t.Fatalf("another node's Pod: %s %s", r.Value.Letter(), r.Reason)
	}
	if r := statusAdmission(testEnv{oc}, oc, rw, node("n1")); r.Value == evaluate.False {
		t.Fatalf("own node's Pod: %s", r.Reason)
	}

	pol := row("ValidatingAdmissionPolicy", "", "guard", map[string]any{"spec": map[string]any{"matchConstraints": map[string]any{
		"resourceRules": []any{map[string]any{"operations": []any{"UPDATE"}, "apiGroups": []any{""}, "apiVersions": []any{"v1"}, "resources": []any{"pods/status"}}}}}})
	pol["api_version"] = "admissionregistration.k8s.io/v1"
	bind := row("ValidatingAdmissionPolicyBinding", "", "guard", map[string]any{"spec": map[string]any{"policyName": "guard"}})
	bind["api_version"] = "admissionregistration.k8s.io/v1"
	oc2 := admissionContext(t, pol, bind)
	if r := statusAdmission(testEnv{oc2}, oc2, rw, nil); r.Value == evaluate.True {
		t.Fatalf("uncollected validationActions are not proof of no Deny: %s", r.Reason)
	}
}
