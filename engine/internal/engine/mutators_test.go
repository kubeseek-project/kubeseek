package engine

import (
	"testing"

	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
)

// KubeSeek-036: a MutatingAdmissionPolicy binding changes the intercepted
// Pod only when both its policy's matchConstraints and its matchResources
// select the request. Bindings for other resources (Calico's projectcalico.org
// defaults) leave the attacker's mutation as it is; one selecting Pods keeps
// the step undecided.
func TestOtherMutatingPolicyMustMatch(t *testing.T) {
	mapRows := func(group, resource string) []any {
		rules := []any{map[string]any{"apiGroups": []any{group}, "apiVersions": []any{"*"}, "operations": []any{"CREATE", "UPDATE"},
			"resources": []any{resource}, "scope": "*"}}
		return []any{
			synObj("admissionregistration.k8s.io/v1", "MutatingAdmissionPolicy", "", "defaults", map[string]any{"spec": map[string]any{
				"failurePolicy": "Fail", "matchConstraints": map[string]any{"matchPolicy": "Equivalent", "namespaceSelector": map[string]any{},
					"objectSelector": map[string]any{}, "resourceRules": rules}}}, nil),
			synObj("admissionregistration.k8s.io/v1", "MutatingAdmissionPolicyBinding", "", "defaults-binding", map[string]any{"spec": map[string]any{
				"policyName": "defaults", "matchResources": map[string]any{"matchPolicy": "Equivalent", "namespaceSelector": map[string]any{},
					"objectSelector": map[string]any{}, "resourceRules": rules}}}, nil),
		}
	}
	for _, c := range []struct {
		name            string
		group, resource string
		want            evaluate.Value
	}{
		{"other resources", "projectcalico.org", "ippools", evaluate.True},
		{"pods", "", "pods", evaluate.Unknown},
	} {
		oc := webhookCluster(t, true, false, nil)
		rows := append([]any{}, oc.Snapshot.Doc["inventory"].(map[string]any)["resources"].([]any)...)
		rows = append(rows, mapRows(c.group, c.resource)...)
		pr := runBuiltin(t, synSnapshot(t, webhookKinds, rows...), "KubeSeek-036", "p001")
		if pr.Result.Value != c.want {
			t.Fatalf("%s: path %s, %v", c.name, pr.Result.Value.Letter(), stepOutcomes(pr))
		}
	}
}
