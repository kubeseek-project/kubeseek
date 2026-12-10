package operators

import (
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
)

// MutatingAdmissionPolicies in the admission chain.
func TestMutatingAdmissionPolicyInChain(t *testing.T) {
	apiserver := row("Pod", "kube-system", "kube-apiserver-n1", map[string]any{"spec": map[string]any{"nodeName": "n1"}})
	policy := func(resources []any, conds []any) map[string]any {
		spec := map[string]any{
			"matchConstraints": map[string]any{"resourceRules": []any{map[string]any{"operations": []any{"CREATE"},
				"apiGroups": []any{""}, "apiVersions": []any{"v1"}, "resources": resources}}},
			"mutations": []any{map[string]any{"patchType": "ApplyConfiguration",
				"applyConfiguration": map[string]any{"expression": "Object{metadata: Object.metadata{labels: {\"x\": \"y\"}}}"}}}}
		if conds != nil {
			spec["matchConditions"] = conds
		}
		return row("MutatingAdmissionPolicy", "", "labels", map[string]any{"spec": spec})
	}
	binding := row("MutatingAdmissionPolicyBinding", "", "labels", map[string]any{"spec": map[string]any{"policyName": "labels"}})
	mapKinds := []string{"Pod", "Namespace", "MutatingAdmissionPolicy", "MutatingAdmissionPolicyBinding"}
	ctx := func(git, minor string, kinds []string, rows ...any) *observation.Context {
		oc := objectsContext(t, kinds, append([]any{apiserver}, rows...)...)
		withAPIServerVersion(oc, git, minor)
		for _, r := range oc.Snapshot.Resources {
			if r.Ref.Name == "kube-apiserver-n1" {
				r.Supplement = &observation.SupplementItem{Ref: r.Ref, Fields: map[string]any{"scenarioCapturedComponentOptions": map[string]any{
					"state": "PRESENT", "value": map[string]any{"component": "kube-apiserver", "option_states": activeOptions(),
						"options": map[string]any{"enable-admission-plugins": "NodeRestriction"}}}}}
			}
		}
		return oc
	}
	create := map[string]any{"verb": "create", "api_group": "", "api_version": "v1", "resource": "pods", "subresource": "",
		"namespace": "app", "name": "web", "body": map[string]any{"metadata": map[string]any{"name": "web", "namespace": "app"},
			"spec": map[string]any{"containers": []any{map[string]any{"name": "c"}}}}}
	get := map[string]any{"verb": "get", "api_group": "", "resource": "pods", "namespace": "app", "name": "web"}
	cases := []struct {
		name string
		oc   *observation.Context
		req  map[string]any
		want string
	}{
		{"no policy observed", ctx("v1.36.6", "36", mapKinds), create, "T:map_none_observed"},
		{"a matching policy mutates the Pod", ctx("v1.36.6", "36", mapKinds, policy([]any{"pods"}, nil), binding), create, "U:map_mutation_not_evaluated"},
		{"1.35: gate off by default", ctx("v1.35.10", "35", mapKinds, policy([]any{"pods"}, nil), binding), create,
			"T:map_not_served:mutating_admission_policy_gate_disabled"},
		{"policy for other resources", ctx("v1.36.6", "36", mapKinds, policy([]any{"deployments"}, nil), binding), create, "T:map_no_matching_binding"},
		{"a false match condition", ctx("v1.36.6", "36", mapKinds, policy([]any{"pods"},
			[]any{map[string]any{"name": "only-other", "expression": "object.metadata.name == 'other'"}}), binding), create, "T:map_no_matching_binding"},
		{"policies not collected", ctx("v1.36.6", "36", []string{"Pod", "Namespace"}, policy([]any{"pods"}, nil), binding), create,
			"U:mutating_admission_policies_not_collected:collection_not_observed:MutatingAdmissionPolicy"},
		{"reads are not admitted", ctx("v1.36.6", "36", mapKinds, policy([]any{"pods"}, nil), binding), get, "T:map_not_applicable_to_operation"},
	}
	for _, c := range cases {
		ix := facts.IndexOf(c.oc)
		r := mapCheck(testEnv{c.oc}, ix, facts.Observed(c.oc), c.req)
		if got := r.Value.Letter() + ":" + r.Reason; got != c.want {
			t.Errorf("%s: got %s, want %s", c.name, got, c.want)
		}
	}
	// the chain carries it
	oc := ctx("v1.36.6", "36", mapKinds, policy([]any{"pods"}, nil), binding)
	r := admissionAllowed(testEnv{oc}, map[string]any{"request": create, "state": facts.Observed(oc)})
	if r.Value.Letter() != "U" {
		t.Errorf("admission with a matching mutating policy: %s %s", r.Value.Letter(), r.Reason)
	}
}
