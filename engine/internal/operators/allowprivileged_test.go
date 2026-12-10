package operators

import (
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
)

// A privileged container passes the API server's
// object validation only under --allow-privileged=true (the flag's default
// is false); kube-apiserver options not captured leave it undecided. A
// request without a privileged container is not affected.
func TestAllowPrivilegedValidation(t *testing.T) {
	pod := func(privileged bool) map[string]any {
		c := map[string]any{"name": "c", "image": "i"}
		if privileged {
			c["securityContext"] = map[string]any{"privileged": true}
		}
		return map[string]any{"verb": "create", "api_group": "", "api_version": "v1", "resource": "pods", "namespace": "lab", "name": "p",
			"body": map[string]any{"apiVersion": "v1", "kind": "Pod", "metadata": map[string]any{"name": "p", "namespace": "lab"},
				"spec": map[string]any{"containers": []any{c}}}}
	}
	withOptions := func(states, options map[string]any) *observation.Context {
		oc := celAdmissionContext(t, row("Pod", "kube-system", "kube-apiserver-n1", map[string]any{}))
		if states != nil {
			for _, r := range oc.Snapshot.Resources {
				if r.Ref.Name == "kube-apiserver-n1" {
					r.Supplement = &observation.SupplementItem{Ref: r.Ref, Fields: map[string]any{"scenarioCapturedComponentOptions": map[string]any{
						"state": "PRESENT", "value": map[string]any{"component": "kube-apiserver", "option_states": states, "options": options}}}}
				}
			}
		}
		return oc
	}
	cases := []struct {
		name       string
		oc         *observation.Context
		privileged bool
		want       string
	}{
		{"flag true", withOptions(map[string]any{"allow-privileged": "PRESENT"}, map[string]any{"allow-privileged": true}), true, "T:apiserver_allows_privileged"},
		{"flag false", withOptions(map[string]any{"allow-privileged": "PRESENT"}, map[string]any{"allow-privileged": false}), true, "F:apiserver_disallows_privileged"},
		{"flag absent: default false", withOptions(map[string]any{"allow-privileged": "ABSENT_IN_API"}, map[string]any{}), true, "F:apiserver_disallows_privileged"},
		{"options not captured", withOptions(nil, nil), true, "U:apiserver_allow_privileged_not_observed"},
		{"not privileged", withOptions(map[string]any{"allow-privileged": "ABSENT_IN_API"}, map[string]any{}), false, ""},
	}
	for _, c := range cases {
		r := admissionAllowed(testEnv{c.oc}, map[string]any{"request": pod(c.privileged), "state": facts.Observed(c.oc)})
		got := ""
		for _, op := range r.Operands {
			if op != nil && (op.Reason == "apiserver_allows_privileged" || op.Reason == "apiserver_disallows_privileged" ||
				op.Reason == "apiserver_allow_privileged_not_observed") {
				got = op.Value.Letter() + ":" + op.Reason
			}
		}
		if got != c.want {
			t.Errorf("%s: got %q, want %q (admission %s %s)", c.name, got, c.want, r.Value.Letter(), r.Reason)
		}
	}
}
