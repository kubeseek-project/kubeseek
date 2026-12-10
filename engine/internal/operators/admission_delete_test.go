package operators

import (
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
)

func admissionContext(t *testing.T, rows ...any) *observation.Context {
	cols := map[string]any{}
	for _, k := range []string{"Pod", "Namespace", "ValidatingWebhookConfiguration", "MutatingWebhookConfiguration",
		"ValidatingAdmissionPolicy", "ValidatingAdmissionPolicyBinding"} {
		cols["K8S::x::"+k] = map[string]any{"status": "COMPLETE", "count": wire.NewInt(0), "reason": nil}
	}
	ns := row("Namespace", "", "lab", map[string]any{})
	doc := map[string]any{"format": "kubeseek.snapshot.v1", "snapshot_id": "s", "cluster_id": "c", "collected_at": "x",
		"sources": map[string]any{}, "resources": map[string]any{}, "datasets": map[string]any{},
		"inventory": map[string]any{"collections": cols, "resources": append([]any{ns}, rows...)}}
	if _, err := wire.Seal(doc); err != nil {
		t.Fatal(err)
	}
	snap, err := observation.ParseSnapshot(doc)
	if err != nil {
		t.Fatal(err)
	}
	return &observation.Context{Snapshot: snap, SnapshotSHA: snap.SHA256, ContextSHA: snap.SHA256}
}

// Admission runs for DELETE: webhooks and ValidatingAdmissionPolicies
// registered for DELETE decide deletes; reads are not admitted.
func TestAdmissionForDelete(t *testing.T) {
	webhook := func(op string) map[string]any {
		r := row("ValidatingWebhookConfiguration", "", "guard", map[string]any{"webhooks": []any{map[string]any{"name": "guard.example",
			"rules": []any{map[string]any{"operations": []any{op}, "apiGroups": []any{""}, "apiVersions": []any{"v1"}, "resources": []any{"pods"}, "scope": "*"}}}}})
		r["api_version"] = "admissionregistration.k8s.io/v1"
		return r
	}
	del := map[string]any{"verb": "delete", "api_group": "", "api_version": "v1", "resource": "pods", "namespace": "lab", "name": "web"}
	get := map[string]any{"verb": "get", "api_group": "", "api_version": "v1", "resource": "pods", "namespace": "lab", "name": "web"}
	check := func(name string, oc *observation.Context, req map[string]any, want string) {
		r := admissionAllowed(testEnv{oc}, map[string]any{"request": req, "state": facts.Observed(oc)})
		if got := r.Value.Letter() + ":" + leafReasonOf(r); got != want {
			t.Errorf("%s: got %s, want %s", name, got, want)
		}
	}
	check("webhook on DELETE", admissionContext(t, webhook("DELETE")), del, "U:opaque_admission_webhook")
	check("webhook on CREATE only", admissionContext(t, webhook("CREATE")), del, "T:admission_allowed")
	check("reads are not admitted", admissionContext(t, webhook("*")), get, "T:admission_not_applicable_to_verb")
	// a Deny binding whose policy covers DELETE and whose CEL is not
	// collected
	pol := row("ValidatingAdmissionPolicy", "", "no-delete", map[string]any{"spec": map[string]any{"matchConstraints": map[string]any{
		"resourceRules": []any{map[string]any{"operations": []any{"DELETE"}, "apiGroups": []any{""}, "apiVersions": []any{"v1"}, "resources": []any{"pods"}}}}}})
	pol["api_version"] = "admissionregistration.k8s.io/v1"
	bind := row("ValidatingAdmissionPolicyBinding", "", "no-delete", map[string]any{"spec": map[string]any{"policyName": "no-delete", "validationActions": []any{"Deny"}}})
	bind["api_version"] = "admissionregistration.k8s.io/v1"
	check("VAP on DELETE with unknown CEL", admissionContext(t, pol, bind), del, "U:vap_cel_not_evaluated")
}

// leafReasonOf follows undecided or false operands to the deciding leaf.
func leafReasonOf(r *evaluate.Result) string {
	for depth := 0; depth < 20 && r != nil; depth++ {
		var next *evaluate.Result
		for _, op := range r.Operands {
			if op != nil && op.Value != evaluate.True {
				next = op
				break
			}
		}
		if next == nil {
			return r.Reason
		}
		r = next
	}
	return r.Reason
}
