package operators

import (
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
)

// celAdmissionContext: namespace lab with no quota or limit range (both
// collected) and the given admission objects.
func celAdmissionContext(t *testing.T, rows ...any) *observation.Context {
	cols := map[string]any{}
	for _, k := range []string{"Pod", "Namespace", "ValidatingWebhookConfiguration", "MutatingWebhookConfiguration",
		"ValidatingAdmissionPolicy", "ValidatingAdmissionPolicyBinding", "MutatingAdmissionPolicy", "MutatingAdmissionPolicyBinding",
		"ResourceQuota", "LimitRange"} {
		cols["K8S::x::"+k] = map[string]any{"status": "COMPLETE", "count": wire.NewInt(0), "reason": nil}
	}
	doc := map[string]any{"format": "kubeseek.snapshot.v1", "snapshot_id": "s", "cluster_id": "c", "collected_at": "x",
		"sources": map[string]any{}, "resources": map[string]any{}, "datasets": map[string]any{},
		"inventory": map[string]any{"collections": cols, "resources": append([]any{row("Namespace", "", "lab", map[string]any{})}, rows...)}}
	if _, err := wire.Seal(doc); err != nil {
		t.Fatal(err)
	}
	snap, err := observation.ParseSnapshot(doc)
	if err != nil {
		t.Fatal(err)
	}
	return &observation.Context{Snapshot: snap, SnapshotSHA: snap.SHA256, ContextSHA: snap.SHA256}
}

// Counter-examples for the ValidatingAdmissionPolicy
// part of the admission chain (admission.go vapCheck). CEL the engine could
// not evaluate allows only under the path's approved ASSUMED_ADMISSION_ALLOW
// (and then the result carries the assumption); an explicit denial decided
// from published validations wins over it; a Warn/Audit-only binding is
// skipped only when its actions are observed, never when the path itself
// wrote a binding (the state's admission configuration is then not the
// observed one).
func TestAdmissionCELCounterExamples(t *testing.T) {
	pol := func(name string, ops []any, validations ...any) map[string]any {
		r := row("ValidatingAdmissionPolicy", "", name, map[string]any{"spec": map[string]any{
			"matchConstraints": map[string]any{"resourceRules": []any{map[string]any{"operations": ops,
				"apiGroups": []any{""}, "apiVersions": []any{"v1"}, "resources": []any{"pods", "configmaps"}}}},
			"validations": validations}})
		r["api_version"] = "admissionregistration.k8s.io/v1"
		return r
	}
	bind := func(name, policy string, actions []any) map[string]any {
		spec := map[string]any{"policyName": policy}
		if actions != nil {
			spec["validationActions"] = actions
		}
		r := row("ValidatingAdmissionPolicyBinding", "", name, map[string]any{"spec": spec})
		r["api_version"] = "admissionregistration.k8s.io/v1"
		return r
	}
	hidden := map[string]any{"message": "expression not published"}
	fails := map[string]any{"expression": "false"}
	del := map[string]any{"verb": "delete", "api_group": "", "api_version": "v1", "resource": "pods", "namespace": "lab", "name": "web"}
	cm := map[string]any{"verb": "create", "api_group": "", "api_version": "v1", "resource": "configmaps", "namespace": "lab", "name": "c",
		"body": map[string]any{"apiVersion": "v1", "kind": "ConfigMap", "metadata": map[string]any{"name": "c", "namespace": "lab"}}}
	approved := map[string]bool{"ASSUMED_ADMISSION_ALLOW": true}
	type tc struct {
		name     string
		rows     []any
		req      map[string]any
		approved map[string]bool
		applied  []map[string]any
		want     string
		assumed  bool
	}
	del2 := []any{"DELETE"}
	create := []any{"CREATE"}
	cases := []tc{
		// unevaluated CEL on a Deny binding: U, T only under the approved
		// assumption, and the result says so
		{"hidden CEL, not approved", []any{pol("p", del2, hidden), bind("b", "p", []any{"Deny"})}, del, nil, nil, "U:vap_cel_not_evaluated", false},
		{"hidden CEL, approved", []any{pol("p", del2, hidden), bind("b", "p", []any{"Deny"})}, del, approved, nil, "T:admission_allowed", true},
		// a published validation that fails denies even when the path
		// approves the assumption
		{"published denial wins", []any{pol("p", create, fails), bind("b", "p", []any{"Deny"})}, cm, approved, nil, "F:vap_validation_denied", false},
		{"Warn and Deny denies", []any{pol("p", create, fails), bind("b", "p", []any{"Warn", "Deny"})}, cm, approved, nil, "F:vap_validation_denied", false},
		// Warn/Audit only, observed: never rejects
		{"observed Warn only", []any{pol("p", create, fails), bind("b", "p", []any{"Warn", "Audit"})}, cm, nil, nil, "T:admission_allowed", false},
		// actions not observed: the binding may deny; the failing
		// validation is not skipped (undecided, or allowed only as an
		// approved assumption)
		{"actions not observed", []any{pol("p", create, fails), bind("b", "p", nil)}, cm, nil, nil, "U:vap_cel_not_evaluated", false},
		{"actions not observed, approved", []any{pol("p", create, fails), bind("b", "p", nil)}, cm, approved, nil, "T:admission_allowed", true},
		// the path wrote a Warn-only binding: the state's configuration is
		// not the observed one, so the binding is not skipped as observed
		{"Warn-only binding written by the path", []any{pol("p", create, fails)}, cm, approved, []map[string]any{{
			"verb": "create", "api_group": "admissionregistration.k8s.io", "api_version": "v1", "resource": "validatingadmissionpolicybindings",
			"name": "b", "body": map[string]any{"apiVersion": "admissionregistration.k8s.io/v1", "kind": "ValidatingAdmissionPolicyBinding",
				"metadata": map[string]any{"name": "b"}, "spec": map[string]any{"policyName": "p", "validationActions": []any{"Warn"}}}}},
			"U:admission_configuration_changed_in_state:validatingadmissionpolicybindings", false},
	}
	for _, c := range cases {
		oc := celAdmissionContext(t, c.rows...)
		st := facts.Observed(oc)
		if c.applied != nil {
			st = st.Derive("t", c.applied)
		}
		var env Env = testEnv{oc}
		if c.approved != nil {
			env = coreTestEnv{testEnv{oc}, c.approved}
		}
		r := admissionAllowed(env, map[string]any{"request": c.req, "state": st})
		got := r.Value.Letter() + ":" + leafReasonOf(r)
		if r.Value == evaluate.True {
			got = "T:" + r.Reason
		}
		if got != c.want {
			t.Errorf("%s: got %s, want %s", c.name, got, c.want)
		}
		if has(r.Assumptions, "ASSUMED_ADMISSION_ALLOW") != c.assumed {
			t.Errorf("%s: assumptions %v", c.name, r.Assumptions)
		}
	}
}
