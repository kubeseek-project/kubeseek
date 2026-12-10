package operators

import (
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
)

type gateTestEnv struct {
	testEnv
	gates map[string]bool
}

func (e gateTestEnv) ScopeGate(name string) bool { return e.gates[name] }

func hiddenContext(t *testing.T, rows ...any) *observation.Context {
	cols := map[string]any{}
	for _, k := range []string{"ServiceAccount", "Pod", "ValidatingAdmissionPolicy", "ValidatingAdmissionPolicyBinding"} {
		cols["K8S::x::"+k] = map[string]any{"status": "COMPLETE", "count": wire.NewInt(0), "reason": nil}
	}
	doc := map[string]any{"format": "kubeseek.snapshot.v1", "snapshot_id": "s", "cluster_id": "c", "collected_at": "x",
		"sources": map[string]any{}, "resources": map[string]any{}, "datasets": map[string]any{},
		"inventory": map[string]any{"collections": cols, "resources": rows}}
	if _, err := wire.Seal(doc); err != nil {
		t.Fatal(err)
	}
	snap, err := observation.ParseSnapshot(doc)
	if err != nil {
		t.Fatal(err)
	}
	return &observation.Context{Snapshot: snap, SnapshotSHA: snap.SHA256, ContextSHA: snap.SHA256}
}

// The assumption recorded is the scope gate that holds.
func TestAPIReachableRecordsGate(t *testing.T) {
	oc := hiddenContext(t)
	src := map[string]any{"source": map[string]any{"kind": "EXTERNAL"}}
	r := apiReachable(gateTestEnv{testEnv{oc}, map[string]bool{"API_NETWORK_SCOPE": true}}, src)
	if r.Value != evaluate.True || len(r.Assumptions) != 1 || r.Assumptions[0] != "API_NETWORK_SCOPE" {
		t.Fatalf("got %s %v", r.Value.Letter(), r.Assumptions)
	}
	if r := apiReachable(gateTestEnv{testEnv{oc}, nil}, src); r.Value != evaluate.Unknown {
		t.Fatalf("no gate: got %s", r.Value.Letter())
	}
}

// A default-audience token is valid by Kubernetes semantics with no
// model; a projected token with only explicit audiences is undecided.
func TestTokenAudience(t *testing.T) {
	vol := func(sources ...any) map[string]any {
		return map[string]any{"spec": map[string]any{"serviceAccountName": "web", "volumes": []any{
			map[string]any{"name": "t", "projected": map[string]any{"sources": sources}}}}}
	}
	custom := map[string]any{"serviceAccountToken": map[string]any{"path": "vault", "audience": "vault"}}
	def := map[string]any{"serviceAccountToken": map[string]any{"path": "token"}}
	oc := hiddenContext(t, row("ServiceAccount", "app", "web", map[string]any{}),
		row("Pod", "app", "custom", vol(custom)), row("Pod", "app", "both", vol(custom, def)))
	cred := func(pod, evidence string) map[string]any {
		return map[string]any{"kind": "SERVICEACCOUNT_TOKEN",
			"subject_ref": map[string]any{"kind": "ServiceAccount", "namespace": "app", "name": "web", "uid": "ServiceAccount-app-web"},
			"authentication": map[string]any{"state": "OBSERVED", "evidence": evidence,
				"source_pod_ref": map[string]any{"kind": "Pod", "namespace": "app", "name": pod}}}
	}
	cases := []struct{ pod, evidence, want string }{
		{"custom", "projected_serviceaccount_token_volume", "U:token_audience_not_observed"},
		{"both", "projected_serviceaccount_token_volume", "T:bound_serviceaccount_token_valid"},
		{"custom", "token_request", "T:bound_serviceaccount_token_valid"},
	}
	for _, c := range cases {
		r := credentialValidFor(testEnv{oc}, map[string]any{"credential": cred(c.pod, c.evidence)})
		if got := r.Value.Letter() + ":" + r.Reason; got != c.want {
			t.Errorf("%s/%s: got %s, want %s", c.pod, c.evidence, got, c.want)
		}
	}
}

// Stated groups never drop the groups the authenticators add.
func TestSubjectDefaultGroups(t *testing.T) {
	cert, _ := SubjectOf(map[string]any{"username": "alice", "groups": []any{"system:masters"}})
	if !has(cert.Groups, "system:masters") || !has(cert.Groups, "system:authenticated") {
		t.Errorf("client certificate groups: %v", cert.Groups)
	}
	sa, _ := SubjectOf(map[string]any{"username": "system:serviceaccount:app:web", "groups": []any{}})
	for _, g := range []string{"system:serviceaccounts", "system:serviceaccounts:app", "system:authenticated"} {
		if !has(sa.Groups, g) {
			t.Errorf("ServiceAccount groups miss %s: %v", g, sa.Groups)
		}
	}
	anon, _ := SubjectOf(map[string]any{"username": "system:anonymous", "groups": []any{"system:unauthenticated"}})
	if has(anon.Groups, "system:authenticated") {
		t.Errorf("anonymous must stay unauthenticated: %v", anon.Groups)
	}
}

// A missing ServiceAccount refutes a token only when the
// ServiceAccount collection is complete.
func TestTokenServiceAccountAbsent(t *testing.T) {
	cred := map[string]any{"kind": "SERVICEACCOUNT_TOKEN",
		"subject_ref":    map[string]any{"kind": "ServiceAccount", "namespace": "app", "name": "ghost", "uid": ""},
		"authentication": map[string]any{"state": "OBSERVED", "evidence": "token_request"}}
	complete := hiddenContext(t)
	if r := credentialValidFor(testEnv{complete}, map[string]any{"credential": cred}); r.Value != evaluate.False {
		t.Errorf("complete collection: got %s %s", r.Value.Letter(), r.Reason)
	}
	doc := complete.Snapshot.Doc
	cols := map[string]any{}
	for k, v := range doc["inventory"].(map[string]any)["collections"].(map[string]any) {
		if k != "K8S::x::ServiceAccount" {
			cols[k] = v
		}
	}
	incomplete := map[string]any{"format": "kubeseek.snapshot.v1", "snapshot_id": "s", "cluster_id": "c", "collected_at": "x",
		"sources": map[string]any{}, "resources": map[string]any{}, "datasets": map[string]any{},
		"inventory": map[string]any{"collections": cols, "resources": []any{}}}
	if _, err := wire.Seal(incomplete); err != nil {
		t.Fatal(err)
	}
	snap, err := observation.ParseSnapshot(incomplete)
	if err != nil {
		t.Fatal(err)
	}
	oc := &observation.Context{Snapshot: snap, SnapshotSHA: snap.SHA256, ContextSHA: snap.SHA256}
	if r := credentialValidFor(testEnv{oc}, map[string]any{"credential": cred}); r.Value != evaluate.Unknown {
		t.Errorf("incomplete collection: got %s %s", r.Value.Letter(), r.Reason)
	}
}

// The route to the attacker's receiver holds only under the path's
// EXTERNAL_NETWORK_FILTER core default.
func TestReceiverRoute(t *testing.T) {
	oc := hiddenContext(t)
	v := verdict{v: evaluate.True, reason: "egress_allowed"}
	if r := receiverRoute(testEnv{oc}, v, "receiver_flow_allowed", map[string]any{}); r.Value != evaluate.Unknown {
		t.Fatalf("no core default: got %s", r.Value.Letter())
	}
	r := receiverRoute(coreTestEnv{testEnv{oc}, map[string]bool{"EXTERNAL_NETWORK_FILTER": true}}, v, "receiver_flow_allowed", map[string]any{})
	if r.Value != evaluate.True || !has(r.Assumptions, "EXTERNAL_NETWORK_FILTER") || !has(r.Assumptions, "ATTACKER_CONTROLLED_EXTERNAL_RECEIVER") {
		t.Fatalf("approved: got %s %v", r.Value.Letter(), r.Assumptions)
	}
}

// KubeSeek-010: an update or merge patch of an observed
// workload is admitted as the API server does — object is the result,
// oldObject the stored object. A published validation forbidding a
// ServiceAccount change then denies the lineage that switches it
// (decisive: the ServiceAccount is the lineage's own choice, not a field
// the attacker could vary within it), and admits the one that keeps it.
func TestVAPUpdateAgainstStoredObject(t *testing.T) {
	rule := map[string]any{"operations": []any{"CREATE", "UPDATE"}, "apiGroups": []any{"apps"}, "apiVersions": []any{"v1"}, "resources": []any{"deployments"}}
	pol := row("ValidatingAdmissionPolicy", "", "keep-sa", map[string]any{"spec": map[string]any{
		"matchConstraints": map[string]any{"resourceRules": []any{rule}},
		"variables":        []any{map[string]any{"name": "p", "expression": "object.spec.template.spec"}},
		"validations":      []any{map[string]any{"expression": `request.operation != "UPDATE" || variables.p.serviceAccountName == oldObject.spec.template.spec.serviceAccountName`}}}})
	pol["api_version"] = "admissionregistration.k8s.io/v1"
	bind := row("ValidatingAdmissionPolicyBinding", "", "keep-sa", map[string]any{"spec": map[string]any{"policyName": "keep-sa", "validationActions": []any{"Deny"}}})
	bind["api_version"] = "admissionregistration.k8s.io/v1"
	dep := row("Deployment", "app", "web", map[string]any{"spec": map[string]any{"template": map[string]any{"spec": map[string]any{
		"serviceAccountName": "reader", "containers": []any{map[string]any{"name": "c", "image": "i"}}}}}})
	dep["api_version"] = "apps/v1"
	oc := hiddenContext(t, pol, bind, dep, row("Namespace", "", "app", map[string]any{}))
	patch := func(sa string) map[string]any {
		return map[string]any{"verb": "patch", "api_group": "apps", "api_version": "v1", "resource": "deployments", "namespace": "app", "name": "web",
			"body": map[string]any{"spec": map[string]any{"template": map[string]any{"spec": map[string]any{"serviceAccountName": sa}}}}}
	}
	env := coreTestEnv{testEnv{oc}, map[string]bool{AttackerSpecAdmissible: true}}
	if r := vapCheck(env, facts.IndexOf(oc), patch("maintenance")); r.Value != evaluate.False || r.Reason != "vap_validation_denied" {
		t.Errorf("switching the ServiceAccount: got %s %s", r.Value.Letter(), r.Reason)
	}
	if r := vapCheck(env, facts.IndexOf(oc), patch("reader")); r.Value != evaluate.True {
		t.Errorf("keeping the ServiceAccount: got %s %s", r.Value.Letter(), r.Reason)
	}
	obj, old, ok := admittedObjects(facts.IndexOf(oc), patch("maintenance"))
	if !ok || get(obj, "spec", "template", "spec", "serviceAccountName") != "maintenance" ||
		get(old, "spec", "template", "spec", "serviceAccountName") != "reader" || get(obj, "spec", "template", "spec", "containers") == nil {
		t.Errorf("admitted objects: %v / %v", obj, old)
	}
}

// Warn/Audit-only bindings never reject; a fully published policy
// whose validations hold allows without assumption; an unevaluated one
// allows only under the path's ASSUMED_ADMISSION_ALLOW core default.
func TestVAPBindingsAndAssumption(t *testing.T) {
	podRule := map[string]any{"operations": []any{"CREATE"}, "apiGroups": []any{""}, "apiVersions": []any{"v1"}, "resources": []any{"pods"}}
	policy := func(name string, validations ...any) map[string]any {
		r := row("ValidatingAdmissionPolicy", "", name, map[string]any{"spec": map[string]any{
			"matchConstraints": map[string]any{"resourceRules": []any{podRule}}, "validations": validations}})
		r["api_version"] = "admissionregistration.k8s.io/v1"
		return r
	}
	binding := func(name, pol string, actions ...any) map[string]any {
		r := row("ValidatingAdmissionPolicyBinding", "", name, map[string]any{"spec": map[string]any{
			"policyName": pol, "validationActions": actions}})
		r["api_version"] = "admissionregistration.k8s.io/v1"
		return r
	}
	req := map[string]any{"verb": "create", "api_group": "", "resource": "pods", "namespace": "", "name": "p",
		"body": map[string]any{"apiVersion": "v1", "kind": "Pod", "metadata": map[string]any{"name": "p"}}}
	holds := map[string]any{"expression": "object.metadata.name == 'p'"}
	fails := map[string]any{"expression": "object.metadata.name == 'q'"}
	hidden := map[string]any{"message": "expression not published"}
	check := func(env Env, oc *observation.Context) *evaluate.Result { return vapCheck(env, facts.IndexOf(oc), req) }

	oc := hiddenContext(t, policy("deny-all", fails), binding("warn", "deny-all", "Warn", "Audit"))
	if r := check(testEnv{oc}, oc); r.Value != evaluate.True || r.Reason != "vap_no_matching_binding" {
		t.Errorf("warn-only binding: got %s %s", r.Value.Letter(), r.Reason)
	}
	oc = hiddenContext(t, policy("ok", holds), binding("deny", "ok", "Deny"))
	if r := check(testEnv{oc}, oc); r.Value != evaluate.True || r.Reason != "vap_validations_allow" || len(r.Assumptions) != 0 {
		t.Errorf("published validations hold: got %s %s %v", r.Value.Letter(), r.Reason, r.Assumptions)
	}
	oc = hiddenContext(t, policy("opaque", hidden), binding("deny", "opaque", "Deny"))
	if r := check(coreTestEnv{testEnv{oc}, nil}, oc); r.Value != evaluate.Unknown || r.Reason != "vap_cel_not_evaluated" {
		t.Errorf("unevaluated, not approved: got %s %s", r.Value.Letter(), r.Reason)
	}
	r := check(coreTestEnv{testEnv{oc}, map[string]bool{"ASSUMED_ADMISSION_ALLOW": true}}, oc)
	if r.Value != evaluate.True || !has(r.Assumptions, "ASSUMED_ADMISSION_ALLOW") {
		t.Errorf("unevaluated, approved: got %s %v", r.Value.Letter(), r.Assumptions)
	}
	// the model plan approves it as a scope
	// gate of every path; a published denial still wins
	gated := gateTestEnv{testEnv{oc}, map[string]bool{"ASSUMED_ADMISSION_ALLOW": true}}
	if r := check(gated, oc); r.Value != evaluate.True || !has(r.Assumptions, "ASSUMED_ADMISSION_ALLOW") || r.Reason != "vap_assumed_allow" {
		t.Errorf("unevaluated, scope gate: got %s %s %v", r.Value.Letter(), r.Reason, r.Assumptions)
	}
	oc = hiddenContext(t, policy("deny-all", fails), binding("deny", "deny-all", "Deny"))
	req["attacker_body"] = false // a fully observed body: the denial is decisive
	if r := check(gateTestEnv{testEnv{oc}, map[string]bool{"ASSUMED_ADMISSION_ALLOW": true}}, oc); r.Value != evaluate.False {
		t.Errorf("published denial under the scope gate: got %s %s", r.Value.Letter(), r.Reason)
	}
}
