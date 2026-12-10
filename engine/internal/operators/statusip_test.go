package operators

import (
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
)

// coreTestEnv approves the listed core assumptions for the path.
type coreTestEnv struct {
	testEnv
	approved map[string]bool
}

func (e coreTestEnv) ModelKind() string            { return "VULNERABLE" }
func (e coreTestEnv) CoreDefault(kind string) bool { return e.approved[kind] }

type statusCase struct {
	ready        string         // Ready condition status of the backend
	unknownField bool           // backend object carries an uncollected field
	vap          map[string]any // ValidatingAdmissionPolicy spec (nil = none)
	webhook      bool           // a webhook matching pods/status
	denyAll      bool           // default-deny ingress on the attacker workload
	controllers  []any          // kube-controller-manager --controllers (nil = ABSENT_IN_API)
	ipFamilies   []any
}

func podObject(ns, name, ip, ready string, unknown bool) map[string]any {
	st := map[string]any{"phase": "Running", "podIP": ip, "podIPs": []any{map[string]any{"ip": ip}},
		"conditions": []any{map[string]any{"type": "Ready", "status": ready}}}
	if unknown {
		st["startTime"] = map[string]any{"$kubeseek_unknown": true}
	}
	return map[string]any{"apiVersion": "v1", "kind": "Pod",
		"metadata": map[string]any{"name": name, "namespace": ns, "uid": "Pod-" + ns + "-" + name, "resourceVersion": "1"},
		"spec":     map[string]any{"containers": []any{map[string]any{"name": "app", "image": "x.invalid/app:1"}}}, "status": st}
}

func statusContext(t *testing.T, c statusCase) *observation.Context {
	cols := map[string]any{crdCollection: map[string]any{"status": "COMPLETE", "count": wire.NewInt(0), "reason": nil}}
	for _, k := range []string{"NetworkPolicy", "Pod", "Namespace", "Service", "ServiceAccount", "ValidatingAdmissionPolicy",
		"ValidatingAdmissionPolicyBinding", "ValidatingWebhookConfiguration", "MutatingWebhookConfiguration",
		"Role", "ClusterRole", "RoleBinding", "ClusterRoleBinding"} {
		cols["K8S::x::"+k] = map[string]any{"status": "COMPLETE", "count": wire.NewInt(0), "reason": nil}
	}
	pod := func(ns, name string, labels map[string]any) map[string]any {
		r := row("Pod", ns, name, map[string]any{"spec": map[string]any{"nodeName": "n1", "serviceAccountName": name,
			"containers": []any{map[string]any{"name": "app", "ports": []any{map[string]any{"name": "http", "containerPort": wire.NewInt(8080)}}}}}})
		r["labels"] = labels
		return r
	}
	nsRow := func(name string) map[string]any {
		r := row("Namespace", "", name, map[string]any{})
		r["labels"] = map[string]any{"kubernetes.io/metadata.name": name}
		return r
	}
	svcSpec := map[string]any{"selector": map[string]any{"app": "web"}, "clusterIP": "10.96.0.20",
		"ports": []any{map[string]any{"name": "http", "port": wire.NewInt(80), "targetPort": "http", "protocol": "TCP"}}}
	if c.ipFamilies != nil {
		svcSpec["ipFamilies"] = c.ipFamilies
	}
	res := []any{nsRow("shop"), nsRow("ops"), enforcerCRD,
		pod("shop", "web", map[string]any{"app": "web"}), pod("shop", "client", map[string]any{"app": "client"}),
		pod("ops", "tool", map[string]any{"app": "tool"}), pod("kube-system", "kube-controller-manager-n1", map[string]any{}),
		row("ServiceAccount", "ops", "tool", map[string]any{}),
		row("Service", "shop", "web", map[string]any{"spec": svcSpec}),
		row("ClusterRole", "", "status-writer", map[string]any{"rules": []any{rule([]any{""}, []any{"pods/status"}, []any{"patch"})}}),
		row("ClusterRoleBinding", "", "status-writer", map[string]any{
			"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "status-writer"},
			"subjects": []any{map[string]any{"kind": "ServiceAccount", "name": "tool", "namespace": "ops"}}}),
	}
	if c.vap != nil {
		res = append(res, row("ValidatingAdmissionPolicy", "", "status-guard", map[string]any{"spec": c.vap}),
			row("ValidatingAdmissionPolicyBinding", "", "status-guard", map[string]any{"spec": map[string]any{
				"policyName": "status-guard", "validationActions": []any{"Deny"}}}))
	}
	if c.webhook {
		res = append(res, row("ValidatingWebhookConfiguration", "", "hook", map[string]any{"webhooks": []any{map[string]any{"name": "status.example",
			"rules": []any{map[string]any{"operations": []any{"UPDATE"}, "apiGroups": []any{""}, "resources": []any{"pods/status"}}}}}}))
	}
	if c.denyAll {
		res = append(res, row("NetworkPolicy", "ops", "deny-in", map[string]any{"spec": map[string]any{"podSelector": map[string]any{}, "policyTypes": []any{"Ingress"}}}))
	}
	doc := map[string]any{"format": "kubeseek.snapshot.v1", "snapshot_id": "s", "cluster_id": "c", "collected_at": "x",
		"sources": map[string]any{}, "resources": map[string]any{}, "datasets": authModes(),
		"inventory": map[string]any{"collections": cols, "resources": res}}
	if _, err := wire.Seal(doc); err != nil {
		t.Fatal(err)
	}
	snap, err := observation.ParseSnapshot(doc)
	if err != nil {
		t.Fatal(err)
	}
	ready := c.ready
	if ready == "" {
		ready = "True"
	}
	ctrl := map[string]any{"controllers": "ABSENT_IN_API"}
	ctrlOpts := map[string]any{}
	if c.controllers != nil {
		ctrl["controllers"], ctrlOpts["controllers"] = "PRESENT", c.controllers
	}
	for _, r := range snap.Resources {
		var f map[string]any
		switch r.Ref.Name {
		case "web":
			if r.Ref.Kind == "Pod" {
				f = map[string]any{"scenarioCELInput": map[string]any{"state": "PRESENT", "value": map[string]any{
					"object": podObject("shop", "web", "10.244.1.5", ready, c.unknownField)}}}
			}
		case "tool":
			if r.Ref.Kind == "Pod" {
				f = map[string]any{"scenarioCELInput": map[string]any{"state": "PRESENT", "value": map[string]any{
					"object": podObject("ops", "tool", "10.244.2.9", "True", false)}}}
			}
		case "kube-controller-manager-n1":
			f = map[string]any{"scenarioCapturedComponentOptions": map[string]any{"state": "PRESENT", "value": map[string]any{
				"component": "kube-controller-manager", "option_states": ctrl, "options": ctrlOpts}}}
		}
		if f != nil {
			r.Supplement = &observation.SupplementItem{Ref: r.Ref, Fields: f}
		}
	}
	sup := &observation.Supplement{Doc: map[string]any{"api_metadata": map[string]any{"kubernetes_version": map[string]any{"state": "PRESENT",
		"value": map[string]any{"gitVersion": "v1.36.6", "emulationMajor": "1", "emulationMinor": "36"}}}}}
	return &observation.Context{Snapshot: snap, Supplement: sup, SnapshotSHA: snap.SHA256, ContextSHA: snap.SHA256}
}

// statusArgs builds the check arguments of one status_ip candidate from the
// generator itself, so the checks see the rows the engine binds.
func statusArgs(t *testing.T, oc *observation.Context, verb string) map[string]any {
	ix := facts.IndexOf(oc)
	tool := ix.Find("Pod", "ops", "tool")
	op := ix.Find("ServiceAccount", "ops", "tool")
	env := &facts.Env{Ctx: oc, Index: ix, State: facts.Observed(oc), Model: "vulnerable-v1",
		Hints: map[string]any{"group_id": "status_ip", "variant": "status_ip", "operator_ref": op.Ref.Wire(), "source_ref": tool.Ref.Wire()}}
	got := facts.Produce(env, "facts.method_request_candidates")
	var prop map[string]any
	for _, r := range got.Rows {
		if r["status_verb"] == verb {
			prop = r
		}
	}
	if prop == nil {
		t.Fatalf("no %s candidate in %d rows (%s)", verb, len(got.Rows), got.Reason)
	}
	subject := map[string]any{"username": "system:serviceaccount:ops:tool", "groups": []any{"system:serviceaccounts", "system:serviceaccounts:ops", "system:authenticated"}}
	reqA := map[string]any{"transport": "KUBERNETES_API", "api_group": "", "resource": "pods", "subresource": "status", "verb": verb,
		"subject": subject, "namespace": "shop", "name": "web"}
	reqB := map[string]any{"transport": "LOCAL_OR_MODELLED_INTERFACE", "operation": "reconcile_pod_address"}
	return map[string]any{"proposal": prop, "requests": []any{reqA, reqB}, "before_state": facts.Observed(oc)}
}

func TestStatusIPCandidates(t *testing.T) {
	oc := statusContext(t, statusCase{})
	args := statusArgs(t, oc, "patch")
	recv, _ := get(args, "proposal", "targets", "controlled_receiver").(map[string]any)
	if recv["kind"] != "AttackerWorkload" || recv["address"] != "10.244.2.9" {
		t.Fatalf("receiver: %v", recv)
	}
	ix := facts.IndexOf(oc)
	env := &facts.Env{Ctx: oc, Index: ix, State: facts.Observed(oc), Model: "vulnerable-v1",
		Hints: map[string]any{"group_id": "status_ip", "variant": "status_ip", "operator_ref": ix.Find("ServiceAccount", "ops", "tool").Ref.Wire(),
			"source_ref": map[string]any{"cluster_id": "c", "kind": "NetworkPosition", "name": "external"}}}
	rows := facts.Produce(env, "facts.method_request_candidates").Rows
	if len(rows) != 2 { // one Service port x {patch, update}; only web is selected
		t.Fatalf("rows: %d", len(rows))
	}
	if r, _ := get(rows[0], "targets", "controlled_receiver").(map[string]any); r["kind"] != "ExternalReceiver" || r["approved_for_path"] != false {
		t.Fatalf("external source receiver: %v", r)
	}
}

func check(f Func, env Env, args map[string]any) *evaluate.Result {
	return evaluate.Normalize(f(env, args))
}

func TestStatusIPChecks(t *testing.T) {
	approve := map[string]bool{statusIPAssumption: true}
	deny := map[string]any{"matchConstraints": map[string]any{"resourceRules": []any{map[string]any{"operations": []any{"UPDATE"},
		"apiGroups": []any{""}, "apiVersions": []any{"v1"}, "resources": []any{"pods/status"}}}},
		"validations": []any{map[string]any{"expression": "object.status.podIP == oldObject.status.podIP"}}}
	hidden := map[string]any{"matchConstraints": deny["matchConstraints"],
		"validations": []any{map[string]any{"expression": map[string]any{"$kubeseek_unknown": true}}}}
	cases := []struct {
		name     string
		c        statusCase
		f        Func
		approved map[string]bool
		verb     string
		want     evaluate.Value
		reason   string
	}{
		{"g01 granted verb", statusCase{}, rbacRequestChainAllowed, nil, "patch", evaluate.True, "request_chain_rbac_granted"},
		{"g01 verb not granted", statusCase{}, rbacRequestChainAllowed, nil, "update", evaluate.False, "chain_request_rbac_denied"},
		{"g02 no evaluator, no approval", statusCase{}, podStatusIPWriteAllowed, nil, "patch", evaluate.Unknown, "status_validation_not_evaluated:native_evaluator_not_configured"},
		{"g02 no evaluator, approved", statusCase{}, podStatusIPWriteAllowed, approve, "patch", evaluate.True, "status_ip_write_accepted"},
		{"g02 deny policy body not collected", statusCase{vap: hidden}, podStatusIPWriteAllowed, approve, "patch", evaluate.Unknown, "admission_deny_policy_cel_not_collected"},
		{"g02 collected deny policy rejects", statusCase{vap: deny}, podStatusIPWriteAllowed, approve, "patch", evaluate.False, "vap_validation_denied"},
		{"g02 deny policy with uncollected object field", statusCase{vap: deny, unknownField: true}, podStatusIPWriteAllowed, approve, "patch", evaluate.Unknown, "admission_deny_policy_not_evaluable"},
		{"g02 matching webhook", statusCase{webhook: true}, podStatusIPWriteAllowed, approve, "patch", evaluate.Unknown, "opaque_admission_webhook"},
		{"g03 ready backend", statusCase{}, endpointsPodAddressConsumed, nil, "patch", evaluate.True, "endpointslice_publishes_address"},
		{"g03 backend not ready", statusCase{ready: "False"}, endpointsPodAddressConsumed, nil, "patch", evaluate.False, "pod_not_ready"},
		{"g03 family not served", statusCase{ipFamilies: []any{"IPv6"}}, endpointsPodAddressConsumed, nil, "patch", evaluate.False, "address_family_not_served:IPv4"},
		{"g03 controller disabled", statusCase{controllers: []any{"*", "-endpointslice-controller"}}, endpointsPodAddressConsumed, nil, "patch", evaluate.False, "endpointslice_controller_disabled"},
		{"g04 window not observable", statusCase{}, spoofedBackendWindow, nil, "patch", evaluate.Unknown, "status_restore_window_not_observable"},
		{"g04 reachable, window approved", statusCase{}, spoofedBackendWindow, approve, "patch", evaluate.True, "spoofed_backend_reachable_in_window"},
		{"g04 receiver ingress denied", statusCase{denyAll: true}, spoofedBackendWindow, approve, "patch", evaluate.False, "no_client_reaches_receiver"},
	}
	for _, c := range cases {
		oc := statusContext(t, c.c)
		var env Env = testEnv{oc}
		if c.approved != nil {
			env = coreTestEnv{testEnv{oc}, c.approved}
		}
		r := check(c.f, env, statusArgs(t, oc, c.verb))
		if r.Value != c.want || r.Reason != c.reason {
			t.Errorf("%s: got %s %s, want %s %s", c.name, r.Value.Letter(), r.Reason, c.want.Letter(), c.reason)
		}
	}
}

// Admission evidence and the STATUS_IP_ROUTING scope are recorded apart.
func TestStatusIPEvidenceSeparation(t *testing.T) {
	oc := statusContext(t, statusCase{})
	r := check(podStatusIPWriteAllowed, coreTestEnv{testEnv{oc}, map[string]bool{statusIPAssumption: true}}, statusArgs(t, oc, "patch"))
	v, _ := r.Details["status_validation"].(map[string]any)
	a, _ := r.Details["admission"].(map[string]any)
	if v["reason"] != "status_rewrite_acceptance_assumed" || get(v, "details", "assumption_scope") != "accepted_by_api" {
		t.Errorf("status validation evidence: %v", v)
	}
	if a["reason"] != "status_update_admitted" || a["assumptions"] != nil || get(a, "details", "basis") != "OBSERVED_ADMISSION_CHAIN" {
		t.Errorf("admission evidence must stand without the assumption: %v", a)
	}
}
