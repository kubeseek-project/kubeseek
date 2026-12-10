package operators

import (
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
)

func objRow(api, kind, ns, name string, props map[string]any) map[string]any {
	r := row(kind, ns, name, props)
	r["api_version"] = api
	return r
}

type cleanupCase struct {
	controllers []any // kube-controller-manager --controllers (nil: ABSENT_IN_API)
	finalizers  []any
	noGCRBAC    bool
}

func cleanupContext(t *testing.T, c cleanupCase) *observation.Context {
	fins := c.finalizers
	if fins == nil {
		fins = []any{}
	}
	md := map[string]any{"finalizers": fins}
	rows := []any{
		objRow("v1", "Namespace", "", "app", map[string]any{}),
		objRow("v1", "ConfigMap", "app", "victim", map[string]any{"metadata": md}),
		objRow("v1", "ConfigMap", "app", "owner", map[string]any{"metadata": map[string]any{"finalizers": []any{}}}),
		objRow("batch/v1", "Job", "app", "done", map[string]any{"metadata": map[string]any{"finalizers": []any{}},
			"status": map[string]any{"conditions": []any{map[string]any{"type": "Complete", "status": "True"}}}}),
		objRow("v1", "ServiceAccount", "kube-system", "generic-garbage-collector", map[string]any{}),
		objRow("v1", "ServiceAccount", "kube-system", "ttl-after-finished-controller", map[string]any{}),
		objRow("v1", "Pod", "kube-system", "kube-controller-manager-n1", map[string]any{"spec": map[string]any{"nodeName": "n1"}}),
		row("ClusterRole", "", "system:controller:ttl-after-finished-controller", map[string]any{"rules": []any{
			rule([]any{"batch"}, []any{"jobs"}, []any{"delete", "get", "list", "watch"})}}),
		row("ClusterRoleBinding", "", "system:controller:ttl-after-finished-controller", map[string]any{
			"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "system:controller:ttl-after-finished-controller"},
			"subjects": []any{map[string]any{"kind": "ServiceAccount", "name": "ttl-after-finished-controller", "namespace": "kube-system"}}}),
	}
	if !c.noGCRBAC {
		rows = append(rows,
			row("ClusterRole", "", "system:controller:generic-garbage-collector", map[string]any{"rules": []any{
				rule([]any{"*"}, []any{"*"}, []any{"delete", "get", "list", "watch", "patch", "update"})}}),
			row("ClusterRoleBinding", "", "system:controller:generic-garbage-collector", map[string]any{
				"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "system:controller:generic-garbage-collector"},
				"subjects": []any{map[string]any{"kind": "ServiceAccount", "name": "generic-garbage-collector", "namespace": "kube-system"}}}))
	}
	cols := map[string]any{}
	for _, k := range []string{"Namespace", "ConfigMap", "Job", "ServiceAccount", "Pod", "Role", "ClusterRole", "RoleBinding",
		"ClusterRoleBinding", "ValidatingAdmissionPolicyBinding", "ValidatingWebhookConfiguration", "MutatingWebhookConfiguration"} {
		cols["K8S::x::"+k] = map[string]any{"status": "COMPLETE", "count": wire.NewInt(0), "reason": nil}
	}
	doc := map[string]any{"format": "kubeseek.snapshot.v1", "snapshot_id": "s", "cluster_id": "c", "collected_at": "x",
		"sources": map[string]any{}, "resources": map[string]any{}, "datasets": authModes(),
		"inventory": map[string]any{"collections": cols, "resources": rows}}
	if _, err := wire.Seal(doc); err != nil {
		t.Fatal(err)
	}
	snap, err := observation.ParseSnapshot(doc)
	if err != nil {
		t.Fatal(err)
	}
	states := map[string]any{"controllers": "ABSENT_IN_API", "use-service-account-credentials": "PRESENT"}
	opts := map[string]any{"use-service-account-credentials": true}
	if c.controllers != nil {
		states["controllers"], opts["controllers"] = "PRESENT", c.controllers
	}
	for _, r := range snap.Resources {
		if r.Ref.Name == "kube-controller-manager-n1" {
			r.Supplement = &observation.SupplementItem{Ref: r.Ref, Fields: map[string]any{"scenarioCapturedComponentOptions": map[string]any{
				"state": "PRESENT", "value": map[string]any{"component": "kube-controller-manager", "option_states": states, "options": opts}}}}
		}
	}
	return &observation.Context{Snapshot: snap, SnapshotSHA: snap.SHA256, ContextSHA: snap.SHA256}
}

func cleanupProposals(t *testing.T, oc *observation.Context, kind, name string) map[string]map[string]any {
	ix := facts.IndexOf(oc)
	obj := ix.Find(kind, "app", name)
	res := facts.Produce(&facts.Env{Ctx: oc, Index: ix, State: facts.Observed(oc),
		Hints: map[string]any{"action": "controller_cleanup", "target_ref": obj.Ref.Wire()}}, "context.action_proposals")
	out := map[string]map[string]any{}
	for _, r := range res.Rows {
		out[str(r["controller"])] = r
	}
	return out
}

var cleanupOps = []struct {
	name string
	f    Func
}{{"valid", cleanupPublicFieldsValid}, {"selected", cleanupTargetSelected}, {"authorized", cleanupDeleteAuthorized},
	{"admitted", cleanupDeleteAdmitted}, {"possible", cleanupDeletePossible}}

func runCleanup(oc *observation.Context, prop map[string]any) map[string]string {
	args := map[string]any{"proposal": prop, "before_state": facts.Observed(oc), "after_state": facts.Observed(oc)}
	out := map[string]string{}
	for _, op := range cleanupOps {
		r := op.f(testEnv{oc}, args)
		out[op.name] = r.Value.Letter() + ":" + r.Reason
	}
	return out
}

// A controller deletes the target on the attacker's behalf.
func TestControllerCleanup(t *testing.T) {
	oc := cleanupContext(t, cleanupCase{})
	gc := cleanupProposals(t, oc, "ConfigMap", "victim")[facts.GarbageCollector]
	got := runCleanup(oc, gc)
	for _, op := range cleanupOps {
		if got[op.name][0] != 'T' {
			t.Fatalf("garbage collector chain: %v", got)
		}
	}
	ttl := cleanupProposals(t, oc, "Job", "done")[facts.TTLAfterFinished]
	got = runCleanup(oc, ttl)
	for _, op := range cleanupOps {
		if got[op.name][0] != 'T' {
			t.Fatalf("ttl chain: %v", got)
		}
	}
	// a present owner keeps the dependent
	owner := facts.IndexOf(oc).Find("ConfigMap", "app", "owner")
	present := wire.Clone(gc).(map[string]any)
	present["body"] = map[string]any{"metadata": map[string]any{"ownerReferences": []any{map[string]any{
		"apiVersion": "v1", "kind": "ConfigMap", "name": "owner", "uid": owner.Ref.UID}}}}
	if r := cleanupTargetSelected(testEnv{oc}, map[string]any{"proposal": present}); r.Value != evaluate.False {
		t.Errorf("present owner: %s %s", r.Value.Letter(), r.Reason)
	}
	// the garbage collector disabled
	off := cleanupContext(t, cleanupCase{controllers: []any{"*", "-garbage-collector-controller"}})
	if r := cleanupTargetSelected(testEnv{off}, map[string]any{"proposal": cleanupProposals(t, off, "ConfigMap", "victim")[facts.GarbageCollector]}); r.Value != evaluate.False {
		t.Errorf("disabled garbage collector: %s %s", r.Value.Letter(), r.Reason)
	}
	// finalizers keep the object
	fin := cleanupContext(t, cleanupCase{finalizers: []any{"example.com/hold"}})
	if r := cleanupDeletePossible(testEnv{fin}, map[string]any{"proposal": cleanupProposals(t, fin, "ConfigMap", "victim")[facts.GarbageCollector]}); r.Value != evaluate.Unknown {
		t.Errorf("finalizers: %s %s", r.Value.Letter(), r.Reason)
	}
	// the controller may not delete
	norbac := cleanupContext(t, cleanupCase{noGCRBAC: true})
	if r := cleanupDeleteAuthorized(testEnv{norbac}, map[string]any{"proposal": cleanupProposals(t, norbac, "ConfigMap", "victim")[facts.GarbageCollector],
		"after_state": facts.Observed(norbac)}); r.Value != evaluate.False {
		t.Errorf("no controller RBAC: %s %s", r.Value.Letter(), r.Reason)
	}
	// TTL applies to Jobs only; a ConfigMap gets no TTL proposal
	if _, ok := cleanupProposals(t, oc, "ConfigMap", "victim")[facts.TTLAfterFinished]; ok {
		t.Error("a ConfigMap must get no TTL proposal")
	}
}
