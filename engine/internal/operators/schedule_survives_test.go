package operators

import (
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
)

// scheduleContext: CronJobs in namespace app (and one in a terminating
// namespace), a ConfigMap owner, and the kube-controller-manager options
// (controllers nil: the option is absent, every default controller runs).
func scheduleContext(t *testing.T, controllers []any) *observation.Context {
	cj := func(ns, name string, md map[string]any) map[string]any {
		if md == nil {
			md = map[string]any{}
		}
		return objRow("batch/v1", "CronJob", ns, name, map[string]any{"metadata": md, "spec": map[string]any{"schedule": "* * * * *"}})
	}
	owner := func(kind, name, uid string) map[string]any {
		return map[string]any{"ownerReferences": []any{map[string]any{"apiVersion": "v1", "kind": kind, "name": name, "uid": uid}}}
	}
	rows := []any{
		objRow("v1", "Namespace", "", "app", map[string]any{}),
		objRow("v1", "Namespace", "", "dying", map[string]any{"status": map[string]any{"phase": "Terminating"}}),
		objRow("v1", "ConfigMap", "app", "owner", map[string]any{}),
		cj("app", "plain", nil),
		cj("app", "owned", owner("ConfigMap", "owner", "ConfigMap-app-owner")),
		cj("app", "orphan", owner("ConfigMap", "gone", "ConfigMap-app-gone")),
		cj("app", "renamed-owner", owner("ConfigMap", "owner", "another-uid")),
		cj("app", "widget-owned", owner("Widget", "w", "Widget-app-w")),
		cj("app", "deleting", map[string]any{"deletionTimestamp": "2026-01-01T00:00:00Z"}),
		cj("dying", "inside", nil),
		objRow("v1", "Pod", "kube-system", "kube-controller-manager-n1", map[string]any{"spec": map[string]any{"nodeName": "n1"}}),
	}
	cols := map[string]any{}
	for _, k := range []string{"Namespace", "ConfigMap", "CronJob", "Pod"} {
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
	states := map[string]any{"controllers": "ABSENT_IN_API"}
	opts := map[string]any{}
	if controllers != nil {
		states["controllers"], opts["controllers"] = "PRESENT", controllers
	}
	for _, r := range snap.Resources {
		if r.Ref.Name == "kube-controller-manager-n1" {
			r.Supplement = &observation.SupplementItem{Ref: r.Ref, Fields: map[string]any{"scenarioCapturedComponentOptions": map[string]any{
				"state": "PRESENT", "value": map[string]any{"component": "kube-controller-manager", "option_states": states, "options": opts}}}}
		}
	}
	return &observation.Context{Snapshot: snap, SnapshotSHA: snap.SHA256, ContextSHA: snap.SHA256}
}

// scheduleSurvives decides from the evaluated state whether the CronJob
// still exists when it fires, for created and observed definitions alike.
func TestScheduleSurvives(t *testing.T) {
	oc := scheduleContext(t, nil)
	cronRef := func(ns, name string) map[string]any {
		return map[string]any{"kind": "CronJob", "namespace": ns, "name": name, "uid": "CronJob-" + ns + "-" + name}
	}
	call := func(oc *observation.Context, st facts.State, sch map[string]any) *evaluate.Result {
		return scheduleSurvives(testEnv{oc}, map[string]any{"schedule": sch, "state": st})
	}
	observed := func(ns, name string) map[string]any { return map[string]any{"resource_ref": cronRef(ns, name)} }
	obs := facts.Observed(oc)
	del := func(resource, group, ns, name string) facts.State {
		return obs.Derive("d", []map[string]any{{"verb": "delete", "api_group": group, "resource": resource, "namespace": ns, "name": name}})
	}
	created := obs.Derive("c", []map[string]any{{"verb": "create", "api_group": "batch", "resource": "cronjobs", "namespace": "app", "name": "made",
		"body": map[string]any{"apiVersion": "batch/v1", "kind": "CronJob", "metadata": map[string]any{"name": "made", "namespace": "app"},
			"spec": map[string]any{"schedule": "* * * * *"}}}})
	madeRef := map[string]any{"kind": "CronJob", "namespace": "app", "name": "made", "uid": ""}
	cases := []struct {
		name   string
		r      *evaluate.Result
		want   evaluate.Value
		reason string
	}{
		{"observed", call(oc, obs, observed("app", "plain")), evaluate.True, "schedule_definition_present"},
		{"owner present", call(oc, obs, observed("app", "owned")), evaluate.True, "schedule_definition_present"},
		{"owners absent", call(oc, obs, observed("app", "orphan")), evaluate.False, "schedule_owner_absent_garbage_collected"},
		{"owner name reused", call(oc, obs, observed("app", "renamed-owner")), evaluate.False, "schedule_owner_absent_garbage_collected"},
		{"owner kind not collected", call(oc, obs, observed("app", "widget-owned")), evaluate.Unknown, "schedule_owner_kind_not_collected:Widget:collection_not_observed:Widget"},
		{"terminating", call(oc, obs, observed("app", "deleting")), evaluate.False, "schedule_definition_terminating"},
		{"namespace terminating", call(oc, obs, observed("dying", "inside")), evaluate.False, "schedule_namespace_terminating"},
		{"deleted by the state", call(oc, del("cronjobs", "batch", "app", "plain"), observed("app", "plain")), evaluate.False, "schedule_definition_deleted"},
		{"namespace deleted", call(oc, del("namespaces", "", "", "app"), observed("app", "plain")), evaluate.False, "schedule_namespace_deleted"},
		{"owner deleted by the state", call(oc, del("configmaps", "", "app", "owner"), observed("app", "owned")), evaluate.Unknown, "schedule_owner_deleted_in_state:ConfigMap/owner"},
		{"absent", call(oc, obs, observed("app", "missing")), evaluate.False, "schedule_definition_absent"},
		{"created", call(oc, created, map[string]any{"resource_ref": madeRef, "hypothetical": true}), evaluate.True, "schedule_created_in_candidate_state"},
		{"created then deleted", call(oc, created.Derive("d", []map[string]any{{"verb": "delete", "api_group": "batch", "resource": "cronjobs", "namespace": "app", "name": "made"}}),
			map[string]any{"resource_ref": madeRef, "hypothetical": true}), evaluate.False, "schedule_definition_deleted"},
		{"parameter", call(oc, obs, map[string]any{"kind": "ScheduleDefinition", "resource_ref": map[string]any{"kind": "ScheduleDefinition"}}), evaluate.Unknown, "schedule_definition_not_an_object"},
	}
	for _, c := range cases {
		if c.r.Value != c.want || c.r.Reason != c.reason {
			t.Errorf("%s: got %s %s, want %s %s", c.name, c.r.Value.Letter(), c.r.Reason, c.want.Letter(), c.reason)
		}
	}
	// the garbage collector is off: an orphaned CronJob stays
	off := scheduleContext(t, []any{"*", "-garbage-collector-controller"})
	if r := call(off, facts.Observed(off), observed("app", "orphan")); r.Value != evaluate.True {
		t.Errorf("garbage collector off: %s %s", r.Value.Letter(), r.Reason)
	}
}
