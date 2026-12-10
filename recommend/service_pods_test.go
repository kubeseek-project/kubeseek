package recommend

import (
	"reflect"
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
	"github.com/kubeseek-project/kubeseek/recommend/adapter"
	"github.com/kubeseek-project/kubeseek/recommend/criteria"
	"github.com/kubeseek-project/kubeseek/recommend/policy"
)

// Two bindings cut the same path and each reaches one workload: the SA of
// a suspended CronJob (no Pods) and the SA of a running Deployment. Service
// impact must put the binding whose subject runs no Pods first instead of
// tying them (pods breaks the workloads tie).
func TestServiceImpactPodsSplitsEqualWorkloads(t *testing.T) {
	snap := snapshot(
		obj{kind: "ServiceAccount", ns: "app", name: "web", uid: "sa-web"},
		obj{kind: "ServiceAccount", ns: "batch", name: "runner", uid: "sa-runner"},
		obj{kind: "Deployment", ns: "app", name: "web", uid: "dep-web", props: map[string]any{
			"template": map[string]any{"spec": map[string]any{"serviceAccountName": "web"}}}},
		obj{kind: "ReplicaSet", ns: "app", name: "web-1", uid: "rs-web",
			owners: []any{map[string]any{"kind": "Deployment", "name": "web", "uid": "dep-web", "controller": true}}},
		obj{kind: "Pod", ns: "app", name: "web-1-a", uid: "pod-web",
			props:  map[string]any{"spec": map[string]any{"serviceAccountName": "web"}},
			owners: []any{map[string]any{"kind": "ReplicaSet", "name": "web-1", "uid": "rs-web", "controller": true}}},
		obj{kind: "CronJob", ns: "batch", name: "nightly", uid: "cj-nightly", props: map[string]any{
			"suspend":  true,
			"template": map[string]any{"spec": map[string]any{"serviceAccountName": "runner"}}}},
		obj{kind: "Role", ns: "app", name: "reader", uid: "role-reader", props: map[string]any{"rules": []any{
			rule([]any{""}, []any{"secrets"}, []any{"get"})}}},
		obj{kind: "Role", ns: "app", name: "exec", uid: "role-exec", props: map[string]any{"rules": []any{
			rule([]any{""}, []any{"pods/exec"}, []any{"create"})}}},
		obj{kind: "RoleBinding", ns: "app", name: "rb-web", uid: "rb-web", props: map[string]any{
			"roleRef": map[string]any{"kind": "Role", "name": "reader"}, "subjects": []any{sa("app", "web")}}},
		obj{kind: "RoleBinding", ns: "app", name: "rb-runner", uid: "rb-runner", props: map[string]any{
			"roleRef": map[string]any{"kind": "Role", "name": "exec"}, "subjects": []any{sa("batch", "runner")}}},
	)
	web := alt("RoleBinding", "app", "rb-web", "rb-web", "system:serviceaccount:app:web", "get secrets in app")
	runner := alt("RoleBinding", "app", "rb-runner", "rb-runner", "system:serviceaccount:batch:runner", "create pods/exec in app")
	doc := map[string]any{
		"format": "kubeseek.scenario-report.v1", "snapshot_sha256": snapSHA, "supplement_sha256": nil,
		"results": []any{map[string]any{"id": "S1", "definition_ref": "builtin:S1", "scenario_sha256": "h1",
			"paths": []any{tpath("p001", 2, point(2, web), point(2, runner))}}},
	}
	raw, err := wire.Canonical(doc)
	if err != nil {
		t.Fatal(err)
	}
	v, err := wire.Decode(raw, wire.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	rep, err := adapter.Parse(v.(map[string]any))
	if err != nil {
		t.Fatal(err)
	}
	rep.SHA256 = wire.SHA256Hex(raw)
	proc, err := policy.LoadProcedures("")
	if err != nil {
		t.Fatal(err)
	}
	ctx := &observation.Context{Snapshot: snap, SnapshotSHA: snapSHA}
	o, err := Build(Inputs{Report: rep, Context: ctx, Impact: loadImpact(t, impactDoc), Procedures: proc, clusterScope: true})
	if err != nil {
		t.Fatal(err)
	}
	c := criterion(o, criteria.ServiceImpact)
	const (
		runRemove = "rbac.binding.remove|RBAC_GRANT|RoleBinding/app/rb-runner"
		runNarrow = "rbac.rule.narrow|RBAC_GRANT|RoleBinding/app/rb-runner"
		webRemove = "rbac.binding.remove|RBAC_GRANT|RoleBinding/app/rb-web"
		webNarrow = "rbac.rule.narrow|RBAC_GRANT|RoleBinding/app/rb-web"
	)
	want := [][]string{{runRemove, runNarrow}, {webRemove, webNarrow}}
	if !reflect.DeepEqual(c.Tiers, want) {
		t.Fatalf("service = %v", c.Tiers)
	}
	if m := c.CandidateMetrics[runRemove]; m["workloads"] != 1 || m["pods"] != 0 {
		t.Fatalf("runner metrics = %v", m)
	}
	if m := c.CandidateMetrics[webRemove]; m["workloads"] != 1 || m["pods"] != 1 {
		t.Fatalf("web metrics = %v", m)
	}
	if c.Selection.DecidingMetric != "pods" {
		t.Fatalf("selection = %+v", c.Selection)
	}
}
