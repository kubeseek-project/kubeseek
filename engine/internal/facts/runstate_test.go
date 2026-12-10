package facts

import (
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

func runPod(name string, spec, status map[string]any) map[string]any {
	props := map[string]any{"spec": spec}
	if status != nil {
		props["status"] = status
	}
	return map[string]any{"api_version": "v1", "kind": "Pod", "namespace": "app", "name": name, "uid": "uid-" + name,
		"resource_version": "1", "id": "x", "type": "K8S::Pod", "properties": props, "source_refs": []any{"x"},
		"snapshot_id": "s", "execution_verified": false, "labels": map[string]any{}, "owner_references": []any{}, "observation_status": "KNOWN"}
}

func conds(kv ...string) []any {
	var out []any
	for i := 0; i+1 < len(kv); i += 2 {
		out = append(out, map[string]any{"type": kv[i], "status": kv[i+1]})
	}
	return out
}

func scheduled() map[string]any {
	return map[string]any{"nodeName": "n1", "containers": []any{map[string]any{"name": "app"}}}
}

func podContext(t *testing.T, pods ...any) *observation.Context {
	cols := map[string]any{}
	for _, k := range []string{"K8S::core::Pod", "K8S::core::ServiceAccount", "K8S::core::Node"} {
		cols[k] = map[string]any{"status": "COMPLETE", "count": wire.NewInt(0), "reason": nil}
	}
	doc := map[string]any{"format": "kubeseek.snapshot.v1", "snapshot_id": "s", "cluster_id": "c", "collected_at": "x",
		"sources": map[string]any{}, "resources": map[string]any{}, "datasets": map[string]any{},
		"inventory": map[string]any{"collections": cols, "resources": pods}}
	if _, err := wire.Seal(doc); err != nil {
		t.Fatal(err)
	}
	snap, err := observation.ParseSnapshot(doc)
	if err != nil {
		t.Fatal(err)
	}
	return &observation.Context{Snapshot: snap, SnapshotSHA: snap.SHA256, ContextSHA: snap.SHA256}
}

// Run state from the observed Pod status, distinguishing confirmed
// absence from missing collection.
func TestContainerRunState(t *testing.T) {
	cs := func(state string) map[string]any {
		return map[string]any{"phase": "Pending", "containerStatuses": []any{map[string]any{"name": "app", "state": map[string]any{state: map[string]any{}}}}}
	}
	cases := []struct {
		name   string
		spec   map[string]any
		status map[string]any
		want   string
	}{
		{"unscheduled", map[string]any{"containers": []any{map[string]any{"name": "app"}}}, nil, RunNotRunning},
		{"status not collected", scheduled(), nil, RunUnresolved},
		{"status unknown marker", scheduled(), map[string]any{"$kubeseek_unknown": true}, RunUnresolved},
		{"running and ready", scheduled(), map[string]any{"phase": "Running", "conditions": conds("ContainersReady", "True")}, RunRunning},
		{"running, readiness unobserved", scheduled(), map[string]any{"phase": "Running", "containerStatuses": map[string]any{"$kubeseek_unknown": true}}, RunUnresolved},
		{"pending, statuses unobserved", scheduled(), map[string]any{"phase": "Pending", "conditions": conds("PodScheduled", "True")}, RunUnresolved},
		{"pending, init unfinished", scheduled(), map[string]any{"phase": "Pending", "conditions": conds("Initialized", "False")}, RunNotRunning},
		{"pending, not scheduled", scheduled(), map[string]any{"phase": "Pending", "conditions": conds("PodScheduled", "False")}, RunNotRunning},
		// The kubelet starts a waiting container and restarts a
		// terminated one under the default restartPolicy Always
		{"container waiting", scheduled(), cs("waiting"), RunUnresolved},
		{"container terminated, restarted", scheduled(), cs("terminated"), RunUnresolved},
		{"container terminated, restartPolicy Never", withPolicy(scheduled(), "Never"), cs("terminated"), RunNotRunning},
		{"container exited 0, restartPolicy OnFailure", withPolicy(scheduled(), "OnFailure"),
			map[string]any{"phase": "Running", "containerStatuses": []any{map[string]any{"name": "app",
				"state": map[string]any{"terminated": map[string]any{"exitCode": wire.NewInt(0)}}}}}, RunNotRunning},
		{"container failed, restartPolicy OnFailure", withPolicy(scheduled(), "OnFailure"),
			map[string]any{"phase": "Running", "containerStatuses": []any{map[string]any{"name": "app",
				"state": map[string]any{"terminated": map[string]any{"exitCode": wire.NewInt(1)}}}}}, RunUnresolved},
		{"container running in pending pod", scheduled(), cs("running"), RunRunning},
		{"container not yet reported", scheduled(), map[string]any{"phase": "Pending", "containerStatuses": []any{map[string]any{"name": "other", "state": map[string]any{"running": map[string]any{}}}}}, RunNotRunning},
		{"succeeded", scheduled(), map[string]any{"phase": "Succeeded"}, RunNotRunning},
	}
	for _, c := range cases {
		oc := podContext(t, runPod("p", c.spec, c.status))
		pod := IndexOf(oc).Find("Pod", "app", "p")
		if got := ContainerRunState(pod, "app"); got != c.want {
			t.Errorf("%s: got %s, want %s", c.name, got, c.want)
		}
	}
}

func withPolicy(spec map[string]any, policy string) map[string]any {
	spec["restartPolicy"] = policy
	return spec
}

// A native sidecar (restartPolicy Always init container) runs beside
// the regular containers and reports in initContainerStatuses; a plain
// init container has finished.
func TestNativeSidecarRunState(t *testing.T) {
	spec := scheduled()
	spec["initContainers"] = []any{map[string]any{"name": "proxy", "restartPolicy": "Always"}, map[string]any{"name": "setup"}}
	status := map[string]any{"phase": "Running", "containerStatuses": []any{map[string]any{"name": "app", "state": map[string]any{"running": map[string]any{}}}},
		"initContainerStatuses": []any{map[string]any{"name": "proxy", "state": map[string]any{"running": map[string]any{}}},
			map[string]any{"name": "setup", "state": map[string]any{"terminated": map[string]any{"exitCode": wire.NewInt(0)}}}}}
	oc := podContext(t, runPod("p", spec, status))
	pod := IndexOf(oc).Find("Pod", "app", "p")
	if got := ContainerRunState(pod, "proxy"); got != RunRunning {
		t.Fatalf("sidecar: %s", got)
	}
	names := map[string]bool{}
	for _, c := range RunningContainerSpecs(PodSpec(pod)) {
		names[strOf(c["name"])] = true
	}
	if !names["app"] || !names["proxy"] || names["setup"] {
		t.Fatalf("running containers: %v", names)
	}
	rows := Produce(&Env{Ctx: oc, Index: IndexOf(oc), State: Observed(oc)}, "facts.executions").Rows
	got := map[string]bool{}
	for _, r := range rows {
		got[strOf(get(r, "container_ref", "name"))] = true
	}
	if !got["proxy"] || got["setup"] {
		t.Fatalf("executions: %v", got)
	}
}

// A Pending pod is no observed execution: no foothold when its container
// is confirmed not running, an unresolved one when its state is unknown.
func TestFootholdsRequireRunningContainer(t *testing.T) {
	oc := podContext(t,
		runPod("ready", scheduled(), map[string]any{"phase": "Running", "conditions": conds("ContainersReady", "True")}),
		runPod("init", scheduled(), map[string]any{"phase": "Pending", "conditions": conds("Initialized", "False")}),
		runPod("pending", scheduled(), map[string]any{"phase": "Pending"}),
	)
	env := &Env{Ctx: oc, Index: IndexOf(oc), State: Observed(oc)}
	fh, _, _ := Footholds(env)
	got := map[string]any{}
	for _, f := range fh {
		if f.Execution != nil {
			got[strOf(get(f.Execution, "pod_ref", "name"))] = f.Execution["observed"]
		}
	}
	if got["ready"] != true {
		t.Errorf("running pod must be an observed execution, got %v", got["ready"])
	}
	if _, ok := got["init"]; ok {
		t.Error("a pod whose init phase is unfinished must give no execution foothold")
	}
	if got["pending"] != RunUnresolved {
		t.Errorf("a pending pod with unobserved container states must stay unresolved, got %v", got["pending"])
	}
	ex := Produce(env, "facts.executions")
	names := map[string]any{}
	for _, r := range ex.Rows {
		names[strOf(get(r, "pod_ref", "name"))] = r["observed"]
	}
	if _, ok := names["init"]; ok || names["ready"] != true || names["pending"] != RunUnresolved {
		t.Errorf("execution rows: %v", names)
	}
}

// When the inventory carries no Pod status, the captured quota charge
// records the phase and the container status lists (names and resources,
// no states). Failed and Succeeded Pods and a Pending Pod that reports no
// container are not running; a Running Pod's listed container stays
// undecided; a phase the capture does not mark complete decides nothing.
func TestRunStateFromQuotaCharge(t *testing.T) {
	charge := func(phase string, statuses []any, complete ...string) map[string]any {
		return map[string]any{"state": "PRESENT", "value": map[string]any{
			"fields": map[string]any{"status.phase": phase, "status.containerStatuses": statuses, "status.initContainerStatuses": []any{}},
			"complete_fields": func() []any {
				out := []any{}
				for _, c := range complete {
					out = append(out, c)
				}
				return out
			}()}}
	}
	all := []string{"status.phase", "status.containerStatuses", "status.initContainerStatuses"}
	listed := []any{map[string]any{"name": "app", "resources": map[string]any{}, "allocatedResources": map[string]any{}}}
	cases := []struct {
		name   string
		charge map[string]any
		want   string
	}{
		{"Failed", charge("Failed", listed, all...), RunNotRunning},
		{"Succeeded", charge("Succeeded", listed, all...), RunNotRunning},
		{"Pending, no container reported", charge("Pending", []any{}, all...), RunNotRunning},
		{"Running, listed without state", charge("Running", listed, all...), RunUnresolved},
		{"phase not marked complete", charge("Failed", listed, "status.containerStatuses"), RunUnresolved},
		{"Pending, list not marked complete", charge("Pending", []any{}, "status.phase"), RunUnresolved},
	}
	// the inventory holds the phase and conditions only: the capture
	// completes the container status lists, never the observed phase
	partial := map[string]any{"phase": "Pending", "conditions": conds("PodScheduled", "True")}
	oc := podContext(t, runPod("web", scheduled(), partial))
	for _, r := range oc.Snapshot.Resources {
		r.Supplement = &observation.SupplementItem{Ref: r.Ref, Fields: map[string]any{"scenarioQuotaComputeCharge": charge("Running", []any{}, all...)}}
	}
	if got := ContainerRunState(IndexOf(oc).Find("Pod", "app", "web"), "app"); got != RunNotRunning {
		t.Errorf("partial inventory status completed by the capture: %s", got)
	}
	if st := PodStatus(IndexOf(oc).Find("Pod", "app", "web")); st["phase"] != "Pending" {
		t.Errorf("the observed phase must stay: %v", st["phase"])
	}
	for _, c := range cases {
		oc := podContext(t, runPod("web", scheduled(), nil))
		for _, r := range oc.Snapshot.Resources {
			r.Supplement = &observation.SupplementItem{Ref: r.Ref, Fields: map[string]any{"scenarioQuotaComputeCharge": c.charge}}
		}
		pod := IndexOf(oc).Find("Pod", "app", "web")
		if got := ContainerRunState(pod, "app"); got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
}

// the published CEL input status (phase, conditions) is completed by the
// capture's container status lists too
func TestRunStateCELStatusCompleted(t *testing.T) {
	oc := podContext(t, runPod("web", scheduled(), nil))
	for _, r := range oc.Snapshot.Resources {
		r.Supplement = &observation.SupplementItem{Ref: r.Ref, Fields: map[string]any{
			"scenarioCELInput": map[string]any{"state": "PRESENT", "value": map[string]any{"object": map[string]any{
				"status": map[string]any{"phase": "Pending", "conditions": conds("PodScheduled", "True")}}}},
			"scenarioQuotaComputeCharge": map[string]any{"state": "PRESENT", "value": map[string]any{
				"fields":          map[string]any{"status.phase": "Pending", "status.containerStatuses": []any{}},
				"complete_fields": []any{"status.phase", "status.containerStatuses"}}}}}
	}
	if got := ContainerRunState(IndexOf(oc).Find("Pod", "app", "web"), "app"); got != RunNotRunning {
		t.Fatalf("Pending, no container reported: %s", got)
	}
}
