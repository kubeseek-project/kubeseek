package facts

import (
	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

// Container run state.
//
// An observed container is an execution only while it runs. The run state
// is read from the observed Pod status — the inventory object, or the
// published CEL input object of the supplement when the inventory carries
// no status:
//
//   - RUNNING: the container status reports state.running, or the Pod is
//     Running with ContainersReady=True (a ready container is running).
//   - NOT_RUNNING (confirmed absence): the Pod is not scheduled (no
//     nodeName, PodScheduled=False), its init phase is unfinished
//     (Initialized=False), it reached Succeeded/Failed, the container
//     status omits the container, or it terminated and its restart policy
//     keeps it stopped (Never, OnFailure after exit 0). A waiting or
//     restartable terminated container is UNRESOLVED: the
//     kubelet starts it again. Native sidecars (restartPolicy Always init
//     containers) report in initContainerStatuses.
//   - UNRESOLVED (missing collection): no status was collected, or what was
//     collected decides neither way (for example Pending with unobserved
//     container statuses — a Pending pod may run some containers).
const (
	RunRunning    = "RUNNING"
	RunNotRunning = "NOT_RUNNING"
	RunUnresolved = "UNRESOLVED"
)

// PodStatus returns the observed status object of a Pod, or nil.
func PodStatus(pod *observation.Resource) map[string]any {
	if st, ok := get(pod.Properties, "status").(map[string]any); ok && len(st) > 0 && !isUnknown(st) {
		return withQuotaChargeStatus(pod, st)
	}
	if pod.Supplement != nil {
		f, _ := pod.Supplement.Fields["scenarioCELInput"].(map[string]any)
		if strOf(f["state"]) == "PRESENT" {
			if st, ok := get(f, "value", "object", "status").(map[string]any); ok && len(st) > 0 && !isUnknown(st) {
				return withQuotaChargeStatus(pod, st)
			}
		}
		if st := quotaChargeStatus(pod); st != nil {
			return st
		}
	}
	return nil
}

// withQuotaChargeStatus completes an inventoried status (the supplement may
// carry only some status fields, such as the phase and conditions) with the
// phase and container status lists of the captured quota charge, where the
// status has none; it never replaces an observed value.
func withQuotaChargeStatus(pod *observation.Resource, st map[string]any) map[string]any {
	if pod.Supplement == nil {
		return st
	}
	q := quotaChargeStatus(pod)
	if q == nil {
		return st
	}
	var out map[string]any
	for _, k := range []string{"phase", "containerStatuses", "initContainerStatuses"} {
		if v, ok := st[k]; ok && v != nil && !isUnknown(v) {
			continue
		}
		v, ok := q[k]
		if !ok {
			continue
		}
		if out == nil {
			out = make(map[string]any, len(st)+3)
			for kk, vv := range st {
				out[kk] = vv
			}
		}
		out[k] = v
	}
	if out == nil {
		return st
	}
	return out
}

// quotaChargeStatus is the Pod status the captured quota charge
// (scenarioQuotaComputeCharge, bound to this Pod) records: the phase and the
// container status lists, each only when the capture marks it complete. Its
// container statuses carry names and resources, not states, so a listed
// container stays undecided; the phase and an absent container decide.
func quotaChargeStatus(pod *observation.Resource) map[string]any {
	f, _ := pod.Supplement.Fields["scenarioQuotaComputeCharge"].(map[string]any)
	if strOf(f["state"]) != "PRESENT" {
		return nil
	}
	fields, _ := get(f, "value", "fields").(map[string]any)
	complete := map[string]bool{}
	for _, c := range asAnyList(get(f, "value", "complete_fields")) {
		complete[strOf(c)] = true
	}
	if fields == nil || !complete["status.phase"] {
		return nil
	}
	phase, ok := fields["status.phase"].(string)
	if !ok || phase == "" {
		return nil
	}
	st := map[string]any{"phase": phase}
	for _, k := range []string{"containerStatuses", "initContainerStatuses"} {
		if l, ok := fields["status."+k].([]any); ok && complete["status."+k] {
			st[k] = l
		}
	}
	return st
}

// ContainerRunState classifies one regular container of an observed Pod.
func ContainerRunState(pod *observation.Resource, container string) string {
	spec := PodSpec(pod)
	switch nn := get(spec, "nodeName").(type) {
	case nil:
		if spec != nil {
			return RunNotRunning // not scheduled
		}
	case string:
		if nn == "" {
			return RunNotRunning
		}
	default:
		return RunUnresolved // nodeName not observed
	}
	st := PodStatus(pod)
	if st == nil {
		return RunUnresolved
	}
	phase, _ := st["phase"].(string)
	if phase == "Succeeded" || phase == "Failed" {
		return RunNotRunning
	}
	// A native sidecar reports in initContainerStatuses and always
	// restarts; a regular container follows the Pod's restartPolicy
	statusKey, policy := "containerStatuses", strOf(spec["restartPolicy"])
	if policy == "" {
		policy = "Always" // the API default
	}
	if isNativeSidecar(spec, container) {
		statusKey, policy = "initContainerStatuses", "Always"
	}
	if list, ok := st[statusKey].([]any); ok {
		for _, raw := range list {
			cs, _ := raw.(map[string]any)
			if strOf(cs["name"]) != container {
				continue
			}
			state, ok := cs["state"].(map[string]any)
			if !ok || isUnknown(state) {
				break
			}
			if _, running := state["running"]; running {
				return RunRunning
			}
			// A waiting container of a live Pod is (re)started by the
			// kubelet; a terminated one is restarted unless the restart
			// policy keeps it stopped (Never, or OnFailure after exit 0)
			if _, w := state["waiting"]; w {
				return RunUnresolved
			}
			if t, ok := state["terminated"].(map[string]any); ok {
				code, known := wire.AsInt64(t["exitCode"])
				switch {
				case policy == "Never", policy == "OnFailure" && known && code == 0:
					return RunNotRunning
				}
				return RunUnresolved
			}
			break
		}
		if !containsContainer(list, container) {
			return RunNotRunning // the kubelet reports every started container
		}
	}
	conds := map[string]string{}
	if list, ok := st["conditions"].([]any); ok {
		for _, raw := range list {
			c, _ := raw.(map[string]any)
			if t, s := strOf(c["type"]), strOf(c["status"]); t != "" && s != "" {
				conds[t] = s
			}
		}
	}
	switch {
	case conds["PodScheduled"] == "False", conds["Initialized"] == "False":
		return RunNotRunning
	case phase == "Running" && conds["ContainersReady"] == "True":
		return RunRunning
	}
	return RunUnresolved
}

// podRunSummary reports whether some regular container of the pod runs
// (running) and whether some may run (live: running or unresolved).
func podRunSummary(pod *observation.Resource) (running, live bool) {
	cs := RunningContainerSpecs(PodSpec(pod))
	if len(cs) == 0 {
		return false, true // containers not observed: undecided
	}
	for _, cm := range cs {
		switch ContainerRunState(pod, strOf(cm["name"])) {
		case RunRunning:
			running, live = true, true
		case RunUnresolved:
			live = true
		}
	}
	return running, live
}

func containsContainer(list []any, name string) bool {
	for _, raw := range list {
		if cs, _ := raw.(map[string]any); strOf(cs["name"]) == name {
			return true
		}
	}
	return false
}

// runObserved is the `observed` value of an execution row for a run state.
func runObserved(state string) any {
	if state == RunRunning {
		return true
	}
	return RunUnresolved
}
