package facts

import (
	"strings"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

func init() {
	Register("facts.execution_candidates", executionCandidates)
	Register("facts.executions", observedExecutions)
}

var workloadResources = map[string]bool{"pods": true, "deployments": true, "daemonsets": true, "statefulsets": true,
	"replicasets": true, "jobs": true, "cronjobs": true, "replicationcontrollers": true}

// executionCandidates implements facts.execution_candidates: the
// executions a hypothetical state would start because of the workload
// requests applied to it. One row per (request, node); the node choice is
// left to scheduling.allowed. Rows carry the request fingerprint.
func executionCandidates(env *Env) Result {
	if !env.State.Hypothetical {
		return Complete()
	}
	nodes := env.Index.Kind("Node")
	complete, reason := env.Index.CollectionComplete("Node")
	if ok, why := HypotheticalModeled(env); !ok {
		complete, reason = false, why
	}
	var rows []map[string]any
	for _, req := range env.State.Applied {
		if row, ok := staticExecutionCandidates(env, req); ok {
			rows = append(rows, row)
			continue
		}
		if row, ok := runtimeExecutionCandidates(env, req); ok {
			rows = append(rows, row)
			continue
		}
		if !workloadResources[strOf(req["resource"])] {
			continue
		}
		var spec map[string]any
		var parentRef map[string]any
		switch strOf(req["verb"]) {
		case "create":
			body, _ := req["body"].(map[string]any)
			spec = templateSpec(body, strOf(req["resource"]))
			parentRef = workloadRef(env, req)
		case "patch", "update":
			w, ts, ok := patchedTemplate(env, req)
			if !ok {
				continue // HypotheticalModeled already marks the domain incomplete
			}
			spec, parentRef = ts, w.Ref.Wire()
		default:
			continue
		}
		if spec == nil {
			continue
		}
		ns := strOf(req["namespace"])
		name := strOf(req["name"])
		sa := strOf(spec["serviceAccountName"])
		if sa == "" {
			sa = "default"
		}
		if name == "" {
			// a controller's Pod is named by generateName
			name = strings.TrimSuffix(strOf(get(req, "body", "metadata", "generateName")), "-")
		}
		for _, n := range nodes {
			podName := name
			if strOf(req["resource"]) != "pods" || strOf(req["name"]) == "" {
				podName = name + "-" + wire.MustDigest(map[string]any{"n": n.Ref.UID, "r": req["fingerprint"]})[:8]
			}
			podRef := map[string]any{"cluster_id": env.Ctx.Snapshot.ClusterID, "apiVersion": "v1", "kind": "Pod", "namespace": ns, "name": podName, "uid": ""}
			containers, _ := spec["containers"].([]any)
			cname := ""
			if len(containers) > 0 {
				cname = strOf(get(containers[0].(map[string]any), "name"))
			}
			// a container added by an attacker-controlled webhook is
			// the execution the attacker defines in that Pod
			for _, c := range containers {
				if cm, _ := c.(map[string]any); strOf(cm["name"]) == InjectedContainer {
					cname = InjectedContainer
				}
			}
			rows = append(rows, map[string]any{
				"candidate_id":        wire.MustDigest(map[string]any{"req": req["fingerprint"], "node": n.Ref.UID}),
				"request_fingerprint": req["fingerprint"],
				"resource_ref":        podRef, "pod_ref": podRef, "node_ref": n.Ref.Wire(), "namespace": ns,
				"container_ref":      map[string]any{"name": cname},
				"serviceaccount_ref": map[string]any{"cluster_id": env.Ctx.Snapshot.ClusterID, "apiVersion": "v1", "kind": "ServiceAccount", "namespace": ns, "name": sa, "uid": saUID(env, ns, sa)},
				"pod_spec":           spec, "workload_resource": req["resource"],
				"workload_ref": parentRef,
				"network_position": map[string]any{"kind": "POD_NETWORK", "pod_ref": podRef, "namespace": ns, "node_name": n.Ref.Name,
					"resource_ref": podRef, "attacker_defined": true, "hypothetical": true},
				"attacker_defined": true, "hypothetical": true, "execution_verified": false,
			})
			if strOf(req["resource"]) == "cronjobs" {
				rows[len(rows)-1]["schedule_ref"] = parentRef
			}
		}
	}
	if !complete {
		return Incomplete("INPUT_MISSING", reason, rows...)
	}
	return Complete(rows...)
}

func saUID(env *Env, ns, name string) string {
	if sa := env.Index.Find("ServiceAccount", ns, name); sa != nil {
		return sa.Ref.UID
	}
	return ""
}

// templateSpec returns the pod spec a workload body creates.
func templateSpec(body map[string]any, resource string) map[string]any {
	spec, _ := body["spec"].(map[string]any)
	switch resource {
	case "pods":
		return spec
	case "cronjobs":
		s, _ := get(spec, "jobTemplate", "spec", "template", "spec").(map[string]any)
		return s
	default:
		s, _ := get(spec, "template", "spec").(map[string]any)
		return s
	}
}

// KubeletEndpoint is the kubelet endpoint of a node: the port the
// Node status reports (status.daemonEndpoints.kubeletEndpoint.Port), else
// the port of the node's captured kubelet configuration, else the kubelet
// default 10250 (port_basis says which).
func KubeletEndpoint(env *Env, node *observation.Resource, nodeRef map[string]any) map[string]any {
	port, basis := int64(10250), "kubelet_default"
	if node != nil {
		if p, ok := wire.AsInt64(get(node.Properties, "status", "daemonEndpoints", "kubeletEndpoint", "Port")); ok && p > 0 {
			port, basis = p, "node_status"
		} else if node.Supplement != nil {
			f, _ := node.Supplement.Fields["scenarioCapturedKubeletConfiguration"].(map[string]any)
			if strOf(f["state"]) == "PRESENT" && strOf(get(f, "value", "field_states", "port")) == "PRESENT" {
				if p, ok := wire.AsInt64(get(f, "value", "settings", "port")); ok && p > 0 {
					port, basis = p, "kubelet_configuration"
				}
			}
		}
	}
	return map[string]any{"node_ref": nodeRef, "port": port, "protocol": "TCP", "port_basis": basis}
}

// observedExecutions implements facts.executions: running
// containers of observed Pods with their kubelet endpoint.
func observedExecutions(env *Env) Result {
	var rows []map[string]any
	for _, pod := range env.Index.Kind("Pod") {
		spec := PodSpec(pod)
		nodeName := strOf(get(spec, "nodeName"))
		node := env.Index.Find("Node", "", nodeName)
		var nodeRef map[string]any
		if node != nil {
			nodeRef = node.Ref.Wire()
		} else {
			nodeRef = map[string]any{"cluster_id": env.Ctx.Snapshot.ClusterID, "apiVersion": "v1", "kind": "Node", "namespace": "", "name": nodeName, "uid": ""}
		}
		for _, c := range RunningContainerSpecs(spec) { // native sidecars run too
			cname := strOf(c["name"])
			run := ContainerRunState(pod, cname)
			if run == RunNotRunning {
				continue // a confirmed non-running container is no execution
			}
			rows = append(rows, map[string]any{
				"resource_ref": pod.Ref.Wire(), "pod_ref": pod.Ref.Wire(), "node_ref": nodeRef,
				"container_ref":    map[string]any{"name": cname, "pod_uid": pod.Ref.UID},
				"kubelet_endpoint": KubeletEndpoint(env, node, nodeRef),
				"namespace":        pod.Ref.Namespace, "serviceaccount_ref": map[string]any{"namespace": pod.Ref.Namespace, "name": ServiceAccountOf(pod)},
				"pod_spec": spec, "observed": runObserved(run), "run_state": run, "execution_verified": false,
				"network_position": map[string]any{"kind": "POD_NETWORK", "pod_ref": pod.Ref.Wire(), "namespace": pod.Ref.Namespace,
					"node_name": nodeName, "resource_ref": pod.Ref.Wire()},
			})
		}
	}
	// In a hypothetical state the Pods of the workloads its requests
	// created run too (one candidate placement per node); each of their
	// containers is an execution the attacker defined
	modeled := true
	if env.State.Hypothetical {
		cands := executionCandidates(env)
		if !cands.Complete {
			modeled = false
		}
		for _, c := range cands.Rows {
			spec, _ := c["pod_spec"].(map[string]any)
			nodeRef, _ := c["node_ref"].(map[string]any)
			containers, _ := spec["containers"].([]any)
			for _, ct := range containers {
				cname := strOf(get(ct.(map[string]any), "name"))
				row := make(map[string]any, len(c)+2)
				for k, v := range c {
					row[k] = v
				}
				row["container_ref"] = map[string]any{"name": cname, "pod_uid": ""}
				row["kubelet_endpoint"] = KubeletEndpoint(env, env.Index.Find("Node", "", strOf(nodeRef["name"])), nodeRef)
				rows = append(rows, row)
			}
		}
	}
	if ok, why := env.Index.CollectionComplete("Pod"); !ok {
		return Incomplete("INPUT_MISSING", why, rows...)
	}
	if !modeled {
		_, why := HypotheticalModeled(env)
		if why == "" {
			why = "hypothetical_executions_incomplete"
		}
		return Incomplete("INPUT_MISSING", why, rows...)
	}
	return Complete(rows...)
}

// NodeReady reports the observed Ready condition of a Node: "True",
// "False", "Unknown" or "" when not observed.
func NodeReady(env *Env, name string) string {
	n := env.Index.Find("Node", "", name)
	if n == nil {
		return ""
	}
	conds, _ := get(n.Properties, "status", "conditions").([]any)
	for _, c := range conds {
		cm, _ := c.(map[string]any)
		if strOf(cm["type"]) == "Ready" {
			return strOf(cm["status"])
		}
	}
	return ""
}

var _ = strings.TrimSpace

// HypotheticalModeled reports whether every request applied to a
// hypothetical state is fully resolved and of a kind the workload
// producers model. A producer must not claim a complete (possibly empty)
// domain over a state it cannot reproduce: unresolved request fields and
// unmodeled workload mutations (update/patch/delete of workloads, which
// recreate pods) leave the domain incomplete.
func HypotheticalModeled(env *Env) (bool, string) {
	for _, req := range env.State.Applied {
		if hasUnresolved(req) {
			return false, "hypothetical_request_unresolved"
		}
		res := strOf(req["resource"])
		if !workloadResources[res] {
			continue
		}
		switch strOf(req["verb"]) {
		case "create":
		case "patch", "update":
			if _, _, ok := patchedTemplate(env, req); !ok {
				return false, "workload_mutation_not_modeled:" + strOf(req["verb"]) + "/" + res
			}
		default:
			return false, "workload_mutation_not_modeled:" + strOf(req["verb"]) + "/" + res
		}
	}
	return true, ""
}

func hasUnresolved(v any) bool {
	switch x := v.(type) {
	case map[string]any:
		if _, ok := x["$unresolved"]; ok {
			return true
		}
		for _, e := range x {
			if hasUnresolved(e) {
				return true
			}
		}
	case []any:
		for _, e := range x {
			if hasUnresolved(e) {
				return true
			}
		}
	}
	return false
}

// workloadRef is the reference of the object a create request makes.
func workloadRef(env *Env, req map[string]any) map[string]any {
	body, _ := req["body"].(map[string]any)
	kind := strOf(body["kind"])
	api := strOf(body["apiVersion"])
	return map[string]any{"cluster_id": env.Ctx.Snapshot.ClusterID, "apiVersion": api, "kind": kind,
		"namespace": strOf(req["namespace"]), "name": strOf(req["name"]), "uid": ""}
}

func init() { Register("facts.schedule_candidates", scheduleCandidates) }

// scheduleCandidates: schedule definitions (CronJobs) created by
// the requests of a hypothetical state, with their pod template.
func scheduleCandidates(env *Env) Result {
	if !env.State.Hypothetical {
		return Complete()
	}
	ok, why := HypotheticalModeled(env)
	var rows []map[string]any
	for _, req := range env.State.Applied {
		if strOf(req["verb"]) != "create" || strOf(req["resource"]) != "cronjobs" {
			continue
		}
		body, _ := req["body"].(map[string]any)
		spec, _ := body["spec"].(map[string]any)
		row := map[string]any{
			"resource_ref": workloadRef(env, req), "request_fingerprint": req["fingerprint"],
			"schedule": spec["schedule"], "suspend": spec["suspend"],
			"template": get(spec, "jobTemplate", "spec", "template"), "creator": req["subject"],
			"namespace": req["namespace"], "attacker_defined": true, "hypothetical": true,
		}
		if tz, ok := spec["timeZone"]; ok {
			row["time_zone"] = tz // schedule.configured checks it
		}
		rows = append(rows, row)
	}
	if !ok {
		return Incomplete("INPUT_MISSING", why, rows...)
	}
	return Complete(rows...)
}
