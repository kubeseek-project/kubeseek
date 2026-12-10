package facts

import "sort"

func init() {
	Register("facts.capture_scope_candidates", captureScopes)
	Register("facts.network_flow_candidates", networkFlows)
	generators["capture_visible_traffic"] = captureVisibleTraffic
}

// captureScopes: the network scopes a held execution could capture
// on — each observed Node's host network namespace (a hostNetwork container
// sees the node's interfaces, through which the node's Pod traffic passes).
// A container's own Pod namespace carries only its own traffic and is not a
// scope of this effect.
func captureScopes(env *Env) Result {
	cid := env.Ctx.Snapshot.ClusterID
	var rows []map[string]any
	for _, n := range env.Index.Kind("Node") {
		rows = append(rows, map[string]any{"kind": "CaptureScope", "scope": "NODE_HOST_NETWORK", "node_ref": n.Ref.Wire(),
			"capture_scope_ref": map[string]any{"cluster_id": cid, "apiVersion": "kubeseek.io/v1", "kind": "CaptureScope",
				"namespace": "", "name": n.Ref.Name + "-host-network", "uid": ""}})
	}
	if ok, why := env.Index.CollectionComplete("Node"); !ok {
		return Incomplete("INPUT_MISSING", why, rows...)
	}
	return Complete(rows...)
}

// flowsTo: the flows to the Pods on a node — one per (Service selecting a
// running, non-hostNetwork Pod on the node, Service port). The flows are
// the ones the cluster's own configuration makes (a Service routes to the
// Pod); whether traffic actually flows is not observed.
func flowsTo(env *Env, node string) []map[string]any {
	cid := env.Ctx.Snapshot.ClusterID
	var rows []map[string]any
	for _, svc := range env.Index.Kind("Service") {
		sel, _ := get(svc.Properties, "spec", "selector").(map[string]any)
		if len(sel) == 0 {
			continue
		}
		for _, pod := range env.Index.InNamespace("Pod", svc.Ref.Namespace) {
			spec := PodSpec(pod)
			if strOf(spec["nodeName"]) != node || spec["hostNetwork"] == true || !labelsMatch(sel, pod.Labels) ||
				strOf(get(PodStatus(pod), "phase")) != "Running" {
				continue
			}
			for _, p := range asSlice(get(svc.Properties, "spec", "ports")) {
				pm, _ := p.(map[string]any)
				name := svc.Ref.Namespace + "/" + svc.Ref.Name + ":" + strOfAny(pm["port"]) + "->" + pod.Ref.Name
				rows = append(rows, map[string]any{"kind": "NetworkFlow", "service_ref": svc.Ref.Wire(), "pod_ref": pod.Ref.Wire(),
					"node_name": node, "port": pm["port"], "target_port": pm["targetPort"], "protocol": protocolOf(pm),
					"app_protocol": pm["appProtocol"],
					"flow_ref": map[string]any{"cluster_id": cid, "apiVersion": "kubeseek.io/v1", "kind": "NetworkFlow",
						"namespace": svc.Ref.Namespace, "name": name, "uid": ""}})
			}
		}
	}
	sort.SliceStable(rows, func(i, j int) bool {
		return strOf(get(rows[i], "flow_ref", "name")) < strOf(get(rows[j], "flow_ref", "name"))
	})
	return rows
}

// statusUnresolvedBackend: a Pod a Service selects whose status was
// not collected may be running; flowsTo leaves it out, so the flow domain
// is not complete.
func statusUnresolvedBackend(env *Env) bool {
	for _, svc := range env.Index.Kind("Service") {
		sel, _ := get(svc.Properties, "spec", "selector").(map[string]any)
		if len(sel) == 0 {
			continue
		}
		for _, pod := range env.Index.InNamespace("Pod", svc.Ref.Namespace) {
			spec := PodSpec(pod)
			if strOf(spec["nodeName"]) != "" && spec["hostNetwork"] != true && labelsMatch(sel, pod.Labels) && PodStatus(pod) == nil {
				return true
			}
		}
	}
	return false
}

// networkFlows: every flow of flowsTo over the observed nodes; the
// flow_ref filter narrows it.
func networkFlows(env *Env) Result {
	var rows []map[string]any
	want, _ := env.Hints["flow_ref"].(map[string]any)
	for _, n := range env.Index.Kind("Node") {
		for _, f := range flowsTo(env, n.Ref.Name) {
			if want == nil || strOf(get(f, "flow_ref", "name")) == strOf(want["name"]) {
				rows = append(rows, f)
			}
		}
	}
	if statusUnresolvedBackend(env) {
		return Incomplete("INPUT_MISSING", "service_backend_pod_status_not_collected", rows...)
	}
	for _, k := range []string{"Service", "Pod", "Node"} {
		if ok, why := env.Index.CollectionComplete(k); !ok {
			return Incomplete("INPUT_MISSING", why, rows...)
		}
	}
	return Complete(rows...)
}

// captureVisibleTraffic: passively capture one flow to a Pod on the
// scope's node (one proposal per flow).
func captureVisibleTraffic(env *Env, target map[string]any) Result {
	node := ""
	for _, r := range captureScopes(env).Rows {
		if strOf(get(r, "capture_scope_ref", "name")) == strOf(target["name"]) {
			node = strOf(get(r, "node_ref", "name"))
		}
	}
	if node == "" {
		return Complete()
	}
	var rows []map[string]any
	for _, f := range flowsTo(env, node) {
		rows = append(rows, map[string]any{"action": "capture_visible_traffic", "target_ref": target, "flow_ref": f["flow_ref"],
			"system": "node-network", "operation": "capture_traffic",
			"body": map[string]any{"interface": "any", "mode": "passive", "filter": f["flow_ref"]}, "user_agent": "kubeseek-proposal"})
	}
	return Complete(rows...)
}
