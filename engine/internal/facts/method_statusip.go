package facts

import (
	"sort"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

// statusIPRequests: Pod status IP redirection candidates (variant
// status_ip). For the operator and source of the binding, one row
// per (Service with a selector, non-terminating Pod it selects, Service
// port, status verb patch|update). The row names:
//   - targets.selected_pod: the Pod whose status.podIP/podIPs the operator
//     rewrites;
//   - targets.bound_service: the Service whose EndpointSlice controller
//     consumes the address;
//   - targets.controlled_receiver: the address the operator controls. Only
//     an observed position counts: the operator's own workload (source
//     POD_NETWORK). An external source gets an unapproved external
//     receiver placeholder, which the window check leaves undecided — the
//     external receiver assumption is approved for data exfiltration paths
//     only, not for this path.
//
// Candidates are never filtered by a verdict: RBAC, status
// validation, admission and the controller are evaluated by the checks.
func statusIPRequests(env *Env) Result {
	variant := strOf(env.Hints["variant"])
	op, _ := env.Hints["operator_ref"].(map[string]any)
	src, _ := env.Hints["source_ref"].(map[string]any)
	if op == nil || src == nil || variant == "" {
		return Incomplete("INPUT_MISSING", "method_request_range_unbounded")
	}
	if variant != "status_ip" {
		return Incomplete("ENGINE_UNSUPPORTED", "method_variant_not_implemented:status_ip/"+variant)
	}
	cid := env.Ctx.Snapshot.ClusterID
	receiver := statusIPReceiver(env, src)
	var rows []map[string]any
	for _, svc := range env.Index.Kind("Service") {
		spec, _ := get(svc.Properties, "spec").(map[string]any)
		sel, _ := spec["selector"].(map[string]any)
		if len(sel) == 0 || strOf(spec["type"]) == "ExternalName" {
			continue
		}
		ports, _ := spec["ports"].([]any)
		for _, pod := range env.Index.InNamespace("Pod", svc.Ref.Namespace) {
			if !labelsMatch(sel, pod.Labels) || PodTerminating(pod) {
				continue
			}
			for _, p := range ports {
				pm, _ := p.(map[string]any)
				port := map[string]any{"name": strOf(pm["name"]), "port": pm["port"], "protocol": protocolOf(pm),
					"target_port": pm["targetPort"]}
				for _, verb := range []string{"patch", "update"} {
					req := map[string]any{"verb": verb, "resource": "pods", "subresource": "status",
						"namespace": pod.Ref.Namespace, "name": pod.Ref.Name, "service": svc.Ref.Wire(), "port": port,
						"receiver": receiver}
					lineage := wire.MustDigest(map[string]any{"group": "status_ip", "variant": variant, "operator": op, "source": src, "request": req})
					rows = append(rows, map[string]any{"group_id": "status_ip", "variant": variant, "operator_ref": op, "source_ref": src,
						"status_verb": verb, "target_ref": pod.Ref.Wire(), "candidate_lineage": lineage,
						"candidate_ref":             map[string]any{"cluster_id": cid, "kind": "MethodCandidate", "name": lineage, "group_id": "status_ip"},
						"request_chain_fingerprint": wire.MustDigest(req),
						"port":                      port["port"], "protocol": port["protocol"], "service_port": port,
						"subjects": map[string]any{
							"endpointslice_controller": map[string]any{"kind": "Controller", "name": "endpointslice-controller",
								"component": ControllerManager},
							"client": map[string]any{"kind": "ServiceClients", "service_ref": svc.Ref.Wire()},
						},
						"targets": map[string]any{"selected_pod": pod.Ref.Wire(), "bound_service": svc.Ref.Wire(),
							"controlled_receiver": receiver},
					})
				}
			}
		}
	}
	sort.SliceStable(rows, func(i, j int) bool { return strOf(rows[i]["candidate_lineage"]) < strOf(rows[j]["candidate_lineage"]) })
	for _, k := range []string{"Service", "Pod"} {
		if ok, why := env.Index.CollectionComplete(k); !ok {
			return Incomplete("INPUT_MISSING", why, rows...)
		}
	}
	return Complete(rows...)
}

// statusIPReceiver is the address the operator controls from its source.
func statusIPReceiver(env *Env, src map[string]any) map[string]any {
	if strOf(src["kind"]) == "Pod" {
		if pod := env.Index.Find("Pod", strOf(src["namespace"]), strOf(src["name"])); pod != nil {
			r := map[string]any{"kind": "AttackerWorkload", "pod_ref": pod.Ref.Wire(), "basis": "OPERATOR_FOOTHOLD_POSITION"}
			if ip := PodIPOf(pod); ip != "" {
				r["address"] = ip
			}
			return r
		}
	}
	return map[string]any{"kind": "ExternalReceiver", "attacker_defined": true, "approved_for_path": false,
		"basis": "EXTERNAL_RECEIVER_NOT_APPROVED_FOR_PATH"}
}

// PodIPOf returns the observed primary pod IP ("" when not observed).
func PodIPOf(pod *observation.Resource) string {
	return strOf(get(PodStatus(pod), "podIP"))
}

// PodTerminating reports an observed deletionTimestamp.
func PodTerminating(pod *observation.Resource) bool {
	if get(pod.Properties, "metadata", "deletionTimestamp") != nil {
		return true
	}
	if pod.Supplement != nil {
		if f, _ := pod.Supplement.Fields["metadata.deletionTimestamp"].(map[string]any); strOf(f["state"]) == "PRESENT" {
			return true
		}
	}
	return false
}

func protocolOf(port map[string]any) string {
	if p := strOf(port["protocol"]); p != "" {
		return p
	}
	return "TCP"
}

// labelsMatch: every selector key equals the label (Service equality
// selector).
func labelsMatch(sel, labels map[string]any) bool {
	for k, v := range sel {
		if strOf(labels[k]) != strOf(v) {
			return false
		}
	}
	return true
}
