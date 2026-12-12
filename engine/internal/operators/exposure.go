package operators

import (
	"net"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
)

func init() {
	Register("network.externally_reachable", externallyReachable)
}

// externallyReachable (KubeSeek-065): a client outside the cluster, without
// Kubernetes credentials, reaches a backend Pod of an exposed Service port
// (facts.external_service_exposures row).
//
//   - Entry: a node port (open on every node, kube-proxy default), a
//     provisioned load balancer ingress or a Service externalIP. A load
//     balancer restricted by loadBalancerSourceRanges admits only those
//     sources; the attacker's address is unknown, so that entry alone is
//     undecided unless a range covers every address.
//   - Backends: a ready backend Pod on its target port (serviceFlow's
//     routability rules). externalTrafficPolicy Local keeps the client
//     address; Cluster rewrites it to a node address for the policy check, and
//     whether a NetworkPolicy sees the client or the node address is
//     implementation-defined (NetworkPolicy specification): Cluster is
//     decided only when both views agree.
//   - Route outside the cluster (firewalls, security groups, nodePortAddresses
//     filters, the internet path) is not observable: only the
//     EXTERNAL_NETWORK_FILTER core default bridges it.
func externallyReachable(env Env, args map[string]any) *evaluate.Result {
	oc := ctxOf(env)
	ix := facts.IndexOf(oc)
	src, ok := endOf(ix, args["source"])
	if !ok || !src.external {
		return evaluate.Decided(false, "source_not_external", nil)
	}
	svc, _ := args["target"].(map[string]any)
	if svc == nil {
		return evaluate.Unresolved(evaluate.StatusInputInvalid, "exposure_argument_invalid", nil)
	}
	entry := exposureEntry(svc)
	if entry.Value == evaluate.False {
		return entry
	}
	proto := str(svc["protocol"])
	if proto == "" {
		proto = "TCP"
	}
	cluster := str(svc["external_traffic_policy"]) != "Local"
	reach := externalBackends(oc, ix, svc, proto, cluster)
	r := evaluate.All([]evaluate.Lazy{
		{Eval: func() *evaluate.Result { return entry }},
		{Eval: func() *evaluate.Result { return reach }},
	})
	if r.Value != evaluate.True {
		return r
	}
	d := map[string]any{"service": svc["service_ref"], "port": svc["port"], "entry": entry.Details,
		"external_traffic_policy": svc["external_traffic_policy"]}
	if a := assumed(env, "EXTERNAL_NETWORK_FILTER", "external_service_reachable", d); a != nil {
		return carryAssumptions(reach, a)
	}
	return evaluate.Unresolved(evaluate.StatusInputMissing, "external_route_not_observed", d)
}

func carryAssumptions(from, to *evaluate.Result) *evaluate.Result {
	for _, a := range from.Assumptions {
		if !has(to.Assumptions, a) {
			to.Assumptions = append(to.Assumptions, a)
		}
	}
	return to
}

// exposureEntry: some entry point of the exposure admits an unknown external
// client.
func exposureEntry(svc map[string]any) *evaluate.Result {
	internalLB := svc["load_balancer_internal"] == true
	entries := asList(svc["entry_points"])
	if len(entries) == 0 {
		if str(svc["service_type"]) == "LoadBalancer" {
			if internalLB {
				return evaluate.Decided(false, "load_balancer_internal", nil)
			}
			if svc["load_balancer_status_observed"] != true {
				return evaluate.Unresolved(evaluate.StatusInputMissing, "load_balancer_status_not_observed", nil)
			}
		}
		return evaluate.Decided(false, "no_external_entry_point", nil)
	}
	ranges := strs(svc["load_balancer_source_ranges"])
	openToAll := len(ranges) == 0
	for _, c := range ranges {
		if c == "0.0.0.0/0" || c == "::/0" {
			openToAll = true
		}
	}
	undecided := ""
	sawInternalLB := false
	for _, e := range entries {
		em, _ := e.(map[string]any)
		switch str(em["kind"]) {
		case "NODE_PORT", "SERVICE_EXTERNAL_IP":
			return evaluate.Decided(true, "service_entry_open", map[string]any{"entry": em})
		case "LOAD_BALANCER_INGRESS":
			if internalLB {
				sawInternalLB = true
				continue
			}
			if openToAll {
				return evaluate.Decided(true, "service_entry_open", map[string]any{"entry": em})
			}
			undecided = "load_balancer_source_ranges_restrict_unknown_client"
		}
	}
	if undecided == "" && sawInternalLB {
		return evaluate.Decided(false, "load_balancer_internal", nil)
	}
	if undecided == "" {
		undecided = "external_entry_kind_unknown"
	}
	return evaluate.Unresolved(evaluate.StatusInputMissing, undecided, map[string]any{"source_ranges": strsAny(ranges)})
}

// externalBackends: some backend Pod of the Service port admits the
// external client's connection (Local) or both the client's and a node's
// address (Cluster, source rewrite before or after policy is undefined).
func externalBackends(oc *observation.Context, ix *facts.Index, svc map[string]any, proto string, cluster bool) *evaluate.Result {
	backends, _ := svc["backend_pods"].([]any)
	if svc["has_selector"] != true {
		// a selector-less Service routes to Endpoints addresses; external
		// exposure of those is not modelled
		return evaluate.Unresolved(evaluate.StatusInputMissing, "external_exposure_without_selector_not_modelled", nil)
	}
	if len(backends) == 0 {
		if ok, why := ix.CollectionComplete("Pod"); !ok {
			return evaluate.Unresolved(evaluate.StatusInputMissing, why, nil)
		}
		return evaluate.Decided(false, "service_has_no_backend_pods", nil)
	}
	publishNotReady := false
	if sref := refOf(svc["service_ref"]); sref != nil {
		if s := ix.Find("Service", str(sref["namespace"]), str(sref["name"])); s != nil {
			publishNotReady = get(s.Properties, "spec", "publishNotReadyAddresses") == true
		}
	}
	client := flowEnd{external: true}
	var ops []evaluate.Lazy
	for _, b := range backends {
		ref, _ := b.(map[string]any)
		ops = append(ops, evaluate.Lazy{Eval: func() *evaluate.Result {
			dst, ok := endOf(ix, map[string]any{"pod_ref": ref})
			if !ok {
				return evaluate.Unresolved(evaluate.StatusInputMissing, "backend_pod_not_observed", nil)
			}
			if r := backendRoutable(dst, publishNotReady); r != nil {
				return r
			}
			port, ok := backendPort(dst, svc["target_port"])
			if !ok {
				return evaluate.Unresolved(evaluate.StatusInputMissing, "target_port_unresolved", nil)
			}
			d := map[string]any{"backend": ref, "port": port, "protocol": proto}
			v := FlowAllowed(oc, client, dst, port, proto)
			if !cluster || v.v == evaluate.Unknown {
				return v.result(d)
			}
			// Cluster: the node forwarding the connection may rewrite the
			// source to its own address before the policy sees it
			for _, n := range ix.Kind("Node") {
				w := FlowAllowed(oc, snatSource(n), dst, port, proto)
				if w.v != v.v {
					d["node"] = n.Ref.Wire()
					return verdict{v: evaluate.Unknown, reason: "external_traffic_policy_cluster_source_rewrite_undefined:" + v.reason + "|" + w.reason}.result(d)
				}
			}
			return v.result(d)
		}})
	}
	return evaluate.Any(ops)
}

// snatSource is a node's address as a policy peer: its observed InternalIP,
// else an address outside the pod network that was not observed (it matches
// no pod selector, like an external client).
func snatSource(n *observation.Resource) flowEnd {
	for _, a := range asList(get(n.Properties, "status", "addresses")) {
		am, _ := a.(map[string]any)
		if str(am["type"]) == "InternalIP" {
			if ip := net.ParseIP(str(am["address"])); ip != nil {
				return flowEnd{nodeTarget: true, ip: ip}
			}
		}
	}
	return flowEnd{external: true}
}
