package facts

import (
	"strings"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
)

func init() {
	Register("facts.external_service_exposures", externalServiceExposures)
}

// externalServiceExposures (KubeSeek-065): one row per Service port that is
// reachable from outside the cluster through Kubernetes Service exposure —
// a node port (type NodePort, or LoadBalancer allocating node ports), a
// provisioned load balancer ingress, or a spec.externalIPs address — with
// the facts.service_endpoints fields of that port (backend pods). A ClusterIP
// Service without externalIPs gives no row (it is not exposed).
//
// Entry addresses are recorded when observed (Node status.addresses, Service
// status.loadBalancer, or the network.external_endpoints dataset); a node
// port opens on every node's addresses (kube-proxy default), so an
// unobserved address list does not remove the entry. Whether the attacker's
// location reaches those addresses is outside the cluster
// (EXTERNAL_NETWORK_FILTER).
func externalServiceExposures(env *Env) Result {
	base := serviceEndpoints(env)
	byRef := map[string][]map[string]any{}
	for _, r := range base.Rows {
		ref, _ := r["service_ref"].(map[string]any)
		k := strOf(ref["namespace"]) + "/" + strOf(ref["name"])
		byRef[k] = append(byRef[k], r)
	}
	nodeAddrs, addrsObserved := nodeAddresses(env)
	lbDataset := datasetLBIngress(env)
	var rows []map[string]any
	for _, s := range env.Index.Kind("Service") {
		spec, _ := get(s.Properties, "spec").(map[string]any)
		typ := strOf(spec["type"])
		externalIPs := asAnyList(spec["externalIPs"])
		if typ != "NodePort" && typ != "LoadBalancer" && len(externalIPs) == 0 {
			continue
		}
		etp := strOf(spec["externalTrafficPolicy"])
		if etp == "" {
			etp = "Cluster" // API default for NodePort and LoadBalancer
		}
		var lb []any
		lbObserved := false
		lbInternal := false
		if typ == "LoadBalancer" {
			lbInternal = awsLoadBalancerInternal(s.Properties)
			if st := serviceStatus(s); st != nil {
				lbObserved = true
				lb = asAnyList(get(st, "loadBalancer", "ingress"))
			}
			if rows, ok := lbDataset[s.Ref.UID]; ok {
				lbObserved = true
				lb = rows
			}
		}
		ports := asAnyList(spec["ports"])
		for i, pt := range ports {
			pm, _ := pt.(map[string]any)
			var row map[string]any
			for _, b := range byRef[s.Ref.Namespace+"/"+s.Ref.Name] {
				if b["port"] == pm["port"] && strOf(b["protocol"]) == protoOf(pm) {
					row = copyRow(b)
				}
			}
			if row == nil {
				continue
			}
			var entries []any
			if np := pm["nodePort"]; np != nil && (typ == "NodePort" || typ == "LoadBalancer") {
				entries = append(entries, map[string]any{"kind": "NODE_PORT", "node_port": np})
			}
			for _, in := range lb {
				entries = append(entries, map[string]any{"kind": "LOAD_BALANCER_INGRESS", "ingress": in})
			}
			for _, ip := range externalIPs {
				entries = append(entries, map[string]any{"kind": "SERVICE_EXTERNAL_IP", "address": ip})
			}
			row["service_type"] = typ
			row["port_index"] = int64(i)
			row["entry_points"] = nonNil(entries)
			row["external_traffic_policy"] = etp
			row["load_balancer_status_observed"] = lbObserved
			row["load_balancer_internal"] = lbInternal
			row["load_balancer_source_ranges"] = nonNil(asAnyList(spec["loadBalancerSourceRanges"]))
			row["node_addresses"] = nonNil(nodeAddrs)
			row["node_addresses_observed"] = addrsObserved
			rows = append(rows, row)
		}
	}
	if !base.Complete {
		return Incomplete("INPUT_MISSING", base.Reason, rows...)
	}
	return Complete(rows...)
}

// serviceStatus is a Service's observed status: the inventory object, else
// the supplement's CEL input object (as PodStatus reads a Pod's).
func serviceStatus(s *observation.Resource) map[string]any {
	if st, ok := get(s.Properties, "status").(map[string]any); ok && !isUnknown(st) {
		return st
	}
	if s.Supplement != nil {
		f, _ := s.Supplement.Fields["scenarioCELInput"].(map[string]any)
		if strOf(f["state"]) == "PRESENT" {
			if st, ok := get(f, "value", "object", "status").(map[string]any); ok && !isUnknown(st) {
				return st
			}
		}
	}
	return nil
}

func protoOf(pm map[string]any) string {
	if p := strOf(pm["protocol"]); p != "" {
		return p
	}
	return "TCP"
}

func copyRow(r map[string]any) map[string]any {
	out := make(map[string]any, len(r)+8)
	for k, v := range r {
		out[k] = v
	}
	return out
}

// nodeAddresses lists the observed node addresses (inventory Node
// status.addresses, else NODE_ADDRESS rows of network.external_endpoints).
// observed is false when no source gives them.
func nodeAddresses(env *Env) ([]any, bool) {
	var out []any
	observed := false
	for _, n := range env.Index.Kind("Node") {
		addrs, ok := get(n.Properties, "status", "addresses").([]any)
		if !ok {
			continue
		}
		observed = true
		for _, a := range addrs {
			am, _ := a.(map[string]any)
			out = append(out, map[string]any{"node_ref": n.Ref.Wire(), "type": am["type"], "address": am["address"]})
		}
	}
	if observed {
		return out, true
	}
	for _, it := range externalEndpointRows(env) {
		if strOf(it["endpoint_kind"]) != "NODE_ADDRESS" {
			continue
		}
		observed = true
		out = append(out, map[string]any{"node_uid": it["node_uid"], "type": it["address_type"], "address": get(it, "address", "value")})
	}
	return out, observed
}

// datasetLBIngress: LOAD_BALANCER_INGRESS rows of network.external_endpoints
// by Service UID.
func datasetLBIngress(env *Env) map[string][]any {
	out := map[string][]any{}
	for _, it := range externalEndpointRows(env) {
		if strOf(it["endpoint_kind"]) != "LOAD_BALANCER_INGRESS" {
			continue
		}
		uid := strOf(get(it, "service_ref", "uid"))
		out[uid] = append(out[uid], map[string]any{"ip": get(it, "address", "value"), "hostname": get(it, "hostname", "value"),
			"ipMode": it["ip_mode"]})
	}
	return out
}

// externalEndpointRows reads the resolved items of the
// network.external_endpoints dataset.
func externalEndpointRows(env *Env) []map[string]any {
	ds, _ := get(env.Ctx.Snapshot.Doc, "datasets", "network.external_endpoints").(map[string]any)
	var out []map[string]any
	for _, it := range asAnyList(ds["items"]) {
		m, _ := it.(map[string]any)
		if strOf(get(m, "resolution", "status")) == "resolved" {
			out = append(out, m)
		}
	}
	return out
}

// awsLoadBalancerInternal reports whether allow-listed AWS load balancer
// annotations prove the Service is internal-only (not reachable from the
// internet).
//
// Only the AWS Load Balancer Controller reads aws-load-balancer-scheme; the
// default cloud-provider-aws controller ignores it and honors only
// aws-load-balancer-internal. Therefore scheme=internal (or the controller's
// internal default) is trusted only when aws-load-balancer-type proves the
// AWS Load Balancer Controller handles the Service ("external" or "nlb-ip").
// Without that controller evidence, only aws-load-balancer-internal=true (or
// legacy 0.0.0.0/0) marks it internal, and an explicit scheme=internet-facing
// always keeps it external.
func awsLoadBalancerInternal(props map[string]any) bool {
	ann, _ := get(props, "metadata", "annotations").(map[string]any)
	if ann == nil {
		return false
	}
	scheme := strings.ToLower(strings.TrimSpace(strOf(ann["service.beta.kubernetes.io/aws-load-balancer-scheme"])))
	if scheme == "internet-facing" {
		return false
	}
	internal := strings.ToLower(strings.TrimSpace(strOf(ann["service.beta.kubernetes.io/aws-load-balancer-internal"])))
	lbType := strings.ToLower(strings.TrimSpace(strOf(ann["service.beta.kubernetes.io/aws-load-balancer-type"])))
	if lbType == "external" || lbType == "nlb-ip" {
		if scheme != "" {
			return scheme == "internal"
		}
		return internal == "" || internal == "true" || internal == "0.0.0.0/0"
	}
	return internal == "true" || internal == "0.0.0.0/0"
}
