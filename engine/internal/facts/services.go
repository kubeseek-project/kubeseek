package facts

import (
	"strconv"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

func init() {
	Register("context.discovery_requests", discoveryRequests)
	Register("facts.discovery_candidates", discoveryCandidates)
	Register("facts.service_endpoints", serviceEndpoints)
	generators["discover_internal_targets"] = discoverProposal
	generators["connect_internal_service"] = connectProposal
	Register("facts.service_routing_targets", serviceRoutingTargets)
	generators["change_service_routing"] = changeServiceRouting
	Register("facts.service_clients", serviceClients)
}

// serviceRoutingTargets: the objects that decide where Service traffic
// goes — Services (selector), Endpoints and EndpointSlices.
func serviceRoutingTargets(env *Env) Result {
	var rows []map[string]any
	complete, reason := true, ""
	for _, k := range []struct{ kind, group, resource string }{
		{"Service", "", "services"}, {"Endpoints", "", "endpoints"}, {"EndpointSlice", "discovery.k8s.io", "endpointslices"},
	} {
		if ok, why := env.Index.CollectionComplete(k.kind); !ok {
			complete, reason = false, why
		}
		for _, o := range env.Index.Kind(k.kind) {
			svc := o.Ref.Name
			if k.kind == "EndpointSlice" {
				if n := strOf(o.Labels["kubernetes.io/service-name"]); n != "" {
					svc = n
				}
			}
			rows = append(rows, map[string]any{"kind": "ServiceRoutingTarget", "resource_ref": o.Ref.Wire(),
				"api_group": k.group, "resource": k.resource, "namespace": o.Ref.Namespace,
				"service_ref": map[string]any{"cluster_id": env.Ctx.Snapshot.ClusterID, "apiVersion": "v1", "kind": "Service",
					"namespace": o.Ref.Namespace, "name": svc, "uid": ""}})
		}
	}
	if !complete {
		return Incomplete("INPUT_MISSING", reason, rows...)
	}
	return Complete(rows...)
}

// changeServiceRouting: redirect a routing object to an attacker
// receiver, by merge patch or full update.
func changeServiceRouting(env *Env, target map[string]any) Result {
	recv := map[string]any{"cluster_id": env.Ctx.Snapshot.ClusterID, "apiVersion": "kubeseek.io/v1",
		"kind": "ExternalReceiver", "namespace": "", "name": "attacker-receiver", "uid": ""}
	// one proposal per Service port the clients use: the receiver listens on
	// that port, so the redirected flow keeps port and protocol
	svcName := strOf(target["name"])
	if strOf(target["kind"]) == "EndpointSlice" {
		if o, _ := findInState(env, target); o != nil && strOf(o.Labels["kubernetes.io/service-name"]) != "" {
			svcName = strOf(o.Labels["kubernetes.io/service-name"])
		}
	}
	svc, known := findInState(env, map[string]any{"kind": "Service", "namespace": strOf(target["namespace"]), "name": svcName})
	if svc == nil {
		if known {
			return Complete()
		}
		return Incomplete("INPUT_MISSING", "service_not_observed")
	}
	ports, _ := get(svc.Properties, "spec", "ports").([]any)
	var rows []map[string]any
	for _, pt := range ports {
		pm, _ := pt.(map[string]any)
		for _, v := range []string{"patch", "update"} {
			p := map[string]any{"action": "change_service_routing", "target_ref": target, "verb": v,
				"body": map[string]any{"redirect_to": recv}, "receiver_ref": recv, "options": map[string]any{},
				"port": pm["port"], "protocol": protocolOf(pm), "service_port": pm,
				"user_agent": "kubeseek-proposal"}
			if v == "patch" {
				p["patch_type"] = "application/merge-patch+json"
			} else {
				p["patch_type"] = ""
			}
			rows = append(rows, p)
		}
	}
	return Complete(rows...)
}

// discoveryRequests: the two standard ways to learn in-cluster targets.
func discoveryRequests(env *Env) Result {
	cid := env.Ctx.Snapshot.ClusterID
	mk := func(name, method string) map[string]any {
		return map[string]any{"kind": "DiscoveryRequest", "method": method,
			"resource_ref": map[string]any{"cluster_id": cid, "apiVersion": "kubeseek.io/v1", "kind": "DiscoveryRequest", "namespace": "", "name": name, "uid": ""}}
	}
	return Complete(mk("dns-service-discovery", "DNS"), mk("api-service-list", "API"))
}

func discoverProposal(env *Env, target map[string]any) Result {
	method := "DNS"
	if strOf(target["name"]) == "api-service-list" {
		method = "API"
	}
	return Complete(map[string]any{"action": "discover_internal_targets", "target_ref": target, "system": method,
		"operation": "enumerate_services", "body": map[string]any{}, "method": method})
}

// discoveryCandidates: what a discovery request learns — the observed
// Services (names resolvable through cluster DNS or listable through the
// API).
//
// Only service enumeration is modelled. A step whose request is something
// else (a permission query, an unresolved request) learns something this
// producer does not know, so the knowledge is undecided — never an empty
// complete result, which would refute every target of the next step (as
// for KubeSeek-012/p001).
func discoveryCandidates(env *Env) Result {
	complete, reason := true, ""
	var refs []any
	services := func() []any {
		if refs != nil {
			return refs
		}
		svcs, done := kindInState(env, "Service")
		if !done {
			complete = false
			_, reason = env.Index.CollectionComplete("Service")
			if reason == "" {
				reason = "hypothetical_services_incomplete"
			}
		}
		refs = []any{}
		for _, s := range svcs {
			refs = append(refs, s.Ref.Wire())
		}
		return refs
	}
	var rows []map[string]any
	for _, k := range wire.SortedKeys(env.Requests) {
		req, ok := env.Requests[k].(map[string]any)
		if !ok {
			continue
		}
		if hasUnresolved(req) {
			complete, reason = false, "discovery_request_unresolved"
			continue
		}
		if req["operation"] == "list_rbac_bindings" {
			// A binding list shows the roles the bindings reference
			roleRefs, done, why := boundRoleRefs(env, req)
			if !done {
				complete, reason = false, why
			}
			rows = append(rows, map[string]any{"kind": "TargetKnowledge", "request_fingerprint": req["fingerprint"],
				"resource_refs": roleRefs, "method": req["method"]})
			continue
		}
		if req["operation"] == "self_subject_rules_review" {
			// The sender's own rules name the roles it may act on by name
			roleRefs, done, why := selfReviewRoleRefs(env, req)
			if !done {
				complete, reason = false, why
			}
			if roleRefs == nil {
				continue // the sender is not known: nothing is known of the answer
			}
			rows = append(rows, map[string]any{"kind": "TargetKnowledge", "request_fingerprint": req["fingerprint"],
				"resource_refs": roleRefs, "method": req["method"]})
			continue
		}
		if req["operation"] != "enumerate_services" {
			complete, reason = false, "discovery_request_not_modeled:"+strOf(req["operation"])
			continue
		}
		rows = append(rows, map[string]any{"kind": "TargetKnowledge", "request_fingerprint": req["fingerprint"],
			"resource_refs": services(), "method": req["system"]})
	}
	if len(env.Requests) == 0 {
		services() // no request: as before, the Service domain's completeness
	}
	if !complete {
		return Incomplete("INPUT_MISSING", reason, rows...)
	}
	return Complete(rows...)
}

// serviceEndpoints: one row per Service port with its backend pods
// (selector match in the namespace) and whether ready endpoints exist.
func serviceEndpoints(env *Env) Result {
	var rows []map[string]any
	complete := true
	for _, k := range []string{"Service", "Pod"} {
		if ok, _ := env.Index.CollectionComplete(k); !ok {
			complete = false
		}
	}
	for _, s := range env.Index.Kind("Service") {
		spec, _ := get(s.Properties, "spec").(map[string]any)
		sel, _ := spec["selector"].(map[string]any)
		var backends []any
		if len(sel) > 0 {
			for _, p := range env.Index.InNamespace("Pod", s.Ref.Namespace) {
				match := true
				for k, v := range sel {
					if p.Labels[k] != v {
						match = false
					}
				}
				if match {
					backends = append(backends, p.Ref.Wire())
				}
			}
		}
		ports, _ := spec["ports"].([]any)
		for _, pt := range ports {
			pm, _ := pt.(map[string]any)
			proto := strOf(pm["protocol"])
			if proto == "" {
				proto = "TCP"
			}
			target := pm["targetPort"]
			if target == nil {
				target = pm["port"]
			}
			row := map[string]any{"resource_ref": s.Ref.Wire(), "service_ref": s.Ref.Wire(), "port": pm["port"],
				"target_port": target, "protocol": proto, "namespace": s.Ref.Namespace,
				"backend_pods": nonNil(backends), "has_selector": len(sel) > 0, "cluster_ip": spec["clusterIP"]}
			if len(sel) == 0 {
				// A Service without a selector routes to the addresses of
				// its observed Endpoints object (same namespace and name)
				addrs, observed := endpointAddresses(env, s, strOf(pm["name"]), len(ports))
				row["endpoints_observed"] = observed
				row["endpoint_addresses"] = nonNil(addrs)
			}
			rows = append(rows, row)
		}
	}
	if !complete {
		return Incomplete("INPUT_MISSING", "service_or_pod_collection_incomplete", rows...)
	}
	return Complete(rows...)
}

// endpointAddresses reads the ready addresses of the Endpoints object of a
// selector-less Service for one Service port (matched by port name; a
// single-port Service takes the single endpoint port). Each address names
// the observed Pod it belongs to (targetRef, or a Pod with that IP), and
// whether that Pod uses the host network. It reports false when the
// Endpoints object or its subsets were not observed.
func endpointAddresses(env *Env, svc *observation.Resource, portName string, servicePorts int) ([]any, bool) {
	ep := env.Index.Find("Endpoints", svc.Ref.Namespace, svc.Ref.Name)
	if ep == nil {
		return nil, false
	}
	raw, present := ep.Properties["subsets"]
	if !present || raw == nil {
		return nil, true // an Endpoints object without subsets has no address
	}
	subsets, ok := raw.([]any)
	if !ok {
		return nil, false // subsets not observed (unknown or partial marker)
	}
	var out []any
	for _, s := range subsets {
		sm, _ := s.(map[string]any)
		var port any
		eports, _ := sm["ports"].([]any)
		for _, p := range eports {
			pm, _ := p.(map[string]any)
			if strOf(pm["name"]) == portName || (servicePorts == 1 && len(eports) == 1) {
				port = pm["port"]
			}
		}
		if port == nil {
			continue
		}
		addrs, _ := sm["addresses"].([]any) // notReadyAddresses do not serve
		for _, a := range addrs {
			am, _ := a.(map[string]any)
			ip := strOf(am["ip"])
			row := map[string]any{"ip": ip, "port": port}
			switch pod, node := endpointOwner(env, am, ip); {
			case node != nil:
				// a host-network address belongs to the node, not to one of
				// the host-network pods sharing it
				row["host_network"] = true
				row["node_ref"] = node.Ref.Wire()
			case pod != nil:
				row["pod_ref"] = pod.Ref.Wire()
			}
			out = append(out, row)
		}
	}
	return out, true
}

// endpointOwner attributes an endpoint address: the Pod its targetRef names
// (or the single non-host-network Pod with that IP), or the Node whose
// host-network pods carry that IP. Neither when the address is not
// attributable from observed objects.
func endpointOwner(env *Env, addr map[string]any, ip string) (*observation.Resource, *observation.Resource) {
	if tr, _ := addr["targetRef"].(map[string]any); strOf(tr["kind"]) == "Pod" {
		if p := env.Index.Find("Pod", strOf(tr["namespace"]), strOf(tr["name"])); p != nil {
			if get(PodSpec(p), "hostNetwork") != true {
				return p, nil
			}
		}
	}
	if ip == "" {
		return nil, nil
	}
	var pods []*observation.Resource
	var node *observation.Resource
	for _, p := range env.Index.Kind("Pod") {
		if PodIPOf(p) != ip || PodTerminating(p) {
			continue
		}
		if get(PodSpec(p), "hostNetwork") == true {
			n := env.Index.Find("Node", "", strOf(get(PodSpec(p), "nodeName")))
			if n == nil || (node != nil && node.Ref.UID != n.Ref.UID) {
				return nil, nil // inconsistent host attribution
			}
			node = n
			continue
		}
		pods = append(pods, p)
	}
	switch {
	case node != nil && len(pods) == 0:
		return nil, node
	case node == nil && len(pods) == 1:
		return pods[0], nil
	}
	return nil, nil
}

func nonNil(l []any) []any {
	if l == nil {
		return []any{}
	}
	return l
}

// connectProposal: one connection per Service port and per ingress peer
// selector that admits traffic to a backend pod (the attacker may place its
// workload to match any of them); a backend no ingress policy isolates
// admits every source (UnrestrictedIngressName).
func connectProposal(env *Env, target map[string]any) Result {
	var rows []map[string]any
	seen := map[string]bool{}
	for _, r := range serviceEndpoints(env).Rows {
		ref, _ := r["resource_ref"].(map[string]any)
		if strOf(ref["uid"]) != strOf(target["uid"]) || strOf(ref["name"]) != strOf(target["name"]) {
			continue
		}
		var selectors []any
		backends, _ := r["backend_pods"].([]any)
		for _, b := range backends {
			bm, _ := b.(map[string]any)
			pod := env.Index.Find("Pod", strOf(bm["namespace"]), strOf(bm["name"]))
			if pod == nil {
				continue
			}
			sels, isolated := ingressSelectorsFor(env, pod)
			if !isolated {
				selectors = append(selectors, unrestrictedPeer(env)["resource_ref"])
			}
			for _, s := range sels {
				selectors = append(selectors, s["resource_ref"])
			}
		}
		if len(selectors) == 0 {
			selectors = append(selectors, unrestrictedPeer(env)["resource_ref"])
		}
		for _, s := range selectors {
			sm, _ := s.(map[string]any)
			key := strconv.Quote(strOf(sm["name"])) + strconv.Quote(strOf(r["protocol"])) + strconv.Quote(strOfAny(r["port"]))
			if seen[key] {
				continue
			}
			seen[key] = true
			rows = append(rows, map[string]any{"action": "connect_internal_service", "target_ref": target,
				"port": r["port"], "protocol": r["protocol"], "body": map[string]any{}, "ingress_selector_ref": s})
		}
	}
	return Complete(rows...)
}

func strOfAny(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return string(wire.MustCanonical(v))
}

// serviceClients: the in-cluster clients whose traffic to a Service
// a routing change redirects — the network position of every observed
// running Pod (a Service is reachable cluster-wide; network policy is
// judged by the flow checks). The engine passes the service_ref filter.
func serviceClients(env *Env) Result {
	svc, _ := env.Hints["service_ref"].(map[string]any)
	if svc == nil {
		return Incomplete("INPUT_MISSING", "service_client_range_unbounded")
	}
	var rows []map[string]any
	unresolved := false
	for _, pod := range env.Index.Kind("Pod") {
		if PodTerminating(pod) {
			continue
		}
		if PodStatus(pod) == nil && strOf(get(PodSpec(pod), "nodeName")) != "" {
			unresolved = true // a scheduled Pod whose status was not collected may run
			continue
		}
		if strOf(get(PodStatus(pod), "phase")) != "Running" {
			continue
		}
		rows = append(rows, map[string]any{"kind": "POD_NETWORK", "service_ref": svc, "pod_ref": pod.Ref.Wire(),
			"namespace": pod.Ref.Namespace, "node_name": strOf(get(PodSpec(pod), "nodeName")), "resource_ref": pod.Ref.Wire()})
	}
	if ok, why := env.Index.CollectionComplete("Pod"); !ok {
		return Incomplete("INPUT_MISSING", why, rows...)
	}
	if unresolved {
		return Incomplete("INPUT_MISSING", "client_pod_status_not_collected", rows...)
	}
	return Complete(rows...)
}
