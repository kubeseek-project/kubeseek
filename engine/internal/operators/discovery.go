package operators

import (
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
)

func init() {
	Register("discovery.target_known", discoveryTargetKnown)
	Register("service.endpoint_known", serviceEndpointKnown)
	Register("selector.matches", selectorMatches)
}

// selectorMatches: the pod is covered by a NetworkPolicy peer
// selector. An observed pod is matched with its labels; a pod the attacker
// creates in the candidate state carries labels of the attacker's choice,
// so a satisfiable pod selector matches it. The namespace condition is
// never a choice: it is evaluated on the pod's namespace.
func selectorMatches(env Env, args map[string]any) *evaluate.Result {
	sel, _ := args["selector"].(map[string]any)
	ref := refOf(args["resource"])
	if ref == nil {
		ref, _ = args["resource"].(map[string]any)
	}
	if sel == nil || ref == nil {
		return evaluate.Unresolved(evaluate.StatusInputInvalid, "argument_invalid", nil)
	}
	if str(ref["kind"]) == "Namespace" {
		// a Namespace object is selected on its own labels (an admission
		// scope's namespaceSelector, KubeSeek-038)
		ref = map[string]any{"namespace": str(ref["name"])}
	}
	if sel["unrestricted"] == true {
		return evaluate.Decided(true, "destination_not_isolated_by_ingress_policy", nil)
	}
	if sel["ip_block"] != nil {
		// whether an ipBlock peer covers a Pod source address depends on
		// the CNI and the Pod's address, neither decided here
		return evaluate.Unresolved(evaluate.StatusInputMissing, "ip_block_peer_source_membership_not_observed", nil)
	}
	ix := facts.IndexOf(ctxOf(env))
	ns := str(ref["namespace"])
	if nsSel, ok := sel["namespace_selector"].(map[string]any); ok {
		n := ix.Find("Namespace", "", ns)
		if n == nil {
			return evaluate.Unresolved(evaluate.StatusInputMissing, "namespace_not_observed", nil)
		}
		if !facts.LabelsMatch(nsSel, n.Labels) {
			return evaluate.Decided(false, "namespace_selector_mismatch", nil)
		}
	} else if ns != str(sel["policy_namespace"]) {
		return evaluate.Decided(false, "peer_namespace_mismatch", nil)
	}
	podSel, hasPod := sel["pod_selector"].(map[string]any)
	if !hasPod {
		return evaluate.Decided(true, "namespace_selector_match", nil)
	}
	if p := ix.Find("Pod", ns, str(ref["name"])); p != nil {
		if facts.LabelsMatch(podSel, p.Labels) {
			return evaluate.Decided(true, "pod_selector_match", nil)
		}
		return evaluate.Decided(false, "pod_selector_mismatch", nil)
	}
	if st, ok := args["state"].(facts.State); ok && st.Hypothetical {
		if labelSelectorSatisfiable(podSel) {
			return evaluate.Decided(true, "attacker_chooses_matching_labels", nil)
		}
		// the simple construction found no label set; that is no proof
		return evaluate.Unresolved(evaluate.StatusInputMissing, "pod_selector_satisfiability_undecided", nil)
	}
	return evaluate.Unresolved(evaluate.StatusInputMissing, "pod_not_observed", nil)
}

// labelSelectorSatisfiable: some label set matches the selector.
func labelSelectorSatisfiable(sel map[string]any) bool {
	need := map[string]any{}
	ml, _ := sel["matchLabels"].(map[string]any)
	for k, v := range ml {
		need[k] = v
	}
	exprs, _ := sel["matchExpressions"].([]any)
	for _, e := range exprs {
		em, _ := e.(map[string]any)
		key := str(em["key"])
		vals, _ := em["values"].([]any)
		switch str(em["operator"]) {
		case "In":
			if len(vals) == 0 {
				return false
			}
			if v, ok := need[key]; ok {
				found := false
				for _, x := range vals {
					if x == v {
						found = true
					}
				}
				if !found {
					return false
				}
			} else {
				need[key] = vals[0]
			}
		case "DoesNotExist":
			if _, ok := need[key]; ok {
				return false
			}
		}
	}
	return facts.LabelsMatch(sel, need) || len(exprs) > 0 && satisfiedByChoice(sel, need)
}

// satisfiedByChoice retries with keys required to exist set to a fresh value.
func satisfiedByChoice(sel map[string]any, need map[string]any) bool {
	exprs, _ := sel["matchExpressions"].([]any)
	for _, e := range exprs {
		em, _ := e.(map[string]any)
		if str(em["operator"]) == "Exists" {
			if _, ok := need[str(em["key"])]; !ok {
				need[str(em["key"])] = "kubeseek"
			}
		}
	}
	return facts.LabelsMatch(sel, need)
}

// discoveryTargetKnown: the attacker learns in-cluster Services
// through one discovery method.
//   - DNS: the position can query the cluster DNS Service (53/UDP to a
//     kube-dns backend). Cluster DNS is not reachable from outside.
//   - API: the held identity may list Services and reaches the API server.
func discoveryTargetKnown(env Env, args map[string]any) *evaluate.Result {
	tgt, _ := args["target"].(map[string]any)
	oc := ctxOf(env)
	ix := facts.IndexOf(oc)
	switch str(tgt["method"]) {
	case "DNS":
		src, ok := endOf(ix, args["source"])
		if !ok {
			return evaluate.Unresolved(evaluate.StatusInputInvalid, "source_unsupported", nil)
		}
		if src.external {
			return evaluate.Decided(false, "cluster_dns_not_reachable_from_external", nil)
		}
		res := facts.Produce(&facts.Env{Ctx: oc, Index: ix, State: facts.Observed(oc)}, "facts.service_endpoints")
		var row map[string]any
		for _, r := range res.Rows {
			ref, _ := r["resource_ref"].(map[string]any)
			p, _ := numberOf(r["port"])
			if str(ref["namespace"]) == "kube-system" && str(ref["name"]) == "kube-dns" && p == 53 && str(r["protocol"]) == "UDP" {
				row = r
			}
		}
		if row == nil {
			return evaluate.Unresolved(evaluate.StatusInputMissing, "cluster_dns_service_not_observed", nil)
		}
		r := serviceFlow(oc, ix, args["source"], row, "UDP")
		if r.Value == evaluate.True {
			r.Reason = "cluster_dns_reachable"
		}
		return r
	case "API":
		actor := args["actor"]
		subj, ok := SubjectOf(actor)
		if !ok {
			return evaluate.Decided(false, "no_api_identity_held", nil)
		}
		req := map[string]any{"verb": "list", "api_group": "", "resource": "services", "subresource": "", "namespace": "", "name": ""}
		ops := []evaluate.Lazy{
			{Eval: func() *evaluate.Result {
				st, ok := args["state"].(facts.State)
				if !ok {
					return evaluate.Unresolved(evaluate.StatusInputInvalid, "state_argument_invalid", nil)
				}
				view := ViewOf(oc, st)
				if view.AllowsAnywhere(subj, "list", "", "services", "") {
					return evaluate.Decided(true, "service_list_allowed_in_some_namespace", nil)
				}
				if !view.Complete || len(view.Unresolved) > 0 {
					return evaluate.Unresolved(evaluate.StatusInputMissing, "rbac_view_incomplete", nil)
				}
				return evaluate.Decided(false, "service_list_not_allowed", nil)
			}},
			{Eval: func() *evaluate.Result {
				am, _ := actor.(map[string]any)
				return Call(env, "identity.usable", map[string]any{"actor": actor, "subject": actor,
					"evidence": am["authentication"], "request": req, "state": args["state"]})
			}},
			{Eval: func() *evaluate.Result {
				return Call(env, "api.reachable", map[string]any{"source": args["source"],
					"target": facts.APIEndpoint(&facts.Env{Ctx: oc, Index: ix}), "request": req, "state": args["state"]})
			}},
		}
		return evaluate.All(ops)
	case "API_QUERY":
		// a permission query is an ordinary API request of the held
		// identity (a list of RoleBindings or ClusterRoleBindings)
		actor := args["actor"]
		if _, ok := SubjectOf(actor); !ok {
			return evaluate.Decided(false, "no_api_identity_held", nil)
		}
		req := map[string]any{"verb": tgt["verb"], "api_group": tgt["api_group"], "resource": tgt["resource"],
			"subresource": tgt["subresource"], "namespace": tgt["namespace"], "name": tgt["name"]}
		am, _ := actor.(map[string]any)
		return evaluate.All([]evaluate.Lazy{
			{Eval: func() *evaluate.Result {
				return Call(env, "rbac.allowed", map[string]any{"request": req, "state": args["state"], "subject": actor})
			}},
			{Eval: func() *evaluate.Result {
				return Call(env, "identity.usable", map[string]any{"actor": actor, "subject": actor,
					"evidence": am["authentication"], "request": req, "state": args["state"]})
			}},
			{Eval: func() *evaluate.Result {
				return Call(env, "api.reachable", map[string]any{"source": args["source"],
					"target": facts.APIEndpoint(&facts.Env{Ctx: oc, Index: ix}), "request": req, "state": args["state"]})
			}},
		})
	}
	return evaluate.Unresolved(evaluate.StatusInputInvalid, "discovery_method_unsupported", nil)
}

// serviceEndpointKnown: the Service's address, port and protocol are
// identifiable — a ClusterIP or backend pods, and a resolved port.
func serviceEndpointKnown(env Env, args map[string]any) *evaluate.Result {
	tgt, _ := args["target"].(map[string]any)
	if tgt == nil {
		return evaluate.Unresolved(evaluate.StatusInputInvalid, "target_argument_invalid", nil)
	}
	port, okPort := numberOf(args["port"])
	if !okPort {
		port, okPort = numberOf(tgt["port"])
	}
	proto := str(args["protocol"])
	if proto == "" {
		proto = str(tgt["protocol"])
	}
	if !okPort || proto == "" {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "service_port_unresolved", nil)
	}
	ip := str(tgt["cluster_ip"])
	backends, _ := tgt["backend_pods"].([]any)
	hasSelector := tgt["has_selector"] == true
	if sref, ok := tgt["service_ref"].(map[string]any); ok && ip == "" && len(backends) == 0 {
		// a routing object (Endpoints, EndpointSlice) names its Service
		if svc := facts.IndexOf(ctxOf(env)).Find("Service", str(sref["namespace"]), str(sref["name"])); svc != nil {
			ip = str(get(svc.Properties, "spec", "clusterIP"))
			sel, _ := get(svc.Properties, "spec", "selector").(map[string]any)
			hasSelector = len(sel) > 0
		}
	}
	if ip != "" && ip != "None" {
		return evaluate.Decided(true, "service_cluster_ip_port_known", map[string]any{"port": port, "protocol": proto})
	}
	if len(backends) > 0 {
		return evaluate.Decided(true, "service_backend_addresses_known", map[string]any{"port": port, "protocol": proto})
	}
	if ip == "None" && hasSelector {
		return evaluate.Decided(false, "headless_service_without_backends", nil)
	}
	return evaluate.Unresolved(evaluate.StatusInputMissing, "service_address_not_observed", nil)
}
