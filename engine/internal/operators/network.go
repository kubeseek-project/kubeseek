package operators

import (
	"net"
	"sort"
	"strconv"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
)

// Kubernetes NetworkPolicy evaluation. The policy plane
// (netplane.go) decides first whether NetworkPolicy alone governs flows;
// then the Kubernetes NetworkPolicy semantics apply (policy after service
// DNAT, i.e. against the endpoint address).

func init() { Register("network.allowed", networkAllowed) }

// endpointKind classifies a flow end.
type flowEnd struct {
	external   bool
	pod        *observation.Resource // observed pod
	attacker   bool                  // attacker-defined pod (labels chosen by the attacker)
	namespace  string
	labels     map[string]any
	ip         net.IP // when known
	unknownIP  bool   // an address exists but was not observed
	nodeTarget bool
	// hostNetwork: an observed Pod in the node's network namespace:
	// whether NetworkPolicy selects it is CNI-dependent (undefined in the
	// NetworkPolicy specification)
	hostNetwork bool
}

// verdict is a three-valued policy decision with its reason.
type verdict struct {
	v      evaluate.Value
	reason string
	assume []string // assumptions the decision relies on
	gap    string   // uncollected policy extensions bridged by PlaneAssumption
}

func (v verdict) result(details map[string]any) *evaluate.Result {
	switch v.v {
	case evaluate.True:
		return v.carry(evaluate.Decided(true, v.reason, details))
	case evaluate.False:
		return v.carry(evaluate.Decided(false, v.reason, details))
	}
	return evaluate.Unresolved(evaluate.StatusInputMissing, v.reason, details)
}

// carry copies the verdict's assumptions onto a result built from it.
func (v verdict) carry(r *evaluate.Result) *evaluate.Result {
	if len(v.assume) == 0 || r == nil {
		return r
	}
	for _, a := range v.assume {
		if !has(r.Assumptions, a) {
			r.Assumptions = append(r.Assumptions, a)
		}
	}
	if v.gap != "" {
		if r.Details == nil {
			r.Details = map[string]any{}
		}
		r.Details["policy_extension_gap"] = v.gap
	}
	return r
}

func nsLabels(ix *facts.Index, ns string) map[string]any {
	if n := ix.Find("Namespace", "", ns); n != nil {
		return n.Labels
	}
	return nil
}

func policiesIn(ix *facts.Index, ns, ptype string) []map[string]any {
	var out []map[string]any
	for _, np := range ix.InNamespace("NetworkPolicy", ns) {
		if !isCoreNetworkPolicy(np) {
			continue
		}
		spec, _ := np.Properties["spec"].(map[string]any)
		types := strs(spec["policyTypes"])
		if len(types) == 0 {
			// API defaulting adds Egress only for a non-empty egress list
			types = []string{"Ingress"}
			if len(asList(spec["egress"])) > 0 {
				types = append(types, "Egress")
			}
		}
		if has(types, ptype) {
			out = append(out, spec)
		}
	}
	return out
}

// selectsAll reports whether a selector matches every label set.
func selectsAll(sel map[string]any) bool {
	if sel == nil {
		return false
	}
	ml, _ := sel["matchLabels"].(map[string]any)
	ex, _ := sel["matchExpressions"].([]any)
	return len(ml) == 0 && len(ex) == 0
}

// peerMatches decides whether a NetworkPolicy peer covers a flow end.
func peerMatches(ix *facts.Index, policyNS string, peer map[string]any, end flowEnd) verdict {
	if ipb, ok := peer["ipBlock"].(map[string]any); ok {
		if end.external || end.ip != nil || end.unknownIP || end.nodeTarget {
			if end.ip == nil {
				if end.external && str(ipb["cidr"]) == "0.0.0.0/0" && len(strs(ipb["except"])) == 0 {
					return verdict{v: evaluate.True, reason: "ipblock_any"}
				}
				return verdict{v: evaluate.Unknown, reason: "flow_address_not_observed"}
			}
			_, cidr, err := net.ParseCIDR(str(ipb["cidr"]))
			if err != nil {
				return verdict{v: evaluate.Unknown, reason: "ipblock_invalid"}
			}
			if !cidr.Contains(end.ip) {
				return verdict{v: evaluate.False, reason: "ipblock_mismatch"}
			}
			for _, ex := range strs(ipb["except"]) {
				if _, e, err := net.ParseCIDR(ex); err == nil && e.Contains(end.ip) {
					return verdict{v: evaluate.False, reason: "ipblock_except"}
				}
			}
			return verdict{v: evaluate.True, reason: "ipblock_match"}
		}
		if end.attacker {
			// an attacker Pod gets an address from the pod network, which
			// ipBlock peers do cover in conformant CNIs: only a
			// block of every address decides
			if c := str(ipb["cidr"]); (c == "0.0.0.0/0" || c == "::/0") && len(strs(ipb["except"])) == 0 {
				return verdict{v: evaluate.True, reason: "ipblock_any"}
			}
			return verdict{v: evaluate.Unknown, reason: "attacker_pod_address_unknown"}
		}
		return verdict{v: evaluate.False, reason: "ipblock_not_applicable_to_pod_peer"}
	}
	if end.external || end.nodeTarget {
		return verdict{v: evaluate.False, reason: "selector_peer_not_external"}
	}
	podSel, hasPod := peer["podSelector"].(map[string]any)
	nsSel, hasNS := peer["namespaceSelector"].(map[string]any)
	if hasNS {
		if ix.Find("Namespace", "", end.namespace) == nil && !selectsAll(nsSel) {
			// the namespace's labels are not observed
			return verdict{v: evaluate.Unknown, reason: "namespace_labels_not_observed"}
		}
		if !SelectorMatches(nsSel, nsLabels(ix, end.namespace)) {
			return verdict{v: evaluate.False, reason: "namespace_selector_mismatch"}
		}
	} else if end.namespace != policyNS {
		return verdict{v: evaluate.False, reason: "peer_namespace_mismatch"}
	}
	if hasPod {
		if end.attacker {
			return verdict{v: evaluate.True, reason: "attacker_chooses_matching_labels"}
		}
		if !SelectorMatches(podSel, end.labels) {
			return verdict{v: evaluate.False, reason: "pod_selector_mismatch"}
		}
	}
	if end.hostNetwork {
		// traffic of a host-network Pod leaves with the node's address;
		// whether a selector peer covers it depends on the CNI
		return verdict{v: evaluate.Unknown, reason: "hostnetwork_peer_selector_cni_dependent"}
	}
	return verdict{v: evaluate.True, reason: "peer_match"}
}

func portMatches(ports []any, port int64, proto string) verdict {
	if len(ports) == 0 {
		return verdict{v: evaluate.True, reason: "all_ports"}
	}
	for _, p := range ports {
		pm, _ := p.(map[string]any)
		pp := str(pm["protocol"])
		if pp == "" {
			pp = "TCP"
		}
		if pp != proto {
			continue
		}
		switch x := pm["port"].(type) {
		case nil:
			return verdict{v: evaluate.True, reason: "protocol_all_ports"}
		case string:
			if n, err := strconv.Atoi(x); err == nil {
				if int64(n) == port {
					return verdict{v: evaluate.True, reason: "port_match"}
				}
				continue
			}
			return verdict{v: evaluate.Unknown, reason: "named_port_not_resolved"}
		default:
			n, ok := numberOf(x)
			if !ok {
				continue
			}
			end := n
			if e, ok := numberOf(pm["endPort"]); ok {
				end = e
			}
			if port >= n && port <= end {
				return verdict{v: evaluate.True, reason: "port_match"}
			}
		}
	}
	return verdict{v: evaluate.False, reason: "port_not_allowed"}
}

func numberOf(v any) (int64, bool) {
	switch x := v.(type) {
	case float64:
		return int64(x), true
	case wire.Float:
		return int64(x), true
	case string:
		n, err := strconv.ParseInt(x, 10, 64)
		return n, err == nil
	}
	return wire.AsInt64(v)
}

// direction evaluates one side (egress of src, or ingress of dst).
// self is the pod the policies select; peer is the other end.
func direction(ix *facts.Index, self flowEnd, peer flowEnd, ptype string, port int64, proto string) verdict {
	if self.external || self.nodeTarget {
		return verdict{v: evaluate.True, reason: "no_pod_policy_side"}
	}
	pols := policiesIn(ix, self.namespace, ptype)
	var selecting []map[string]any
	escape := self.attacker // an attacker pod may avoid every selector
	for _, spec := range pols {
		sel, _ := spec["podSelector"].(map[string]any)
		if self.attacker {
			if selectsAll(sel) {
				escape = false
			}
			selecting = append(selecting, spec)
			continue
		}
		if SelectorMatches(sel, self.labels) {
			selecting = append(selecting, spec)
		}
	}
	if escape {
		return verdict{v: evaluate.True, reason: "attacker_labels_avoid_" + ptype + "_policies"}
	}
	if len(selecting) == 0 {
		return verdict{v: evaluate.True, reason: "not_selected_by_" + ptype + "_policy"}
	}
	if self.hostNetwork {
		// a host-network Pod shares the node's network namespace;
		// whether a policy selecting it is enforced depends on the CNI
		return verdict{v: evaluate.Unknown, reason: "hostnetwork_pod_policy_enforcement_cni_dependent"}
	}
	key, peersKey := "egress", "to"
	if ptype == "Ingress" {
		key, peersKey = "ingress", "from"
	}
	unknown := ""
	for _, spec := range selecting {
		rules, _ := spec[key].([]any)
		for _, r := range rules {
			rm, _ := r.(map[string]any)
			pv := portMatches(asList(rm["ports"]), port, proto)
			if pv.v == evaluate.False {
				continue
			}
			peers := asList(rm[peersKey])
			matched := verdict{v: evaluate.False, reason: ""}
			if len(peers) == 0 {
				matched = verdict{v: evaluate.True, reason: "all_peers"}
			}
			for _, p := range peers {
				pm, _ := p.(map[string]any)
				v := peerMatches(ix, self.namespace, pm, peer)
				if v.v == evaluate.True {
					matched = v
					break
				}
				if v.v == evaluate.Unknown {
					matched = v
				}
			}
			if matched.v == evaluate.True && pv.v == evaluate.True {
				return verdict{v: evaluate.True, reason: ptype + "_rule_allows:" + matched.reason}
			}
			if matched.v == evaluate.Unknown || pv.v == evaluate.Unknown {
				unknown = matched.reason
				if pv.v == evaluate.Unknown {
					unknown = pv.reason
				}
			}
		}
	}
	if unknown != "" {
		return verdict{v: evaluate.Unknown, reason: ptype + "_rule_undecided:" + unknown}
	}
	return verdict{v: evaluate.False, reason: ptype + "_denied_by_policy"}
}

func asList(v any) []any {
	l, _ := v.([]any)
	return l
}

// endOf decodes a flow end from a DSL value.
func endOf(ix *facts.Index, v any) (flowEnd, bool) {
	m, ok := v.(map[string]any)
	if !ok {
		return flowEnd{}, false
	}
	if str(m["kind"]) == "EXTERNAL" {
		return flowEnd{external: true}, true
	}
	if ref, ok := m["resource_ref"].(map[string]any); ok && str(ref["kind"]) == "ExternalReceiver" {
		return flowEnd{external: true}, true
	}
	if ke, ok := m["kubelet_endpoint"].(map[string]any); ok && m["pod_ref"] == nil {
		return nodeEnd(ix, ke), true
	}
	if _, ok := m["node_ref"].(map[string]any); ok && m["pod_ref"] == nil && m["port"] != nil {
		return nodeEnd(ix, m), true // a kubelet endpoint itself
	}
	podRef, _ := m["pod_ref"].(map[string]any)
	if podRef == nil {
		if ref := refOf(m); ref != nil && str(ref["kind"]) == "Pod" {
			podRef = ref
		}
	}
	if podRef == nil {
		return flowEnd{}, false
	}
	ns := str(podRef["namespace"])
	if m["attacker_defined"] == true || m["hypothetical"] == true {
		return flowEnd{attacker: true, namespace: ns}, true
	}
	p := ix.Find("Pod", ns, str(podRef["name"]))
	if p == nil {
		return flowEnd{}, false
	}
	end := flowEnd{pod: p, namespace: ns, labels: p.Labels, hostNetwork: facts.PodSpec(p)["hostNetwork"] == true}
	if ip := str(facts.PodStatus(p)["podIP"]); ip != "" {
		end.ip = net.ParseIP(ip)
	} else {
		end.unknownIP = true
	}
	return end, true
}

// nodeEnd is a node-host flow end: its InternalIP when observed.
func nodeEnd(ix *facts.Index, endpoint map[string]any) flowEnd {
	end := flowEnd{nodeTarget: true, unknownIP: true}
	nr, _ := endpoint["node_ref"].(map[string]any)
	n := ix.Find("Node", "", str(nr["name"]))
	if n == nil {
		return end
	}
	addrs, _ := get(n.Properties, "status", "addresses").([]any)
	for _, a := range addrs {
		am, _ := a.(map[string]any)
		if str(am["type"]) == "InternalIP" {
			if ip := net.ParseIP(str(am["address"])); ip != nil {
				end.ip, end.unknownIP = ip, false
				return end
			}
		}
	}
	return end
}

func get(m map[string]any, path ...string) any {
	var cur any = m
	for _, p := range path {
		mm, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = mm[p]
	}
	return cur
}

// FlowAllowed evaluates egress of src and ingress of dst for port/proto.
//
// An attacker-defined end chooses its labels, but a Pod has one label set
// for both sides. Each side is first judged on its
// own with the attacker's free choice; a denial there holds for every label
// set. An allowance is kept only when one concrete label set satisfies both
// sides — the candidates are the empty set and the matchLabels of the
// selectors that decide the flow; when none works the flow stays undecided.
func FlowAllowed(oc *observation.Context, src, dst flowEnd, port int64, proto string) verdict {
	v := flowAllowedSides(oc, src, dst, port, proto)
	if v.v != evaluate.True || (!src.attacker && !dst.attacker) {
		return v
	}
	ix := facts.IndexOf(oc)
	for _, cand := range attackerLabelCandidates(ix, src, dst) {
		s, d := src, dst
		if s.attacker {
			s.attacker, s.labels = false, cand
		}
		if d.attacker {
			d.attacker, d.labels = false, cand
		}
		if c := flowAllowedSides(oc, s, d, port, proto); c.v == evaluate.True {
			c.reason += "+attacker_labels:" + labelText(cand)
			return c
		}
	}
	return verdict{v: evaluate.Unknown, reason: "attacker_label_constraints_interact"}
}

// attackerLabelCandidates lists label sets an attacker Pod may take: none,
// and the matchLabels of the policy selectors and peer selectors on both
// sides, alone and pairwise combined (bounded).
func attackerLabelCandidates(ix *facts.Index, src, dst flowEnd) []map[string]any {
	var sets []map[string]any
	add := func(sel any) {
		sm, _ := sel.(map[string]any)
		if ml, ok := sm["matchLabels"].(map[string]any); ok && len(ml) > 0 {
			sets = append(sets, ml)
		}
	}
	for _, side := range []struct {
		end   flowEnd
		ptype string
	}{{src, "Egress"}, {dst, "Ingress"}} {
		if side.end.external || side.end.nodeTarget {
			continue
		}
		for _, spec := range policiesIn(ix, side.end.namespace, side.ptype) {
			add(spec["podSelector"])
			key, peersKey := "egress", "to"
			if side.ptype == "Ingress" {
				key, peersKey = "ingress", "from"
			}
			for _, r := range asList(spec[key]) {
				rm, _ := r.(map[string]any)
				for _, p := range asList(rm[peersKey]) {
					pm, _ := p.(map[string]any)
					add(pm["podSelector"])
				}
			}
		}
	}
	out := []map[string]any{{}}
	out = append(out, sets...)
	for i := 0; i < len(sets) && len(out) < 128; i++ {
		for j := i + 1; j < len(sets) && len(out) < 128; j++ {
			merged := map[string]any{}
			conflict := false
			for _, s := range []map[string]any{sets[i], sets[j]} {
				for k, v := range s {
					if old, ok := merged[k]; ok && old != v {
						conflict = true
					}
					merged[k] = v
				}
			}
			if !conflict {
				out = append(out, merged)
			}
		}
	}
	return out
}

func labelText(l map[string]any) string {
	if len(l) == 0 {
		return "{}"
	}
	keys := make([]string, 0, len(l))
	for k := range l {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	s := ""
	for i, k := range keys {
		if i > 0 {
			s += ","
		}
		s += k + "=" + str(l[k])
	}
	return s
}

func flowAllowedSides(oc *observation.Context, src, dst flowEnd, port int64, proto string) verdict {
	plane := planeOf(oc)
	if plane.open.v == evaluate.Unknown {
		return plane.open
	}
	ix := facts.IndexOf(oc)
	if ok, why := ix.CollectionComplete("NetworkPolicy"); !ok {
		return verdict{v: evaluate.Unknown, reason: why}
	}
	// a side whose end a Calico namespaced policy may select is undecided;
	// the other side is still evaluated, and its denial decides the flow
	eg, in := calicoUndecided, calicoUndecided
	if !plane.calicoSelects(src) {
		eg = direction(ix, src, dst, "Egress", port, proto)
	}
	if eg.v == evaluate.False {
		return plane.assume(enforcedDenial(plane, eg))
	}
	if !plane.calicoSelects(dst) {
		in = direction(ix, dst, src, "Ingress", port, proto)
	}
	if in.v == evaluate.False {
		return plane.assume(enforcedDenial(plane, in))
	}
	if eg.v == evaluate.Unknown {
		return eg
	}
	if in.v == evaluate.Unknown {
		return in
	}
	return plane.assume(verdict{v: evaluate.True, reason: eg.reason + "+" + in.reason})
}

func networkAllowed(env Env, args map[string]any) *evaluate.Result {
	oc := ctxOf(env)
	ix := facts.IndexOf(oc)
	if svc, ok := args["target"].(map[string]any); ok && svc["backend_pods"] != nil {
		return serviceFlow(oc, ix, args["source"], svc, str(args["protocol"]))
	}
	src, ok1 := endOf(ix, args["source"])
	dst, ok2 := endOf(ix, args["target"])
	if !ok1 || !ok2 {
		return evaluate.Unresolved(evaluate.StatusInputInvalid, "flow_end_unsupported", nil)
	}
	port, ok := numberOf(args["port"])
	if !ok {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "port_unresolved", nil)
	}
	proto := str(args["protocol"])
	if proto == "" {
		proto = "TCP"
	}
	if isReceiver(args["target"]) && !src.external {
		// the attacker places its receiver: any external destination the
		// observed egress policy of the source allows
		v, ep := receiverPlacement(oc, src)
		d := map[string]any{"placement": ep}
		if v.v != evaluate.True {
			return v.result(d)
		}
		return receiverRoute(env, v, "receiver_reachable:"+v.reason, d)
	}
	v := FlowAllowed(oc, src, dst, port, proto)
	details := map[string]any{"port": port, "protocol": proto}
	receiver := isReceiver(args["target"]) || isReceiver(args["source"])
	if receiver && v.v == evaluate.True {
		return receiverRoute(env, v, "receiver_flow_allowed:"+v.reason, details)
	}
	if v.v == evaluate.True && (src.external || dst.external) {
		// the external route itself is an environment fact; policies were
		// evaluated above
		if r := assumed(env, "EXTERNAL_NETWORK_FILTER", "external_route_assumed:"+v.reason, details); r != nil {
			return v.carry(r)
		}
		return evaluate.Unresolved(evaluate.StatusInputMissing, "external_route_not_observed", details)
	}
	return v.result(details)
}

// endpointsFlow: a Service without a selector reaches the ready
// addresses of its observed Endpoints object on their endpoint port. A
// Pod address is a pod flow end; a host-network address is its node's host
// end (no pod ingress policy applies; egress ipBlock rules do). An address
// no observed object explains stays undecided.
func endpointsFlow(oc *observation.Context, ix *facts.Index, src flowEnd, svc map[string]any, proto string) *evaluate.Result {
	if svc["endpoints_observed"] != true {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "service_endpoints_not_observed", nil)
	}
	addrs, _ := svc["endpoint_addresses"].([]any)
	if len(addrs) == 0 {
		return evaluate.Decided(false, "service_has_no_endpoint_addresses", nil)
	}
	var ops []evaluate.Lazy
	for _, a := range addrs {
		am, _ := a.(map[string]any)
		ops = append(ops, evaluate.Lazy{Eval: func() *evaluate.Result {
			port, ok := numberOf(am["port"])
			if !ok {
				return evaluate.Unresolved(evaluate.StatusInputMissing, "endpoint_port_unresolved", nil)
			}
			var dst flowEnd
			switch {
			case am["host_network"] == true:
				dst = flowEnd{nodeTarget: true, ip: net.ParseIP(str(am["ip"]))}
				if dst.ip == nil {
					dst.unknownIP = true
				}
			case am["pod_ref"] != nil:
				d, found := endOf(ix, map[string]any{"pod_ref": am["pod_ref"]})
				if !found {
					return evaluate.Unresolved(evaluate.StatusInputMissing, "endpoint_pod_not_observed", nil)
				}
				dst = d
			default:
				return evaluate.Unresolved(evaluate.StatusInputMissing, "endpoint_address_unattributed", map[string]any{"ip": am["ip"]})
			}
			d := map[string]any{"endpoint": am, "port": port, "protocol": proto}
			return FlowAllowed(oc, src, dst, port, proto).result(d)
		}})
	}
	r := evaluate.Any(ops)
	if r.Value == evaluate.False {
		r.Reason = "no_endpoint_reachable"
	}
	return r
}

// backendRoutable: kube-proxy routes a Service
// connection only to ready endpoints. A selected Pod is an endpoint when it
// has an IP and is not Succeeded/Failed; it is ready when its Ready
// condition is True (or the Service publishes not-ready addresses) and it is
// not terminating. nil means routable; otherwise the refusal or undecided
// result. (Terminating serving endpoints are used only when no ready one
// exists; that fallback is not modelled and stays undecided.)
func backendRoutable(dst flowEnd, publishNotReady bool) *evaluate.Result {
	if dst.pod == nil {
		return nil
	}
	props := dst.pod.Properties
	status := facts.PodStatus(dst.pod)
	switch str(status["phase"]) {
	case "Succeeded", "Failed":
		return evaluate.Decided(false, "backend_pod_terminated", nil)
	}
	if dst.unknownIP {
		if status == nil {
			return evaluate.Unresolved(evaluate.StatusInputMissing, "backend_pod_status_not_observed", nil)
		}
		return evaluate.Decided(false, "backend_pod_without_ip", nil)
	}
	if get(props, "metadata", "deletionTimestamp") != nil {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "backend_pod_terminating", nil)
	}
	if publishNotReady {
		return nil
	}
	switch readyCondition(status) {
	case evaluate.True:
		return nil
	case evaluate.False:
		return evaluate.Decided(false, "backend_pod_not_ready", nil)
	}
	return evaluate.Unresolved(evaluate.StatusInputMissing, "backend_pod_readiness_not_observed", nil)
}

// serviceFlow: a connection to a Service reaches one of its backend
// pods on the target port (kube-proxy translates the ClusterIP). It is
// allowed when the flow to some backend is allowed; a Service without
// backends refuses every connection.
func serviceFlow(oc *observation.Context, ix *facts.Index, srcArg any, svc map[string]any, proto string) *evaluate.Result {
	src, ok := endOf(ix, srcArg)
	if !ok {
		return evaluate.Unresolved(evaluate.StatusInputInvalid, "flow_end_unsupported", nil)
	}
	if proto == "" {
		proto = "TCP"
	}
	if src.external {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "external_route_to_service_not_observed", nil)
	}
	if svc["has_selector"] != true {
		return endpointsFlow(oc, ix, src, svc, proto)
	}
	backends, _ := svc["backend_pods"].([]any)
	if len(backends) == 0 {
		if ok, why := ix.CollectionComplete("Pod"); !ok {
			return evaluate.Unresolved(evaluate.StatusInputMissing, why, nil)
		}
		return evaluate.Decided(false, "service_has_no_backend_pods", nil)
	}
	publishNotReady, nodeLocal := false, false
	if sref := refOf(svc["service_ref"]); sref != nil {
		if s := ix.Find("Service", str(sref["namespace"]), str(sref["name"])); s != nil {
			publishNotReady = get(s.Properties, "spec", "publishNotReadyAddresses") == true
			nodeLocal = str(get(s.Properties, "spec", "internalTrafficPolicy")) == "Local"
		}
	}
	srcNode := flowSourceNode(srcArg, src)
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
			if nodeLocal {
				// internalTrafficPolicy Local routes in-cluster traffic only
				// to endpoints on the client's own node
				bn := ""
				if dst.pod != nil {
					bn = str(get(facts.PodSpec(dst.pod), "nodeName"))
				}
				switch {
				case srcNode == "" || bn == "":
					return evaluate.Unresolved(evaluate.StatusInputMissing, "internal_traffic_policy_local_node_unknown", nil)
				case srcNode != bn:
					return evaluate.Decided(false, "internal_traffic_policy_local_other_node", map[string]any{"client_node": srcNode, "backend_node": bn})
				}
			}
			port, ok := backendPort(dst, svc["target_port"])
			if !ok {
				return evaluate.Unresolved(evaluate.StatusInputMissing, "target_port_unresolved", nil)
			}
			return FlowAllowed(oc, src, dst, port, proto).result(map[string]any{"backend": ref, "port": port, "protocol": proto})
		}})
	}
	r := evaluate.Any(ops)
	if r.Value == evaluate.False {
		r.Reason = "no_backend_reachable"
	}
	return r
}

// flowSourceNode is the node a flow's client runs on: an observed Pod's
// nodeName, else the network position's node (an attacker Pod's candidate
// placement); "" when unknown.
func flowSourceNode(srcArg any, src flowEnd) string {
	if src.pod != nil {
		if n := str(get(facts.PodSpec(src.pod), "nodeName")); n != "" {
			return n
		}
	}
	m, _ := srcArg.(map[string]any)
	if n := str(m["node_name"]); n != "" {
		return n
	}
	return str(get(m, "node_ref", "name"))
}

// backendPort resolves a Service targetPort (number or container port
// name) on one backend pod.
func backendPort(dst flowEnd, tp any) (int64, bool) {
	if n, ok := numberOf(tp); ok {
		return n, true
	}
	name := str(tp)
	if name == "" || dst.pod == nil {
		return 0, false
	}
	for _, c := range containersOf(facts.PodSpec(dst.pod)) {
		for _, p := range asList(c["ports"]) {
			pm, _ := p.(map[string]any)
			if str(pm["name"]) == name {
				return numberOf(pm["containerPort"])
			}
		}
	}
	return 0, false
}

func indexOf(oc *observation.Context) *facts.Index { return facts.IndexOf(oc) }

// receiverRoute: the cluster's policies allow the flow to or from
// the attacker's receiver (its existence is the attacker's own capability,
// ATTACKER_CONTROLLED_EXTERNAL_RECEIVER); the route outside the cluster
// (NAT, firewalls, egress gateways) is not observable through the API, so
// the flow holds only under the EXTERNAL_NETWORK_FILTER core default.
func receiverRoute(env Env, v verdict, reason string, details map[string]any) *evaluate.Result {
	r := assumed(env, "EXTERNAL_NETWORK_FILTER", reason, details)
	if r == nil {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "external_route_not_observed", details)
	}
	r.Assumptions = []string{"ATTACKER_CONTROLLED_EXTERNAL_RECEIVER", "EXTERNAL_NETWORK_FILTER"}
	return v.carry(r)
}

func isReceiver(v any) bool {
	m, _ := v.(map[string]any)
	ref := refOf(m)
	return ref != nil && str(ref["kind"]) == "ExternalReceiver"
}

func init() { Register("data.delivery_supported", dataDeliverySupported) }

// dataDeliverySupported: the obtained data can be sent to the
// attacker-controlled receiver (existence and control are assumed; the
// network path is evaluated separately by network.allowed).
func dataDeliverySupported(env Env, args map[string]any) *evaluate.Result {
	if !isReceiver(args["target"]) {
		return evaluate.Unresolved(evaluate.StatusEngineUnsupported, "delivery_target_not_modeled", nil)
	}
	data, _ := args["data"].(map[string]any)
	if data == nil {
		return evaluate.Unresolved(evaluate.StatusInputInvalid, "data_argument_invalid", nil)
	}
	r := evaluate.Decided(true, "receiver_accepts_delivery", map[string]any{"basis": "ATTACKER_CONTROLLED_EXTERNAL_RECEIVER"})
	r.Assumptions = []string{"ATTACKER_CONTROLLED_EXTERNAL_RECEIVER"}
	return r
}

// internalRanges are the cluster address ranges: service CIDRs, Calico IP
// pools and the API endpoint addresses.
func internalRanges(oc *observation.Context) []*net.IPNet {
	ix := facts.IndexOf(oc)
	var out []*net.IPNet
	add := func(c string) {
		if _, n, err := net.ParseCIDR(c); err == nil {
			out = append(out, n)
		}
	}
	for _, sc := range ix.Kind("ServiceCIDR") {
		for _, c := range strs(get(sc.Properties, "spec", "cidrs")) {
			add(c)
		}
	}
	if oc.Supplement != nil {
		for _, s := range asList(oc.Supplement.Doc["product_policy_sets"]) {
			cols, _ := get(s.(map[string]any), "collections").(map[string]any)
			pools, _ := cols["ippools"].(map[string]any)
			for _, p := range asList(pools["items"]) {
				pm, _ := p.(map[string]any)
				c := str(get(pm, "spec", "cidr"))
				if c == "" {
					c = str(get(pm, "scenarioCapturedCalicoPolicySet", "configuration_fields", "cidr"))
				}
				add(c)
			}
		}
	}
	if ip, _, ok := apiEndpoint(ix); ok {
		add(ip.String() + "/32")
	}
	return out
}

func isInternal(cidr *net.IPNet, internal []*net.IPNet) bool {
	for _, n := range internal {
		if n.Contains(cidr.IP) {
			ones, _ := cidr.Mask.Size()
			nOnes, _ := n.Mask.Size()
			if ones >= nOnes {
				return true
			}
		}
	}
	return false
}

// receiverPlacement finds an external destination the source may reach.
func receiverPlacement(oc *observation.Context, src flowEnd) (verdict, any) {
	plane := planeOf(oc)
	if plane.open.v == evaluate.Unknown {
		return plane.open, nil
	}
	if plane.calicoSelects(src) {
		return calicoUndecided, nil
	}
	v, ep := placeReceiver(oc, plane, src)
	return plane.assume(v), ep
}

func placeReceiver(oc *observation.Context, plane policyPlane, src flowEnd) (verdict, any) {
	ix := facts.IndexOf(oc)
	if ok, why := ix.CollectionComplete("NetworkPolicy"); !ok {
		return verdict{v: evaluate.Unknown, reason: why}, nil
	}
	pols := policiesIn(ix, src.namespace, "Egress")
	var selecting []map[string]any
	escape := src.attacker
	for _, spec := range pols {
		sel, _ := spec["podSelector"].(map[string]any)
		if src.attacker {
			if selectsAll(sel) {
				escape = false
			}
			selecting = append(selecting, spec)
			continue
		}
		if SelectorMatches(sel, src.labels) {
			selecting = append(selecting, spec)
		}
	}
	if escape || len(selecting) == 0 {
		return verdict{v: evaluate.True, reason: "egress_unrestricted"}, "any"
	}
	internal := internalRanges(oc)
	for _, spec := range selecting {
		for _, r := range asList(spec["egress"]) {
			rm, _ := r.(map[string]any)
			peers := asList(rm["to"])
			if len(peers) == 0 {
				return verdict{v: evaluate.True, reason: "egress_rule_any_destination"}, map[string]any{"ports": rm["ports"]}
			}
			for _, p := range peers {
				ipb, ok := p.(map[string]any)["ipBlock"].(map[string]any)
				if !ok {
					continue
				}
				_, n, err := net.ParseCIDR(str(ipb["cidr"]))
				if err != nil || isInternal(n, internal) {
					continue
				}
				return verdict{v: evaluate.True, reason: "egress_rule_external_ipblock"}, map[string]any{"cidr": n.String(), "ports": rm["ports"]}
			}
		}
	}
	return enforcedDenial(plane, verdict{v: evaluate.False, reason: "egress_allows_no_external_destination"}), nil
}

// enforcedDenial keeps a NetworkPolicy denial decisive only when an
// enforcer of NetworkPolicy is evidenced.
func enforcedDenial(p policyPlane, v verdict) verdict {
	if v.v == evaluate.False && !p.enforced {
		return verdict{v: evaluate.Unknown, reason: "network_policy_enforcement_not_evidenced:" + v.reason}
	}
	return v
}
