package operators

import (
	"strings"

	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
)

func init() {
	Register("traffic.capture_allowed", func(env Env, args map[string]any) *evaluate.Result {
		r := trafficCaptureAllowed(env, args)
		if r != nil && r.Value == evaluate.True {
			exec, _ := args["execution"].(map[string]any)
			return withEnablers(r, workloadEnabler(env, exec, netRawSettings(env, exec), "raw socket capture"))
		}
		return r
	})
	Register("traffic.capture_scope_matches", func(env Env, args map[string]any) *evaluate.Result {
		r := trafficCaptureScope(env, args)
		if r != nil && r.Value == evaluate.True {
			exec, _ := args["execution"].(map[string]any)
			return withEnablers(r, workloadEnabler(env, exec, []string{"hostNetwork"}, "host network namespace"))
		}
		return r
	})
	Register("traffic.exposure_possible", trafficExposurePossible)
}

// netRawSettings (fix points, WORKLOAD_SECURITY): what gives the container
// CAP_NET_RAW, following the rule that refutes a capture (net_raw_dropped:
// dropped and not added): the privileged flag, an added NET_RAW or ALL, and
// a drop list without it (the runtime's default set keeps it).
func netRawSettings(env Env, exec map[string]any) []string {
	_, c, _ := execSpec(env, exec)
	if c == nil {
		return nil
	}
	sc, _ := c["securityContext"].(map[string]any)
	var out []string
	if sc["privileged"] == true {
		out = append(out, "privileged")
	}
	dropped := false
	for _, cp := range strs(get(sc, "capabilities", "add")) {
		if n := strings.TrimPrefix(cp, "CAP_"); n == "NET_RAW" || n == "ALL" {
			out = append(out, "capabilities.add "+n)
		}
	}
	for _, cp := range strs(get(sc, "capabilities", "drop")) {
		if n := strings.TrimPrefix(cp, "CAP_"); n == "ALL" || n == "NET_RAW" {
			dropped = true
		}
	}
	if !dropped {
		out = append(out, "capabilities.drop without NET_RAW")
	}
	return out
}

// trafficCaptureAllowed: the held container may open a raw socket:
// privileged (all capabilities) or an added NET_RAW (or ALL), or NET_RAW from the runtime's
// default set (containerd and docker include it, CRI-O does not by
// default) when not dropped. Capabilities are effective only for a root
// process, privileged or not: an observed root uid is required; an
// unobserved or non-root user leaves it U.
func trafficCaptureAllowed(env Env, args map[string]any) *evaluate.Result {
	exec, _ := args["execution"].(map[string]any)
	if exec == nil {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "execution_pod_not_observed", nil)
	}
	spec, c, attacker := execSpec(env, exec)
	if spec == nil {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "execution_pod_not_observed", nil)
	}
	if c != nil {
		sc, _ := c["securityContext"].(map[string]any)
		if isUnknownMarker(sc) {
			return evaluate.Unresolved(evaluate.StatusInputMissing, "security_context_not_observed", nil)
		}
		privileged := sc["privileged"] == true
		if privileged {
			// Privileged-root rule: a privileged root process on a standard
			// runtime and a Linux node opens raw sockets; a sandbox or a
			// Windows node refutes it; an unobserved or non-root user is U
			switch v, why := privilegedHostRoot(env, exec); v {
			case "T":
				return evaluate.Decided(true, "privileged_root_container_captures", nil)
			case "F":
				return evaluate.Decided(false, why, nil)
			default:
				if why == "privileged_non_root_process" {
					return evaluate.Unresolved(evaluate.StatusInputMissing, "non_root_capability_not_effective", nil)
				}
				return evaluate.Unresolved(evaluate.StatusInputMissing, "container_user_not_observed", map[string]any{"privileged_root": why})
			}
		}
		added, dropped := privileged, false
		// packet capture opens AF_PACKET/raw sockets, which need CAP_NET_RAW;
		// NET_ADMIN alone does not grant it. "ALL" adds every capability.
		for _, cp := range strs(get(sc, "capabilities", "add")) {
			if n := strings.TrimPrefix(cp, "CAP_"); n == "NET_RAW" || n == "ALL" {
				added = true
			}
		}
		for _, cp := range strs(get(sc, "capabilities", "drop")) {
			if n := strings.TrimPrefix(cp, "CAP_"); n == "ALL" || n == "NET_RAW" {
				dropped = true
			}
		}
		if dropped && !added {
			return evaluate.Decided(false, "net_raw_dropped", nil)
		}
		if !added {
			rt, _, _ := strings.Cut(nodeRuntime(env, exec), "://")
			switch rt {
			case "containerd", "docker":
			case "cri-o":
				return evaluate.Unresolved(evaluate.StatusInputMissing, "crio_default_capabilities_exclude_net_raw", nil)
			default:
				return evaluate.Unresolved(evaluate.StatusInputMissing, "runtime_default_capabilities_not_observed", nil)
			}
		}
		switch facts.ContainerUID(spec, c, attacker) {
		case facts.UIDUnknown:
			return evaluate.Unresolved(evaluate.StatusInputMissing, "container_user_not_observed", nil)
		case facts.UIDNonRoot:
			return evaluate.Unresolved(evaluate.StatusInputMissing, "non_root_capability_not_effective", nil)
		}
		return evaluate.Decided(true, "root_container_has_net_raw", nil)
	}
	return evaluate.Unresolved(evaluate.StatusInputMissing, "container_not_observed", nil)
}

// trafficCaptureScope: the held container is in the scope's network
// namespace — a hostNetwork Pod on the scope's node.
func trafficCaptureScope(env Env, args map[string]any) *evaluate.Result {
	exec, _ := args["execution"].(map[string]any)
	scope, _ := args["capture_scope"].(map[string]any)
	pod := podOfExec(env, exec)
	if pod == nil || scope == nil {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "capture_scope_unresolved", nil)
	}
	spec, _ := pod.Properties["spec"].(map[string]any)
	if str(spec["nodeName"]) != str(get(scope, "node_ref", "name")) {
		return evaluate.Decided(false, "execution_on_other_node", nil)
	}
	if spec["hostNetwork"] != true {
		return evaluate.Decided(false, "container_not_in_host_network", nil)
	}
	return evaluate.Decided(true, "host_network_scope", nil)
}

var tlsAppProtocols = map[string]bool{"https": true, "kubernetes.io/h2c": false, "grpcs": true, "tls": true, "kubernetes.io/wss": true}

// trafficExposurePossible: the flow's Pod runs on the scope's node
// behind its own network namespace, so its traffic crosses the node's host
// interfaces in the usual CNI datapath. Whether this CNI's datapath shows it
// on the captured interface is bridged only by the path's
// TRAFFIC_VISIBILITY, the plaintext of the flow by TRAFFIC_PLAINTEXT; a flow
// whose Service port declares a TLS appProtocol is F (plaintext only, YAML
// claim limit).
func trafficExposurePossible(env Env, args map[string]any) *evaluate.Result {
	flow, _ := args["flow"].(map[string]any)
	scope, _ := args["capture_scope"].(map[string]any)
	if flow == nil || scope == nil {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "flow_unresolved", nil)
	}
	if str(flow["node_name"]) != str(get(scope, "node_ref", "name")) {
		return evaluate.Decided(false, "flow_not_on_scope_node", nil)
	}
	if tlsAppProtocols[strings.ToLower(str(flow["app_protocol"]))] {
		return evaluate.Decided(false, "flow_declared_tls", map[string]any{"app_protocol": flow["app_protocol"]})
	}
	d := map[string]any{"flow": flow["flow_ref"]}
	v := assumed(env, "TRAFFIC_VISIBILITY", "flow_visible_on_host_interface_assumed", d)
	p := assumed(env, "TRAFFIC_PLAINTEXT", "flow_plaintext_assumed", map[string]any{"flow": flow["flow_ref"]})
	if v == nil {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "cni_datapath_visibility_not_observed", d)
	}
	if p == nil {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "flow_plaintext_not_observed", d)
	}
	v.Assumptions = append(v.Assumptions, p.Assumptions...)
	v.Reason = "flow_capturable_in_plaintext_assumed"
	return v
}
