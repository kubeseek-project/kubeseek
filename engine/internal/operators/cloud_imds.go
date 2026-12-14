package operators

import (
	"net"
	"strconv"

	"github.com/kubeseek-project/kubeseek/contracts/wire"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
)

func init() {
	Register("cloud.imds_reachable", cloudIMDSReachable)
}

var ec2IMDSIP = net.ParseIP("169.254.169.254")

// cloudIMDSReachable decides whether code running in `execution` can reach the
// EC2 Instance Metadata Service (169.254.169.254:80/TCP) on `target`'s node to
// obtain temporary credentials for the node's IAM instance profile role.
//
// Official AWS EC2 IMDS rules:
//   - Fargate nodes produce no target (facts: no EC2 instance behind them).
//   - http_endpoint == "disabled" -> FALSE.
//   - hostNetwork == true: 1 hop -> reachable whenever http_endpoint == "enabled"
//     (unless CNI/policy blocks it; selector policies on hostNetwork stay UNKNOWN).
//   - hostNetwork == false (Pod network namespace, 2 hops via node veth/bridge):
//   - http_tokens == "required" && http_put_response_hop_limit == 1 -> FALSE.
//   - http_tokens == "optional" (IMDSv1) OR hop_limit >= 2 -> subject to
//     Kubernetes Egress NetworkPolicy against 169.254.169.254:80/TCP.
//   - Unobserved or missing metadata_options -> UNKNOWN (never false F).
func cloudIMDSReachable(env Env, args map[string]any) *evaluate.Result {
	exec, _ := args["execution"].(map[string]any)
	target, _ := args["target"].(map[string]any)
	if exec == nil || target == nil {
		return evaluate.Unresolved(evaluate.StatusInputInvalid, "cloud_imds_or_execution_argument_invalid", nil)
	}
	oc := ctxOf(env)
	if oc == nil {
		return evaluate.Unresolved(evaluate.StatusEngineUnsupported, "context_unavailable", nil)
	}
	ix := facts.IndexOf(oc)
	targetNode := str(target["node_name"])
	instanceID := str(target["instance_id"])
	roleARN := str(target["cloud_identity"])
	if targetNode == "" || instanceID == "" || roleARN == "" {
		return evaluate.Unresolved(evaluate.StatusInputInvalid, "cloud_imds_target_incomplete", nil)
	}

	details := map[string]any{
		"cloud_provider":              "aws",
		"mechanism":                   "ec2_imds",
		"cloud_identity":              roleARN,
		"node_name":                   targetNode,
		"instance_id":                 instanceID,
		"http_endpoint":               str(target["http_endpoint"]),
		"http_tokens":                 str(target["http_tokens"]),
		"http_put_response_hop_limit": target["http_put_response_hop_limit"],
		"claim_limit":                 "IAM_PERMISSIONS_NOT_EVALUATED",
		"verification":                "unverified_on_live_eks",
	}

	// Determine execution's node placement and hostNetwork flag.
	execNode, hostNet, runState, ok := executionPlacement(ix, exec)
	if !ok {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "execution_placement_not_observed", details)
	}
	if runState == facts.RunNotRunning {
		return evaluate.Decided(false, "execution_not_running", details)
	}
	if execNode == "" {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "execution_node_not_observed", details)
	}
	if execNode != targetNode {
		return evaluate.Decided(false, "execution_on_different_node", details)
	}

	endpoint := str(target["http_endpoint"])
	switch endpoint {
	case "disabled":
		return evaluate.Decided(false, "ec2_imds_disabled", details)
	case "enabled":
	default:
		return evaluate.Unresolved(evaluate.StatusInputMissing, "ec2_imds_endpoint_not_observed", details)
	}

	tokens := str(target["http_tokens"])
	hop, hasHop := wire.AsInt64(target["http_put_response_hop_limit"])
	details["host_network"] = hostNet

	if !hostNet {
		switch tokens {
		case "required":
			if !hasHop {
				return evaluate.Unresolved(evaluate.StatusInputMissing, "ec2_imds_hop_limit_not_observed", details)
			}
			if hop <= 1 {
				// a privileged container sharing the host PID namespace can enter
				// the host network namespace (nsenter -t 1 -n), one hop from IMDS
				if hostNamespaceEntry(ix, exec) {
					return evaluate.Unresolved(evaluate.StatusInputMissing, "ec2_imds_host_network_entry_possible", details)
				}
				return evaluate.Decided(false, "ec2_imdsv2_hop_limit_1_blocks_pod", details)
			}
		case "optional":
			// IMDSv1 does not enforce the IMDSv2 PUT hop limit.
		default:
			return evaluate.Unresolved(evaluate.StatusInputMissing, "ec2_imds_http_tokens_not_observed", details)
		}
	}

	if runState != facts.RunRunning {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "execution_run_state_unconfirmed", details)
	}

	src, ok := endOf(ix, exec)
	if !ok {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "execution_network_end_unresolved", details)
	}
	if hostNet {
		src.hostNetwork = true
	}
	dst := flowEnd{external: true, ip: ec2IMDSIP}
	v := FlowAllowed(oc, src, dst, 80, "TCP")
	switch v.v {
	case evaluate.False:
		// Pod NetworkPolicy does not filter the host network namespace,
		// which a privileged container sharing the host PID namespace can
		// enter (nsenter -t 1 -n); as at hop limit 1, that stays possible
		if !hostNet && hostNamespaceEntry(ix, exec) {
			return evaluate.Unresolved(evaluate.StatusInputMissing, "ec2_imds_host_network_entry_possible", details)
		}
		return v.carry(evaluate.Decided(false, "imds_egress_blocked_by_network_policy", details))
	case evaluate.Unknown:
		return evaluate.Unresolved(evaluate.StatusInputMissing, v.reason, details)
	}

	reason := "ec2_imds_reachable_from_pod"
	if hostNet {
		reason = "ec2_imds_reachable_from_hostnetwork_pod"
	}
	r := v.carry(evaluate.Decided(true, reason, details))
	if hostNet {
		if exec["hypothetical"] != true && exec["attacker_defined"] != true {
			r = withEnablers(r, workloadEnabler(env, exec, []string{"hostNetwork"}, "host network namespace"))
		}
		return r
	}
	if nodeRef, _ := target["node_ref"].(map[string]any); nodeRef != nil {
		setting := "ec2_imds_metadata_options=http_tokens:" + tokens
		if hasHop {
			setting += ",hop_limit:" + strconv.FormatInt(hop, 10)
		}
		enDetail := map[string]any{
			"settings":      []any{setting},
			"node_name":     targetNode,
			"instance_id":   instanceID,
			"http_endpoint": endpoint,
			"http_tokens":   tokens,
			"host_network":  hostNet,
			"role_arn":      roleARN,
		}
		if hasHop {
			enDetail["http_put_response_hop_limit"] = hop
		}
		r.Enablers = &evaluate.Enablers{List: []*evaluate.Enabler{{
			Kind:    "NODE_SETTING",
			Key:     "NODE_SETTING|imds|" + targetNode,
			Objects: []map[string]any{nodeRef},
			Detail:  enDetail,
			Request: "IMDS " + targetNode + " -> " + roleARN,
			Fix:     "enforce_imdsv2_hop_limit_1",
		}}}
	}
	return r
}

func executionPlacement(ix *facts.Index, exec map[string]any) (nodeName string, hostNetwork bool, runState string, ok bool) {
	if exec == nil {
		return "", false, facts.RunUnresolved, false
	}
	if exec["hypothetical"] == true || exec["attacker_defined"] == true {
		spec, _ := exec["pod_spec"].(map[string]any)
		if spec == nil {
			return "", false, facts.RunUnresolved, false
		}
		nodeName = str(spec["nodeName"])
		if nodeName == "" {
			nodeName = str(get(exec, "node_ref", "name"))
		}
		return nodeName, spec["hostNetwork"] == true, facts.RunRunning, true
	}
	if podRef, _ := exec["pod_ref"].(map[string]any); podRef != nil {
		ns, name := str(podRef["namespace"]), str(podRef["name"])
		if pod := ix.Find("Pod", ns, name); pod != nil {
			spec := facts.PodSpec(pod)
			if spec == nil || isUnknownMarker(spec) {
				return "", false, facts.RunUnresolved, false
			}
			cname := str(get(exec, "container_ref", "name"))
			rs := facts.ContainerRunState(pod, cname)
			nodeName = str(spec["nodeName"])
			if nodeName == "" {
				nodeName = str(get(exec, "node_ref", "name"))
			}
			return nodeName, spec["hostNetwork"] == true, rs, true
		}
	}
	return "", false, facts.RunUnresolved, false
}

// hostNamespaceEntry: the execution's container is privileged and its pod
// shares the host PID namespace, so it can join the host network namespace.
func hostNamespaceEntry(ix *facts.Index, exec map[string]any) bool {
	var spec map[string]any
	if exec["hypothetical"] == true || exec["attacker_defined"] == true {
		spec, _ = exec["pod_spec"].(map[string]any)
	} else if podRef, _ := exec["pod_ref"].(map[string]any); podRef != nil {
		if pod := ix.Find("Pod", str(podRef["namespace"]), str(podRef["name"])); pod != nil {
			spec = facts.PodSpec(pod)
		}
	}
	if spec == nil || isUnknownMarker(spec) || spec["hostPID"] != true {
		return false
	}
	cname := str(get(exec, "container_ref", "name"))
	for _, c := range containersOf(spec) {
		if (cname == "" || str(c["name"]) == cname) && get(c, "securityContext", "privileged") == true {
			return true
		}
	}
	return false
}
