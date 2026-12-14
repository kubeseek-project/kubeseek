package operators

import (
	"net"
	"strings"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
)

func init() {
	Register("cloud.pod_identity_available", cloudPodIdentityAvailable)
}

// EvaluatePodIdentityTrustPolicy evaluates an IAM role's AssumeRolePolicyDocument
// against official AWS EKS Pod Identity requirements:
//   - Principal must trust service "pods.eks.amazonaws.com" (or "*")
//   - BOTH "sts:AssumeRole" AND "sts:TagSession" must be allowed with no explicit Deny
//   - The documented session tags (aws:RequestTag/eks-cluster-arn,
//     aws:RequestTag/eks-cluster-name, aws:RequestTag/kubernetes-namespace,
//     aws:RequestTag/kubernetes-service-account) are evaluated; any other
//     condition key or unsupported operator returns TrustUnknown (never false DENIED).
func EvaluatePodIdentityTrustPolicy(oc *observation.Context, saNamespace, saName, roleARN string) (TrustVerdict, map[string]any) {
	if oc == nil || oc.AWSSupplement == nil {
		return TrustNotEvaluated, map[string]any{"reason": "aws_supplement_not_attached"}
	}
	role, ok := oc.AWSSupplement.FindIAMRoleByARN(roleARN)
	if !ok {
		return TrustNotEvaluated, map[string]any{"reason": "iam_role_trust_policy_not_collected"}
	}
	details := map[string]any{
		"role_arn":        role.ARN,
		"namespace":       saNamespace,
		"service_account": saName,
	}
	if role.AssumeRolePolicyDocument == nil {
		details["reason"] = "trust_policy_document_missing"
		return TrustUnknown, details
	}
	var rawStmts []any
	switch s := role.AssumeRolePolicyDocument["Statement"].(type) {
	case []any:
		rawStmts = s
	case map[string]any:
		rawStmts = []any{s}
	default:
		details["reason"] = "trust_policy_statements_invalid"
		return TrustUnknown, details
	}

	ctxVals := map[string]string{
		"aws:requesttag/kubernetes-namespace":       saNamespace,
		"aws:requesttag/kubernetes-service-account": saName,
	}
	// aws:SourceArn and aws:SourceAccount are not set here: the Pod Identity
	// documentation names only the session tags, so a condition on either
	// stays unknown.
	if oc.AWSSupplement.Cluster != nil {
		if oc.AWSSupplement.Cluster.Name != "" {
			ctxVals["aws:requesttag/eks-cluster-name"] = oc.AWSSupplement.Cluster.Name
		}
		if oc.AWSSupplement.Cluster.ARN != "" {
			ctxVals["aws:requesttag/eks-cluster-arn"] = oc.AWSSupplement.Cluster.ARN
		}
	}

	// Official AWS EKS Pod Identity requires BOTH sts:AssumeRole and sts:TagSession.
	vAssume, rAssume := evalPodIdentityAction(rawStmts, "sts:assumerole", ctxVals)
	vTag, rTag := evalPodIdentityAction(rawStmts, "sts:tagsession", ctxVals)

	if vAssume == TrustDenied {
		details["reason"] = "assume_role_" + rAssume
		return TrustDenied, details
	}
	if vTag == TrustDenied {
		details["reason"] = "tag_session_" + rTag
		return TrustDenied, details
	}
	if vAssume == TrustUnknown {
		details["reason"] = "assume_role_" + rAssume
		return TrustUnknown, details
	}
	if vTag == TrustUnknown {
		details["reason"] = "tag_session_" + rTag
		return TrustUnknown, details
	}
	details["reason"] = "pod_identity_trust_policy_allowed"
	return TrustAllowed, details
}

func evalPodIdentityAction(rawStmts []any, wantAction string, ctxVals map[string]string) (TrustVerdict, string) {
	var (
		allowMatched bool
		allowUnknown string
		denyUnknown  string
	)
	for _, item := range rawStmts {
		sm, ok := item.(map[string]any)
		if !ok {
			return TrustUnknown, "trust_policy_statement_invalid"
		}
		eff := str(sm["Effect"])
		if eff != "Allow" && eff != "Deny" {
			return TrustUnknown, "trust_policy_effect_invalid"
		}
		pv, pwhy := matchServicePrincipal(sm, "pods.eks.amazonaws.com")
		if pv == evaluate.False {
			continue
		}
		av, awhy := matchActionPattern(sm, wantAction)
		if av == evaluate.False {
			continue
		}
		cv, cwhy := evalIRSACondition(sm["Condition"], ctxVals)
		if cv == evaluate.False {
			continue
		}
		val, why := evaluate.True, "matched"
		switch {
		case pv == evaluate.Unknown:
			val, why = evaluate.Unknown, pwhy
		case av == evaluate.Unknown:
			val, why = evaluate.Unknown, awhy
		case cv == evaluate.Unknown:
			val, why = evaluate.Unknown, cwhy
		}
		switch eff {
		case "Deny":
			switch val {
			case evaluate.True:
				return TrustDenied, "explicit_deny"
			case evaluate.Unknown:
				if denyUnknown == "" {
					denyUnknown = why
				}
			}
		case "Allow":
			switch val {
			case evaluate.True:
				allowMatched = true
			case evaluate.Unknown:
				if allowUnknown == "" {
					allowUnknown = why
				}
			}
		}
	}
	// with no Allow that matches or may match, the implicit deny decides
	// whatever an undecided Deny would do
	if !allowMatched && allowUnknown == "" {
		return TrustDenied, "no_matching_allow_statement"
	}
	if denyUnknown != "" {
		return TrustUnknown, "deny_unresolved:" + denyUnknown
	}
	if allowMatched {
		return TrustAllowed, "allowed"
	}
	if allowUnknown != "" {
		return TrustUnknown, "allow_unresolved:" + allowUnknown
	}
	return TrustDenied, "no_matching_allow_statement"
}

func matchServicePrincipal(sm map[string]any, expectedService string) (evaluate.Value, string) {
	if _, hasNot := sm["NotPrincipal"]; hasNot {
		return evaluate.Unknown, "not_principal_unsupported"
	}
	p, ok := sm["Principal"]
	if !ok || p == nil {
		return evaluate.False, "principal_missing"
	}
	switch v := p.(type) {
	case string:
		if v == "*" {
			return evaluate.True, ""
		}
		return evaluate.False, "principal_mismatch"
	case map[string]any:
		if wildcardAWSPrincipal(v) {
			return evaluate.True, ""
		}
		svc, hasSvc := v["Service"]
		if !hasSvc {
			return evaluate.False, "principal_not_service"
		}
		list, ok := stringOrSlice(svc)
		if !ok {
			return evaluate.Unknown, "service_principal_shape_unsupported"
		}
		for _, candidate := range list {
			if candidate == "*" || strings.EqualFold(candidate, expectedService) {
				return evaluate.True, ""
			}
		}
		return evaluate.False, "service_principal_mismatch"
	default:
		return evaluate.Unknown, "principal_shape_unsupported"
	}
}

func matchActionPattern(sm map[string]any, wantLower string) (evaluate.Value, string) {
	if _, hasNot := sm["NotAction"]; hasNot {
		return evaluate.Unknown, "not_action_unsupported"
	}
	a, ok := sm["Action"]
	if !ok || a == nil {
		return evaluate.False, "action_missing"
	}
	actions, ok := stringOrSlice(a)
	if !ok {
		return evaluate.Unknown, "action_shape_unsupported"
	}
	for _, pat := range actions {
		if iamWildcardMatch(strings.ToLower(pat), wantLower) {
			return evaluate.True, ""
		}
	}
	return evaluate.False, "action_mismatch"
}

// cloudPodIdentityAvailable verifies that the execution runs under the
// ServiceAccount of the EKS Pod Identity association and evaluates the target
// IAM role's trust policy when collected in aws-supplement.json.
func cloudPodIdentityAvailable(env Env, args map[string]any) *evaluate.Result {
	cred, _ := args["credential"].(map[string]any)
	exec, _ := args["execution"].(map[string]any)
	if cred == nil || exec == nil {
		return evaluate.Unresolved(evaluate.StatusInputInvalid, "cloud_pod_identity_or_execution_argument_invalid", nil)
	}
	loc, _ := cred["location"].(map[string]any)
	if !SameRefLoose(refOf(loc["execution_ref"]), refOf(exec)) && !SameRefLoose(refOf(loc["execution_ref"]), refOf(exec["pod_ref"])) {
		return evaluate.Decided(false, "cloud_pod_identity_not_in_execution", nil)
	}
	if cname := str(loc["container_name"]); cname != "" {
		if ec := str(get(exec, "container_ref", "name")); ec != "" && ec != cname {
			return evaluate.Decided(false, "cloud_pod_identity_container_mismatch", nil)
		}
	}
	if r := undecidedState(cred, "cloud_pod_identity_available"); r != nil {
		return r
	}
	sref, _ := cred["subject_ref"].(map[string]any)
	if sref == nil || str(sref["kind"]) != "ServiceAccount" {
		return evaluate.Decided(false, "cloud_pod_identity_subject_not_serviceaccount", nil)
	}
	ns, name := str(sref["namespace"]), str(sref["name"])
	roleARN := str(cred["cloud_identity"])
	if ns == "" || name == "" || roleARN == "" {
		return evaluate.Decided(false, "cloud_pod_identity_incomplete", nil)
	}
	oc := ctxOf(env)
	ix := facts.IndexOf(oc)
	sa := ix.Find("ServiceAccount", ns, name)
	if sa == nil {
		if st, ok := stateOf(args, "state"); ok && st.Hypothetical {
			var known bool
			sa, known = facts.FindInState(&facts.Env{Ctx: oc, Index: ix, State: st},
				map[string]any{"kind": "ServiceAccount", "namespace": ns, "name": name})
			if sa == nil && !known {
				return evaluate.Unresolved(evaluate.StatusInputMissing, "serviceaccount_not_observed:state_objects_incomplete", nil)
			}
		}
		if sa == nil {
			return absentObject(ix, "ServiceAccount", "serviceaccount_not_observed")
		}
	}
	details := map[string]any{
		"cloud_provider": "aws",
		"mechanism":      "eks_pod_identity",
		"cloud_identity": roleARN,
		"association_id": cred["association_id"],
		"claim_limit":    "IAM_TRUST_POLICY_NOT_EVALUATED",
		"verification":   "unverified_on_live_eks",
	}
	verdict, tDetails := EvaluatePodIdentityTrustPolicy(oc, ns, name, roleARN)
	details["trust_policy"] = string(verdict)
	switch verdict {
	case TrustAllowed:
		details["claim_limit"] = "IAM_PERMISSIONS_NOT_EVALUATED"
		details["trust_policy_details"] = tDetails
		return podIdentityAgentReachable(oc, ix, exec, details)
	case TrustDenied:
		details["trust_policy_details"] = tDetails
		return evaluate.Decided(false, "cloud_pod_identity_trust_policy_denied", details)
	case TrustUnknown:
		// The final effect is the role's credentials, so a trust policy that
		// could not be decided leaves the step unknown.
		details["trust_policy_details"] = tDetails
		return evaluate.Unresolved(evaluate.StatusInputMissing, "cloud_pod_identity_trust_policy_unknown", details)
	default:
		details["trust_policy_details"] = tDetails
		return evaluate.Unresolved(evaluate.StatusInputMissing, "cloud_pod_identity_trust_policy_not_collected", details)
	}
}

// wildcardAWSPrincipal reports whether a Principal map names every AWS
// principal ({"AWS": "*"}), which IAM treats the same as "Principal": "*".
func wildcardAWSPrincipal(v map[string]any) bool {
	list, ok := stringOrSlice(v["AWS"])
	if !ok {
		return false
	}
	for _, s := range list {
		if s == "*" {
			return true
		}
	}
	return false
}

// eksPodIdentityAgentIP is the link-local address of the EKS Pod Identity
// Agent on every node; the SDK exchanges the token there for credentials.
var eksPodIdentityAgentIP = net.ParseIP("169.254.170.23")

// podIdentityAgentReachable: the token alone yields no credentials, the
// execution must reach the node's Pod Identity Agent. EKS documents that
// Fargate does not support Pod Identity; like other Fargate constraints that
// is not decided false here, it is unknown. The agent is the add-on's
// DaemonSet Pod on the execution's node; when none is observed there (add-on
// not installed, not scheduled there, or built into the node image as on
// Auto Mode) the result is unknown, never decided either way.
func podIdentityAgentReachable(oc *observation.Context, ix *facts.Index, exec, details map[string]any) *evaluate.Result {
	// a Pod not yet scheduled may land on any node: every node must qualify
	var nodes []string
	if node, _, _, ok := executionPlacement(ix, exec); ok && node != "" {
		nodes = []string{node}
	} else {
		if ok, why := ix.CollectionComplete("Node"); !ok {
			return evaluate.Unresolved(evaluate.StatusInputMissing, "node_collection_incomplete:"+why, details)
		}
		for _, n := range ix.Kind("Node") {
			nodes = append(nodes, n.Ref.Name)
		}
		if len(nodes) == 0 {
			return evaluate.Unresolved(evaluate.StatusInputMissing, "execution_node_not_observed", details)
		}
	}
	for _, node := range nodes {
		if n := ix.Find("Node", "", node); n != nil && n.Labels != nil && n.Labels["eks.amazonaws.com/compute-type"] == "fargate" {
			return evaluate.Unresolved(evaluate.StatusInputMissing, "eks_pod_identity_on_fargate", details)
		}
		if !podIdentityAgentOnNode(ix, node) {
			return evaluate.Unresolved(evaluate.StatusInputMissing, "eks_pod_identity_agent_not_observed_on_node", details)
		}
	}
	src, ok := endOf(ix, exec)
	if !ok {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "execution_network_end_unresolved", details)
	}
	v := FlowAllowed(oc, src, flowEnd{external: true, ip: eksPodIdentityAgentIP}, 80, "TCP")
	switch v.v {
	case evaluate.False:
		return v.carry(evaluate.Decided(false, "pod_identity_agent_egress_blocked_by_network_policy", details))
	case evaluate.Unknown:
		return evaluate.Unresolved(evaluate.StatusInputMissing, v.reason, details)
	}
	return v.carry(evaluate.Decided(true, "cloud_pod_identity_and_trust_policy_valid", details))
}

// podIdentityAgentOnNode: a running Pod of the eks-pod-identity-agent
// DaemonSet (kube-system, named after it) is observed on node.
func podIdentityAgentOnNode(ix *facts.Index, node string) bool {
	for _, p := range ix.Kind("Pod") {
		if p.Ref.Namespace != "kube-system" || !strings.HasPrefix(p.Ref.Name, "eks-pod-identity-agent-") {
			continue
		}
		if str(get(p.Properties, "spec", "nodeName")) != node {
			continue
		}
		if phase := str(get(p.Properties, "status", "phase")); phase != "" && phase != "Running" {
			continue
		}
		return true
	}
	return false
}
