package operators

import (
	"strings"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
)

// eksNodeUsernameTemplate is the username EKS gives a node role: an access
// entry of type EC2_LINUX or EC2_WINDOWS always, an aws-auth row when written
// so. EKS resolves it from the instance the credentials' session names, so
// a node role read from a node's metadata service becomes that node.
const eksNodeUsernameTemplate = "system:node:{{EC2PrivateDNSName}}"

// nodeCloudRoleUsable decides a node identity reached through the node's
// cloud role (facts.NodeCloudRoleAuth): the Pod reaches the node's metadata
// service and obtains a role of the node's instance profile, that role maps
// to system:node:{{EC2PrivateDNSName}} with the system:nodes group, and the
// Node object is named by the instance's private DNS name. Only the same
// node: another node through the role assuming itself is not evaluated.
func nodeCloudRoleUsable(env Env, node string, auth map[string]any) *evaluate.Result {
	oc := ctxOf(env)
	if oc == nil {
		return evaluate.Unresolved(evaluate.StatusEngineUnsupported, "context_unavailable", nil)
	}
	ix := facts.IndexOf(oc)
	details := map[string]any{"node": node, "evidence": "imds_node_role", "mechanism": "ec2_imds",
		"scope": "same_node_only", "claim_limit": "IAM_PERMISSIONS_NOT_EVALUATED", "verification": "unverified_on_live_eks"}
	exec, _ := auth["execution"].(map[string]any)
	if exec == nil {
		return evaluate.Unresolved(evaluate.StatusInputInvalid, "node_cloud_role_execution_missing", details)
	}

	res := facts.Produce(&facts.Env{Ctx: oc, Index: ix, State: facts.Observed(oc)}, "facts.cloud_imds_targets")
	var targets []map[string]any
	for _, t := range res.Rows {
		if str(t["node_name"]) == node {
			targets = append(targets, t)
		}
	}
	if len(targets) == 0 {
		if res.Complete {
			return evaluate.Decided(false, "node_has_no_instance_profile_role", details)
		}
		why := res.Reason
		if why == "aws_supplement_not_attached" {
			why = "eks_aws_supplement_not_collected"
		}
		return evaluate.Unresolved(evaluate.StatusInputMissing, why, details)
	}

	name := nodeNamedByPrivateDNS(ix, node)
	if name.Value == evaluate.False {
		return name
	}
	// the instance profile holds one role; ANY over its roles all the same
	var best *evaluate.Result
	for _, t := range targets {
		role := str(t["cloud_identity"])
		d := cloneDetails(details)
		d["role_arn"], d["instance_id"] = role, str(t["instance_id"])
		r := nodeCloudRoleAll(d,
			cloudIMDSReachable(env, map[string]any{"execution": exec, "target": t}),
			nodeRoleMapped(env, oc, role, node),
			name)
		if best == nil || betterResult(r, best) {
			best = r
		}
	}
	return best
}

// nodeCloudRoleAll is the Kleene conjunction of the parts: the first false, else the
// first unknown, else true (with the assumptions of every part).
func nodeCloudRoleAll(details map[string]any, parts ...*evaluate.Result) *evaluate.Result {
	var unknown *evaluate.Result
	var assumptions []string
	for _, p := range parts {
		switch p.Value {
		case evaluate.False:
			return evaluate.Decided(false, p.Reason, mergeDetails(details, p.Details))
		case evaluate.Unknown:
			if unknown == nil {
				unknown = p
			}
		default:
			assumptions = appendUniqueStrings(assumptions, p.Assumptions...)
		}
	}
	if unknown != nil {
		return evaluate.Unresolved(unknown.Status, unknown.Reason, mergeDetails(details, unknown.Details))
	}
	r := evaluate.Decided(true, "node_identity_from_node_cloud_role", details)
	r.Assumptions = assumptions
	if len(assumptions) > 0 {
		r.Details["assumption_basis"] = "provider_documented_default"
	}
	return r
}

// betterResult orders results T > U > F.
func betterResult(a, b *evaluate.Result) bool {
	rank := func(v evaluate.Value) int {
		switch v {
		case evaluate.True:
			return 2
		case evaluate.Unknown:
			return 1
		}
		return 0
	}
	return rank(a.Value) > rank(b.Value)
}

func cloneDetails(d map[string]any) map[string]any {
	out := make(map[string]any, len(d)+2)
	for k, v := range d {
		out[k] = v
	}
	return out
}

func mergeDetails(base, extra map[string]any) map[string]any {
	out := cloneDetails(base)
	for k, v := range extra {
		if _, ok := out[k]; !ok {
			out[k] = v
		}
	}
	return out
}

// nodeRoleMapped decides whether EKS authenticates the node role as
// system:node:<node> in the system:nodes group, from the IAM principal
// mappings of the authorization model (access entries and aws-auth by the
// authentication mode).
func nodeRoleMapped(env Env, oc *observation.Context, roleARN, node string) *evaluate.Result {
	d := map[string]any{"role_arn": roleARN}
	p, how := findNodeRolePrincipal(EKSIAMPrincipalsOf(oc), roleARN)
	if p == nil {
		if ok, why := nodeRoleMappingsObserved(oc); !ok {
			return evaluate.Unresolved(evaluate.StatusInputMissing, why, d)
		}
		return evaluate.Decided(false, "eks_node_role_not_mapped", d)
	}
	d["mapping_sources"] = strings.Join(p.Sources, ",")
	if how == "path_removed" && p.Kind == "access_entry" {
		// the authenticator matches aws-auth rows on the role ARN without
		// its path; for access entries that is not documented
		return evaluate.Unresolved(evaluate.StatusInputMissing, "eks_access_entry_role_path_match_unverified", d)
	}
	if p.Undecided != "" {
		return evaluate.Unresolved(evaluate.StatusInputMissing, p.Undecided, d)
	}
	username, groups := p.Username, p.Groups
	nodeEntry := p.Kind == "access_entry" && (p.AccessEntryType == "EC2_LINUX" || p.AccessEntryType == "EC2_WINDOWS")
	if nodeEntry {
		// EKS fixes the username and adds system:nodes for these types
		if username == "" {
			username = eksNodeUsernameTemplate
		}
		groups = appendUniqueStrings(append([]string(nil), groups...), "system:nodes")
	}
	d["username"] = username
	switch {
	case username == eksNodeUsernameTemplate:
	case strings.Contains(username, "{{"):
		return evaluate.Unresolved(evaluate.StatusEngineUnsupported, "eks_node_username_template_unsupported", d)
	case username == "system:node:"+node:
	case strings.HasPrefix(username, "system:node:"):
		return evaluate.Unresolved(evaluate.StatusEngineUnsupported, "eks_node_role_maps_other_node", d)
	default:
		return evaluate.Decided(false, "eks_node_role_not_mapped_to_node_identity", d)
	}
	if !has(groups, "system:nodes") {
		return evaluate.Decided(false, "eks_node_role_mapping_without_system_nodes", d)
	}
	if p.NeedsAssumption != "" {
		if !modelActive(env) {
			return evaluate.Unresolved(evaluate.StatusInputMissing, "eks_authentication_mode_unknown", d)
		}
		r := evaluate.Decided(true, "eks_node_role_mapped_to_node_identity", d)
		r.Assumptions = []string{p.NeedsAssumption}
		return r
	}
	return evaluate.Decided(true, "eks_node_role_mapped_to_node_identity", d)
}

// findNodeRolePrincipal finds the mapping of an instance profile role: by its
// ARN, or by the ARN with the role path removed (how aws-auth rows match).
func findNodeRolePrincipal(ps []EKSIAMPrincipal, roleARN string) (*EKSIAMPrincipal, string) {
	exact := strings.ToLower(roleARN)
	bare := strings.ToLower(roleARNWithoutPath(roleARN))
	var byBare *EKSIAMPrincipal
	for i := range ps {
		a := strings.ToLower(ps[i].PrincipalARN)
		if a == exact {
			return &ps[i], "exact"
		}
		if a == bare && byBare == nil {
			byBare = &ps[i]
		}
	}
	if byBare != nil {
		return byBare, "path_removed"
	}
	return nil, ""
}

// roleARNWithoutPath: arn:aws:iam::1:role/a/b/name -> arn:aws:iam::1:role/name.
func roleARNWithoutPath(arn string) string {
	parts := strings.SplitN(arn, ":", 6)
	if len(parts) != 6 || !strings.HasPrefix(parts[5], "role/") {
		return arn
	}
	name := parts[5][strings.LastIndex(parts[5], "/")+1:]
	parts[5] = "role/" + name
	return strings.Join(parts, ":")
}

// nodeRoleMappingsObserved: every source that could map the role was read,
// so a role without a mapping is not mapped.
func nodeRoleMappingsObserved(oc *observation.Context) (bool, string) {
	authMode := ""
	if oc.AWSSupplement != nil && oc.AWSSupplement.Cluster != nil {
		authMode = oc.AWSSupplement.Cluster.AuthenticationMode
	}
	if authMode != "API" {
		if ok, why := awsAuthObserved(oc); !ok {
			return false, why
		}
	}
	if authMode != "CONFIG_MAP" && !oc.AWSSupplement.HasCompleteSection(observation.AWSSectionAccessEntries) {
		return false, "eks_access_entries_not_collected"
	}
	return true, ""
}

// nodeNamedByPrivateDNS: EKS names the node identity by the instance's
// private DNS name, so the Node object must carry that name to be the
// identity's node for the Node authorizer. The Node's InternalDNS or
// Hostname addresses (on EC2 both are the private DNS name) show it; a Node
// named otherwise stays undecided (its addresses may not list the
// instance's private DNS name).
func nodeNamedByPrivateDNS(ix *facts.Index, node string) *evaluate.Result {
	d := map[string]any{"node": node}
	n := ix.Find("Node", "", node)
	if n == nil {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "node_not_observed:"+node, d)
	}
	addrs, ok := get(n.Properties, "status", "addresses").([]any)
	if !ok || isUnknownMarker(get(n.Properties, "status")) {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "eks_node_private_dns_not_observed", d)
	}
	for _, a := range addrs {
		am, _ := a.(map[string]any)
		if typ := str(am["type"]); (typ == "InternalDNS" || typ == "Hostname") && str(am["address"]) == node {
			return evaluate.Decided(true, "node_named_by_private_dns", d)
		}
	}
	return evaluate.Unresolved(evaluate.StatusInputMissing, "eks_node_name_not_private_dns", d)
}
