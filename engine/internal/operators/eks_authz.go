package operators

import (
	"sort"
	"strings"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
)

// EKSAuthorizerChainDefault is the named assumption that an EKS managed
// control plane uses its documented authorizer chain (Node, RBAC, EKS Access
// Policy Webhook) with no additional customer-configured Webhook/ABAC/AlwaysAllow
// authorizer. It is never applied in the deterministic (NONE) model.
const EKSAuthorizerChainDefault = "EKS_AUTHORIZER_CHAIN_DEFAULT"

// EKSAccessPolicyDocDate records the review date of the AWS official
// "Access policy permissions" documentation used for eksAccessPolicyRules.
const EKSAccessPolicyDocDate = "2026-12-13"

// EKSIAMPrincipal is one resolved IAM-to-Kubernetes identity mapping from
// kube-system/aws-auth and/or EKS Access Entries (aws-supplement.json).
type EKSIAMPrincipal struct {
	PrincipalARN       string
	Kind               string // "role" | "user" | "access_entry"
	Username           string
	Usernames          []string
	Groups             []string
	Sources            []string // "aws_auth", "access_entry"
	AccessEntryType    string
	AssociatedPolicies []observation.AWSAssociatedAccessPolicy
	SystemMasters      bool
	ClusterAdminPolicy bool
}

// eksAccessPolicyRules maps AWS-managed EKS Access Policy short names (the path
// segment after "cluster-access-policy/") to their documented Kubernetes RBAC
// rule sets (AWS official docs "Access policy permissions", reviewed 2026-12-13).
//
// Any policy ARN not listed here evaluates to UNKNOWN within its access scope
// so KubeSeek never falsely denies a permission granted by an unmapped policy.
var eksAccessPolicyRules = map[string][]map[string]any{
	"AmazonEKSClusterAdminPolicy": {
		{"apiGroups": []any{"*"}, "resources": []any{"*"}, "verbs": []any{"*"}},
		{"nonResourceURLs": []any{"*"}, "verbs": []any{"*"}},
	},
	"AmazonEKSAdminViewPolicy": {
		{"apiGroups": []any{"*"}, "resources": []any{"*"}, "verbs": []any{"get", "list", "watch"}},
		{"nonResourceURLs": []any{"*"}, "verbs": []any{"get"}},
	},
	"AmazonEKSViewPolicy":  eksViewRules(),
	"AmazonEKSEditPolicy":  eksEditRules(),
	"AmazonEKSAdminPolicy": eksAdminRules(),
}

func eksViewRules() []map[string]any {
	read := []any{"get", "list", "watch"}
	return []map[string]any{
		{
			"apiGroups": []any{""},
			"resources": []any{
				"configmaps", "endpoints", "events", "limitranges", "namespaces",
				"namespaces/status", "persistentvolumeclaims", "persistentvolumeclaims/status",
				"pods", "pods/log", "pods/status", "replicationcontrollers",
				"replicationcontrollers/scale", "replicationcontrollers/status",
				"resourcequotas", "resourcequotas/status", "serviceaccounts",
				"services", "services/status",
			},
			"verbs": read,
		},
		{
			"apiGroups": []any{"apps"},
			"resources": []any{
				"controllerrevisions", "daemonsets", "daemonsets/status",
				"deployments", "deployments/scale", "deployments/status",
				"replicasets", "replicasets/scale", "replicasets/status",
				"statefulsets", "statefulsets/scale", "statefulsets/status",
			},
			"verbs": read,
		},
		{
			"apiGroups": []any{"autoscaling"},
			"resources": []any{"horizontalpodautoscalers", "horizontalpodautoscalers/status"},
			"verbs":     read,
		},
		{
			"apiGroups": []any{"batch"},
			"resources": []any{"cronjobs", "cronjobs/status", "jobs", "jobs/status"},
			"verbs":     read,
		},
		{
			"apiGroups": []any{"discovery.k8s.io"},
			"resources": []any{"endpointslices"},
			"verbs":     read,
		},
		{
			"apiGroups": []any{"events.k8s.io"},
			"resources": []any{"events"},
			"verbs":     read,
		},
		{
			"apiGroups": []any{"networking.k8s.io"},
			"resources": []any{"ingresses", "ingresses/status", "networkpolicies"},
			"verbs":     read,
		},
		{
			"apiGroups": []any{"policy"},
			"resources": []any{"poddisruptionbudgets", "poddisruptionbudgets/status"},
			"verbs":     read,
		},
	}
}

func eksEditRules() []map[string]any {
	crud := []any{"create", "delete", "deletecollection", "get", "list", "patch", "update", "watch"}
	rules := append([]map[string]any{}, eksViewRules()...)
	rules = append(rules,
		map[string]any{
			"apiGroups": []any{""},
			"resources": []any{
				"configmaps", "endpoints", "persistentvolumeclaims",
				"pods", "pods/attach", "pods/exec", "pods/portforward", "pods/proxy",
				"replicationcontrollers", "replicationcontrollers/scale",
				"secrets", "serviceaccounts",
				"services", "services/proxy",
			},
			"verbs": crud,
		},
		map[string]any{
			"apiGroups": []any{""},
			"resources": []any{"serviceaccounts/token"},
			"verbs":     []any{"create"},
		},
		map[string]any{
			"apiGroups": []any{"apps"},
			"resources": []any{
				"daemonsets", "deployments", "deployments/rollback", "deployments/scale",
				"replicasets", "replicasets/scale", "statefulsets", "statefulsets/scale",
			},
			"verbs": crud,
		},
		map[string]any{
			"apiGroups": []any{"autoscaling"},
			"resources": []any{"horizontalpodautoscalers"},
			"verbs":     crud,
		},
		map[string]any{
			"apiGroups": []any{"batch"},
			"resources": []any{"cronjobs", "jobs"},
			"verbs":     crud,
		},
		map[string]any{
			"apiGroups": []any{"networking.k8s.io"},
			"resources": []any{"ingresses", "networkpolicies"},
			"verbs":     crud,
		},
		map[string]any{
			"apiGroups": []any{"policy"},
			"resources": []any{"poddisruptionbudgets"},
			"verbs":     crud,
		},
	)
	return rules
}

func eksAdminRules() []map[string]any {
	crud := []any{"create", "delete", "deletecollection", "get", "list", "patch", "update", "watch"}
	rules := append([]map[string]any{}, eksEditRules()...)
	// Official AWS EKS docs + Kubernetes user-facing "admin" ClusterRole:
	// grants CRUD on namespaced roles/rolebindings WITHOUT bind/escalate,
	// allows localsubjectaccessreviews create, and does NOT grant writes to
	// limitranges/resourcequotas or delete on namespaces.
	rules = append(rules,
		map[string]any{
			"apiGroups": []any{"rbac.authorization.k8s.io"},
			"resources": []any{"roles", "rolebindings"},
			"verbs":     crud,
		},
		map[string]any{
			"apiGroups": []any{"authorization.k8s.io"},
			"resources": []any{"localsubjectaccessreviews"},
			"verbs":     []any{"create"},
		},
	)
	return rules
}

// eksAccessPolicyName extracts the short policy name from an EKS access policy ARN
// (e.g., "arn:aws:eks::aws:cluster-access-policy/AmazonEKSClusterAdminPolicy").
func eksAccessPolicyName(arn string) string {
	const marker = ":cluster-access-policy/"
	if i := strings.Index(arn, marker); i >= 0 {
		return arn[i+len(marker):]
	}
	return ""
}

// EKSAccessPolicyAllows evaluates whether one EKS access policy association
// grants req under its access_scope. Unknown policy ARNs or unknown scope types
// return Unknown (never false F).
func EKSAccessPolicyAllows(policyARN, scopeType string, namespaces []string, req Request) (evaluate.Value, string) {
	switch scopeType {
	case "cluster":
	case "namespace":
		if req.Namespace == "" || req.NonResourcePath != "" {
			return evaluate.False, "eks_access_policy_namespace_scoped"
		}
		if req.Namespace == Wildcard {
			if len(namespaces) == 0 {
				return evaluate.False, "eks_access_policy_namespace_mismatch"
			}
			return evaluate.Unknown, "eks_access_policy_wildcard_namespace"
		}
		if !has(namespaces, req.Namespace) {
			return evaluate.False, "eks_access_policy_namespace_mismatch"
		}
	default:
		return evaluate.Unknown, "eks_access_policy_scope_unknown:" + scopeType
	}
	name := eksAccessPolicyName(policyARN)
	rules, known := eksAccessPolicyRules[name]
	if !known {
		return evaluate.Unknown, "eks_access_policy_unknown:" + policyARN
	}
	for _, rule := range rules {
		if ruleAllows(rule, req) {
			return evaluate.True, "eks_access_policy:" + name
		}
	}
	if req.Verb == Wildcard || req.APIGroup == Wildcard || req.Resource == Wildcard || req.Subresource == Wildcard {
		for _, rule := range rules {
			if ruleMayAllow(rule, req.Verb, req.APIGroup, req.Resource, req.Subresource) {
				return evaluate.Unknown, "eks_access_policy_wildcard_request:" + name
			}
		}
	}
	return evaluate.False, "eks_access_policy_denied:" + name
}

// EKSIAMPrincipalsOf merges IAM principal mappings from kube-system/aws-auth
// and aws-supplement.json access_entries according to the observed EKS
// authentication_mode (API, CONFIG_MAP, API_AND_CONFIG_MAP, or unknown).
func EKSIAMPrincipalsOf(oc *observation.Context) []EKSIAMPrincipal {
	if oc == nil {
		return nil
	}
	authMode := ""
	if oc.AWSSupplement != nil && oc.AWSSupplement.Cluster != nil {
		authMode = oc.AWSSupplement.Cluster.AuthenticationMode
	}
	useAwsAuth := authMode != "API"
	useAccessEntries := authMode != "CONFIG_MAP"

	byARN := map[string]*EKSIAMPrincipal{}
	ensure := func(arn string) *EKSIAMPrincipal {
		p, ok := byARN[arn]
		if !ok {
			p = &EKSIAMPrincipal{PrincipalARN: arn}
			byARN[arn] = p
		}
		return p
	}

	if useAwsAuth {
		for _, m := range readAwsAuthMappings(oc) {
			p := ensure(m.arn)
			p.Kind = m.kind
			if p.Username == "" {
				p.Username = m.username
			}
			p.Usernames = appendUniqueStrings(p.Usernames, m.username)
			p.Groups = appendUniqueStrings(p.Groups, m.groups...)
			p.Sources = appendUniqueStrings(p.Sources, "aws_auth")
		}
	}

	if useAccessEntries && oc.AWSSupplement != nil {
		for _, ae := range oc.AWSSupplement.AccessEntries {
			p := ensure(ae.PrincipalARN)
			if authMode == "API_AND_CONFIG_MAP" || authMode == "API" {
				// Official AWS EKS behavior: in API_AND_CONFIG_MAP mode, an Access Entry
				// completely shadows any aws-auth mapping for the same IAM principal ARN.
				p.Kind = "access_entry"
				p.Username = ae.Username
				p.Usernames = appendUniqueStrings(nil, ae.Username)
				p.Groups = appendUniqueStrings(nil, ae.KubernetesGroups...)
				p.Sources = []string{"access_entry"}
			} else {
				if p.Kind == "" {
					p.Kind = "access_entry"
				}
				if ae.Username != "" {
					p.Username = ae.Username
					p.Usernames = appendUniqueStrings(p.Usernames, ae.Username)
				}
				p.Groups = appendUniqueStrings(p.Groups, ae.KubernetesGroups...)
				p.Sources = appendUniqueStrings(p.Sources, "access_entry")
			}
			p.AccessEntryType = ae.Type
			p.AssociatedPolicies = append(p.AssociatedPolicies, ae.AssociatedPolicies...)
		}
	}

	out := make([]EKSIAMPrincipal, 0, len(byARN))
	for _, p := range byARN {
		sort.Strings(p.Usernames)
		sort.Strings(p.Groups)
		sort.Strings(p.Sources)
		p.SystemMasters = has(p.Groups, "system:masters")
		for _, ap := range p.AssociatedPolicies {
			if ap.ScopeType == "cluster" && eksAccessPolicyName(ap.PolicyARN) == "AmazonEKSClusterAdminPolicy" {
				p.ClusterAdminPolicy = true
				break
			}
		}
		out = append(out, *p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].PrincipalARN < out[j].PrincipalARN })
	return out
}

type awsAuthRow struct {
	kind     string
	arn      string
	username string
	groups   []string
}

func readAwsAuthMappings(oc *observation.Context) []awsAuthRow {
	ix := facts.IndexOf(oc)
	cm := ix.Find("ConfigMap", "kube-system", "aws-auth")
	if cm == nil || cm.Supplement == nil {
		return nil
	}
	f, _ := cm.Supplement.Fields["scenarioCapturedAwsAuth"].(map[string]any)
	if f == nil || str(f["state"]) != "PRESENT" {
		return nil
	}
	val, _ := f["value"].(map[string]any)
	if val == nil {
		return nil
	}
	var out []awsAuthRow
	add := func(kind, arnKey string, rows any) {
		list, _ := rows.([]any)
		for _, r := range list {
			m, _ := r.(map[string]any)
			arn := str(m[arnKey])
			if arn == "" {
				continue
			}
			out = append(out, awsAuthRow{
				kind:     kind,
				arn:      arn,
				username: str(m["username"]),
				groups:   strs(m["groups"]),
			})
		}
	}
	add("role", "rolearn", val["map_roles"])
	add("user", "userarn", val["map_users"])
	return out
}

func awsAuthObserved(oc *observation.Context) (bool, string) {
	ix := facts.IndexOf(oc)
	cm := ix.Find("ConfigMap", "kube-system", "aws-auth")
	if cm == nil {
		if ok, why := ix.CollectionComplete("ConfigMap"); ok {
			return true, ""
		} else {
			return false, "eks_aws_auth_configmap_incomplete:" + why
		}
	}
	if cm.Supplement == nil {
		return false, "eks_aws_auth_not_collected"
	}
	f, _ := cm.Supplement.Fields["scenarioCapturedAwsAuth"].(map[string]any)
	if f == nil {
		return false, "eks_aws_auth_not_collected"
	}
	if str(f["state"]) != "PRESENT" {
		why := str(f["reason"])
		if why == "" {
			why = "eks_aws_auth_not_present"
		}
		return false, why
	}
	return true, ""
}

func isEKSCluster(oc *observation.Context) bool {
	if oc == nil {
		return false
	}
	if oc.AWSSupplement != nil && oc.AWSSupplement.HasCompleteSection(observation.AWSSectionCluster) {
		return true
	}
	return facts.ControlPlaneProfileOf(oc).Provider == "EKS"
}

func eksPrincipalMatchesUser(p EKSIAMPrincipal, user string) bool {
	if user == "" {
		return false
	}
	if user == p.PrincipalARN {
		return true
	}
	if p.Username != "" && !strings.Contains(p.Username, "{{") && user == p.Username {
		return true
	}
	for _, u := range p.Usernames {
		if u != "" && !strings.Contains(u, "{{") && user == u {
			return true
		}
	}
	return false
}

// eksTemplateUsernameMayMatch reports whether an aws-auth or Access Entry
// username template containing {{...}} placeholders (such as {{SessionName}}
// or {{EC2PrivateDNSName}}) could match user.
func eksTemplateUsernameMayMatch(tmpl, user string) bool {
	if tmpl == "" || user == "" || !strings.Contains(tmpl, "{{") {
		return false
	}
	var pat strings.Builder
	s := tmpl
	for {
		i := strings.Index(s, "{{")
		if i < 0 {
			pat.WriteString(s)
			break
		}
		pat.WriteString(s[:i])
		j := strings.Index(s[i+2:], "}}")
		if j < 0 {
			// Unclosed template syntax: cannot prove non-match.
			return true
		}
		pat.WriteByte('*')
		s = s[i+2+j+2:]
	}
	return iamWildcardMatch(pat.String(), user)
}

func eksHasMatchingTemplateUsername(oc *observation.Context, user string) bool {
	for _, p := range EKSIAMPrincipalsOf(oc) {
		if eksTemplateUsernameMayMatch(p.Username, user) {
			return true
		}
		for _, u := range p.Usernames {
			if eksTemplateUsernameMayMatch(u, user) {
				return true
			}
		}
	}
	return false
}

// eksDirectAuthorize checks observed EKS IAM mappings (aws-auth + access entries)
// and EKS access policies for subj without making any unverified assumptions.
// It returns (result, unknownReason): non-nil result when explicitly granted
// (or denied by an observed AlwaysDeny before RBAC); non-empty unknownReason
// when an unmapped policy covers req's scope.
func eksDirectAuthorize(oc *observation.Context, v *RBACView, subj Subject, req Request, label string, details map[string]any) (*evaluate.Result, string) {
	if oc == nil || subj.User == "" || subj.Anonymous || subj.User == "system:anonymous" || strings.HasPrefix(subj.User, "system:serviceaccount:") {
		return nil, ""
	}
	principals := EKSIAMPrincipalsOf(oc)
	unknownWhy := ""
	for _, p := range principals {
		if !eksPrincipalMatchesUser(p, subj.User) {
			continue
		}
		if p.SystemMasters {
			d := copyMap(details)
			d["authorizer_basis"] = "EKS_IAM_SYSTEM_MASTERS"
			d["eks_principal_arn"] = p.PrincipalARN
			return evaluate.Decided(true, label+"_eks_iam_system_masters", d), ""
		}
		if len(p.Groups) > 0 {
			expanded := Subject{
				User:   subj.User,
				Groups: appendUniqueStrings(append([]string(nil), subj.Groups...), p.Groups...),
			}
			if g := v.Authorize(expanded, req); g != nil {
				d := copyMap(details)
				d["authorizer_basis"] = "EKS_IAM_RBAC_GROUP"
				d["eks_principal_arn"] = p.PrincipalARN
				if modes, ok := authorizationModes(oc); ok {
					rbacAt := -1
					for i, m := range modes {
						if strings.TrimSpace(m) == "RBAC" {
							rbacAt = i
							break
						}
					}
					if rbacAt >= 0 {
						for _, m := range modes[:rbacAt] {
							switch strings.TrimSpace(m) {
							case "AlwaysDeny":
								return evaluate.Decided(false, label+"_always_deny_before_rbac", d), ""
							case "Webhook":
								return evaluate.Unresolved(evaluate.StatusInputMissing, "authorization_webhook_before_rbac_may_deny", d), ""
							}
						}
						r := evaluate.Decided(true, label+"_eks_iam_group_rbac_granted", d,
							map[string]any{"binding": g.Binding, "role": g.Role, "rule": g.Rule})
						r.Enablers = rbacEnabler(oc, v, expanded, req)
						return r, ""
					}
					// RBAC is not in the observed authorizer chain: skip RBAC grant.
				} else {
					r := evaluate.Decided(true, label+"_eks_iam_group_rbac_granted", d,
						map[string]any{"binding": g.Binding, "role": g.Role, "rule": g.Rule})
					r.Enablers = rbacEnabler(oc, v, expanded, req)
					return r, ""
				}
			}
		}
		for _, ap := range p.AssociatedPolicies {
			val, why := EKSAccessPolicyAllows(ap.PolicyARN, ap.ScopeType, ap.Namespaces, req)
			switch val {
			case evaluate.True:
				d := copyMap(details)
				d["authorizer_basis"] = "EKS_ACCESS_POLICY"
				d["eks_principal_arn"] = p.PrincipalARN
				d["eks_access_policy"] = ap.PolicyARN
				d["eks_access_scope"] = ap.ScopeType
				d["eks_policy_doc_date"] = EKSAccessPolicyDocDate
				return evaluate.Decided(true, label+"_eks_access_policy_granted", d), ""
			case evaluate.Unknown:
				if unknownWhy == "" {
					unknownWhy = why
				}
			}
		}
	}
	return nil, unknownWhy
}

// eksNodeHasUnresolvedIAMGrants reports whether an EKS node identity
// (system:node:<name>) might hold additional IAM-mapped groups (beyond the
// standard system:nodes / system:bootstrappers groups) or access policies
// that prevent confirming denial.
func eksNodeHasUnresolvedIAMGrants(oc *observation.Context, user string) (bool, string) {
	authMode := ""
	if oc.AWSSupplement != nil && oc.AWSSupplement.Cluster != nil {
		authMode = oc.AWSSupplement.Cluster.AuthenticationMode
	}
	if authMode != "API" {
		cm := facts.IndexOf(oc).Find("ConfigMap", "kube-system", "aws-auth")
		if cm != nil {
			if ok, why := awsAuthObserved(oc); !ok {
				return true, why
			}
		}
	}
	for _, p := range EKSIAMPrincipalsOf(oc) {
		matched := eksPrincipalMatchesUser(p, user) || eksTemplateUsernameMayMatch(p.Username, user)
		if !matched {
			for _, u := range p.Usernames {
				if eksTemplateUsernameMayMatch(u, user) {
					matched = true
					break
				}
			}
		}
		if !matched {
			continue
		}
		if !eksPrincipalMatchesUser(p, user) && len(p.AssociatedPolicies) > 0 {
			return true, "eks_node_iam_extra_grants_unresolved"
		}
		for _, g := range p.Groups {
			if g != "system:nodes" && g != "system:bootstrappers" && g != "system:authenticated" {
				return true, "eks_node_iam_extra_grants_unresolved"
			}
		}
	}
	return false, ""
}

// eksDefaultChainAuthorize applies the named assumption
// EKS_AUTHORIZER_CHAIN_DEFAULT (basis: provider_documented_default) in approved
// assumption models (never in NONE) when RBAC did not grant req on an EKS
// cluster, confirming denial ONLY when no additional EKS authorizer can allow it.
func eksDefaultChainAuthorize(env Env, oc *observation.Context, subj Subject, req Request, label, eksPolicyUnknown string, details map[string]any) *evaluate.Result {
	if !modelActive(env) || !isEKSCluster(oc) {
		return nil
	}
	d := copyMap(details)
	d["assumption_basis"] = "provider_documented_default"
	d["eks_policy_doc_date"] = EKSAccessPolicyDocDate

	// 1. Node identities (system:node:*): EKS always runs the Node authorizer.
	if node, ok := nodeNameOfSubject(subj); ok {
		if mayNode, _ := nodeAuthorizerMayAllow(req.Verb, req.APIGroup, req.Resource, req.Subresource); mayNode {
			switch nodeGraphReaches(oc, node, req) {
			case evaluate.False:
				if eksPolicyUnknown != "" {
					return evaluate.Unresolved(evaluate.StatusInputMissing, eksPolicyUnknown, d)
				}
				if hasExtra, why := eksNodeHasUnresolvedIAMGrants(oc, subj.User); hasExtra {
					return evaluate.Unresolved(evaluate.StatusInputMissing, why, d)
				}
				d["authorizer_basis"] = "EKS_NODE_GRAPH_OBSERVED"
				r := evaluate.Decided(false, label+"_eks_node_graph_denied", d)
				r.Assumptions = []string{EKSAuthorizerChainDefault}
				return r
			case evaluate.True:
				d["authorizer_basis"] = "EKS_NODE_GRAPH"
				r := evaluate.Decided(true, label+"_eks_node_graph_allowed", d)
				r.Assumptions = []string{EKSAuthorizerChainDefault}
				return r
			}
			if !nodeGraphGuarded(oc, req) {
				d["authorizer_basis"] = "EKS_NODE_AUTHORIZER_RULES"
				r := evaluate.Decided(true, label+"_eks_node_authorizer_rules_allow", d)
				r.Assumptions = []string{EKSAuthorizerChainDefault}
				return r
			}
			return evaluate.Unresolved(evaluate.StatusInputMissing, "node_authorizer_may_allow", d)
		}
		if eksPolicyUnknown != "" {
			return evaluate.Unresolved(evaluate.StatusInputMissing, eksPolicyUnknown, d)
		}
		if hasExtra, why := eksNodeHasUnresolvedIAMGrants(oc, subj.User); hasExtra {
			return evaluate.Unresolved(evaluate.StatusInputMissing, why, d)
		}
		d["authorizer_basis"] = "EKS_RBAC_AND_NODE_OBSERVED"
		r := evaluate.Decided(false, label+"_eks_node_rbac_denied", d)
		r.Assumptions = []string{EKSAuthorizerChainDefault}
		return r
	}

	// 2. Kubernetes ServiceAccounts and unauthenticated requests (system:anonymous):
	// EKS Access Entries and aws-auth map authenticated AWS IAM principals only.
	if subj.Anonymous || subj.User == "system:anonymous" || strings.HasPrefix(subj.User, "system:serviceaccount:") {
		d["authorizer_basis"] = "EKS_RBAC_OBSERVED"
		r := evaluate.Decided(false, label+"_eks_rbac_denied", d)
		r.Assumptions = []string{EKSAuthorizerChainDefault}
		return r
	}

	// 3. IAM / external principals: denial is decisive only when all EKS
	// additional authorization sources (access_entries + aws-auth if enabled)
	// are completely observed and no unknown access policy covers req.
	if eksPolicyUnknown != "" {
		return evaluate.Unresolved(evaluate.StatusInputMissing, eksPolicyUnknown, d)
	}
	if oc.AWSSupplement == nil {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "eks_aws_supplement_not_collected", d)
	}
	if !oc.AWSSupplement.HasCompleteSection(observation.AWSSectionCluster) || oc.AWSSupplement.Cluster == nil {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "eks_cluster_info_not_collected", d)
	}
	authMode := oc.AWSSupplement.Cluster.AuthenticationMode
	switch authMode {
	case "API":
		if !oc.AWSSupplement.HasCompleteSection(observation.AWSSectionAccessEntries) {
			return evaluate.Unresolved(evaluate.StatusInputMissing, "eks_access_entries_not_collected", d)
		}
	case "CONFIG_MAP":
		// In CONFIG_MAP mode, EKS disables the Access Entries API, so only
		// kube-system/aws-auth must be completely observed.
		if ok, why := awsAuthObserved(oc); !ok {
			return evaluate.Unresolved(evaluate.StatusInputMissing, why, d)
		}
	case "API_AND_CONFIG_MAP":
		if !oc.AWSSupplement.HasCompleteSection(observation.AWSSectionAccessEntries) {
			return evaluate.Unresolved(evaluate.StatusInputMissing, "eks_access_entries_not_collected", d)
		}
		if ok, why := awsAuthObserved(oc); !ok {
			return evaluate.Unresolved(evaluate.StatusInputMissing, why, d)
		}
	default:
		return evaluate.Unresolved(evaluate.StatusInputMissing, "eks_authentication_mode_unknown", d)
	}
	if eksHasMatchingTemplateUsername(oc, subj.User) {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "eks_iam_template_username_unresolved", d)
	}
	d["authorizer_basis"] = "EKS_RBAC_AND_ACCESS_ENTRIES_OBSERVED"
	r := evaluate.Decided(false, label+"_eks_authz_denied", d)
	r.Assumptions = []string{EKSAuthorizerChainDefault}
	return r
}

func nodeAuthorizerMayAllow(verb, group, resource, sub string) (bool, string) {
	switch {
	case resource == Wildcard || group == Wildcard:
		return true, "node_authorizer_may_allow"
	case sub == Wildcard:
		for k := range nodeAuthorizerRules {
			if (k == group+"/"+resource || strings.HasPrefix(k, group+"/"+resource+"/")) && nodeRuleAllows(k, verb) {
				return true, "node_authorizer_may_allow"
			}
		}
	default:
		key := group + "/" + resource
		if sub != "" {
			key += "/" + sub
		}
		if nodeRuleAllows(key, verb) {
			return true, "node_authorizer_may_allow"
		}
	}
	return false, ""
}

func appendUniqueStrings(dst []string, items ...string) []string {
	for _, s := range items {
		if s != "" && !has(dst, s) {
			dst = append(dst, s)
		}
	}
	return dst
}

func copyMap(src map[string]any) map[string]any {
	out := make(map[string]any, len(src)+4)
	for k, v := range src {
		out[k] = v
	}
	return out
}
