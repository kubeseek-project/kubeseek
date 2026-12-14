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

// EKSAwsAuthHonored is the named assumption that an EKS cluster whose
// authentication mode was not observed reads kube-system/aws-auth and has no
// access entry for the IAM principals in question: the mode the EKS API
// documents as its default (CONFIG_MAP), or API_AND_CONFIG_MAP without such
// an entry. An access entry would shadow an aws-auth row of the same ARN and
// could give a node role more than system:nodes. It is never applied in the
// deterministic (NONE) model.
const EKSAwsAuthHonored = "EKS_AWS_AUTH_HONORED"

// EKSAnonymousHealthOnly is the named assumption that an EKS API server of
// Kubernetes 1.32 or later authenticates anonymous requests only on the
// health endpoints (/healthz, /livez, /readyz), as AWS documents; its
// authentication configuration is not collectable. Never applied in the
// deterministic (NONE) model.
const EKSAnonymousHealthOnly = "EKS_ANONYMOUS_HEALTH_ONLY"

// eksAnonymousDefault decides anonymous authentication on an EKS API server
// whose configuration was not observed: from 1.32 the provider documents
// anonymous access to the health endpoints only, so the API resource
// requests the scenarios send are not authenticated. Only in approved
// assumption models; nil otherwise (older or unobserved versions included).
func eksAnonymousDefault(env Env, oc *observation.Context) *evaluate.Result {
	if !modelActive(env) || !isEKSCluster(oc) {
		return nil
	}
	cv := facts.VersionOf(oc, facts.APIServer, "")
	if !cv.Observed || cv.Binary.Major != 1 || cv.Binary.Minor < 32 {
		return nil
	}
	r := evaluate.Decided(false, "eks_anonymous_health_endpoints_only", map[string]any{
		"assumption_basis":  "provider_documented_default",
		"apiserver_version": cv.Binary.String(),
	})
	r.Assumptions = []string{EKSAnonymousHealthOnly}
	return r
}

// EKSAccessPolicyDocDate records the review date of the AWS official
// "Access policy permissions" documentation used for eksAccessPolicyRules.
const EKSAccessPolicyDocDate = "2026-12-14"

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
	// Undecided names why the mapping cannot be relied on as a grant (two
	// different aws-auth rows for the ARN, or an access entry that may
	// shadow it was not collected); its grants are then unknown.
	Undecided string
	// NeedsAssumption names the assumption the mapping holds under: an
	// aws-auth row on an EKS cluster whose authentication mode was not
	// observed applies only if the mode is not API.
	NeedsAssumption string
}

// eksAccessPolicyRules maps AWS-managed EKS Access Policy short names (the path
// segment after "cluster-access-policy/") to their documented Kubernetes RBAC
// rule sets (AWS official docs "Access policy permissions", reviewed 2026-12-14).
//
// Any policy ARN not listed here evaluates to UNKNOWN within its access scope
// so KubeSeek never falsely denies a permission granted by an unmapped policy.
//
// The rows below are transcribed one-to-one from the AWS tables (an empty API
// group is the core group). Do not add rows that the tables do not list, such
// as serviceaccounts/token or endpoints writes.
var eksAccessPolicyRules = map[string][]map[string]any{
	"AmazonEKSClusterAdminPolicy": {
		eksRule([]string{"*"}, []string{"*"}, "*"),
		{"nonResourceURLs": []any{"*"}, "verbs": []any{"*"}},
	},
	"AmazonEKSAdminViewPolicy": {
		eksRule([]string{"*"}, []string{"*"}, eksRead...),
	},
	"AmazonEKSViewPolicy":  eksViewRules(),
	"AmazonEKSEditPolicy":  eksEditRules(),
	"AmazonEKSAdminPolicy": eksAdminRules(),
}

var (
	eksRead  = []string{"get", "list", "watch"}
	eksWrite = []string{"create", "delete", "deletecollection", "patch", "update"}
)

func eksRule(groups, resources []string, verbs ...string) map[string]any {
	conv := func(in []string) []any {
		out := make([]any, len(in))
		for i, s := range in {
			out[i] = s
		}
		return out
	}
	return map[string]any{"apiGroups": conv(groups), "resources": conv(resources), "verbs": conv(verbs)}
}

// eksViewRules is the AmazonEKSViewPolicy table.
func eksViewRules() []map[string]any {
	core := []string{""}
	return []map[string]any{
		eksRule([]string{"apps"}, []string{
			"controllerrevisions", "daemonsets", "daemonsets/status",
			"deployments", "deployments/scale", "deployments/status",
			"replicasets", "replicasets/scale", "replicasets/status",
			"statefulsets", "statefulsets/scale", "statefulsets/status",
		}, eksRead...),
		eksRule([]string{"autoscaling"}, []string{"horizontalpodautoscalers", "horizontalpodautoscalers/status"}, eksRead...),
		eksRule([]string{"batch"}, []string{"cronjobs", "cronjobs/status", "jobs", "jobs/status"}, eksRead...),
		eksRule([]string{"discovery.k8s.io"}, []string{"endpointslices"}, eksRead...),
		eksRule([]string{"extensions"}, []string{
			"daemonsets", "daemonsets/status", "deployments", "deployments/scale",
			"deployments/status", "ingresses", "ingresses/status", "networkpolicies",
			"replicasets", "replicasets/scale", "replicasets/status", "replicationcontrollers/scale",
		}, eksRead...),
		eksRule([]string{"networking.k8s.io"}, []string{"ingresses", "ingresses/status", "networkpolicies"}, eksRead...),
		eksRule([]string{"policy"}, []string{"poddisruptionbudgets", "poddisruptionbudgets/status"}, eksRead...),
		eksRule(core, []string{
			"configmaps", "endpoints", "persistentvolumeclaims", "persistentvolumeclaims/status",
			"pods", "replicationcontrollers", "replicationcontrollers/scale",
			"serviceaccounts", "services", "services/status",
		}, eksRead...),
		eksRule(core, []string{
			"bindings", "events", "limitranges", "namespaces/status", "pods/log",
			"pods/status", "replicationcontrollers/status", "resourcequotas", "resourcequotas/status",
		}, eksRead...),
		eksRule(core, []string{"namespaces"}, eksRead...),
	}
}

// eksEditRules is the AmazonEKSEditPolicy table: the View rows plus the rows
// below.
func eksEditRules() []map[string]any {
	core := []string{""}
	return append(eksViewRules(),
		eksRule([]string{"apps"}, []string{
			"daemonsets", "deployments", "deployments/rollback", "deployments/scale",
			"replicasets", "replicasets/scale", "statefulsets", "statefulsets/scale",
		}, eksWrite...),
		eksRule([]string{"autoscaling"}, []string{"horizontalpodautoscalers"}, eksWrite...),
		eksRule([]string{"batch"}, []string{"cronjobs", "jobs"}, eksWrite...),
		eksRule([]string{"extensions"}, []string{
			"daemonsets", "deployments", "deployments/rollback", "deployments/scale",
			"ingresses", "networkpolicies", "replicasets", "replicasets/scale",
			"replicationcontrollers/scale",
		}, eksWrite...),
		eksRule([]string{"networking.k8s.io"}, []string{"ingresses", "networkpolicies"}, eksWrite...),
		eksRule([]string{"policy"}, []string{"poddisruptionbudgets"}, eksWrite...),
		eksRule(core, []string{
			"pods/attach", "pods/exec", "pods/portforward", "pods/proxy", "secrets", "services/proxy",
		}, eksRead...),
		eksRule(core, []string{"serviceaccounts"}, "impersonate"),
		eksRule(core, []string{"pods", "pods/attach", "pods/exec", "pods/portforward", "pods/proxy"}, eksWrite...),
		eksRule(core, []string{
			"configmaps", "events", "persistentvolumeclaims", "replicationcontrollers",
			"replicationcontrollers/scale", "secrets", "serviceaccounts", "services", "services/proxy",
		}, eksWrite...),
	)
}

// eksAdminRules is the AmazonEKSAdminPolicy table: the Edit rows plus
// localsubjectaccessreviews create and namespaced roles/rolebindings (no bind
// or escalate).
func eksAdminRules() []map[string]any {
	return append(eksEditRules(),
		eksRule([]string{"authorization.k8s.io"}, []string{"localsubjectaccessreviews"}, "create"),
		eksRule([]string{"rbac.authorization.k8s.io"}, []string{"rolebindings", "roles"},
			"create", "delete", "deletecollection", "get", "list", "patch", "update", "watch"),
	)
}

// eksScopeNamespaceMatch reports whether an access-scope namespace entry
// matches ns. AWS allows wildcards in these names (for example dev-*); only
// "*" is documented, so a "?" makes the match unknown.
func eksScopeNamespaceMatch(pattern, ns string) evaluate.Value {
	if strings.Contains(pattern, "?") {
		return evaluate.Unknown
	}
	if pattern == ns || (strings.Contains(pattern, "*") && iamWildcardMatch(pattern, ns)) {
		return evaluate.True
	}
	return evaluate.False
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
			if !has(namespaces, "*") {
				return evaluate.Unknown, "eks_access_policy_wildcard_namespace"
			}
		} else {
			match := evaluate.False
			for _, pattern := range namespaces {
				switch eksScopeNamespaceMatch(pattern, req.Namespace) {
				case evaluate.True:
					match = evaluate.True
				case evaluate.Unknown:
					if match == evaluate.False {
						match = evaluate.Unknown
					}
				}
			}
			switch match {
			case evaluate.False:
				return evaluate.False, "eks_access_policy_namespace_mismatch"
			case evaluate.Unknown:
				return evaluate.Unknown, "eks_access_policy_namespace_pattern_unknown"
			}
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
	// an EKS cluster in mode API ignores aws-auth; without the mode an
	// aws-auth row holds only under an assumption (kops and other
	// self-managed authenticators have no mode and read it as is)
	awsAuthAssumed := authMode == "" && isEKSCluster(oc)

	// the authenticator compares ARNs case-insensitively
	byARN := map[string]*EKSIAMPrincipal{}
	ensure := func(arn string) *EKSIAMPrincipal {
		k := strings.ToLower(arn)
		p, ok := byARN[k]
		if !ok {
			p = &EKSIAMPrincipal{PrincipalARN: arn}
			byARN[k] = p
		}
		return p
	}

	if useAwsAuth {
		seen := map[string]awsAuthRow{}
		// in API_AND_CONFIG_MAP an access entry shadows the aws-auth row of
		// the same ARN; without the access entries that cannot be ruled out
		entriesMissing := authMode == "API_AND_CONFIG_MAP" && !oc.AWSSupplement.HasCompleteSection(observation.AWSSectionAccessEntries)
		for _, m := range readAwsAuthMappings(oc) {
			p := ensure(m.arn)
			k := strings.ToLower(m.arn)
			if prev, dup := seen[k]; dup && !sameAwsAuthRow(prev, m) {
				// one mapping per ARN applies, never the union of rows
				p.Undecided = "eks_aws_auth_duplicate_mapping"
			}
			seen[k] = m
			if entriesMissing && p.Undecided == "" {
				p.Undecided = "eks_access_entries_not_collected"
			}
			if awsAuthAssumed {
				p.NeedsAssumption = EKSAwsAuthHonored
			}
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
			// Access entries exist only in modes API and API_AND_CONFIG_MAP
			// (an unknown mode with observed entries is one of them), and an
			// entry completely shadows any aws-auth mapping of the same ARN.
			p.Kind = "access_entry"
			p.Username = ae.Username
			p.Usernames = appendUniqueStrings(nil, ae.Username)
			p.Groups = appendUniqueStrings(nil, ae.KubernetesGroups...)
			p.Sources = []string{"access_entry"}
			p.Undecided = ""
			p.NeedsAssumption = ""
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
			if arn == "" || (kind == "role" && !awsAuthRoleARN(arn)) {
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

// awsAuthRoleARN: the form a mapRoles rolearn must have to match anyone. The
// authenticator compares the caller's role ARN with its path removed, so a
// rolearn with a path, or an sts assumed-role ARN, never matches.
func awsAuthRoleARN(arn string) bool {
	parts := strings.SplitN(arn, ":", 6)
	if len(parts) != 6 || parts[0] != "arn" || parts[2] != "iam" {
		return false
	}
	name, ok := strings.CutPrefix(parts[5], "role/")
	return ok && name != "" && !strings.Contains(name, "/")
}

func sameAwsAuthRow(a, b awsAuthRow) bool {
	if a.username != b.username || len(a.groups) != len(b.groups) {
		return false
	}
	for i := range a.groups {
		if a.groups[i] != b.groups[i] {
			return false
		}
	}
	return true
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
func eksDirectAuthorize(env Env, oc *observation.Context, v *RBACView, subj Subject, req Request, label string, details map[string]any) (*evaluate.Result, string) {
	if oc == nil || subj.User == "" || subj.Anonymous || subj.NotIAM || subj.User == "system:anonymous" || strings.HasPrefix(subj.User, "system:serviceaccount:") {
		return nil, ""
	}
	principals := EKSIAMPrincipalsOf(oc)
	unknownWhy := ""
	for _, p := range principals {
		if !eksPrincipalMatchesUser(p, subj.User) {
			continue
		}
		if p.Undecided != "" {
			if unknownWhy == "" {
				unknownWhy = p.Undecided
			}
			continue
		}
		if p.NeedsAssumption != "" && !modelActive(env) {
			if unknownWhy == "" {
				unknownWhy = "eks_authentication_mode_unknown"
			}
			continue
		}
		res, why := eksPrincipalAuthorize(oc, v, p, subj, req, label, details)
		if res != nil {
			if p.NeedsAssumption != "" && res.Value != evaluate.Unknown {
				res.Details["assumption_basis"] = "provider_documented_default"
				res.Assumptions = appendUniqueStrings(res.Assumptions, p.NeedsAssumption)
			}
			return res, ""
		}
		if why != "" && unknownWhy == "" {
			unknownWhy = why
		}
	}
	return nil, unknownWhy
}

// eksPrincipalAuthorize decides req for one IAM principal mapping that
// matches subj: a grant (or an observed AlwaysDeny before RBAC), else the
// reason an access policy it holds leaves req unknown.
func eksPrincipalAuthorize(oc *observation.Context, v *RBACView, p EKSIAMPrincipal, subj Subject, req Request, label string, details map[string]any) (*evaluate.Result, string) {
	unknownWhy := ""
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
		if ok, why := awsAuthObserved(oc); !ok {
			return true, why
		}
	}
	// a node role may also have an access entry with policies (EKS Auto Mode
	// custom node roles do)
	if (authMode == "API" || authMode == "API_AND_CONFIG_MAP") && !oc.AWSSupplement.HasCompleteSection(observation.AWSSectionAccessEntries) {
		return true, "eks_access_entries_not_collected"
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
		if p.Undecided != "" {
			return true, p.Undecided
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

// eksNodeDenialAssumptions: a node denial relies on the default authorizer
// chain and, when the authentication mode was not observed, on the node
// role having no access entry with more than system:nodes (EKSAwsAuthHonored).
func eksNodeDenialAssumptions(oc *observation.Context) []string {
	if oc.AWSSupplement == nil || oc.AWSSupplement.Cluster == nil || oc.AWSSupplement.Cluster.AuthenticationMode == "" {
		return []string{EKSAuthorizerChainDefault, EKSAwsAuthHonored}
	}
	return []string{EKSAuthorizerChainDefault}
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
				r.Assumptions = eksNodeDenialAssumptions(oc)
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
		r.Assumptions = eksNodeDenialAssumptions(oc)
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
		// In CONFIG_MAP mode the IAM principal that created the cluster holds
		// system:masters through a mapping that appears in no visible
		// configuration (neither aws-auth nor RBAC), so any IAM principal may
		// be it: a denial is not decided.
		return evaluate.Unresolved(evaluate.StatusInputMissing, "eks_cluster_creator_unobserved", d)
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
