package operators

import (
	"strings"
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
)

type eksModelEnv struct {
	testEnv
	kind string
}

func (e eksModelEnv) ModelKind() string { return e.kind }

func eksAuthzContext(t *testing.T, authMode string, entries []observation.AWSAccessEntry, awsAuthField map[string]any, accessEntriesComplete bool) *observation.Context {
	t.Helper()
	var rows []any
	node := row("Node", "", "ip-10-0-1-10.ec2.internal", map[string]any{
		"spec": map[string]any{"providerID": "aws:///ap-northeast-2a/i-0123456789abcdef0"},
	})
	node["labels"] = map[string]any{"eks.amazonaws.com/nodegroup": "ng-1"}
	rows = append(rows, node)
	if awsAuthField != nil {
		rows = append(rows, row("ConfigMap", "kube-system", "aws-auth", map[string]any{}))
	}
	oc := hiddenContext(t, rows...)
	for _, k := range []string{"Role", "ClusterRole", "RoleBinding", "ClusterRoleBinding", "ConfigMap", "Node"} {
		oc.Snapshot.Collections["K8S::x::"+k] = &observation.Collection{Key: "K8S::x::" + k, Status: observation.CollectionComplete}
	}
	if awsAuthField != nil {
		cm := facts.IndexOf(oc).Find("ConfigMap", "kube-system", "aws-auth")
		cm.Supplement = &observation.SupplementItem{Fields: map[string]any{"scenarioCapturedAwsAuth": awsAuthField}}
	}
	if authMode != "" || len(entries) > 0 || !accessEntriesComplete {
		aeStatus := observation.AWSStatusComplete
		if !accessEntriesComplete {
			aeStatus = observation.AWSStatusForbidden
		}
		oc.AWSSupplement = &observation.AWSSupplement{
			ClusterID:        oc.Snapshot.ClusterID,
			CollectionSource: observation.AWSSourceCLI,
			Collections: map[string]observation.AWSCollectionStatus{
				observation.AWSSectionCluster:       {Status: observation.AWSStatusComplete},
				observation.AWSSectionAccessEntries: {Status: aeStatus},
				observation.AWSSectionIAMRoles:      {Status: observation.AWSStatusComplete},
			},
			Cluster: &observation.AWSClusterInfo{
				Name:               "shop-eks",
				Endpoint:           "https://EX.gr7.ap-northeast-2.eks.amazonaws.com",
				AuthenticationMode: authMode,
			},
			AccessEntries: entries,
		}
	}
	return oc
}

func TestEKSAccessPolicyTable(t *testing.T) {
	secretGet := Request{Verb: "get", APIGroup: "", Resource: "secrets", Namespace: "shop"}
	podExec := Request{Verb: "create", APIGroup: "", Resource: "pods", Subresource: "exec", Namespace: "shop"}
	roleCreate := Request{Verb: "create", APIGroup: "rbac.authorization.k8s.io", Resource: "roles", Namespace: "shop"}
	roleBind := Request{Verb: "bind", APIGroup: "rbac.authorization.k8s.io", Resource: "roles", Namespace: "shop"}
	roleEscalate := Request{Verb: "escalate", APIGroup: "rbac.authorization.k8s.io", Resource: "roles", Namespace: "shop"}
	quotaCreate := Request{Verb: "create", APIGroup: "", Resource: "resourcequotas", Namespace: "shop"}
	nsDelete := Request{Verb: "delete", APIGroup: "", Resource: "namespaces", Namespace: "shop"}
	saTokenGet := Request{Verb: "get", APIGroup: "", Resource: "serviceaccounts", Subresource: "token", Namespace: "shop"}
	saTokenCreate := Request{Verb: "create", APIGroup: "", Resource: "serviceaccounts", Subresource: "token", Namespace: "shop"}
	clusterRoleCreate := Request{Verb: "create", APIGroup: "rbac.authorization.k8s.io", Resource: "clusterroles"}

	cases := []struct {
		name   string
		policy string
		scope  string
		ns     []string
		req    Request
		want   evaluate.Value
	}{
		{"cluster_admin_all", "arn:aws:eks::aws:cluster-access-policy/AmazonEKSClusterAdminPolicy", "cluster", nil, clusterRoleCreate, evaluate.True},
		{"cluster_admin_bind", "arn:aws:eks::aws:cluster-access-policy/AmazonEKSClusterAdminPolicy", "cluster", nil, roleBind, evaluate.True},
		{"admin_view_reads_secrets", "arn:aws:eks::aws:cluster-access-policy/AmazonEKSAdminViewPolicy", "cluster", nil, secretGet, evaluate.True},
		{"admin_view_no_exec", "arn:aws:eks::aws:cluster-access-policy/AmazonEKSAdminViewPolicy", "cluster", nil, podExec, evaluate.False},
		{"view_excludes_secrets", "arn:aws:eks::aws:cluster-access-policy/AmazonEKSViewPolicy", "namespace", []string{"shop"}, secretGet, evaluate.False},
		{"edit_allows_exec_in_ns", "arn:aws:eks::aws:cluster-access-policy/AmazonEKSEditPolicy", "namespace", []string{"shop"}, podExec, evaluate.True},
		// AWS tables list no serviceaccounts/token, no endpoints writes and no
		// nonResourceURLs for these policies; impersonate on serviceaccounts,
		// events writes and bindings reads are listed.
		{"edit_denies_sa_token_create", "arn:aws:eks::aws:cluster-access-policy/AmazonEKSEditPolicy", "namespace", []string{"shop"}, saTokenCreate, evaluate.False},
		{"admin_denies_sa_token_create", "arn:aws:eks::aws:cluster-access-policy/AmazonEKSAdminPolicy", "namespace", []string{"shop"}, saTokenCreate, evaluate.False},
		{"edit_denies_endpoints_write", "arn:aws:eks::aws:cluster-access-policy/AmazonEKSEditPolicy", "namespace", []string{"shop"}, Request{Verb: "update", APIGroup: "", Resource: "endpoints", Namespace: "shop"}, evaluate.False},
		{"edit_allows_sa_impersonate", "arn:aws:eks::aws:cluster-access-policy/AmazonEKSEditPolicy", "namespace", []string{"shop"}, Request{Verb: "impersonate", APIGroup: "", Resource: "serviceaccounts", Namespace: "shop"}, evaluate.True},
		{"admin_allows_sa_impersonate", "arn:aws:eks::aws:cluster-access-policy/AmazonEKSAdminPolicy", "namespace", []string{"shop"}, Request{Verb: "impersonate", APIGroup: "", Resource: "serviceaccounts", Namespace: "shop"}, evaluate.True},
		{"edit_allows_events_create", "arn:aws:eks::aws:cluster-access-policy/AmazonEKSEditPolicy", "namespace", []string{"shop"}, Request{Verb: "create", APIGroup: "", Resource: "events", Namespace: "shop"}, evaluate.True},
		{"view_allows_bindings_get", "arn:aws:eks::aws:cluster-access-policy/AmazonEKSViewPolicy", "namespace", []string{"shop"}, Request{Verb: "get", APIGroup: "", Resource: "bindings", Namespace: "shop"}, evaluate.True},
		{"view_denies_events_k8s_io", "arn:aws:eks::aws:cluster-access-policy/AmazonEKSViewPolicy", "namespace", []string{"shop"}, Request{Verb: "get", APIGroup: "events.k8s.io", Resource: "events", Namespace: "shop"}, evaluate.False},
		{"edit_allows_extensions_deployment_write", "arn:aws:eks::aws:cluster-access-policy/AmazonEKSEditPolicy", "namespace", []string{"shop"}, Request{Verb: "patch", APIGroup: "extensions", Resource: "deployments", Namespace: "shop"}, evaluate.True},
		{"admin_view_no_nonresource", "arn:aws:eks::aws:cluster-access-policy/AmazonEKSAdminViewPolicy", "cluster", nil, Request{Verb: "get", NonResourcePath: "/metrics"}, evaluate.False},
		{"scope_wildcard_ns_match", "arn:aws:eks::aws:cluster-access-policy/AmazonEKSEditPolicy", "namespace", []string{"team-a-*"}, Request{Verb: "create", APIGroup: "", Resource: "pods", Subresource: "exec", Namespace: "team-a-dev"}, evaluate.True},
		{"scope_wildcard_ns_mismatch", "arn:aws:eks::aws:cluster-access-policy/AmazonEKSEditPolicy", "namespace", []string{"team-a-*"}, podExec, evaluate.False},
		{"scope_star_covers_any_ns_request", "arn:aws:eks::aws:cluster-access-policy/AmazonEKSViewPolicy", "namespace", []string{"*"}, Request{Verb: "get", APIGroup: "", Resource: "pods", Namespace: Wildcard}, evaluate.True},
		{"edit_denies_sa_token_get", "arn:aws:eks::aws:cluster-access-policy/AmazonEKSEditPolicy", "namespace", []string{"shop"}, saTokenGet, evaluate.False},
		{"edit_denies_other_ns", "arn:aws:eks::aws:cluster-access-policy/AmazonEKSEditPolicy", "namespace", []string{"other"}, podExec, evaluate.False},
		{"edit_denies_roles", "arn:aws:eks::aws:cluster-access-policy/AmazonEKSEditPolicy", "namespace", []string{"shop"}, roleCreate, evaluate.False},
		{"admin_allows_roles_in_ns", "arn:aws:eks::aws:cluster-access-policy/AmazonEKSAdminPolicy", "namespace", []string{"shop"}, roleCreate, evaluate.True},
		{"admin_denies_bind", "arn:aws:eks::aws:cluster-access-policy/AmazonEKSAdminPolicy", "namespace", []string{"shop"}, roleBind, evaluate.False},
		{"admin_denies_escalate", "arn:aws:eks::aws:cluster-access-policy/AmazonEKSAdminPolicy", "namespace", []string{"shop"}, roleEscalate, evaluate.False},
		{"admin_denies_quota_write", "arn:aws:eks::aws:cluster-access-policy/AmazonEKSAdminPolicy", "namespace", []string{"shop"}, quotaCreate, evaluate.False},
		{"admin_denies_namespace_delete", "arn:aws:eks::aws:cluster-access-policy/AmazonEKSAdminPolicy", "namespace", []string{"shop"}, nsDelete, evaluate.False},
		{"admin_denies_clusterroles", "arn:aws:eks::aws:cluster-access-policy/AmazonEKSAdminPolicy", "cluster", nil, clusterRoleCreate, evaluate.False},
		{"unknown_policy_is_unknown", "arn:aws:eks::aws:cluster-access-policy/AmazonEKSFutureCustomPolicy", "namespace", []string{"shop"}, secretGet, evaluate.Unknown},
		{"unknown_policy_other_ns_is_false", "arn:aws:eks::aws:cluster-access-policy/AmazonEKSFutureCustomPolicy", "namespace", []string{"other"}, secretGet, evaluate.False},
		{"wildcard_ns_is_unknown", "arn:aws:eks::aws:cluster-access-policy/AmazonEKSViewPolicy", "namespace", []string{"shop"}, Request{Verb: "get", APIGroup: "", Resource: "pods", Namespace: Wildcard}, evaluate.Unknown},
		{"wildcard_verb_is_unknown", "arn:aws:eks::aws:cluster-access-policy/AmazonEKSViewPolicy", "namespace", []string{"shop"}, Request{Verb: Wildcard, APIGroup: "", Resource: "pods", Namespace: "shop"}, evaluate.Unknown},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, why := EKSAccessPolicyAllows(tc.policy, tc.scope, tc.ns, tc.req)
			if got != tc.want {
				t.Fatalf("got %s (%s), want %s", got.Letter(), why, tc.want.Letter())
			}
		})
	}
}

func TestEKSAuthorizeModelAndK11Assumptions(t *testing.T) {
	adminARN := "arn:aws:iam::123456789012:role/eks-admin"
	viewerARN := "arn:aws:iam::123456789012:role/eks-viewer"
	masterARN := "arn:aws:iam::123456789012:role/legacy-master"

	entries := []observation.AWSAccessEntry{
		{
			PrincipalARN: adminARN,
			Username:     "eks-admin",
			AssociatedPolicies: []observation.AWSAssociatedAccessPolicy{
				{PolicyARN: "arn:aws:eks::aws:cluster-access-policy/AmazonEKSClusterAdminPolicy", ScopeType: "cluster"},
			},
		},
		{
			PrincipalARN: viewerARN,
			Username:     "eks-viewer",
			AssociatedPolicies: []observation.AWSAssociatedAccessPolicy{
				{PolicyARN: "arn:aws:eks::aws:cluster-access-policy/AmazonEKSViewPolicy", ScopeType: "namespace", Namespaces: []string{"shop"}},
			},
		},
	}
	awsAuth := map[string]any{
		"state": "PRESENT",
		"value": map[string]any{
			"map_roles": []any{
				map[string]any{
					"rolearn":  masterARN,
					"username": "legacy-master",
					"groups":   []any{"system:masters"},
				},
			},
		},
	}
	oc := eksAuthzContext(t, "API_AND_CONFIG_MAP", entries, awsAuth, true)
	st := facts.Observed(oc)
	secretGet := Request{Verb: "get", APIGroup: "", Resource: "secrets", Namespace: "shop"}

	// 1. Direct EKS Access Policy grant -> TRUE even in NONE (deterministic) model
	r := authorize(eksModelEnv{testEnv{oc}, "NONE"}, st, Subject{User: adminARN}, secretGet, "rbac")
	if r.Value != evaluate.True || r.Reason != "rbac_eks_access_policy_granted" {
		t.Fatalf("access policy grant: got %s (%s), want T", r.Value.Letter(), r.Reason)
	}

	// 2. aws-auth system:masters -> TRUE even in NONE model
	r2 := authorize(eksModelEnv{testEnv{oc}, "NONE"}, st, Subject{User: "legacy-master"}, secretGet, "rbac")
	if r2.Value != evaluate.True || r2.Reason != "rbac_eks_iam_system_masters" {
		t.Fatalf("aws-auth system:masters: got %s (%s), want T", r2.Value.Letter(), r2.Reason)
	}

	// 2b. the same user name from a client certificate or impersonation: the
	// IAM authenticator never maps it, so the aws-auth groups do not apply
	certUser, _ := SubjectOf(map[string]any{"kind": "X509_CLIENT_CERTIFICATE", "username": "legacy-master", "groups": []any{}})
	impUser, _ := ImpersonatedSubject(map[string]any{"impersonated_subject": map[string]any{"username": "legacy-master"}})
	for name, s := range map[string]Subject{"certificate": certUser, "impersonation": impUser} {
		if !s.NotIAM {
			t.Fatalf("%s subject not marked NotIAM: %+v", name, s)
		}
		if r := authorize(eksModelEnv{testEnv{oc}, "NONE"}, st, s, secretGet, "rbac"); r.Value == evaluate.True {
			t.Fatalf("%s user named like an aws-auth row: got T (%s)", name, r.Reason)
		}
		if r := rbacRulesHeld(eksModelEnv{testEnv{oc}, "NONE"}, map[string]any{"state": st, "actor": map[string]any{"kind": "X509_CLIENT_CERTIFICATE", "username": "legacy-master"},
			"namespace": "shop", "proposal": []any{map[string]any{"apiGroups": []any{"*"}, "resources": []any{"*"}, "verbs": []any{"*"}}}}); name == "certificate" && r.Value == evaluate.True {
			t.Fatalf("rules_held for a certificate user named like an aws-auth row: got T (%s)", r.Reason)
		}
	}

	// 3. Deterministic (NONE) model must NOT confirm F on managed EKS
	saSubj := Subject{User: "system:serviceaccount:shop:app", Groups: []string{"system:serviceaccounts", "system:serviceaccounts:shop", "system:authenticated"}}
	rNone := authorize(eksModelEnv{testEnv{oc}, "NONE"}, st, saSubj, secretGet, "rbac")
	if rNone.Value != evaluate.Unknown {
		t.Fatalf("NONE model SA denial: got %s (%s), want U", rNone.Value.Letter(), rNone.Reason)
	}

	// 4. GENERAL model: ServiceAccount RBAC denial confirmed F with EKS_AUTHORIZER_CHAIN_DEFAULT
	rGenSA := authorize(eksModelEnv{testEnv{oc}, "GENERAL"}, st, saSubj, secretGet, "rbac")
	if rGenSA.Value != evaluate.False || len(rGenSA.Assumptions) != 1 || rGenSA.Assumptions[0] != EKSAuthorizerChainDefault {
		t.Fatalf("GENERAL model SA denial: got %s (%s, %v), want F with %s", rGenSA.Value.Letter(), rGenSA.Reason, rGenSA.Assumptions, EKSAuthorizerChainDefault)
	}

	// 5. GENERAL model: IAM viewer with complete access_entries + aws-auth -> confirmed F for secrets
	rGenViewer := authorize(eksModelEnv{testEnv{oc}, "GENERAL"}, st, Subject{User: viewerARN}, secretGet, "rbac")
	if rGenViewer.Value != evaluate.False || len(rGenViewer.Assumptions) != 1 || rGenViewer.Assumptions[0] != EKSAuthorizerChainDefault {
		t.Fatalf("GENERAL model IAM viewer denial: got %s (%s, %v), want F", rGenViewer.Value.Letter(), rGenViewer.Reason, rGenViewer.Assumptions)
	}

	// 6. When access_entries is FORBIDDEN -> IAM principal denial MUST stay UNKNOWN (never false F!)
	ocIncomplete := eksAuthzContext(t, "API", entries, nil, false)
	rInc := authorize(eksModelEnv{testEnv{ocIncomplete}, "GENERAL"}, facts.Observed(ocIncomplete), Subject{User: viewerARN}, secretGet, "rbac")
	if rInc.Value != evaluate.Unknown || rInc.Reason != "eks_access_entries_not_collected" {
		t.Fatalf("incomplete access_entries IAM denial: got %s (%s), want U/eks_access_entries_not_collected", rInc.Value.Letter(), rInc.Reason)
	}

	// 7. EKSIAMPrincipalsOf marks SystemMasters & ClusterAdminPolicy
	ps := EKSIAMPrincipalsOf(oc)
	var sawMaster, sawClusterAdmin bool
	for _, p := range ps {
		if p.PrincipalARN == masterARN && p.SystemMasters {
			sawMaster = true
		}
		if p.PrincipalARN == adminARN && p.ClusterAdminPolicy {
			sawClusterAdmin = true
		}
	}
	if !sawMaster || !sawClusterAdmin {
		t.Fatalf("expected SystemMasters and ClusterAdminPolicy flags, got %+v", ps)
	}

	// 8. Official EKS API_AND_CONFIG_MAP shadowing: Access Entry overrides aws-auth for the same principal ARN
	shadowEntries := []observation.AWSAccessEntry{
		{
			PrincipalARN:     masterARN,
			Username:         "demoted-viewer",
			KubernetesGroups: []string{"viewers"},
		},
	}
	ocShadow := eksAuthzContext(t, "API_AND_CONFIG_MAP", shadowEntries, awsAuth, true)
	for _, p := range EKSIAMPrincipalsOf(ocShadow) {
		if p.PrincipalARN == masterARN && p.SystemMasters {
			t.Fatalf("in API_AND_CONFIG_MAP, access entry must shadow aws-auth system:masters: %+v", p)
		}
	}

	// 9. CONFIG_MAP mode: the cluster creator's system:masters mapping is in
	// no visible configuration, so even a complete aws-auth leaves an IAM
	// principal's denial UNKNOWN
	ocCM := eksAuthzContext(t, "CONFIG_MAP", nil, awsAuth, false)
	ocCM.AWSSupplement.Collections[observation.AWSSectionAccessEntries] = observation.AWSCollectionStatus{
		Status: observation.AWSStatusNotCollected,
		Reason: "authentication_mode_config_map_access_entries_disabled",
	}
	rCM := authorize(eksModelEnv{testEnv{ocCM}, "GENERAL"}, facts.Observed(ocCM), Subject{User: "other-iam-user"}, secretGet, "rbac")
	if rCM.Value != evaluate.Unknown || rCM.Reason != "eks_cluster_creator_unobserved" {
		t.Fatalf("CONFIG_MAP mode denial: got %s (%s, %v), want U (eks_cluster_creator_unobserved)", rCM.Value.Letter(), rCM.Reason, rCM.Assumptions)
	}

	// 10. Unknown / empty authentication_mode -> MUST stay UNKNOWN (never false F)
	ocUnknownMode := eksAuthzContext(t, "FUTURE_UNKNOWN_MODE", nil, awsAuth, true)
	rUnkMode := authorize(eksModelEnv{testEnv{ocUnknownMode}, "GENERAL"}, facts.Observed(ocUnknownMode), Subject{User: "other-iam-user"}, secretGet, "rbac")
	if rUnkMode.Value != evaluate.Unknown || rUnkMode.Reason != "eks_authentication_mode_unknown" {
		t.Fatalf("unknown auth_mode denial: got %s (%s), want U/eks_authentication_mode_unknown", rUnkMode.Value.Letter(), rUnkMode.Reason)
	}
	ocUnknownMode.AWSSupplement.Cluster.AuthenticationMode = ""
	rEmptyMode := authorize(eksModelEnv{testEnv{ocUnknownMode}, "GENERAL"}, facts.Observed(ocUnknownMode), Subject{User: "other-iam-user"}, secretGet, "rbac")
	if rEmptyMode.Value != evaluate.Unknown || rEmptyMode.Reason != "eks_authentication_mode_unknown" {
		t.Fatalf("empty auth_mode denial: got %s (%s), want U/eks_authentication_mode_unknown", rEmptyMode.Value.Letter(), rEmptyMode.Reason)
	}

	// 11. aws-auth template username (e.g. ops:{{SessionName}}) matching subj.User -> MUST stay UNKNOWN (never false F)
	tmplAwsAuth := map[string]any{
		"state": "PRESENT",
		"value": map[string]any{
			"map_roles": []any{
				map[string]any{
					"rolearn":  "arn:aws:iam::123456789012:role/ops-role",
					"username": "ops:{{SessionName}}",
					"groups":   []any{"system:masters"},
				},
			},
		},
	}
	ocTmpl := eksAuthzContext(t, "API_AND_CONFIG_MAP", nil, tmplAwsAuth, true)
	rTmplMatch := authorize(eksModelEnv{testEnv{ocTmpl}, "GENERAL"}, facts.Observed(ocTmpl), Subject{User: "ops:alice"}, secretGet, "rbac")
	if rTmplMatch.Value != evaluate.Unknown || rTmplMatch.Reason != "eks_iam_template_username_unresolved" {
		t.Fatalf("template username matching user: got %s (%s), want U/eks_iam_template_username_unresolved", rTmplMatch.Value.Letter(), rTmplMatch.Reason)
	}
	rTmplNoMatch := authorize(eksModelEnv{testEnv{ocTmpl}, "GENERAL"}, facts.Observed(ocTmpl), Subject{User: "dev:bob"}, secretGet, "rbac")
	if rTmplNoMatch.Value != evaluate.False {
		t.Fatalf("template username non-matching user: got %s (%s), want F", rTmplNoMatch.Value.Letter(), rTmplNoMatch.Reason)
	}

	// 12. rbac.rules_held skips escalation check for aws-auth system:masters principal
	rulesRes := rbacRulesHeld(eksModelEnv{testEnv{oc}, "NONE"}, map[string]any{
		"state":     st,
		"actor":     "legacy-master",
		"namespace": "shop",
		"proposal": []any{
			map[string]any{"apiGroups": []any{"*"}, "resources": []any{"*"}, "verbs": []any{"*"}},
		},
	})
	if rulesRes.Value != evaluate.True || rulesRes.Reason != "rules_held_eks_iam_system_masters" {
		t.Fatalf("rbac.rules_held for aws-auth system:masters: got %s (%s), want T/rules_held_eks_iam_system_masters", rulesRes.Value.Letter(), rulesRes.Reason)
	}
	tmplRulesRes := rbacRulesHeld(eksModelEnv{testEnv{ocTmpl}, "NONE"}, map[string]any{
		"state":     facts.Observed(ocTmpl),
		"actor":     "ops:alice",
		"namespace": "shop",
		"proposal": []any{
			map[string]any{"apiGroups": []any{"*"}, "resources": []any{"*"}, "verbs": []any{"*"}},
		},
	})
	if tmplRulesRes.Value != evaluate.Unknown || tmplRulesRes.Reason != "eks_iam_template_username_unresolved" {
		t.Fatalf("rbac.rules_held for template username: got %s (%s), want U/eks_iam_template_username_unresolved", tmplRulesRes.Value.Letter(), tmplRulesRes.Reason)
	}

	// 13. system:anonymous on EKS without aws-supplement -> F with EKS_AUTHORIZER_CHAIN_DEFAULT in GENERAL, U in NONE
	ocNoSup := eksAuthzContext(t, "", nil, nil, true)
	anon := Subject{User: "system:anonymous", Groups: []string{"system:unauthenticated"}, Anonymous: true}
	rAnonNone := authorize(eksModelEnv{testEnv{ocNoSup}, "NONE"}, facts.Observed(ocNoSup), anon, secretGet, "rbac")
	if rAnonNone.Value != evaluate.Unknown {
		t.Fatalf("NONE model system:anonymous: got %s (%s), want U", rAnonNone.Value.Letter(), rAnonNone.Reason)
	}
	rAnonGen := authorize(eksModelEnv{testEnv{ocNoSup}, "GENERAL"}, facts.Observed(ocNoSup), anon, secretGet, "rbac")
	if rAnonGen.Value != evaluate.False || len(rAnonGen.Assumptions) != 1 || rAnonGen.Assumptions[0] != EKSAuthorizerChainDefault {
		t.Fatalf("GENERAL model system:anonymous: got %s (%s, %v), want F with %s", rAnonGen.Value.Letter(), rAnonGen.Reason, rAnonGen.Assumptions, EKSAuthorizerChainDefault)
	}

	// 14. system:node:* on EKS with standard aws-auth node groups -> F; with extra group -> U; with aws-auth parse failure -> U
	nodeSubj := Subject{User: "system:node:ip-10-0-1-10.ec2.internal", Groups: []string{"system:nodes", "system:authenticated"}}
	stdNodeAwsAuth := map[string]any{
		"state": "PRESENT",
		"value": map[string]any{
			"map_roles": []any{
				map[string]any{
					"rolearn":  "arn:aws:iam::123456789012:role/eks-node-role",
					"username": "system:node:{{EC2PrivateDNSName}}",
					"groups":   []any{"system:bootstrappers", "system:nodes"},
				},
			},
		},
	}
	ocStdNode := eksAuthzContext(t, "", nil, stdNodeAwsAuth, true)
	rStdNode := authorize(eksModelEnv{testEnv{ocStdNode}, "GENERAL"}, facts.Observed(ocStdNode), nodeSubj, Request{Verb: "create", APIGroup: "rbac.authorization.k8s.io", Resource: "clusterrolebindings"}, "rbac")
	// the mode is not observed: the denial also rests on the node role having
	// no access entry with more than system:nodes (EKS_AWS_AUTH_HONORED)
	if rStdNode.Value != evaluate.False || strings.Join(rStdNode.Assumptions, ",") != EKSAuthorizerChainDefault+","+EKSAwsAuthHonored {
		t.Fatalf("EKS node with standard aws-auth groups: got %s (%s, %v), want F", rStdNode.Value.Letter(), rStdNode.Reason, rStdNode.Assumptions)
	}
	ocStdNodeCM := eksAuthzContext(t, "CONFIG_MAP", nil, stdNodeAwsAuth, true)
	rStdNodeCM := authorize(eksModelEnv{testEnv{ocStdNodeCM}, "GENERAL"}, facts.Observed(ocStdNodeCM), nodeSubj, Request{Verb: "create", APIGroup: "rbac.authorization.k8s.io", Resource: "clusterrolebindings"}, "rbac")
	if rStdNodeCM.Value != evaluate.False || strings.Join(rStdNodeCM.Assumptions, ",") != EKSAuthorizerChainDefault {
		t.Fatalf("EKS node in mode CONFIG_MAP: got %s (%s, %v), want F with the chain assumption only", rStdNodeCM.Value.Letter(), rStdNodeCM.Reason, rStdNodeCM.Assumptions)
	}

	extraNodeAwsAuth := map[string]any{
		"state": "PRESENT",
		"value": map[string]any{
			"map_roles": []any{
				map[string]any{
					"rolearn":  "arn:aws:iam::123456789012:role/eks-node-role",
					"username": "system:node:{{EC2PrivateDNSName}}",
					"groups":   []any{"system:bootstrappers", "system:nodes", "cluster-ops"},
				},
			},
		},
	}
	ocExtraNode := eksAuthzContext(t, "", nil, extraNodeAwsAuth, true)
	rExtraNode := authorize(eksModelEnv{testEnv{ocExtraNode}, "GENERAL"}, facts.Observed(ocExtraNode), nodeSubj, Request{Verb: "create", APIGroup: "rbac.authorization.k8s.io", Resource: "clusterrolebindings"}, "rbac")
	if rExtraNode.Value != evaluate.Unknown || rExtraNode.Reason != "eks_node_iam_extra_grants_unresolved" {
		t.Fatalf("EKS node with extra aws-auth group: got %s (%s), want U/eks_node_iam_extra_grants_unresolved", rExtraNode.Value.Letter(), rExtraNode.Reason)
	}

	parseFailAwsAuth := map[string]any{"state": "NOT_COLLECTED", "reason": "aws_auth_parse_failed"}
	ocBadAwsAuth := eksAuthzContext(t, "", nil, parseFailAwsAuth, true)
	rBadAwsAuth := authorize(eksModelEnv{testEnv{ocBadAwsAuth}, "GENERAL"}, facts.Observed(ocBadAwsAuth), nodeSubj, Request{Verb: "create", APIGroup: "rbac.authorization.k8s.io", Resource: "clusterrolebindings"}, "rbac")
	if rBadAwsAuth.Value != evaluate.Unknown || rBadAwsAuth.Reason != "aws_auth_parse_failed" {
		t.Fatalf("EKS node with parse-failed aws-auth: got %s (%s), want U/aws_auth_parse_failed", rBadAwsAuth.Value.Letter(), rBadAwsAuth.Reason)
	}
	ocIncompCM := eksAuthzContext(t, "", nil, nil, true)
	ocIncompCM.Snapshot.Collections["K8S::x::ConfigMap"].Status = "FORBIDDEN"
	rIncompCM := authorize(eksModelEnv{testEnv{ocIncompCM}, "GENERAL"}, facts.Observed(ocIncompCM), nodeSubj, Request{Verb: "create", APIGroup: "rbac.authorization.k8s.io", Resource: "clusterrolebindings"}, "rbac")
	if rIncompCM.Value != evaluate.Unknown {
		t.Fatalf("EKS node with FORBIDDEN ConfigMap collection: got %s (%s), want U", rIncompCM.Value.Letter(), rIncompCM.Reason)
	}

	// 15. controllerCandidates cache must NOT leak GENERAL EKS_AUTHORIZER_CHAIN_DEFAULT into NONE
	nodeRow := row("Node", "", "ip-10-0-1-10.ec2.internal", map[string]any{
		"spec": map[string]any{"providerID": "aws:///ap-northeast-2a/i-0123456789abcdef0"},
	})
	nodeRow["labels"] = map[string]any{"eks.amazonaws.com/nodegroup": "ng-1"}
	ocCtrl := hiddenContext(t, nodeRow, row("ServiceAccount", "shop", "app", map[string]any{}))
	for _, k := range []string{"Role", "ClusterRole", "RoleBinding", "ClusterRoleBinding", "ServiceAccount", "Node"} {
		ocCtrl.Snapshot.Collections["K8S::x::"+k] = &observation.Collection{Key: "K8S::x::" + k, Status: observation.CollectionComplete}
	}
	stCtrl := facts.Observed(ocCtrl)
	cGen := controllerCandidates(eksModelEnv{testEnv{ocCtrl}, "GENERAL"}, ocCtrl, stCtrl, "example.io", "widgets", "shop")
	if cGen.open != "" || !has(cGen.assumptions, EKSAuthorizerChainDefault) {
		t.Fatalf("controllerCandidates GENERAL: open=%q assumptions=%v, want closed with %s", cGen.open, cGen.assumptions, EKSAuthorizerChainDefault)
	}
	cNone := controllerCandidates(eksModelEnv{testEnv{ocCtrl}, "NONE"}, ocCtrl, stCtrl, "example.io", "widgets", "shop")
	if cNone.open == "" || len(cNone.assumptions) != 0 {
		t.Fatalf("controllerCandidates NONE leaked cache from GENERAL: open=%q assumptions=%v", cNone.open, cNone.assumptions)
	}
}

// aws-auth rows that cannot match anyone, or that are ambiguous, never grant.
func TestEKSAwsAuthEdgeMappings(t *testing.T) {
	secretGet := Request{Verb: "get", APIGroup: "", Resource: "secrets", Namespace: "shop"}
	mapping := func(rows ...map[string]any) map[string]any {
		list := make([]any, 0, len(rows))
		for _, r := range rows {
			list = append(list, r)
		}
		return map[string]any{"state": "PRESENT", "value": map[string]any{"map_roles": list}}
	}
	masters := func(arn, user string) map[string]any {
		return map[string]any{"rolearn": arn, "username": user, "groups": []any{"system:masters"}}
	}
	cases := []struct {
		name, mode string
		awsAuth    map[string]any
		entries    bool
		user       string
	}{
		// the authenticator compares the caller's role ARN without its path
		{"role ARN with path", "CONFIG_MAP", mapping(masters("arn:aws:iam::123456789012:role/team/admin", "team-admin")), false, "team-admin"},
		{"sts assumed-role ARN", "CONFIG_MAP", mapping(masters("arn:aws:sts::123456789012:assumed-role/r/sess", "sess-user")), false, "sess-user"},
		// one mapping per ARN applies, never the union
		{"duplicate rows", "CONFIG_MAP", mapping(masters("arn:aws:iam::123456789012:role/dup", "u1"),
			map[string]any{"rolearn": "arn:aws:iam::123456789012:role/dup", "username": "u2", "groups": []any{"viewers"}}), false, "u2"},
		// an access entry not collected may shadow the aws-auth row
		{"access entries not collected", "API_AND_CONFIG_MAP", mapping(masters("arn:aws:iam::123456789012:role/m", "m")), false, "m"},
	}
	for _, tc := range cases {
		oc := eksAuthzContext(t, tc.mode, nil, tc.awsAuth, tc.entries)
		if tc.mode == "API_AND_CONFIG_MAP" {
			oc.AWSSupplement.Collections[observation.AWSSectionAccessEntries] = observation.AWSCollectionStatus{Status: observation.AWSStatusForbidden}
		}
		r := authorize(eksModelEnv{testEnv{oc}, "NONE"}, facts.Observed(oc), Subject{User: tc.user}, secretGet, "rbac")
		if r.Value == evaluate.True {
			t.Errorf("%s: got T (%s), want not T", tc.name, r.Reason)
		}
	}
	// case differences in the ARN still name the same principal
	oc := eksAuthzContext(t, "CONFIG_MAP", nil, mapping(masters("arn:aws:iam::123456789012:role/Ops", "ops"),
		masters("arn:aws:iam::123456789012:role/ops", "ops")), false)
	if ps := EKSIAMPrincipalsOf(oc); len(ps) != 1 {
		t.Fatalf("ARN case variants: %d principals, want 1", len(ps))
	}
}

// Without the authentication mode an EKS cluster may be in mode API,
// which ignores aws-auth. A mapping is then a grant only under the named
// assumption EKS_AWS_AUTH_HONORED, never in the deterministic model; a
// cluster with no EKS marker (kops) reads aws-auth as is.
func TestEKSAwsAuthUnknownMode(t *testing.T) {
	secretGet := Request{Verb: "get", APIGroup: "", Resource: "secrets", Namespace: "shop"}
	master := "arn:aws:iam::123456789012:role/legacy-master"
	awsAuth := map[string]any{"state": "PRESENT", "value": map[string]any{"map_roles": []any{
		map[string]any{"rolearn": master, "username": "legacy-master", "groups": []any{"system:masters"}},
	}}}
	oc := eksAuthzContext(t, "", nil, awsAuth, true)
	if oc.AWSSupplement != nil {
		t.Fatal("test setup: want no AWS supplement")
	}
	st := facts.Observed(oc)
	subj := Subject{User: "legacy-master"}

	rNone := authorize(eksModelEnv{testEnv{oc}, "NONE"}, st, subj, secretGet, "rbac")
	if rNone.Value != evaluate.Unknown {
		t.Fatalf("NONE: got %s (%s), want U", rNone.Value.Letter(), rNone.Reason)
	}
	for _, kind := range []string{"GENERAL", "VULNERABLE"} {
		r := authorize(eksModelEnv{testEnv{oc}, kind}, st, subj, secretGet, "rbac")
		if r.Value != evaluate.True || len(r.Assumptions) != 1 || r.Assumptions[0] != EKSAwsAuthHonored {
			t.Fatalf("%s: got %s (%s, %v), want T with %s", kind, r.Value.Letter(), r.Reason, r.Assumptions, EKSAwsAuthHonored)
		}
	}
	held := map[string]any{
		"state":     st,
		"actor":     "legacy-master",
		"namespace": "shop",
		"proposal":  []any{map[string]any{"apiGroups": []any{""}, "resources": []any{"secrets"}, "verbs": []any{"get"}}},
	}
	if r := rbacRulesHeld(eksModelEnv{testEnv{oc}, "NONE"}, held); r.Value != evaluate.Unknown {
		t.Fatalf("rules held NONE: got %s (%s), want U", r.Value.Letter(), r.Reason)
	}
	if r := rbacRulesHeld(eksModelEnv{testEnv{oc}, "GENERAL"}, held); r.Value != evaluate.True || len(r.Assumptions) != 1 {
		t.Fatalf("rules held GENERAL: got %s (%s, %v), want T with the assumption", r.Value.Letter(), r.Reason, r.Assumptions)
	}

	// an access entry for the ARN shows the mode is API or API_AND_CONFIG_MAP
	// and shadows the aws-auth row
	ocAE := eksAuthzContext(t, "", []observation.AWSAccessEntry{{PrincipalARN: master, Username: "legacy-master"}}, awsAuth, true)
	ps := EKSIAMPrincipalsOf(ocAE)
	if len(ps) != 1 || ps[0].NeedsAssumption != "" || ps[0].SystemMasters {
		t.Fatalf("access entry must shadow aws-auth without an assumption: %+v", ps)
	}

	// kops: no EKS marker, aws-auth applies as is
	kopsNode := row("Node", "", "ip-10-0-1-10.ec2.internal", map[string]any{
		"spec": map[string]any{"providerID": "aws:///ap-northeast-2a/i-0123456789abcdef0"},
	})
	ocKops := hiddenContext(t, kopsNode, row("ConfigMap", "kube-system", "aws-auth", map[string]any{}))
	for _, k := range []string{"Role", "ClusterRole", "RoleBinding", "ClusterRoleBinding", "ConfigMap", "Node"} {
		ocKops.Snapshot.Collections["K8S::x::"+k] = &observation.Collection{Key: "K8S::x::" + k, Status: observation.CollectionComplete}
	}
	facts.IndexOf(ocKops).Find("ConfigMap", "kube-system", "aws-auth").Supplement = &observation.SupplementItem{Fields: map[string]any{"scenarioCapturedAwsAuth": awsAuth}}
	if r := authorize(eksModelEnv{testEnv{ocKops}, "NONE"}, facts.Observed(ocKops), subj, secretGet, "rbac"); r.Value != evaluate.True || len(r.Assumptions) != 0 {
		t.Fatalf("kops NONE: got %s (%s, %v), want T without assumptions", r.Value.Letter(), r.Reason, r.Assumptions)
	}
}

// EKS 1.32+ authenticates anonymous requests only on the health endpoints
// (AWS documented); the API server configuration is not collectable, so the
// default holds only under EKS_ANONYMOUS_HEALTH_ONLY in assumption models.
func TestEKSAnonymousHealthOnly(t *testing.T) {
	apiServer := map[string]any{"kind": "APIServer"}
	cases := []struct {
		name, git, minor, model string
		want                    evaluate.Value
		assumption              bool
	}{
		{"1.32 NONE", "v1.32.3-eks-4096722", "32", "NONE", evaluate.Unknown, false},
		{"1.32 GENERAL", "v1.32.3-eks-4096722", "32", "GENERAL", evaluate.False, true},
		{"1.32 VULNERABLE", "v1.32.3-eks-4096722", "32", "VULNERABLE", evaluate.False, true},
		{"1.31 GENERAL", "v1.31.6-eks-1234567", "31", "GENERAL", evaluate.Unknown, false},
	}
	for _, c := range cases {
		oc := eksAuthzContext(t, "", nil, nil, true)
		withAPIServerVersion(oc, c.git, c.minor)
		r := authnAnonymous(eksModelEnv{testEnv{oc}, c.model}, map[string]any{"target": apiServer})
		if c.want == evaluate.Unknown {
			// older clusters fall through to the model plan's own assumption
			if r.Value == evaluate.False {
				t.Errorf("%s: got F (%s), want not F", c.name, r.Reason)
			}
			continue
		}
		if r.Value != c.want || (c.assumption && (len(r.Assumptions) != 1 || r.Assumptions[0] != EKSAnonymousHealthOnly)) {
			t.Errorf("%s: got %s (%s, %v)", c.name, r.Value.Letter(), r.Reason, r.Assumptions)
		}
	}
}
