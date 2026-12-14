package operators

import (
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
)

func irsaTrustContext(roleARN, issuer string, policy map[string]any) *observation.Context {
	return &observation.Context{
		AWSSupplement: &observation.AWSSupplement{
			ClusterID:        "k8s:eks-1",
			CollectionSource: observation.AWSSourceCLI,
			Collections: map[string]observation.AWSCollectionStatus{
				observation.AWSSectionCluster:       {Status: observation.AWSStatusComplete},
				observation.AWSSectionAccessEntries: {Status: observation.AWSStatusComplete},
				observation.AWSSectionIAMRoles:      {Status: observation.AWSStatusComplete},
			},
			Cluster: &observation.AWSClusterInfo{
				Name:       "shop-eks",
				OIDCIssuer: issuer,
			},
			IAMRoles: []observation.AWSIAMRole{
				{
					RoleName:                 "shop-irsa-role",
					ARN:                      roleARN,
					AssumeRolePolicyDocument: policy,
				},
			},
		},
	}
}

func TestEvaluateIRSATrustPolicy(t *testing.T) {
	const (
		roleARN = "arn:aws:iam::123456789012:role/shop-irsa-role"
		issuer  = "https://oidc.eks.ap-northeast-2.amazonaws.com/id/EXAMPLE123"
		fedARN  = "arn:aws:iam::123456789012:oidc-provider/oidc.eks.ap-northeast-2.amazonaws.com/id/EXAMPLE123"
		subKey  = "oidc.eks.ap-northeast-2.amazonaws.com/id/EXAMPLE123:sub"
		audKey  = "oidc.eks.ap-northeast-2.amazonaws.com/id/EXAMPLE123:aud"
	)

	// 1. Exact StringEquals match -> ALLOWED
	polAllow := map[string]any{
		"Version": "2012-10-17",
		"Statement": []any{
			map[string]any{
				"Effect":    "Allow",
				"Principal": map[string]any{"Federated": fedARN},
				"Action":    "sts:AssumeRoleWithWebIdentity",
				"Condition": map[string]any{
					"StringEquals": map[string]any{
						audKey: "sts.amazonaws.com",
						subKey: "system:serviceaccount:shop:api",
					},
				},
			},
		},
	}
	if v, _ := EvaluateIRSATrustPolicy(irsaTrustContext(roleARN, issuer, polAllow), "shop", "api", roleARN, "sts.amazonaws.com"); v != TrustAllowed {
		t.Fatalf("exact match: got %s, want ALLOWED", v)
	}
	// Wrong SA -> DENIED
	if v, _ := EvaluateIRSATrustPolicy(irsaTrustContext(roleARN, issuer, polAllow), "shop", "other", roleARN, "sts.amazonaws.com"); v != TrustDenied {
		t.Fatalf("wrong SA: got %s, want DENIED", v)
	}

	// 2. StringLike wildcard match -> ALLOWED
	polLike := map[string]any{
		"Version": "2012-10-17",
		"Statement": []any{
			map[string]any{
				"Effect":    "Allow",
				"Principal": map[string]any{"Federated": fedARN},
				"Action":    []any{"sts:AssumeRole*"},
				"Condition": map[string]any{
					"StringLike": map[string]any{
						subKey: "system:serviceaccount:shop:*",
					},
					"StringEquals": map[string]any{
						audKey: "sts.amazonaws.com",
					},
				},
			},
		},
	}
	if v, _ := EvaluateIRSATrustPolicy(irsaTrustContext(roleARN, issuer, polLike), "shop", "worker-1", roleARN, "sts.amazonaws.com"); v != TrustAllowed {
		t.Fatalf("wildcard match: got %s, want ALLOWED", v)
	}

	// 3. Explicit Deny overrides Allow -> DENIED
	polDeny := map[string]any{
		"Version": "2012-10-17",
		"Statement": []any{
			map[string]any{
				"Effect":    "Allow",
				"Principal": map[string]any{"Federated": fedARN},
				"Action":    "sts:AssumeRoleWithWebIdentity",
				"Condition": map[string]any{"StringLike": map[string]any{subKey: "system:serviceaccount:shop:*"}},
			},
			map[string]any{
				"Effect":    "Deny",
				"Principal": "*",
				"Action":    "sts:AssumeRoleWithWebIdentity",
				"Condition": map[string]any{"StringEquals": map[string]any{subKey: "system:serviceaccount:shop:blocked"}},
			},
		},
	}
	if v, _ := EvaluateIRSATrustPolicy(irsaTrustContext(roleARN, issuer, polDeny), "shop", "blocked", roleARN, "sts.amazonaws.com"); v != TrustDenied {
		t.Fatalf("explicit deny: got %s, want DENIED", v)
	}
	if v, _ := EvaluateIRSATrustPolicy(irsaTrustContext(roleARN, issuer, polDeny), "shop", "ok-sa", roleARN, "sts.amazonaws.com"); v != TrustAllowed {
		t.Fatalf("non-blocked SA: got %s, want ALLOWED", v)
	}

	// 4. Negated multi-value StringNotEquals (must match NONE of the listed values)
	polNotEq := map[string]any{
		"Version": "2012-10-17",
		"Statement": []any{
			map[string]any{
				"Effect":    "Allow",
				"Principal": map[string]any{"Federated": fedARN},
				"Action":    "sts:AssumeRoleWithWebIdentity",
				"Condition": map[string]any{
					"StringNotEquals": map[string]any{
						subKey: []any{"system:serviceaccount:shop:bad1", "system:serviceaccount:shop:bad2"},
					},
				},
			},
		},
	}
	if v, _ := EvaluateIRSATrustPolicy(irsaTrustContext(roleARN, issuer, polNotEq), "shop", "bad2", roleARN, "sts.amazonaws.com"); v != TrustDenied {
		t.Fatalf("StringNotEquals matching second excluded value: got %s, want DENIED", v)
	}
	if v, _ := EvaluateIRSATrustPolicy(irsaTrustContext(roleARN, issuer, polNotEq), "shop", "good", roleARN, "sts.amazonaws.com"); v != TrustAllowed {
		t.Fatalf("StringNotEquals non-excluded value: got %s, want ALLOWED", v)
	}

	// 5. Unobservable condition key (e.g., aws:SourceIp) -> UNKNOWN (never false DENIED)
	polUnobs := map[string]any{
		"Version": "2012-10-17",
		"Statement": []any{
			map[string]any{
				"Effect":    "Allow",
				"Principal": map[string]any{"Federated": fedARN},
				"Action":    "sts:AssumeRoleWithWebIdentity",
				"Condition": map[string]any{
					"StringEquals": map[string]any{subKey: "system:serviceaccount:shop:api"},
					"IpAddress":    map[string]any{"aws:SourceIp": "10.0.0.0/8"},
				},
			},
		},
	}
	if v, _ := EvaluateIRSATrustPolicy(irsaTrustContext(roleARN, issuer, polUnobs), "shop", "api", roleARN, "sts.amazonaws.com"); v != TrustUnknown {
		t.Fatalf("unobserved condition: got %s, want UNKNOWN", v)
	}

	// 6. Without AWS supplement -> NOT_EVALUATED
	if v, _ := EvaluateIRSATrustPolicy(&observation.Context{}, "shop", "api", roleARN, "sts.amazonaws.com"); v != TrustNotEvaluated {
		t.Fatalf("no supplement: got %s, want NOT_EVALUATED", v)
	}

	// 7. Single-object Statement (valid AWS IAM grammar) -> ALLOWED
	polSingleStmt := map[string]any{
		"Version": "2012-10-17",
		"Statement": map[string]any{
			"Effect":    "Allow",
			"Principal": map[string]any{"Federated": fedARN},
			"Action":    "sts:AssumeRoleWithWebIdentity",
			"Condition": map[string]any{
				"StringEquals": map[string]any{
					audKey: "sts.amazonaws.com",
					subKey: "system:serviceaccount:shop:api",
				},
			},
		},
	}
	if v, _ := EvaluateIRSATrustPolicy(irsaTrustContext(roleARN, issuer, polSingleStmt), "shop", "api", roleARN, "sts.amazonaws.com"); v != TrustAllowed {
		t.Fatalf("single-object Statement: got %s, want ALLOWED", v)
	}

	// 8. IAM policy variable (${...}) in Condition -> UNKNOWN (never false DENIED)
	polVar := map[string]any{
		"Version": "2012-10-17",
		"Statement": []any{
			map[string]any{
				"Effect":    "Allow",
				"Principal": map[string]any{"Federated": fedARN},
				"Action":    "sts:AssumeRoleWithWebIdentity",
				"Condition": map[string]any{
					"StringEquals": map[string]any{
						subKey: "system:serviceaccount:shop:${aws:PrincipalTag/sa}",
					},
				},
			},
		},
	}
	if v, _ := EvaluateIRSATrustPolicy(irsaTrustContext(roleARN, issuer, polVar), "shop", "api", roleARN, "sts.amazonaws.com"); v != TrustUnknown {
		t.Fatalf("policy variable condition: got %s, want UNKNOWN", v)
	}

	// 9. Malformed Principal.Federated / Action type -> UNKNOWN (never false DENIED)
	polMalformed := map[string]any{
		"Version": "2012-10-17",
		"Statement": []any{
			map[string]any{
				"Effect":    "Allow",
				"Principal": map[string]any{"Federated": 12345},
				"Action":    "sts:AssumeRoleWithWebIdentity",
			},
		},
	}
	if v, _ := EvaluateIRSATrustPolicy(irsaTrustContext(roleARN, issuer, polMalformed), "shop", "api", roleARN, "sts.amazonaws.com"); v != TrustUnknown {
		t.Fatalf("malformed Principal.Federated: got %s, want UNKNOWN", v)
	}
}

// STS takes the token only through the IAM OIDC provider of the issuer whose
// client IDs list the audience; a provider not looked up leaves the policy
// deciding.
func TestIRSAOIDCProvider(t *testing.T) {
	const (
		roleARN = "arn:aws:iam::123456789012:role/shop-irsa-role"
		issuer  = "https://oidc.eks.ap-northeast-2.amazonaws.com/id/EXAMPLE123"
		fedARN  = "arn:aws:iam::123456789012:oidc-provider/oidc.eks.ap-northeast-2.amazonaws.com/id/EXAMPLE123"
	)
	pol := map[string]any{"Version": "2012-10-17", "Statement": []any{map[string]any{
		"Effect": "Allow", "Principal": map[string]any{"Federated": fedARN}, "Action": "sts:AssumeRoleWithWebIdentity",
		"Condition": map[string]any{"StringEquals": map[string]any{
			"oidc.eks.ap-northeast-2.amazonaws.com/id/EXAMPLE123:sub": "system:serviceaccount:shop:api"}}}}}
	with := func(status string, provs ...observation.AWSOIDCProvider) *observation.Context {
		oc := irsaTrustContext(roleARN, issuer, pol)
		if status != "" {
			oc.AWSSupplement.Collections[observation.AWSSectionOIDCProviders] = observation.AWSCollectionStatus{Status: status}
		}
		oc.AWSSupplement.OIDCProviders = provs
		return oc
	}
	cases := []struct {
		name     string
		oc       *observation.Context
		want     TrustVerdict
		provider string
	}{
		{"provider present", with(observation.AWSStatusComplete, observation.AWSOIDCProvider{ARN: fedARN, Exists: true, URL: "oidc.eks.ap-northeast-2.amazonaws.com/id/EXAMPLE123", ClientIDList: []string{"sts.amazonaws.com"}}), TrustAllowed, "present"},
		{"provider absent", with(observation.AWSStatusComplete, observation.AWSOIDCProvider{ARN: fedARN}), TrustDenied, "absent"},
		{"audience not registered", with(observation.AWSStatusComplete, observation.AWSOIDCProvider{ARN: fedARN, Exists: true, URL: "oidc.eks.ap-northeast-2.amazonaws.com/id/EXAMPLE123", ClientIDList: []string{"other"}}), TrustDenied, "audience_not_registered"},
		{"not collected", with(""), TrustAllowed, "not_evaluated"},
		{"forbidden", with(observation.AWSStatusForbidden), TrustAllowed, "not_evaluated"},
		{"another provider only", with(observation.AWSStatusComplete, observation.AWSOIDCProvider{ARN: fedARN + "X"}), TrustAllowed, "not_evaluated"},
	}
	for _, c := range cases {
		v, d := EvaluateIRSATrustPolicy(c.oc, "shop", "api", roleARN, "sts.amazonaws.com")
		if v != c.want || d["oidc_provider"] != c.provider {
			t.Errorf("%s: got %s provider=%v (%v), want %s %s", c.name, v, d["oidc_provider"], d["reason"], c.want, c.provider)
		}
	}
}
