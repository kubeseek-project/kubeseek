package operators

import (
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
)

func podIdentityCtx(policy map[string]any) *observation.Context {
	return &observation.Context{
		Snapshot: &observation.Snapshot{ClusterID: "k8s:eks-pi-1"},
		AWSSupplement: &observation.AWSSupplement{
			ClusterID:   "k8s:eks-pi-1",
			AccountID:   "123456789012",
			ClusterName: "shop-eks",
			Cluster: &observation.AWSClusterInfo{
				Name: "shop-eks",
				ARN:  "arn:aws:eks:ap-northeast-2:123456789012:cluster/shop-eks",
			},
			IAMRoles: []observation.AWSIAMRole{{
				RoleName:                 "pi-role",
				ARN:                      "arn:aws:iam::123456789012:role/pi-role",
				AssumeRolePolicyDocument: policy,
			}},
		},
	}
}

func TestEvaluatePodIdentityTrustPolicy(t *testing.T) {
	const roleARN = "arn:aws:iam::123456789012:role/pi-role"

	// 1. Standard combined Allow (AssumeRole + TagSession)
	v, _ := EvaluatePodIdentityTrustPolicy(podIdentityCtx(map[string]any{
		"Version": "2012-10-17",
		"Statement": []any{map[string]any{
			"Effect":    "Allow",
			"Principal": map[string]any{"Service": "pods.eks.amazonaws.com"},
			"Action":    []any{"sts:AssumeRole", "sts:TagSession"},
		}},
	}), "shop", "checkout", roleARN)
	if v != TrustAllowed {
		t.Fatalf("standard allow: got %s, want ALLOWED", v)
	}

	// 2. Split statements (AssumeRole in stmt 1, TagSession in stmt 2)
	v, _ = EvaluatePodIdentityTrustPolicy(podIdentityCtx(map[string]any{
		"Version": "2012-10-17",
		"Statement": []any{
			map[string]any{"Effect": "Allow", "Principal": map[string]any{"Service": "pods.eks.amazonaws.com"}, "Action": "sts:AssumeRole"},
			map[string]any{"Effect": "Allow", "Principal": map[string]any{"Service": "pods.eks.amazonaws.com"}, "Action": "sts:TagSession"},
		},
	}), "shop", "checkout", roleARN)
	if v != TrustAllowed {
		t.Fatalf("split allow: got %s, want ALLOWED", v)
	}

	// 3. Missing sts:TagSession -> DENIED (official AWS requirement)
	v, _ = EvaluatePodIdentityTrustPolicy(podIdentityCtx(map[string]any{
		"Version": "2012-10-17",
		"Statement": []any{map[string]any{
			"Effect":    "Allow",
			"Principal": map[string]any{"Service": "pods.eks.amazonaws.com"},
			"Action":    "sts:AssumeRole",
		}},
	}), "shop", "checkout", roleARN)
	if v != TrustDenied {
		t.Fatalf("missing TagSession: got %s, want DENIED", v)
	}

	// 4. Explicit Deny on sts:TagSession overrides Allow -> DENIED
	v, _ = EvaluatePodIdentityTrustPolicy(podIdentityCtx(map[string]any{
		"Version": "2012-10-17",
		"Statement": []any{
			map[string]any{"Effect": "Allow", "Principal": map[string]any{"Service": "pods.eks.amazonaws.com"}, "Action": []any{"sts:AssumeRole", "sts:TagSession"}},
			map[string]any{"Effect": "Deny", "Principal": "*", "Action": "sts:TagSession"},
		},
	}), "shop", "checkout", roleARN)
	if v != TrustDenied {
		t.Fatalf("explicit deny TagSession: got %s, want DENIED", v)
	}

	// 5. Conditions matching the documented RequestTags -> ALLOWED
	v, _ = EvaluatePodIdentityTrustPolicy(podIdentityCtx(map[string]any{
		"Version": "2012-10-17",
		"Statement": []any{map[string]any{
			"Effect":    "Allow",
			"Principal": map[string]any{"Service": "pods.eks.amazonaws.com"},
			"Action":    []any{"sts:AssumeRole", "sts:TagSession"},
			"Condition": map[string]any{
				"StringEquals": map[string]any{
					"aws:RequestTag/eks-cluster-name":           "shop-eks",
					"aws:RequestTag/kubernetes-namespace":       "shop",
					"aws:RequestTag/kubernetes-service-account": "checkout",
				},
			},
		}},
	}), "shop", "checkout", roleARN)
	if v != TrustAllowed {
		t.Fatalf("matching conditions: got %s, want ALLOWED", v)
	}

	// 5b. AWS documents no aws:SourceAccount value for Pod Identity -> UNKNOWN
	v, _ = EvaluatePodIdentityTrustPolicy(podIdentityCtx(map[string]any{
		"Version": "2012-10-17",
		"Statement": []any{map[string]any{
			"Effect":    "Allow",
			"Principal": map[string]any{"Service": "pods.eks.amazonaws.com"},
			"Action":    []any{"sts:AssumeRole", "sts:TagSession"},
			"Condition": map[string]any{"StringEquals": map[string]any{"aws:SourceAccount": "123456789012"}},
		}},
	}), "shop", "checkout", roleARN)
	if v != TrustUnknown {
		t.Fatalf("SourceAccount condition: got %s, want UNKNOWN", v)
	}

	// 6. Mismatched kubernetes-namespace RequestTag -> DENIED
	v, _ = EvaluatePodIdentityTrustPolicy(podIdentityCtx(map[string]any{
		"Version": "2012-10-17",
		"Statement": []any{map[string]any{
			"Effect":    "Allow",
			"Principal": map[string]any{"Service": "pods.eks.amazonaws.com"},
			"Action":    []any{"sts:AssumeRole", "sts:TagSession"},
			"Condition": map[string]any{
				"StringEquals": map[string]any{
					"aws:RequestTag/kubernetes-namespace": "other-ns",
				},
			},
		}},
	}), "shop", "checkout", roleARN)
	if v != TrustDenied {
		t.Fatalf("mismatched namespace tag: got %s, want DENIED", v)
	}

	// 6b. AWS documents no aws:SourceArn value for Pod Identity, so any
	// condition on it stays UNKNOWN (never a decided ALLOWED or DENIED).
	v, _ = EvaluatePodIdentityTrustPolicy(podIdentityCtx(map[string]any{
		"Version": "2012-10-17",
		"Statement": []any{map[string]any{
			"Effect":    "Allow",
			"Principal": map[string]any{"Service": "pods.eks.amazonaws.com"},
			"Action":    []any{"sts:AssumeRole", "sts:TagSession"},
			"Condition": map[string]any{
				"ArnLike": map[string]any{
					"aws:SourceArn": "arn:aws:eks:ap-northeast-2:123456789012:cluster/shop-*",
				},
			},
		}},
	}), "shop", "checkout", roleARN)
	if v != TrustUnknown {
		t.Fatalf("ArnLike on SourceArn: got %s, want UNKNOWN", v)
	}
	v, _ = EvaluatePodIdentityTrustPolicy(podIdentityCtx(map[string]any{
		"Version": "2012-10-17",
		"Statement": []any{map[string]any{
			"Effect":    "Allow",
			"Principal": map[string]any{"Service": "pods.eks.amazonaws.com"},
			"Action":    []any{"sts:AssumeRole", "sts:TagSession"},
			"Condition": map[string]any{
				"ArnEquals": map[string]any{
					"aws:SourceArn": "arn:aws:eks:us-west-2:123456789012:cluster/shop-eks",
				},
			},
		}},
	}), "shop", "checkout", roleARN)
	if v != TrustUnknown {
		t.Fatalf("ArnEquals on SourceArn: got %s, want UNKNOWN", v)
	}
	// Non-6-part ARN wildcard in ArnLike must stay UNKNOWN (never false DENIED)
	v, _ = EvaluatePodIdentityTrustPolicy(podIdentityCtx(map[string]any{
		"Version": "2012-10-17",
		"Statement": []any{map[string]any{
			"Effect":    "Allow",
			"Principal": map[string]any{"Service": "pods.eks.amazonaws.com"},
			"Action":    []any{"sts:AssumeRole", "sts:TagSession"},
			"Condition": map[string]any{
				"ArnLike": map[string]any{
					"aws:SourceArn": "*",
				},
			},
		}},
	}), "shop", "checkout", roleARN)
	if v != TrustUnknown {
		t.Fatalf("ArnLike bare wildcard: got %s, want UNKNOWN", v)
	}

	// 6c. A Deny naming every AWS principal ({"AWS": "*"}) applies like "*".
	v, _ = EvaluatePodIdentityTrustPolicy(podIdentityCtx(map[string]any{
		"Version": "2012-10-17",
		"Statement": []any{
			map[string]any{
				"Effect":    "Allow",
				"Principal": map[string]any{"Service": "pods.eks.amazonaws.com"},
				"Action":    []any{"sts:AssumeRole", "sts:TagSession"},
			},
			map[string]any{
				"Effect":    "Deny",
				"Principal": map[string]any{"AWS": "*"},
				"Action":    "sts:AssumeRole",
			},
		},
	}), "shop", "checkout", roleARN)
	if v != TrustDenied {
		t.Fatalf("Deny with AWS wildcard principal: got %s, want DENIED", v)
	}

	// 7. Single-object Statement (valid IAM JSON) -> ALLOWED
	v, _ = EvaluatePodIdentityTrustPolicy(podIdentityCtx(map[string]any{
		"Version": "2012-10-17",
		"Statement": map[string]any{
			"Effect":    "Allow",
			"Principal": map[string]any{"Service": "pods.eks.amazonaws.com"},
			"Action":    "sts:*",
		},
	}), "shop", "checkout", roleARN)
	if v != TrustAllowed {
		t.Fatalf("single-object statement: got %s, want ALLOWED", v)
	}

	// 8. Unobserved condition key (aws:SourceIp) -> UNKNOWN (never false DENIED)
	v, _ = EvaluatePodIdentityTrustPolicy(podIdentityCtx(map[string]any{
		"Version": "2012-10-17",
		"Statement": []any{map[string]any{
			"Effect":    "Allow",
			"Principal": map[string]any{"Service": "pods.eks.amazonaws.com"},
			"Action":    []any{"sts:AssumeRole", "sts:TagSession"},
			"Condition": map[string]any{
				"IpAddress": map[string]any{"aws:SourceIp": "10.0.0.0/8"},
			},
		}},
	}), "shop", "checkout", roleARN)
	if v != TrustUnknown {
		t.Fatalf("unobserved SourceIp condition: got %s, want UNKNOWN", v)
	}

	// 9. NotPrincipal / NotAction / policy variable -> UNKNOWN
	for name, stmt := range map[string]map[string]any{
		"not_principal": {"Effect": "Allow", "NotPrincipal": map[string]any{"AWS": "arn:aws:iam::123456789012:root"}, "Action": []any{"sts:AssumeRole", "sts:TagSession"}},
		"not_action":    {"Effect": "Allow", "Principal": map[string]any{"Service": "pods.eks.amazonaws.com"}, "NotAction": "iam:*"},
		"policy_var":    {"Effect": "Allow", "Principal": map[string]any{"Service": "pods.eks.amazonaws.com"}, "Action": []any{"sts:AssumeRole", "sts:TagSession"}, "Condition": map[string]any{"StringEquals": map[string]any{"aws:RequestTag/kubernetes-namespace": "${aws:username}"}}},
	} {
		v, _ = EvaluatePodIdentityTrustPolicy(podIdentityCtx(map[string]any{"Statement": []any{stmt}}), "shop", "checkout", roleARN)
		if v != TrustUnknown {
			t.Errorf("%s: got %s, want UNKNOWN", name, v)
		}
	}

	// 10. Uncollected role / missing supplement -> NOT_EVALUATED
	if v, _ = EvaluatePodIdentityTrustPolicy(nil, "shop", "checkout", roleARN); v != TrustNotEvaluated {
		t.Fatalf("nil ctx: got %s, want NOT_EVALUATED", v)
	}
	if v, _ = EvaluatePodIdentityTrustPolicy(podIdentityCtx(nil), "shop", "checkout", "arn:aws:iam::123456789012:role/other"); v != TrustNotEvaluated {
		t.Fatalf("missing role: got %s, want NOT_EVALUATED", v)
	}
}

// An undecided Deny with no Allow statement is still denied (implicit deny);
// the documented eks-cluster-arn session tag is evaluated.
func TestPodIdentityTrustEdgeCases(t *testing.T) {
	roleARN := "arn:aws:iam::123456789012:role/pi-role"
	v, _ := EvaluatePodIdentityTrustPolicy(podIdentityCtx(map[string]any{
		"Statement": []any{map[string]any{
			"Effect":    "Deny",
			"Principal": map[string]any{"Service": "pods.eks.amazonaws.com"},
			"Action":    []any{"sts:AssumeRole", "sts:TagSession"},
			"Condition": map[string]any{"StringEquals": map[string]any{"aws:PrincipalOrgID": "o-x"}},
		}},
	}), "shop", "checkout", roleARN)
	if v != TrustDenied {
		t.Fatalf("undecided Deny without Allow: got %s, want DENIED", v)
	}
	ctx := podIdentityCtx(map[string]any{
		"Statement": []any{map[string]any{
			"Effect":    "Allow",
			"Principal": map[string]any{"Service": "pods.eks.amazonaws.com"},
			"Action":    []any{"sts:AssumeRole", "sts:TagSession"},
			"Condition": map[string]any{"StringEquals": map[string]any{"aws:RequestTag/eks-cluster-arn": "arn:aws:eks:us-east-1:123456789012:cluster/other"}},
		}},
	})
	if v, _ := EvaluatePodIdentityTrustPolicy(ctx, "shop", "checkout", roleARN); v != TrustDenied {
		t.Fatalf("eks-cluster-arn mismatch: got %s, want DENIED", v)
	}
}

// disableSessionTags: the session tags are absent from the request, so a
// condition on them fails unless negated or IfExists; a policy without
// sts:TagSession is undecided (whether EKS still tags is not documented).
func TestPodIdentitySessionTagsDisabled(t *testing.T) {
	const roleARN = "arn:aws:iam::123456789012:role/pi-role"
	stmt := func(op string, actions ...any) map[string]any {
		s := map[string]any{"Effect": "Allow", "Principal": map[string]any{"Service": "pods.eks.amazonaws.com"}, "Action": actions}
		if op != "" {
			s["Condition"] = map[string]any{op: map[string]any{"aws:RequestTag/kubernetes-namespace": "shop"}}
		}
		return map[string]any{"Version": "2012-10-17", "Statement": []any{s}}
	}
	disabled := func(policy map[string]any, collected bool) *observation.Context {
		oc := podIdentityCtx(policy)
		yes := true
		oc.AWSSupplement.PodIdentityAssociations = []observation.AWSPodIdentityAssociation{{
			AssociationID: "a-1", Namespace: "shop", ServiceAccount: "checkout", RoleARN: roleARN, DisableSessionTags: &yes}}
		if collected {
			oc.AWSSupplement.FieldSet = observation.AWSFieldsV2
		}
		return oc
	}
	cases := []struct {
		name string
		oc   *observation.Context
		want TrustVerdict
	}{
		{"StringEquals on an absent tag", disabled(stmt("StringEquals", "sts:AssumeRole", "sts:TagSession"), true), TrustDenied},
		{"IfExists on an absent tag", disabled(stmt("StringEqualsIfExists", "sts:AssumeRole", "sts:TagSession"), true), TrustAllowed},
		{"negated on an absent tag", disabled(stmt("StringNotEquals", "sts:AssumeRole", "sts:TagSession"), true), TrustAllowed},
		{"no TagSession with tags disabled", disabled(stmt("", "sts:AssumeRole"), true), TrustUnknown},
		{"no TagSession, options not collected", disabled(stmt("", "sts:AssumeRole"), false), TrustDenied},
		{"tags enabled: StringEquals matches", podIdentityCtx(stmt("StringEquals", "sts:AssumeRole", "sts:TagSession")), TrustAllowed},
	}
	for _, c := range cases {
		if v, d := EvaluatePodIdentityTrustPolicy(c.oc, "shop", "checkout", roleARN); v != c.want {
			t.Errorf("%s: got %s (%v), want %s", c.name, v, d["reason"], c.want)
		}
	}
}

// A target role: its trust policy must let the association role assume and
// tag. The role itself as principal decides within one account; the
// account as principal, or another account, needs the identity policy.
func TestPodIdentityTargetRoleTrust(t *testing.T) {
	const (
		source = "arn:aws:iam::123456789012:role/pi-role"
		target = "arn:aws:iam::123456789012:role/target"
		remote = "arn:aws:iam::210987654321:role/target"
	)
	trust := func(principal any, actions ...any) map[string]any {
		return map[string]any{"Version": "2012-10-17", "Statement": []any{map[string]any{
			"Effect": "Allow", "Principal": map[string]any{"AWS": principal}, "Action": actions}}}
	}
	withTarget := func(arn string, policy map[string]any) *observation.Context {
		oc := podIdentityCtx(nil)
		oc.AWSSupplement.IAMRoles = append(oc.AWSSupplement.IAMRoles, observation.AWSIAMRole{RoleName: "target", ARN: arn, AssumeRolePolicyDocument: policy})
		return oc
	}
	cases := []struct {
		name string
		oc   *observation.Context
		arn  string
		want TrustVerdict
	}{
		{"role principal, same account", withTarget(target, trust(source, "sts:AssumeRole", "sts:TagSession")), target, TrustAllowed},
		{"account root principal", withTarget(target, trust("arn:aws:iam::123456789012:root", "sts:AssumeRole", "sts:TagSession")), target, TrustUnknown},
		{"other role principal", withTarget(target, trust("arn:aws:iam::123456789012:role/other", "sts:AssumeRole", "sts:TagSession")), target, TrustDenied},
		{"no TagSession", withTarget(target, trust(source, "sts:AssumeRole")), target, TrustDenied},
		{"another account", withTarget(remote, trust(source, "sts:AssumeRole", "sts:TagSession")), remote, TrustUnknown},
		{"target not collected", podIdentityCtx(nil), target, TrustUnknown},
	}
	for _, c := range cases {
		if v, d := EvaluatePodIdentityTargetRoleTrust(c.oc, source, c.arn, false); v != c.want {
			t.Errorf("%s: got %s (%v), want %s", c.name, v, d["reason"], c.want)
		}
	}
}
