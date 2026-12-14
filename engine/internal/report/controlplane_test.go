package report

import (
	"sort"
	"strings"
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/engine/internal/engine"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
	"github.com/kubeseek-project/kubeseek/engine/internal/operators"
)

func TestControlPlaneEKSFacts(t *testing.T) {
	cm := &observation.Resource{
		Ref: observation.ResourceRef{APIVersion: "v1", Kind: "ConfigMap", Namespace: "kube-system", Name: "aws-auth", UID: "cm-aws"},
		Supplement: &observation.SupplementItem{
			Fields: map[string]any{
				"scenarioCapturedAwsAuth": map[string]any{
					"state": "PRESENT",
					"value": map[string]any{
						"profile": "eks-aws-auth/v1",
						"map_roles": []any{
							map[string]any{
								"rolearn":  "arn:aws:iam::123456789012:role/node",
								"username": "system:node:{{EC2PrivateDNSName}}",
								"groups":   []any{"system:bootstrappers", "system:nodes"},
							},
						},
						"map_users": []any{
							map[string]any{
								"userarn":  "arn:aws:iam::123456789012:user/ops",
								"username": "ops",
								"groups":   []any{"kubeseek-readers"},
							},
						},
					},
				},
			},
		},
	}
	saB := &observation.Resource{
		Ref: observation.ResourceRef{APIVersion: "v1", Kind: "ServiceAccount", Namespace: "shop", Name: "pay", UID: "sa-2"},
		Properties: map[string]any{
			"metadata": map[string]any{"annotations": map[string]any{"eks.amazonaws.com/role-arn": "arn:aws:iam::123456789012:role/pay"}},
		},
	}
	saA := &observation.Resource{
		Ref: observation.ResourceRef{APIVersion: "v1", Kind: "ServiceAccount", Namespace: "app", Name: "api", UID: "sa-1"},
		Properties: map[string]any{
			"metadata": map[string]any{"annotations": map[string]any{"eks.amazonaws.com/role-arn": "arn:aws:iam::123456789012:role/api"}},
		},
	}
	saNone := &observation.Resource{
		Ref:        observation.ResourceRef{APIVersion: "v1", Kind: "ServiceAccount", Namespace: "default", Name: "default", UID: "sa-3"},
		Properties: map[string]any{},
	}
	oc := &observation.Context{
		Snapshot: &observation.Snapshot{
			Collections: map[string]*observation.Collection{},
			Resources:   []*observation.Resource{cm, saB, saA, saNone},
			ByUID:       map[string]*observation.Resource{"cm-aws": cm, "sa-2": saB, "sa-1": saA, "sa-3": saNone},
		},
	}

	cp := controlPlaneSection(oc)
	aa, _ := cp["eks_aws_auth"].(map[string]any)
	if strOr(aa["status"]) != "PRESENT" {
		t.Fatalf("eks_aws_auth = %v", aa)
	}
	ms, _ := aa["mappings"].([]any)
	if len(ms) != 2 {
		t.Fatalf("mappings len = %d, want 2 (%v)", len(ms), ms)
	}
	irsa, _ := cp["eks_irsa_service_accounts"].([]any)
	if len(irsa) != 2 {
		t.Fatalf("irsa len = %d, want 2 (%v)", len(irsa), irsa)
	}
	if first := irsa[0].(map[string]any); strOr(first["namespace"]) != "app" || strOr(first["name"]) != "api" {
		t.Errorf("irsa not sorted: %v", irsa)
	}

	text := controlPlaneText(map[string]any{"control_plane": cp})
	for _, want := range []string{
		"EKS aws-auth 매핑: 2건",
		"arn:aws:iam::123456789012:role/node",
		"kubeseek-readers",
		"EKS IRSA 연결 ServiceAccount: 2개",
		"app/api -> arn:aws:iam::123456789012:role/api",
		"shop/pay -> arn:aws:iam::123456789012:role/pay",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("controlPlaneText lacks %q:\n%s", want, text)
		}
	}
}

func TestControlPlaneEKSAwsAuthParseFailedGap(t *testing.T) {
	cm := &observation.Resource{
		Ref: observation.ResourceRef{APIVersion: "v1", Kind: "ConfigMap", Namespace: "kube-system", Name: "aws-auth", UID: "cm-aws"},
		Supplement: &observation.SupplementItem{
			Fields: map[string]any{
				"scenarioCapturedAwsAuth": map[string]any{
					"state":  "NOT_COLLECTED",
					"reason": "aws_auth_parse_failed",
				},
			},
		},
	}
	oc := &observation.Context{
		Snapshot: &observation.Snapshot{
			Collections: map[string]*observation.Collection{},
			Resources:   []*observation.Resource{cm},
			ByUID:       map[string]*observation.Resource{"cm-aws": cm},
		},
	}

	cp := controlPlaneSection(oc)
	aa, _ := cp["eks_aws_auth"].(map[string]any)
	if strOr(aa["status"]) != "NOT_COLLECTED" || strOr(aa["reason"]) != "aws_auth_parse_failed" {
		t.Fatalf("eks_aws_auth = %v", aa)
	}
	if _, hasIRSA := cp["eks_irsa_service_accounts"]; hasIRSA {
		t.Errorf("unexpected eks_irsa_service_accounts: %v", cp["eks_irsa_service_accounts"])
	}
	foundGap := false
	for _, g := range cp["collection_gaps"].([]any) {
		gm, _ := g.(map[string]any)
		if strOr(gm["reason"]) == "aws_auth_parse_failed" {
			foundGap = true
		}
	}
	if !foundGap {
		t.Errorf("aws_auth_parse_failed missing from collection_gaps: %v", cp["collection_gaps"])
	}
	text := controlPlaneText(map[string]any{"control_plane": cp})
	if !strings.Contains(text, "해석에 실패해 내용을 버림") {
		t.Errorf("controlPlaneText lacks parse-failed message:\n%s", text)
	}
}

func TestControlPlaneCloudPathsText(t *testing.T) {
	cases := []struct {
		name string
		cl   map[string]any
		want string
	}{
		{
			name: "applied_unverified",
			cl:   map[string]any{"status": "APPLIED", "mode": "auto", "reason": "aws_evidence_detected", "provider": "aws", "paths_added": int64(5), "unverified_on_live_eks": true},
			want: "클라우드 신원 경로: 적용됨 (5개 경로, 실제 EKS 미검증)",
		},
		{
			name: "no_cloud_evidence",
			cl:   map[string]any{"status": "NOT_APPLICABLE", "mode": "auto", "reason": "no_cloud_evidence", "provider": nil, "paths_added": int64(0), "unverified_on_live_eks": false},
			want: "클라우드 신원 경로: 적용 안 됨 — 클라우드 근거 없음",
		},
		{
			name: "gke_adapter_missing",
			cl:   map[string]any{"status": "NOT_APPLICABLE", "mode": "auto", "reason": "adapter_not_implemented", "provider": "GKE", "paths_added": int64(0), "unverified_on_live_eks": false},
			want: "클라우드 신원 경로: 적용 안 됨 — GKE 어댑터 미구현",
		},
		{
			name: "forced_off",
			cl:   map[string]any{"status": "NOT_APPLICABLE", "mode": "off", "reason": "forced_off", "provider": "EKS", "paths_added": int64(0), "unverified_on_live_eks": false},
			want: "클라우드 신원 경로: 적용 안 됨 — --cloud-paths off",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			doc := map[string]any{"control_plane": map[string]any{"hosting": "UNKNOWN", "cloud_paths": tc.cl}}
			got := controlPlaneText(doc)
			if !strings.Contains(got, tc.want) {
				t.Fatalf("controlPlaneText = %q, want substring %q", got, tc.want)
			}
		})
	}
}

func TestControlPlaneAWSSupplementSummaryAndGaps(t *testing.T) {
	oc := &observation.Context{
		Snapshot: &observation.Snapshot{
			ClusterID:   "k8s:eks-1",
			Collections: map[string]*observation.Collection{},
		},
		AWSSupplement: &observation.AWSSupplement{
			ClusterID:           "k8s:eks-1",
			CollectionSource:    observation.AWSSourceCLI,
			UnverifiedOnLiveEKS: true,
			ClusterName:         "shop-eks",
			Region:              "ap-northeast-2",
			AccountID:           "123456789012",
			Collections: map[string]observation.AWSCollectionStatus{
				observation.AWSSectionCluster:       {Status: observation.AWSStatusComplete},
				observation.AWSSectionAccessEntries: {Status: observation.AWSStatusForbidden, Reason: "eks_list_access_entries_forbidden"},
				observation.AWSSectionIAMRoles:      {Status: observation.AWSStatusComplete},
			},
			Cluster: &observation.AWSClusterInfo{
				Name:               "shop-eks",
				Endpoint:           "https://EX.gr7.ap-northeast-2.eks.amazonaws.com",
				AuthenticationMode: "API_AND_CONFIG_MAP",
				OIDCIssuer:         "https://oidc.eks.ap-northeast-2.amazonaws.com/id/EX",
			},
			AccessEntries: []observation.AWSAccessEntry{
				{
					PrincipalARN: "arn:aws:iam::123456789012:role/cluster-admin-role",
					Username:     "cluster-admin",
					AssociatedPolicies: []observation.AWSAssociatedAccessPolicy{
						{PolicyARN: "arn:aws:eks::aws:cluster-access-policy/AmazonEKSClusterAdminPolicy", ScopeType: "cluster"},
					},
				},
			},
			IAMRoles: []observation.AWSIAMRole{{RoleName: "r1", ARN: "arn:aws:iam::123456789012:role/r1"}},
		},
	}
	cp := controlPlaneSection(oc)
	if cp["aws_supplement_attached"] != true {
		t.Fatalf("aws_supplement_attached = %v, want true", cp["aws_supplement_attached"])
	}
	if sm, _ := cp["eks_system_masters"].([]any); len(sm) != 1 {
		t.Fatalf("eks_system_masters = %v, want 1", sm)
	}
	text := controlPlaneText(map[string]any{"control_plane": cp})
	for _, want := range []string{
		"AWS EKS 보충: 클러스터 shop-eks (리전 ap-northeast-2, 출처 aws_cli, 액세스 항목 1건, IAM 역할(신뢰 정책) 1건, 실제 EKS 미검증)",
		"수집 공백: AWS EKS supplement (access_entries) — 권한 부족(FORBIDDEN)",
		"EKS 클러스터 관리자 대응(system:masters / ClusterAdminPolicy): 1건",
		"arn:aws:iam::123456789012:role/cluster-admin-role (AmazonEKSClusterAdminPolicy)",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("controlPlaneText lacks %q:\n%s", want, text)
		}
	}
}

func TestAssumptionsUsedCountsFalsePathAssumptions(t *testing.T) {
	f := evaluate.Decided(false, "binding_domain_empty:resources.Secret", nil)
	f.Assumptions = []string{operators.EKSAuthorizerChainDefault}
	run := &engine.Run{
		Definitions: []*engine.DefinitionRun{{
			Paths: []*engine.PathRun{{
				Result: f,
				Models: []*engine.ModelRun{{Result: f}},
			}},
		}},
	}
	if !assumptionsUsed(run) {
		t.Fatal("assumptionsUsed must detect EKS_AUTHORIZER_CHAIN_DEFAULT on FALSE path even without retained candidates")
	}
}

func TestControlPlaneStage4PodIdentityAndIMDSCounts(t *testing.T) {
	hop := int64(2)
	oc := &observation.Context{
		Snapshot: &observation.Snapshot{
			ClusterID:   "k8s:eks-stage4",
			Collections: map[string]*observation.Collection{},
		},
		AWSSupplement: &observation.AWSSupplement{
			ClusterID:           "k8s:eks-stage4",
			CollectionSource:    observation.AWSSourceCLI,
			UnverifiedOnLiveEKS: true,
			ClusterName:         "shop-eks",
			Region:              "ap-northeast-2",
			AccountID:           "123456789012",
			Collections: map[string]observation.AWSCollectionStatus{
				observation.AWSSectionCluster:                 {Status: observation.AWSStatusComplete},
				observation.AWSSectionAccessEntries:           {Status: observation.AWSStatusComplete},
				observation.AWSSectionIAMRoles:                {Status: observation.AWSStatusComplete},
				observation.AWSSectionPodIdentityAssociations: {Status: observation.AWSStatusComplete},
				observation.AWSSectionEC2Instances:            {Status: observation.AWSStatusComplete},
				observation.AWSSectionIAMInstanceProfiles:     {Status: observation.AWSStatusComplete},
			},
			Cluster: &observation.AWSClusterInfo{
				Name:               "shop-eks",
				ARN:                "arn:aws:eks:ap-northeast-2:123456789012:cluster/shop-eks",
				AuthenticationMode: "API",
			},
			IAMRoles: []observation.AWSIAMRole{{
				RoleName: "pi-role",
				ARN:      "arn:aws:iam::123456789012:role/pi-role",
				AssumeRolePolicyDocument: map[string]any{
					"Version": "2012-10-17",
					"Statement": []any{map[string]any{
						"Effect":    "Allow",
						"Principal": map[string]any{"Service": "pods.eks.amazonaws.com"},
						"Action":    []any{"sts:AssumeRole", "sts:TagSession"},
					}},
				},
			}},
			PodIdentityAssociations: []observation.AWSPodIdentityAssociation{{
				AssociationID:  "a-1",
				Namespace:      "shop",
				ServiceAccount: "checkout",
				RoleARN:        "arn:aws:iam::123456789012:role/pi-role",
			}},
			EC2Instances: []observation.AWSEC2Instance{{
				InstanceID:            "i-0123456789abcdef0",
				IAMInstanceProfileARN: "arn:aws:iam::123456789012:instance-profile/node-prof",
				MetadataOptions: observation.AWSEC2MetadataOptions{
					HttpEndpoint:            "enabled",
					HttpTokens:              "required",
					HttpPutResponseHopLimit: &hop,
				},
			}},
			IAMInstanceProfiles: []observation.AWSIAMInstanceProfile{{
				InstanceProfileName: "node-prof",
				ARN:                 "arn:aws:iam::123456789012:instance-profile/node-prof",
				RoleARNs:            []string{"arn:aws:iam::123456789012:role/node-role"},
			}},
		},
	}
	cp := controlPlaneSection(oc)
	pi, _ := cp["eks_pod_identity_associations"].([]any)
	if len(pi) != 1 {
		t.Fatalf("eks_pod_identity_associations = %v, want 1", pi)
	}
	if got := strOr(pi[0].(map[string]any)["trust_policy"]); got != "ALLOWED" {
		t.Fatalf("pod identity trust_policy = %q, want ALLOWED", got)
	}
	text := controlPlaneText(map[string]any{"control_plane": cp})
	for _, want := range []string{
		"EKS Pod Identity 연결: 1건",
		"shop/checkout -> arn:aws:iam::123456789012:role/pi-role (신뢰 정책: ALLOWED)",
		"Pod Identity 1건, EC2 1건, 인스턴스 프로파일 1건",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("controlPlaneText missing %q:\n%s", want, text)
		}
	}
}

// Data minimization: control_plane.aws_supplement.cluster carries only the
// fields the engine reads (an older supplement's version, platform version
// and endpoint access fields are parsed away), and counts the OIDC providers.
func TestControlPlaneAWSSupplementClusterMinimal(t *testing.T) {
	oc := &observation.Context{
		Snapshot: &observation.Snapshot{ClusterID: "k8s:eks-min", Collections: map[string]*observation.Collection{}},
		AWSSupplement: &observation.AWSSupplement{
			ClusterID: "k8s:eks-min",
			Collections: map[string]observation.AWSCollectionStatus{
				observation.AWSSectionCluster:       {Status: observation.AWSStatusComplete},
				observation.AWSSectionOIDCProviders: {Status: observation.AWSStatusComplete},
			},
			Cluster: &observation.AWSClusterInfo{
				Name: "shop-eks", ARN: "arn:aws:eks:ap-northeast-2:123456789012:cluster/shop-eks",
				Endpoint: "https://EX.gr7.ap-northeast-2.eks.amazonaws.com", AuthenticationMode: "API",
				OIDCIssuer: "https://oidc.eks.ap-northeast-2.amazonaws.com/id/EX",
			},
			OIDCProviders: []observation.AWSOIDCProvider{{ARN: "arn:aws:iam::123456789012:oidc-provider/oidc.eks.ap-northeast-2.amazonaws.com/id/EX"}},
		},
	}
	sup, _ := controlPlaneSection(oc)["aws_supplement"].(map[string]any)
	cl, _ := sup["cluster"].(map[string]any)
	keys := make([]string, 0, len(cl))
	for k := range cl {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if got := strings.Join(keys, ","); got != "arn,authentication_mode,endpoint,name,oidc_issuer" {
		t.Fatalf("aws_supplement.cluster keys = %s", got)
	}
	if sup["oidc_providers_count"] != 1 {
		t.Fatalf("oidc_providers_count = %v", sup["oidc_providers_count"])
	}
}
