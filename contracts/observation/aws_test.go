package observation

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

func sampleAWSSupplementDoc(clusterID string) map[string]any {
	doc := map[string]any{
		"format":                 AWSSupplementFormat,
		"cluster_id":             clusterID,
		"collected_at":           "2026-12-13T10:00:00Z",
		"source":                 AWSSourceCLI,
		"unverified_on_live_eks": true,
		"cluster_name":           "shop-eks",
		"region":                 "ap-northeast-2",
		"account_id":             "123456789012",
		"collections": map[string]any{
			"cluster":        map[string]any{"status": AWSStatusComplete},
			"access_entries": map[string]any{"status": AWSStatusComplete},
			"iam_roles":      map[string]any{"status": AWSStatusComplete},
		},
		"cluster": map[string]any{
			"name":                    "shop-eks",
			"arn":                     "arn:aws:eks:ap-northeast-2:123456789012:cluster/shop-eks",
			"endpoint":                "https://ABCDEF.gr7.ap-northeast-2.eks.amazonaws.com",
			"version":                 "1.33",
			"platform_version":        "eks.3",
			"authentication_mode":     "API_AND_CONFIG_MAP",
			"oidc_issuer":             "https://oidc.eks.ap-northeast-2.amazonaws.com/id/EXAMPLEOIDC",
			"endpoint_public_access":  true,
			"endpoint_private_access": true,
			"public_access_cidrs":     []any{"0.0.0.0/0"},
		},
		"access_entries": []any{
			map[string]any{
				"principal_arn":     "arn:aws:iam::123456789012:role/eks-admin",
				"username":          "eks-admin",
				"kubernetes_groups": []any{"kubeseek-readers"},
				"type":              "STANDARD",
				"associated_policies": []any{
					map[string]any{
						"policy_arn": "arn:aws:eks::aws:cluster-access-policy/AmazonEKSClusterAdminPolicy",
						"access_scope": map[string]any{
							"type": "cluster",
						},
					},
				},
			},
		},
		"iam_roles": []any{
			map[string]any{
				"role_name": "shop-irsa-role",
				"arn":       "arn:aws:iam::123456789012:role/shop-irsa-role",
				"assume_role_policy_document": map[string]any{
					"Version": "2012-10-17",
					"Statement": []any{
						map[string]any{
							"Effect":    "Allow",
							"Principal": map[string]any{"Federated": "arn:aws:iam::123456789012:oidc-provider/oidc.eks.ap-northeast-2.amazonaws.com/id/EXAMPLEOIDC"},
							"Action":    "sts:AssumeRoleWithWebIdentity",
							"Condition": map[string]any{
								"StringEquals": map[string]any{
									"oidc.eks.ap-northeast-2.amazonaws.com/id/EXAMPLEOIDC:aud": "sts.amazonaws.com",
									"oidc.eks.ap-northeast-2.amazonaws.com/id/EXAMPLEOIDC:sub": "system:serviceaccount:shop:shop-api",
								},
							},
						},
					},
				},
			},
		},
	}
	if _, err := wire.Seal(doc); err != nil {
		panic(err)
	}
	return doc
}

func TestParseAndLoadAWSSupplement(t *testing.T) {
	doc := sampleAWSSupplementDoc("k8s:cluster-1")
	parsed, err := ParseAWSSupplement(doc)
	if err != nil {
		t.Fatalf("ParseAWSSupplement valid: %v", err)
	}
	if parsed.Cluster == nil || parsed.Cluster.Endpoint != "https://ABCDEF.gr7.ap-northeast-2.eks.amazonaws.com" {
		t.Fatalf("cluster endpoint not parsed: %+v", parsed.Cluster)
	}
	if parsed.Cluster.AuthenticationMode != "API_AND_CONFIG_MAP" || parsed.Cluster.OIDCIssuer == "" {
		t.Fatalf("cluster auth/oidc not parsed: %+v", parsed.Cluster)
	}
	if len(parsed.AccessEntries) != 1 || len(parsed.AccessEntries[0].AssociatedPolicies) != 1 {
		t.Fatalf("access entries not parsed: %+v", parsed.AccessEntries)
	}
	if role, ok := parsed.FindIAMRoleByARN("arn:aws:iam::123456789012:role/shop-irsa-role"); !ok || role.RoleName != "shop-irsa-role" {
		t.Fatalf("FindIAMRoleByARN failed: %+v, %v", role, ok)
	}
	if !parsed.HasCompleteSection(AWSSectionCluster) || !parsed.HasCompleteSection(AWSSectionIAMRoles) {
		t.Fatalf("expected complete sections, got %+v", parsed.Collections)
	}

	// File load + cluster_id binding + ContextSHA update
	dir := t.TempDir()
	p := filepath.Join(dir, "aws-supplement.json")
	b, err := wire.Canonical(doc)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	snap := &Snapshot{ClusterID: "k8s:cluster-1", SHA256: strings.Repeat("a", 64)}
	loaded, err := LoadAWSSupplement(p, snap)
	if err != nil {
		t.Fatalf("LoadAWSSupplement: %v", err)
	}
	ctx := &Context{Snapshot: snap, SnapshotSHA: snap.SHA256, ContextSHA: snap.SHA256}
	beforeSHA := ctx.ContextSHA
	ctx.AttachAWSSupplement(loaded)
	if ctx.ContextSHA == beforeSHA || ctx.AWSSupplement == nil {
		t.Fatalf("AttachAWSSupplement did not update ContextSHA")
	}

	// Cluster ID mismatch must fail
	if _, err := LoadAWSSupplement(p, &Snapshot{ClusterID: "k8s:other"}); err == nil || !strings.Contains(err.Error(), "aws_supplement_cluster_mismatch") {
		t.Fatalf("expected cluster mismatch error, got %v", err)
	}
}

func TestParseAWSSupplementRejectsTamperingAndExtraFields(t *testing.T) {
	// Seal mismatch
	doc := sampleAWSSupplementDoc("k8s:cluster-1")
	doc["region"] = "us-east-1"
	if _, err := ParseAWSSupplement(doc); err == nil {
		t.Fatal("expected seal mismatch error after tampering")
	}

	// Extra unapproved field (e.g. tags) must be rejected by schema
	doc2 := sampleAWSSupplementDoc("k8s:cluster-1")
	doc2["cluster"].(map[string]any)["tags"] = map[string]any{"env": "prod"}
	if _, err := wire.Seal(doc2); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseAWSSupplement(doc2); err == nil {
		t.Fatal("expected schema validation failure for unapproved cluster.tags field")
	}

	// Deferred/excluded top-level field (security_groups) must be rejected by schema
	doc3 := sampleAWSSupplementDoc("k8s:cluster-1")
	doc3["security_groups"] = []any{}
	if _, err := wire.Seal(doc3); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseAWSSupplement(doc3); err == nil {
		t.Fatal("expected schema validation failure for excluded security_groups field")
	}

	// Semantic consistency: COMPLETE cluster without cluster object must be rejected
	doc4 := sampleAWSSupplementDoc("k8s:cluster-1")
	delete(doc4, "cluster")
	if _, err := wire.Seal(doc4); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseAWSSupplement(doc4); err == nil {
		t.Fatal("expected error when collections.cluster is COMPLETE without cluster object")
	}

	// Semantic consistency: FORBIDDEN access_entries with populated array must be rejected
	doc5 := sampleAWSSupplementDoc("k8s:cluster-1")
	doc5["collections"].(map[string]any)["access_entries"] = map[string]any{"status": AWSStatusForbidden}
	if _, err := wire.Seal(doc5); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseAWSSupplement(doc5); err == nil {
		t.Fatal("expected error when collections.access_entries is FORBIDDEN with non-empty access_entries")
	}
}

func TestParseAWSSupplementStage4Sections(t *testing.T) {
	doc := sampleAWSSupplementDoc("k8s:cluster-s4")
	cols := doc["collections"].(map[string]any)
	cols[AWSSectionPodIdentityAssociations] = map[string]any{"status": AWSStatusComplete}
	cols[AWSSectionEC2Instances] = map[string]any{"status": AWSStatusComplete}
	cols[AWSSectionIAMInstanceProfiles] = map[string]any{"status": AWSStatusComplete}
	doc["pod_identity_associations"] = []any{
		map[string]any{
			"association_id":  "a-0123456789abcdef0",
			"namespace":       "shop",
			"service_account": "api",
			"role_arn":        "arn:aws:iam::123456789012:role/shop-pod-id",
		},
	}
	doc["ec2_instances"] = []any{
		map[string]any{
			"instance_id":              "i-0123456789abcdef0",
			"iam_instance_profile_arn": "arn:aws:iam::123456789012:instance-profile/eks-node-profile",
			"metadata_options": map[string]any{
				"http_endpoint":               "enabled",
				"http_tokens":                 "required",
				"http_put_response_hop_limit": wire.NewInt(1),
			},
		},
	}
	doc["iam_instance_profiles"] = []any{
		map[string]any{
			"instance_profile_name": "eks-node-profile",
			"arn":                   "arn:aws:iam::123456789012:instance-profile/eks-node-profile",
			"role_arns":             []any{"arn:aws:iam::123456789012:role/eks-node-role"},
		},
	}
	if _, err := wire.Seal(doc); err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseAWSSupplement(doc)
	if err != nil {
		t.Fatalf("ParseAWSSupplement Stage 4: %v", err)
	}
	if got := parsed.FindPodIdentityAssociations("shop", "api"); len(got) != 1 || got[0].RoleARN != "arn:aws:iam::123456789012:role/shop-pod-id" {
		t.Fatalf("FindPodIdentityAssociations: %+v", got)
	}
	inst, ok := parsed.FindEC2InstanceByID("i-0123456789abcdef0")
	if !ok || inst.MetadataOptions.HttpTokens != "required" || inst.MetadataOptions.HttpPutResponseHopLimit == nil || *inst.MetadataOptions.HttpPutResponseHopLimit != 1 {
		t.Fatalf("FindEC2InstanceByID: %+v, %v", inst, ok)
	}
	prof, ok := parsed.FindIAMInstanceProfileByARN("arn:aws:iam::123456789012:instance-profile/eks-node-profile")
	if !ok || len(prof.RoleARNs) != 1 || prof.RoleARNs[0] != "arn:aws:iam::123456789012:role/eks-node-role" {
		t.Fatalf("FindIAMInstanceProfileByARN: %+v, %v", prof, ok)
	}
	if id, ok := ExtractEC2InstanceIDFromProviderID("aws:///ap-northeast-2a/i-0123456789abcdef0"); !ok || id != "i-0123456789abcdef0" {
		t.Fatalf("ExtractEC2InstanceIDFromProviderID: %q, %v", id, ok)
	}
	if _, ok := ExtractEC2InstanceIDFromProviderID("aws:///ap-northeast-2a/fargate-ip-10-0-1-5"); ok {
		t.Fatal("fargate providerID must not parse as EC2 instance ID")
	}

	// Consistency: FORBIDDEN ec2_instances with populated array must be rejected
	cols[AWSSectionEC2Instances] = map[string]any{"status": AWSStatusForbidden}
	if _, err := wire.Seal(doc); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseAWSSupplement(doc); err == nil {
		t.Fatal("expected error when collections.ec2_instances is FORBIDDEN with non-empty ec2_instances")
	}
}

// The sample is an older supplement: it still carries the cluster fields no
// longer collected (version, platform_version, endpoint access), has no
// "fields" marker and no oidc_providers section. It must load, with the
// legacy fields ignored and the new data reading as not collected.
func TestParseAWSSupplementLegacyDocument(t *testing.T) {
	parsed, err := ParseAWSSupplement(sampleAWSSupplementDoc("k8s:legacy"))
	if err != nil {
		t.Fatalf("legacy supplement rejected: %v", err)
	}
	want := AWSClusterInfo{
		Name:               "shop-eks",
		ARN:                "arn:aws:eks:ap-northeast-2:123456789012:cluster/shop-eks",
		Endpoint:           "https://ABCDEF.gr7.ap-northeast-2.eks.amazonaws.com",
		AuthenticationMode: "API_AND_CONFIG_MAP",
		OIDCIssuer:         "https://oidc.eks.ap-northeast-2.amazonaws.com/id/EXAMPLEOIDC",
	}
	if parsed.Cluster == nil || *parsed.Cluster != want {
		t.Fatalf("cluster = %+v, want %+v", parsed.Cluster, want)
	}
	if parsed.PodIdentityOptionsCollected() {
		t.Fatal("a supplement without the fields marker claims the Pod Identity options were collected")
	}
	if st := parsed.SectionStatus(AWSSectionOIDCProviders); st.Status != AWSStatusNotCollected || st.Reason != "section_missing" {
		t.Fatalf("oidc_providers of a legacy supplement = %+v, want NOT_COLLECTED section_missing", st)
	}
	if _, ok := parsed.FindOIDCProviderByARN("arn:aws:iam::123456789012:oidc-provider/oidc.eks.ap-northeast-2.amazonaws.com/id/EXAMPLEOIDC"); ok {
		t.Fatal("legacy supplement reports an OIDC provider")
	}
}

func TestParseAWSSupplementPodIdentityOptions(t *testing.T) {
	doc := sampleAWSSupplementDoc("k8s:pio")
	doc["fields"] = AWSFieldsV2
	doc["collections"].(map[string]any)[AWSSectionPodIdentityAssociations] = map[string]any{"status": AWSStatusComplete}
	doc["pod_identity_associations"] = []any{
		map[string]any{
			"association_id": "a-1", "namespace": "shop", "service_account": "api",
			"role_arn":             "arn:aws:iam::123456789012:role/pi-source",
			"target_role_arn":      "arn:aws:iam::210987654321:role/pi-target",
			"disable_session_tags": false,
		},
		map[string]any{
			"association_id": "a-2", "namespace": "shop", "service_account": "web",
			"role_arn": "arn:aws:iam::123456789012:role/pi-web",
		},
	}
	if _, err := wire.Seal(doc); err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseAWSSupplement(doc)
	if err != nil {
		t.Fatalf("ParseAWSSupplement: %v", err)
	}
	if !parsed.PodIdentityOptionsCollected() {
		t.Fatal("fields marker not read")
	}
	api := parsed.FindPodIdentityAssociations("shop", "api")
	if len(api) != 1 || api[0].TargetRoleARN != "arn:aws:iam::210987654321:role/pi-target" {
		t.Fatalf("target_role_arn not parsed: %+v", api)
	}
	if api[0].DisableSessionTags == nil || *api[0].DisableSessionTags {
		t.Fatalf("disable_session_tags=false must parse as a non-nil false, got %v", api[0].DisableSessionTags)
	}
	web := parsed.FindPodIdentityAssociations("shop", "web")
	if len(web) != 1 || web[0].TargetRoleARN != "" || web[0].DisableSessionTags != nil {
		t.Fatalf("absent options must stay empty/nil: %+v", web)
	}

	for name, mutate := range map[string]func(map[string]any){
		"empty target_role_arn": func(d map[string]any) {
			d["pod_identity_associations"].([]any)[1].(map[string]any)["target_role_arn"] = ""
		},
		"non-boolean disable_session_tags": func(d map[string]any) {
			d["pod_identity_associations"].([]any)[1].(map[string]any)["disable_session_tags"] = "false"
		},
		"unknown fields marker": func(d map[string]any) { d["fields"] = "kubeseek-aws-fields/v9" },
	} {
		bad := sampleAWSSupplementDoc("k8s:pio")
		bad["fields"] = AWSFieldsV2
		bad["collections"].(map[string]any)[AWSSectionPodIdentityAssociations] = map[string]any{"status": AWSStatusComplete}
		bad["pod_identity_associations"] = []any{
			map[string]any{"association_id": "a-1", "namespace": "shop", "service_account": "api", "role_arn": "arn:aws:iam::123456789012:role/a"},
			map[string]any{"association_id": "a-2", "namespace": "shop", "service_account": "web", "role_arn": "arn:aws:iam::123456789012:role/b"},
		}
		mutate(bad)
		if _, err := wire.Seal(bad); err != nil {
			t.Fatal(err)
		}
		if _, err := ParseAWSSupplement(bad); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestParseAWSSupplementOIDCProviders(t *testing.T) {
	const (
		present = "arn:aws:iam::123456789012:oidc-provider/oidc.eks.ap-northeast-2.amazonaws.com/id/EXAMPLEOIDC"
		absent  = "arn:aws:iam::123456789012:oidc-provider/oidc.eks.ap-northeast-2.amazonaws.com/id/OTHER"
	)
	build := func(status string, provs ...any) map[string]any {
		doc := sampleAWSSupplementDoc("k8s:oidc")
		doc["collections"].(map[string]any)[AWSSectionOIDCProviders] = map[string]any{"status": status}
		if len(provs) > 0 {
			doc["oidc_providers"] = provs
		}
		if _, err := wire.Seal(doc); err != nil {
			t.Fatal(err)
		}
		return doc
	}
	okProv := map[string]any{"arn": present, "exists": true, "url": "oidc.eks.ap-northeast-2.amazonaws.com/id/EXAMPLEOIDC", "client_id_list": []any{"sts.amazonaws.com"}}
	goneProv := map[string]any{"arn": absent, "exists": false}

	parsed, err := ParseAWSSupplement(build(AWSStatusComplete, okProv, goneProv))
	if err != nil {
		t.Fatalf("ParseAWSSupplement: %v", err)
	}
	p, ok := parsed.FindOIDCProviderByARN(present)
	if !ok || !p.Exists || p.URL != "oidc.eks.ap-northeast-2.amazonaws.com/id/EXAMPLEOIDC" || len(p.ClientIDList) != 1 || p.ClientIDList[0] != "sts.amazonaws.com" {
		t.Fatalf("present provider: %+v, %v", p, ok)
	}
	if g, ok := parsed.FindOIDCProviderByARN(absent); !ok || g.Exists {
		t.Fatalf("absent provider must be found with Exists=false: %+v, %v", g, ok)
	}
	if _, ok := parsed.FindOIDCProviderByARN("arn:aws:iam::123456789012:oidc-provider/never-looked-up"); ok {
		t.Fatal("a provider that was not looked up was found")
	}

	for name, doc := range map[string]map[string]any{
		"absent provider with url":     build(AWSStatusComplete, map[string]any{"arn": absent, "exists": false, "url": "x"}),
		"present provider without url": build(AWSStatusComplete, map[string]any{"arn": present, "exists": true}),
		"entries under NOT_COLLECTED":  build(AWSStatusNotCollected, okProv),
		"entries under FORBIDDEN":      build(AWSStatusForbidden, goneProv),
		"duplicate arn":                build(AWSStatusComplete, okProv, map[string]any{"arn": strings.ToUpper(present), "exists": false}),
		"missing exists":               build(AWSStatusComplete, map[string]any{"arn": present}),
		"thumbprints are not allowed":  build(AWSStatusComplete, map[string]any{"arn": present, "exists": true, "url": "u", "thumbprint_list": []any{"x"}}),
	} {
		if _, err := ParseAWSSupplement(doc); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestOIDCProviderARNForIssuer(t *testing.T) {
	for _, tc := range []struct {
		clusterARN, issuer, want string
		ok                       bool
	}{
		{"arn:aws:eks:ap-northeast-2:123456789012:cluster/shop", "https://oidc.eks.ap-northeast-2.amazonaws.com/id/ABC", "arn:aws:iam::123456789012:oidc-provider/oidc.eks.ap-northeast-2.amazonaws.com/id/ABC", true},
		{"arn:aws-cn:eks:cn-north-1:123456789012:cluster/shop", "https://oidc.eks.cn-north-1.amazonaws.com.cn/id/ABC/", "arn:aws-cn:iam::123456789012:oidc-provider/oidc.eks.cn-north-1.amazonaws.com.cn/id/ABC", true},
		{"", "https://oidc.eks.ap-northeast-2.amazonaws.com/id/ABC", "", false},
		{"arn:aws:iam::123456789012:role/x", "https://oidc.example/id/ABC", "", false},
		{"arn:aws:eks:ap-northeast-2:123456789012:cluster/shop", "http://oidc.example/id/ABC", "", false},
		{"arn:aws:eks:ap-northeast-2:123456789012:cluster/shop", "https://", "", false},
	} {
		got, ok := OIDCProviderARNForIssuer(tc.clusterARN, tc.issuer)
		if got != tc.want || ok != tc.ok {
			t.Errorf("OIDCProviderARNForIssuer(%q, %q) = %q, %v; want %q, %v", tc.clusterARN, tc.issuer, got, ok, tc.want, tc.ok)
		}
	}
}

// Bugs: duplicate role ARNs / instance ids / association ids were accepted
// (lookups return the first), and the envelope could contradict the cluster.
func TestParseAWSSupplementRejectsDuplicatesAndEnvelopeMismatch(t *testing.T) {
	for _, tc := range []struct {
		name, want string
		mutate     func(doc map[string]any)
	}{
		{"duplicate role arn (case-insensitive)", "duplicate iam_roles arn", func(doc map[string]any) {
			roles := doc["iam_roles"].([]any)
			dup := map[string]any{}
			for k, v := range roles[0].(map[string]any) {
				dup[k] = v
			}
			dup["arn"] = "arn:aws:iam::123456789012:role/SHOP-IRSA-ROLE"
			doc["iam_roles"] = append(roles, dup)
		}},
		{"duplicate ec2 instance id", "duplicate ec2_instances", func(doc map[string]any) {
			doc["collections"].(map[string]any)[AWSSectionEC2Instances] = map[string]any{"status": AWSStatusComplete}
			inst := map[string]any{"instance_id": "i-0123456789abcdef0", "metadata_options": map[string]any{}}
			doc["ec2_instances"] = []any{inst, map[string]any{"instance_id": "i-0123456789abcdef0", "metadata_options": map[string]any{"http_tokens": "optional"}}}
		}},
		{"duplicate association id", "duplicate pod_identity_associations", func(doc map[string]any) {
			doc["collections"].(map[string]any)[AWSSectionPodIdentityAssociations] = map[string]any{"status": AWSStatusComplete}
			a := func(sa string) map[string]any {
				return map[string]any{"association_id": "a-0123456789abcdef0", "namespace": "shop", "service_account": sa, "role_arn": "arn:aws:iam::123456789012:role/r"}
			}
			doc["pod_identity_associations"] = []any{a("api"), a("web")}
		}},
		{"cluster_name differs from cluster.name", "cluster_name", func(doc map[string]any) {
			doc["cluster_name"] = "other-eks"
		}},
		{"region differs from cluster.arn", "cluster.arn region", func(doc map[string]any) {
			doc["region"] = "us-east-1"
		}},
		{"account differs from cluster.arn", "cluster.arn account", func(doc map[string]any) {
			doc["account_id"] = "999999999999"
		}},
	} {
		doc := sampleAWSSupplementDoc("k8s:dup")
		tc.mutate(doc)
		if _, err := wire.Seal(doc); err != nil {
			t.Fatal(err)
		}
		if _, err := ParseAWSSupplement(doc); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want %q", tc.name, err, tc.want)
		}
	}
}
