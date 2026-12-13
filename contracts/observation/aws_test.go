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
