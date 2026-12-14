package awscollect

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

type fakeRunner struct {
	fn func(args []string) ([]byte, error)
}

func (f *fakeRunner) Run(_ context.Context, args []string) ([]byte, error) {
	return f.fn(args)
}

func testSnapshot(clusterID string, irsaRoleARNs ...string) *observation.Snapshot {
	var res []*observation.Resource
	for i, arn := range irsaRoleARNs {
		res = append(res, &observation.Resource{
			Ref: observation.ResourceRef{
				ClusterID:  clusterID,
				APIVersion: "v1",
				Kind:       "ServiceAccount",
				Namespace:  "shop",
				Name:       "sa-" + string(rune('a'+i)),
				UID:        "uid-" + string(rune('a'+i)),
			},
			Properties: map[string]any{
				"metadata": map[string]any{
					"annotations": map[string]any{
						irsaRoleAnnotation: arn,
					},
				},
			},
		})
	}
	return &observation.Snapshot{
		ClusterID: clusterID,
		Resources: res,
	}
}

func TestCollectLiveFullAndLeakFree(t *testing.T) {
	const (
		endpoint = "https://ABCDEF.gr7.ap-northeast-2.eks.amazonaws.com"
		roleARN1 = "arn:aws:iam::123456789012:role/shop-irsa-role"
		roleARN2 = "arn:aws:iam::123456789012:role/service-role/nested-app-role"
		canary1  = "CANARY-SECRET-TAG-VALUE"
		canary2  = "CANARY-CA-CERT-DATA"
		canary3  = "CANARY-ROLE-DESCRIPTION"
		canary4  = "CANARY-POLICY-SID"
	)
	encodedTrust := url.PathEscape(`{"Version":"2012-10-17","Statement":{"Sid":"` + canary4 + `","Effect":"Allow","Principal":{"Federated":"arn:aws:iam::123456789012:oidc-provider/oidc.eks.ap-northeast-2.amazonaws.com/id/EX"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"oidc.eks.ap-northeast-2.amazonaws.com/id/EX:sub":"system:serviceaccount:shop:app+v1"}}}}`)

	runner := &fakeRunner{fn: func(args []string) ([]byte, error) {
		key := strings.Join(args, " ")
		switch key {
		case "eks describe-cluster --name shop-eks":
			return json.Marshal(map[string]any{
				"cluster": map[string]any{
					"name":            "shop-eks",
					"arn":             "arn:aws:eks:ap-northeast-2:123456789012:cluster/shop-eks",
					"endpoint":        endpoint,
					"version":         "1.33",
					"platformVersion": "eks.3",
					"accessConfig":    map[string]any{"authenticationMode": "API_AND_CONFIG_MAP"},
					"identity":        map[string]any{"oidc": map[string]any{"issuer": "https://oidc.eks.ap-northeast-2.amazonaws.com/id/EX"}},
					"resourcesVpcConfig": map[string]any{
						"endpointPublicAccess":  true,
						"endpointPrivateAccess": true,
						"publicAccessCidrs":     []any{"10.0.0.0/8", "0.0.0.0/0"},
					},
					"tags":                 map[string]any{"secret": canary1},
					"certificateAuthority": map[string]any{"data": canary2},
				},
			})
		case "eks list-access-entries --cluster-name shop-eks":
			return json.Marshal(map[string]any{
				"accessEntries": []any{"arn:aws:iam::123456789012:role/admin-a"},
				"nextToken":     "page2",
			})
		case "eks list-access-entries --cluster-name shop-eks --starting-token page2":
			return json.Marshal(map[string]any{
				"accessEntries": []any{"arn:aws:iam::123456789012:role/reader-b"},
			})
		case "eks describe-access-entry --cluster-name shop-eks --principal-arn arn:aws:iam::123456789012:role/admin-a":
			return json.Marshal(map[string]any{
				"accessEntry": map[string]any{
					"principalArn":     "arn:aws:iam::123456789012:role/admin-a",
					"username":         "admin-a",
					"kubernetesGroups": []any{"ops", "kubeseek-readers"},
					"type":             "STANDARD",
					"tags":             map[string]any{"leak": canary1},
				},
			})
		case "eks describe-access-entry --cluster-name shop-eks --principal-arn arn:aws:iam::123456789012:role/reader-b":
			return json.Marshal(map[string]any{
				"accessEntry": map[string]any{
					"principalArn":     "arn:aws:iam::123456789012:role/reader-b",
					"kubernetesGroups": []any{"kubeseek-readers"},
					"type":             "STANDARD",
				},
			})
		case "eks list-associated-access-policies --cluster-name shop-eks --principal-arn arn:aws:iam::123456789012:role/admin-a":
			return json.Marshal(map[string]any{
				"associatedAccessPolicies": []any{
					map[string]any{
						"policyArn":   "arn:aws:eks::aws:cluster-access-policy/AmazonEKSClusterAdminPolicy",
						"accessScope": map[string]any{"type": "cluster"},
					},
				},
			})
		case "eks list-associated-access-policies --cluster-name shop-eks --principal-arn arn:aws:iam::123456789012:role/reader-b":
			return json.Marshal(map[string]any{"associatedAccessPolicies": []any{}})
		case "eks list-pod-identity-associations --cluster-name shop-eks":
			return json.Marshal(map[string]any{"associations": []any{}})
		case "iam get-role --role-name shop-irsa-role":
			return json.Marshal(map[string]any{
				"Role": map[string]any{
					"RoleName":                 "shop-irsa-role",
					"Arn":                      roleARN1,
					"Description":              canary3,
					"Tags":                     []any{map[string]any{"Key": "k", "Value": canary1}},
					"AssumeRolePolicyDocument": encodedTrust,
				},
			})
		case "iam get-open-id-connect-provider --open-id-connect-provider-arn arn:aws:iam::123456789012:oidc-provider/oidc.eks.ap-northeast-2.amazonaws.com/id/EX":
			return json.Marshal(map[string]any{
				"Url":            "oidc.eks.ap-northeast-2.amazonaws.com/id/EX",
				"ClientIDList":   []any{"sts.amazonaws.com"},
				"ThumbprintList": []any{canary2},
				"Tags":           []any{map[string]any{"Key": "k", "Value": canary1}},
				"CreateDate":     "2026-01-01T00:00:00Z",
			})
		case "iam get-role --role-name nested-app-role":
			return json.Marshal(map[string]any{
				"Role": map[string]any{
					"RoleName": "nested-app-role",
					"Arn":      roleARN2,
					"AssumeRolePolicyDocument": map[string]any{
						"Version": "2012-10-17",
						"Statement": []any{
							map[string]any{
								"Sid":       canary4,
								"Effect":    "Allow",
								"Principal": map[string]any{"Federated": "arn:aws:iam::123456789012:oidc-provider/oidc.eks.ap-northeast-2.amazonaws.com/id/EX"},
								"Action":    "sts:AssumeRoleWithWebIdentity",
							},
						},
					},
				},
			})
		default:
			t.Fatalf("unexpected aws CLI invocation: %s", key)
			return nil, nil
		}
	}}

	res, err := Collect(context.Background(), Options{
		Snapshot:         testSnapshot("k8s:shop-1", roleARN1, roleARN2),
		ClusterName:      "shop-eks",
		ExpectedEndpoint: endpoint + ":443/",
		Runner:           runner,
		Now:              func() time.Time { return time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC) },
	})
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	if !res.Supplement.UnverifiedOnLiveEKS || res.Supplement.AccountID != "123456789012" || res.Supplement.Region != "ap-northeast-2" {
		t.Fatalf("unexpected envelope: %+v", res.Supplement)
	}
	if len(res.Supplement.AccessEntries) != 2 || len(res.Supplement.IAMRoles) != 2 {
		t.Fatalf("got %d entries, %d roles", len(res.Supplement.AccessEntries), len(res.Supplement.IAMRoles))
	}
	for _, sec := range []string{observation.AWSSectionCluster, observation.AWSSectionAccessEntries, observation.AWSSectionIAMRoles, observation.AWSSectionOIDCProviders} {
		if !res.Supplement.HasCompleteSection(sec) {
			t.Fatalf("section %s not complete: %+v", sec, res.Supplement.SectionStatus(sec))
		}
	}
	if res.EndpointCheck != EndpointVerified {
		t.Fatalf("EndpointCheck = %q, want verified", res.EndpointCheck)
	}
	prov, ok := res.Supplement.FindOIDCProviderByARN("arn:aws:iam::123456789012:oidc-provider/oidc.eks.ap-northeast-2.amazonaws.com/id/EX")
	if !ok || !prov.Exists || prov.URL != "oidc.eks.ap-northeast-2.amazonaws.com/id/EX" || len(prov.ClientIDList) != 1 || prov.ClientIDList[0] != "sts.amazonaws.com" {
		t.Fatalf("oidc provider = %+v, %v", prov, ok)
	}

	// Leak check: none of the canary strings may appear in serialized output
	raw, err := wire.Canonical(res.Doc)
	if err != nil {
		t.Fatal(err)
	}
	body := string(raw)
	for _, canary := range []string{canary1, canary2, canary3, canary4} {
		if strings.Contains(body, canary) {
			t.Fatalf("leaked unapproved field value %q into aws-supplement.json", canary)
		}
	}
	// data minimization: the cluster fields nothing reads are not collected
	for _, gone := range []string{`"version"`, `"platform_version"`, `"endpoint_public_access"`, `"endpoint_private_access"`, `"public_access_cidrs"`, "0.0.0.0/0", "ThumbprintList", "thumbprint", "CreateDate"} {
		if strings.Contains(body, gone) {
			t.Fatalf("aws-supplement.json still carries %s:\n%s", gone, body)
		}
	}
	// RFC 3986 percent-decoding must preserve literal '+' in trust policy values
	if !strings.Contains(body, "system:serviceaccount:shop:app+v1") {
		t.Fatalf("literal '+' in trust policy was corrupted: %s", body)
	}
}

func TestCollectMissingAWSCLIFailsExplicitly(t *testing.T) {
	runner := &fakeRunner{fn: func(args []string) ([]byte, error) {
		return nil, ErrCLINotFound
	}}
	_, err := Collect(context.Background(), Options{
		Snapshot:    testSnapshot("k8s:shop-1"),
		ClusterName: "shop-eks",
		Runner:      runner,
	})
	if err == nil || !errors.Is(err, ErrCLINotFound) {
		t.Fatalf("expected ErrCLINotFound, got %v", err)
	}
}

func TestCollectEndpointMismatchRefused(t *testing.T) {
	runner := &fakeRunner{fn: func(args []string) ([]byte, error) {
		return json.Marshal(map[string]any{
			"cluster": map[string]any{
				"name":     "cluster-b",
				"endpoint": "https://CLUSTER-B.gr7.ap-northeast-2.eks.amazonaws.com",
			},
		})
	}}
	_, err := Collect(context.Background(), Options{
		Snapshot:         testSnapshot("k8s:cluster-a"),
		ClusterName:      "cluster-b",
		ExpectedEndpoint: "https://CLUSTER-A.gr7.ap-northeast-2.eks.amazonaws.com",
		Runner:           runner,
	})
	if err == nil || !strings.Contains(err.Error(), "aws_cluster_endpoint_mismatch") {
		t.Fatalf("expected endpoint mismatch error, got %v", err)
	}
}

func TestCollectDescribeClusterForbiddenBlocksUnverifiedAccessEntries(t *testing.T) {
	calledAccessEntries := false
	runner := &fakeRunner{fn: func(args []string) ([]byte, error) {
		switch args[1] {
		case "describe-cluster":
			return nil, ErrForbidden
		case "list-access-entries":
			calledAccessEntries = true
			return nil, errors.New("should not be called")
		case "get-role":
			return nil, ErrForbidden
		default:
			return nil, errors.New("unexpected")
		}
	}}
	res, err := Collect(context.Background(), Options{
		Snapshot:         testSnapshot("k8s:cluster-a", "arn:aws:iam::123456789012:role/r1"),
		ClusterName:      "shop-eks",
		ExpectedEndpoint: "https://CLUSTER-A.gr7.ap-northeast-2.eks.amazonaws.com",
		Runner:           runner,
	})
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	if calledAccessEntries {
		t.Fatal("list-access-entries must not run when cluster endpoint could not be verified")
	}
	if s := res.Supplement.SectionStatus(observation.AWSSectionCluster); s.Status != observation.AWSStatusForbidden {
		t.Fatalf("cluster status = %+v, want FORBIDDEN", s)
	}
	if s := res.Supplement.SectionStatus(observation.AWSSectionAccessEntries); s.Status != observation.AWSStatusNotCollected || s.Reason != "cluster_endpoint_unverified" {
		t.Fatalf("access_entries status = %+v", s)
	}
	if s := res.Supplement.SectionStatus(observation.AWSSectionIAMRoles); s.Status != observation.AWSStatusForbidden {
		t.Fatalf("iam_roles status = %+v, want FORBIDDEN", s)
	}
	if s := res.Supplement.SectionStatus(observation.AWSSectionOIDCProviders); s.Status != observation.AWSStatusNotCollected || s.Reason != "cluster_not_collected" {
		t.Fatalf("oidc_providers status = %+v, want NOT_COLLECTED cluster_not_collected", s)
	}
	if res.EndpointCheck != EndpointClusterNotCollected {
		t.Fatalf("EndpointCheck = %q", res.EndpointCheck)
	}
}

func TestCollectCrossAccountRoleARNMismatchRejected(t *testing.T) {
	runner := &fakeRunner{fn: func(args []string) ([]byte, error) {
		if args[0] == "eks" && args[1] == "describe-cluster" {
			return json.Marshal(map[string]any{"cluster": map[string]any{"name": "shop", "endpoint": "https://a.eks.amazonaws.com"}})
		}
		if args[0] == "eks" && args[1] == "list-access-entries" {
			return json.Marshal(map[string]any{"accessEntries": []any{}})
		}
		if args[0] == "eks" && args[1] == "list-pod-identity-associations" {
			return json.Marshal(map[string]any{"associations": []any{}})
		}
		// Return same role name from a DIFFERENT AWS account
		return json.Marshal(map[string]any{
			"Role": map[string]any{
				"RoleName": "shared-name",
				"Arn":      "arn:aws:iam::999999999999:role/shared-name",
				"AssumeRolePolicyDocument": map[string]any{
					"Version":   "2012-10-17",
					"Statement": []any{map[string]any{"Effect": "Allow", "Action": "sts:AssumeRoleWithWebIdentity"}},
				},
			},
		})
	}}
	res, err := Collect(context.Background(), Options{
		Snapshot:         testSnapshot("k8s:shop", "arn:aws:iam::123456789012:role/shared-name"),
		ClusterName:      "shop",
		ExpectedEndpoint: "https://a.eks.amazonaws.com",
		Runner:           runner,
	})
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	if len(res.Supplement.IAMRoles) != 0 {
		t.Fatalf("mismatched account role must not be attached: %+v", res.Supplement.IAMRoles)
	}
	if s := res.Supplement.SectionStatus(observation.AWSSectionIAMRoles); s.Status != observation.AWSStatusPartial || !strings.Contains(s.Reason, "role_arn_mismatch") {
		t.Fatalf("expected PARTIAL role_arn_mismatch, got %+v", s)
	}
}

func TestCollectSavedFilesOfflineAndUnreferencedRoleFiltered(t *testing.T) {
	dir := t.TempDir()
	write := func(rel string, v any) {
		p := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	const wantRole = "arn:aws:iam::123456789012:role/app-role"
	write("describe-cluster.json", map[string]any{
		"cluster": map[string]any{
			"name":     "offline-eks",
			"arn":      "arn:aws:eks:us-west-2:123456789012:cluster/offline-eks",
			"endpoint": "https://OFFLINE.gr7.us-west-2.eks.amazonaws.com",
			"identity": map[string]any{"oidc": map[string]any{"issuer": "https://oidc.eks.us-west-2.amazonaws.com/id/OFF"}},
		},
	})
	write("list-access-entries.json", map[string]any{
		"accessEntries": []any{"arn:aws:iam::123456789012:role/ops"},
	})
	write("access-entries/ops.json", map[string]any{
		"accessEntry": map[string]any{
			"principalArn":     "arn:aws:iam::123456789012:role/ops",
			"kubernetesGroups": []any{"kubeseek-readers"},
			"type":             "STANDARD",
		},
	})
	write("associated-access-policies/ops.json", map[string]any{
		"principalArn":             "arn:aws:iam::123456789012:role/ops",
		"associatedAccessPolicies": []any{},
	})
	// Pod Identity role ARNs are role targets too: without this list the
	// iam_roles section cannot be COMPLETE.
	write("list-pod-identity-associations.json", map[string]any{"associations": []any{}})
	write("iam-roles/app.json", map[string]any{
		"Role": map[string]any{
			"RoleName": "app-role",
			"Arn":      wantRole,
			"AssumeRolePolicyDocument": map[string]any{
				"Version":   "2012-10-17",
				"Statement": []any{map[string]any{"Effect": "Allow", "Action": "sts:AssumeRoleWithWebIdentity"}},
			},
		},
	})
	// Extra unreferenced role in saved dir must be discarded
	write("iam-roles/other.json", map[string]any{
		"Role": map[string]any{
			"RoleName": "unrelated-role",
			"Arn":      "arn:aws:iam::123456789012:role/unrelated-role",
			"AssumeRolePolicyDocument": map[string]any{
				"Version":   "2012-10-17",
				"Statement": []any{map[string]any{"Effect": "Allow", "Action": "sts:AssumeRole"}},
			},
		},
	})

	res, err := Collect(context.Background(), Options{
		Snapshot:         testSnapshot("k8s:offline-1", wantRole),
		ExpectedEndpoint: "https://OFFLINE.gr7.us-west-2.eks.amazonaws.com",
		InputDir:         dir,
	})
	if err != nil {
		t.Fatalf("Collect saved files: %v", err)
	}
	if res.Supplement.CollectionSource != observation.AWSSourceSavedFiles {
		t.Fatalf("source = %q", res.Supplement.CollectionSource)
	}
	if len(res.Supplement.IAMRoles) != 1 || res.Supplement.IAMRoles[0].ARN != wantRole {
		t.Fatalf("expected only referenced IRSA role, got %+v", res.Supplement.IAMRoles)
	}
	if !res.Supplement.HasCompleteSection(observation.AWSSectionAccessEntries) || !res.Supplement.HasCompleteSection(observation.AWSSectionIAMRoles) {
		t.Fatalf("unexpected statuses: %+v", res.Supplement.Collections)
	}

	// Missing files directory: must record NOT_COLLECTED, not COMPLETE
	emptyDir := t.TempDir()
	resEmpty, err := Collect(context.Background(), Options{
		Snapshot: testSnapshot("k8s:offline-1", wantRole),
		InputDir: emptyDir,
	})
	if err != nil {
		t.Fatalf("Collect empty saved dir: %v", err)
	}
	for _, sec := range []string{observation.AWSSectionCluster, observation.AWSSectionAccessEntries, observation.AWSSectionIAMRoles} {
		if st := resEmpty.Supplement.SectionStatus(sec); st.Status != observation.AWSStatusNotCollected {
			t.Fatalf("empty dir section %s = %+v, want NOT_COLLECTED", sec, st)
		}
	}
}

func TestCollectConfigMapModeSkipsAccessEntriesAPI(t *testing.T) {
	calledList := false
	runner := &fakeRunner{fn: func(args []string) ([]byte, error) {
		if args[0] == "eks" && args[1] == "describe-cluster" {
			return json.Marshal(map[string]any{
				"cluster": map[string]any{
					"name":         "legacy-eks",
					"endpoint":     "https://LEGACY.gr7.ap-northeast-2.eks.amazonaws.com",
					"accessConfig": map[string]any{"authenticationMode": "CONFIG_MAP"},
				},
			})
		}
		if args[0] == "eks" && args[1] == "list-access-entries" {
			calledList = true
			return nil, errors.New("InvalidRequestException")
		}
		if args[0] == "eks" && args[1] == "list-pod-identity-associations" {
			return json.Marshal(map[string]any{"associations": []any{}})
		}
		return nil, errors.New("unexpected")
	}}
	res, err := Collect(context.Background(), Options{
		Snapshot:         testSnapshot("k8s:legacy-1"),
		ClusterName:      "legacy-eks",
		ExpectedEndpoint: "https://LEGACY.gr7.ap-northeast-2.eks.amazonaws.com",
		Runner:           runner,
	})
	if err != nil {
		t.Fatalf("Collect CONFIG_MAP: %v", err)
	}
	if calledList {
		t.Fatal("list-access-entries must not be called when authenticationMode is CONFIG_MAP")
	}
	st := res.Supplement.SectionStatus(observation.AWSSectionAccessEntries)
	if st.Status != observation.AWSStatusComplete || st.Reason != "authentication_mode_config_map" {
		t.Fatalf("access_entries status = %+v, want COMPLETE/authentication_mode_config_map", st)
	}
}

func TestCollectPaginationStuckNeverClaimsComplete(t *testing.T) {
	runner := &fakeRunner{fn: func(args []string) ([]byte, error) {
		if args[0] == "eks" && args[1] == "describe-cluster" {
			return json.Marshal(map[string]any{
				"cluster": map[string]any{
					"name":     "shop-eks",
					"endpoint": "https://SHOP.gr7.ap-northeast-2.eks.amazonaws.com",
				},
			})
		}
		return json.Marshal(map[string]any{
			"accessEntries": []any{"arn:aws:iam::123456789012:role/a"},
			"nextToken":     "same-token",
		})
	}}
	res, err := Collect(context.Background(), Options{
		Snapshot:         testSnapshot("k8s:shop-1"),
		ClusterName:      "shop-eks",
		ExpectedEndpoint: "https://SHOP.gr7.ap-northeast-2.eks.amazonaws.com",
		Runner:           runner,
	})
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	st := res.Supplement.SectionStatus(observation.AWSSectionAccessEntries)
	if st.Status == observation.AWSStatusComplete {
		t.Fatalf("stuck pagination must not be COMPLETE: %+v", st)
	}
}

func TestCollectIncompleteSnapshotServiceAccountsDowngradesIAMRoles(t *testing.T) {
	snap := testSnapshot("k8s:shop-1")
	snap.Collections = map[string]*observation.Collection{
		"K8S::core::ServiceAccount": {Key: "K8S::core::ServiceAccount", Status: "UNKNOWN", Reason: "forbidden"},
	}
	runner := &fakeRunner{fn: func(args []string) ([]byte, error) {
		if args[0] == "eks" && args[1] == "describe-cluster" {
			return json.Marshal(map[string]any{
				"cluster": map[string]any{
					"name":     "shop-eks",
					"endpoint": "https://SHOP.gr7.ap-northeast-2.eks.amazonaws.com",
				},
			})
		}
		return json.Marshal(map[string]any{"accessEntries": []any{}})
	}}
	res, err := Collect(context.Background(), Options{
		Snapshot:         snap,
		ClusterName:      "shop-eks",
		ExpectedEndpoint: "https://SHOP.gr7.ap-northeast-2.eks.amazonaws.com",
		Runner:           runner,
	})
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	st := res.Supplement.SectionStatus(observation.AWSSectionIAMRoles)
	if st.Status != observation.AWSStatusPartial || !strings.Contains(st.Reason, "snapshot_serviceaccounts_incomplete") {
		t.Fatalf("iam_roles status = %+v, want PARTIAL/snapshot_serviceaccounts_incomplete", st)
	}
}

func TestCollectStage4PodIdentityEC2IMDSAndCanaryLeaks(t *testing.T) {
	const (
		endpoint   = "https://STAGE4.gr7.ap-northeast-2.eks.amazonaws.com"
		podIDRole  = "arn:aws:iam::123456789012:role/shop-pod-identity-role"
		nodeRole   = "arn:aws:iam::123456789012:role/eks-node-role"
		profileARN = "arn:aws:iam::123456789012:instance-profile/eks-node-profile"
		instID     = "i-0123456789abcdef0"
		canaryEC2  = "CANARY-EC2-KEYPAIR-AND-TAG"
		canaryPI   = "CANARY-POD-IDENTITY-TAG"
		canaryProf = "CANARY-INSTANCE-PROFILE-TAG"
		canaryPriv = "10.99.88.77"
	)

	snap := testSnapshot("k8s:stage4-1")
	snap.Resources = append(snap.Resources,
		&observation.Resource{
			Ref: observation.ResourceRef{Kind: "Node", Name: "ip-10-0-1-10.ec2.internal", UID: "node-1"},
			Properties: map[string]any{
				"spec": map[string]any{"providerID": "aws:///ap-northeast-2a/" + instID},
			},
			Labels: map[string]any{"eks.amazonaws.com/nodegroup": "ng-1"},
		},
		&observation.Resource{
			Ref: observation.ResourceRef{Kind: "Node", Name: "fargate-ip-10-0-2-20.ec2.internal", UID: "node-fg"},
			Properties: map[string]any{
				"spec": map[string]any{"providerID": "aws:///ap-northeast-2a/fargate-ip-10-0-2-20"},
			},
			Labels: map[string]any{"eks.amazonaws.com/compute-type": "fargate"},
		},
	)
	snap.Collections = map[string]*observation.Collection{
		"K8S::core::ServiceAccount": {Key: "K8S::core::ServiceAccount", Status: observation.CollectionComplete},
		"K8S::core::Node":           {Key: "K8S::core::Node", Status: observation.CollectionComplete},
	}

	runner := &fakeRunner{fn: func(args []string) ([]byte, error) {
		key := strings.Join(args, " ")
		switch key {
		case "eks describe-cluster --name shop-eks":
			return json.Marshal(map[string]any{
				"cluster": map[string]any{
					"name":     "shop-eks",
					"arn":      "arn:aws:eks:ap-northeast-2:123456789012:cluster/shop-eks",
					"endpoint": endpoint,
				},
			})
		case "eks list-access-entries --cluster-name shop-eks":
			return json.Marshal(map[string]any{"accessEntries": []any{}})
		case "eks list-pod-identity-associations --cluster-name shop-eks":
			return json.Marshal(map[string]any{
				"associations": []any{map[string]any{
					"associationId":  "a-0123456789abcdef0",
					"namespace":      "shop",
					"serviceAccount": "checkout",
				}},
			})
		case "eks describe-pod-identity-association --cluster-name shop-eks --association-id a-0123456789abcdef0":
			return json.Marshal(map[string]any{
				"association": map[string]any{
					"associationId":  "a-0123456789abcdef0",
					"namespace":      "shop",
					"serviceAccount": "checkout",
					"roleArn":        podIDRole,
					"tags":           map[string]any{"secret": canaryPI},
				},
			})
		case "iam get-role --role-name shop-pod-identity-role":
			return json.Marshal(map[string]any{
				"Role": map[string]any{
					"RoleName": "shop-pod-identity-role",
					"Arn":      podIDRole,
					"AssumeRolePolicyDocument": map[string]any{
						"Version": "2012-10-17",
						"Statement": []any{map[string]any{
							"Effect":    "Allow",
							"Principal": map[string]any{"Service": "pods.eks.amazonaws.com"},
							"Action":    []any{"sts:AssumeRole", "sts:TagSession"},
						}},
					},
				},
			})
		case "ec2 describe-instances --filters Name=instance-id,Values=" + instID:
			return json.Marshal(map[string]any{
				"Reservations": []any{map[string]any{
					"Instances": []any{map[string]any{
						"InstanceId":       instID,
						"KeyName":          canaryEC2,
						"PrivateIpAddress": canaryPriv,
						"Tags":             []any{map[string]any{"Key": "Name", "Value": canaryEC2}},
						"IamInstanceProfile": map[string]any{
							"Arn": profileARN,
							"Id":  "AIPAI1234567890",
						},
						"MetadataOptions": map[string]any{
							"State":                   "applied",
							"HttpEndpoint":            "enabled",
							"HttpTokens":              "required",
							"HttpPutResponseHopLimit": 2,
						},
					}},
				}},
			})
		case "iam get-instance-profile --instance-profile-name eks-node-profile":
			return json.Marshal(map[string]any{
				"InstanceProfile": map[string]any{
					"InstanceProfileName": "eks-node-profile",
					"Arn":                 profileARN,
					"Tags":                []any{map[string]any{"Key": "env", "Value": canaryProf}},
					"Roles":               []any{map[string]any{"RoleName": "eks-node-role", "Arn": nodeRole}},
				},
			})
		default:
			t.Fatalf("unexpected aws CLI call: %s", key)
			return nil, nil
		}
	}}

	res, err := Collect(context.Background(), Options{
		Snapshot:         snap,
		ClusterName:      "shop-eks",
		ExpectedEndpoint: endpoint,
		Runner:           runner,
	})
	if err != nil {
		t.Fatalf("Collect Stage 4 live: %v", err)
	}
	for _, sec := range []string{
		observation.AWSSectionPodIdentityAssociations,
		observation.AWSSectionEC2Instances,
		observation.AWSSectionIAMInstanceProfiles,
		observation.AWSSectionIAMRoles,
	} {
		if !res.Supplement.HasCompleteSection(sec) {
			t.Fatalf("section %s not COMPLETE: %+v", sec, res.Supplement.SectionStatus(sec))
		}
	}
	if len(res.Supplement.PodIdentityAssociations) != 1 || res.Supplement.PodIdentityAssociations[0].RoleARN != podIDRole {
		t.Fatalf("pod_identity_associations = %+v", res.Supplement.PodIdentityAssociations)
	}
	if _, ok := res.Supplement.FindIAMRoleByARN(podIDRole); !ok {
		t.Fatalf("Pod Identity role %s must also be collected in iam_roles", podIDRole)
	}
	inst, ok := res.Supplement.FindEC2InstanceByID(instID)
	if !ok || inst.MetadataOptions.HttpPutResponseHopLimit == nil || *inst.MetadataOptions.HttpPutResponseHopLimit != 2 {
		t.Fatalf("ec2_instances = %+v", res.Supplement.EC2Instances)
	}
	prof, ok := res.Supplement.FindIAMInstanceProfileByARN(profileARN)
	if !ok || len(prof.RoleARNs) != 1 || prof.RoleARNs[0] != nodeRole {
		t.Fatalf("iam_instance_profiles = %+v", res.Supplement.IAMInstanceProfiles)
	}

	raw, err := wire.Canonical(res.Doc)
	if err != nil {
		t.Fatal(err)
	}
	body := string(raw)
	for _, canary := range []string{canaryEC2, canaryPI, canaryProf, canaryPriv} {
		if strings.Contains(body, canary) {
			t.Fatalf("canary %q leaked into aws-supplement.json", canary)
		}
	}

	// Saved-files offline mode for Stage 4 sections
	dir := t.TempDir()
	write := func(name string, v any) {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("describe-cluster.json", map[string]any{"cluster": map[string]any{"name": "shop-eks", "endpoint": endpoint}})
	write("list-access-entries.json", map[string]any{"accessEntries": []any{}})
	write("list-pod-identity-associations.json", map[string]any{"associations": []any{map[string]any{"associationId": "a-0123456789abcdef0"}}})
	write("pod-identity-associations.json", map[string]any{"association": map[string]any{"associationId": "a-0123456789abcdef0", "namespace": "shop", "serviceAccount": "checkout", "roleArn": podIDRole}})
	write("iam-roles.json", map[string]any{"Role": map[string]any{"RoleName": "shop-pod-identity-role", "Arn": podIDRole, "AssumeRolePolicyDocument": map[string]any{"Version": "2012-10-17", "Statement": []any{map[string]any{"Effect": "Allow", "Principal": map[string]any{"Service": "pods.eks.amazonaws.com"}, "Action": []any{"sts:AssumeRole", "sts:TagSession"}}}}}})
	write("ec2-instances.json", map[string]any{"Reservations": []any{map[string]any{"Instances": []any{
		map[string]any{"InstanceId": instID, "IamInstanceProfile": map[string]any{"Arn": profileARN}, "MetadataOptions": map[string]any{"HttpEndpoint": "enabled", "HttpTokens": "required", "HttpPutResponseHopLimit": 1}},
		map[string]any{"InstanceId": "i-99999999999999999", "MetadataOptions": map[string]any{"HttpEndpoint": "enabled"}},
	}}}})
	write("iam-instance-profiles.json", map[string]any{"InstanceProfile": map[string]any{"InstanceProfileName": "eks-node-profile", "Arn": profileARN, "Roles": []any{map[string]any{"Arn": nodeRole}}}})

	savedRes, err := Collect(context.Background(), Options{Snapshot: snap, ExpectedEndpoint: endpoint, InputDir: dir})
	if err != nil {
		t.Fatalf("Collect Stage 4 saved files: %v", err)
	}
	if len(savedRes.Supplement.EC2Instances) != 1 || savedRes.Supplement.EC2Instances[0].InstanceID != instID {
		t.Fatalf("saved ec2_instances must filter to snapshot nodes only: %+v", savedRes.Supplement.EC2Instances)
	}
	if !savedRes.Supplement.HasCompleteSection(observation.AWSSectionPodIdentityAssociations) || !savedRes.Supplement.HasCompleteSection(observation.AWSSectionEC2Instances) || !savedRes.Supplement.HasCompleteSection(observation.AWSSectionIAMInstanceProfiles) {
		t.Fatalf("saved Stage 4 statuses = %+v", savedRes.Supplement.Collections)
	}

	// Truncated saved list files (non-empty nextToken) must never be marked COMPLETE
	truncDir := t.TempDir()
	writeTrunc := func(rel string, v any) {
		t.Helper()
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(truncDir, rel), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeTrunc("describe-cluster.json", map[string]any{"cluster": map[string]any{"name": "shop-eks", "endpoint": endpoint}})
	writeTrunc("list-access-entries.json", map[string]any{"accessEntries": []any{}, "nextToken": "page-2"})
	writeTrunc("list-pod-identity-associations.json", map[string]any{"associations": []any{}, "nextToken": "page-2"})
	truncRes, err := Collect(context.Background(), Options{Snapshot: snap, ExpectedEndpoint: endpoint, InputDir: truncDir})
	if err != nil {
		t.Fatalf("Collect truncated saved files: %v", err)
	}
	if truncRes.Supplement.SectionStatus(observation.AWSSectionAccessEntries).Status != observation.AWSStatusPartial {
		t.Fatalf("truncated access_entries must be PARTIAL, got %+v", truncRes.Supplement.SectionStatus(observation.AWSSectionAccessEntries))
	}
	if truncRes.Supplement.SectionStatus(observation.AWSSectionPodIdentityAssociations).Status != observation.AWSStatusPartial {
		t.Fatalf("truncated pod_identity_associations must be PARTIAL, got %+v", truncRes.Supplement.SectionStatus(observation.AWSSectionPodIdentityAssociations))
	}

	// The CLI writes its own NextToken (capital N) when --max-items cuts the
	// list; that is truncated too.
	writeTrunc("list-access-entries.json", map[string]any{"accessEntries": []any{}, "NextToken": "eyJ0b2tlbiI6IDJ9"})
	writeTrunc("list-pod-identity-associations.json", map[string]any{"associations": []any{}, "NextToken": "eyJ0b2tlbiI6IDJ9"})
	maxRes, err := Collect(context.Background(), Options{Snapshot: snap, ExpectedEndpoint: endpoint, InputDir: truncDir})
	if err != nil {
		t.Fatalf("Collect max-items saved files: %v", err)
	}
	for _, sec := range []string{observation.AWSSectionAccessEntries, observation.AWSSectionPodIdentityAssociations} {
		if got := maxRes.Supplement.SectionStatus(sec).Status; got != observation.AWSStatusPartial {
			t.Fatalf("%s with CLI NextToken must be PARTIAL, got %s", sec, got)
		}
	}
}

func TestSafeCLIArg(t *testing.T) {
	for _, ok := range []string{"iam", "--role-name", "app-role_1+=,.@", "arn:aws:iam::123456789012:role/path/app", "Name=instance-id,Values=i-0abc,i-0def"} {
		if !safeCLIArg(ok) {
			t.Errorf("rejected %q", ok)
		}
	}
	for _, bad := range []string{"", "x&calc.exe", "a b", "x|y", "x^y", "x%PATH%", "x\"y", "x<y", "x>y", "x;y", "x\ny", "x(y)", "x!y"} {
		if safeCLIArg(bad) {
			t.Errorf("accepted %q", bad)
		}
	}
	r := &CLIRunner{Binary: "aws-binary-that-must-not-run"}
	if _, err := r.Run(context.Background(), []string{"iam", "get-role", "--role-name", "x&calc.exe"}); err != ErrUnsafeArgument {
		t.Fatalf("unsafe argument: got %v", err)
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func writeRawFile(t *testing.T, dir, rel string, b []byte) {
	t.Helper()
	p := filepath.Join(dir, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func testTrustPolicy() map[string]any {
	return map[string]any{
		"Version":   "2012-10-17",
		"Statement": []any{map[string]any{"Effect": "Allow", "Action": "sts:AssumeRoleWithWebIdentity"}},
	}
}

func completeCollections(snap *observation.Snapshot) *observation.Snapshot {
	snap.Collections = map[string]*observation.Collection{
		"K8S::core::ServiceAccount": {Key: "K8S::core::ServiceAccount", Status: observation.CollectionComplete},
		"K8S::core::Node":           {Key: "K8S::core::Node", Status: observation.CollectionComplete},
	}
	return snap
}

// Bug: {} / null / {"accessEntries":null} list outputs were recorded COMPLETE
// with zero items, live and saved.
func TestCollectMalformedListOutputIsNeverComplete(t *testing.T) {
	const endpoint = "https://MAL.gr7.ap-northeast-2.eks.amazonaws.com"
	for _, body := range []string{`{}`, `null`, `{"accessEntries":null,"associations":null}`, `[]`, `{"accessEntries":[1],"associations":[{"namespace":"x"}]}`} {
		runner := &fakeRunner{fn: func(args []string) ([]byte, error) {
			switch args[1] {
			case "describe-cluster":
				return json.Marshal(map[string]any{"cluster": map[string]any{"name": "shop-eks", "endpoint": endpoint}})
			case "list-access-entries", "list-pod-identity-associations":
				return []byte(body), nil
			}
			return nil, errors.New("unexpected " + strings.Join(args, " "))
		}}
		res, err := Collect(context.Background(), Options{
			Snapshot:         testSnapshot("k8s:mal"),
			ClusterName:      "shop-eks",
			ExpectedEndpoint: endpoint,
			Runner:           runner,
		})
		if err != nil {
			t.Fatalf("live %s: Collect: %v", body, err)
		}
		for sec, want := range map[string]string{
			observation.AWSSectionAccessEntries:           "eks_list_access_entries_malformed",
			observation.AWSSectionPodIdentityAssociations: "eks_list_pod_identity_associations_malformed",
		} {
			if st := res.Supplement.SectionStatus(sec); st.Status != observation.AWSStatusError || st.Reason != want {
				t.Fatalf("live %s: %s = %+v, want ERROR/%s", body, sec, st, want)
			}
		}

		dir := t.TempDir()
		writeRawFile(t, dir, "describe-cluster.json", mustJSON(t, map[string]any{"cluster": map[string]any{"name": "shop-eks", "endpoint": endpoint}}))
		writeRawFile(t, dir, "list-access-entries.json", []byte(body))
		writeRawFile(t, dir, "list-pod-identity-associations.json", []byte(body))
		saved, err := Collect(context.Background(), Options{Snapshot: testSnapshot("k8s:mal"), ExpectedEndpoint: endpoint, InputDir: dir})
		if err != nil {
			t.Fatalf("saved %s: Collect: %v", body, err)
		}
		for sec, want := range map[string]string{
			observation.AWSSectionAccessEntries:           "list_access_entries_malformed",
			observation.AWSSectionPodIdentityAssociations: "list_pod_identity_associations_malformed",
		} {
			if st := saved.Supplement.SectionStatus(sec); st.Status != observation.AWSStatusError || st.Reason != want {
				t.Fatalf("saved %s: %s = %+v, want ERROR/%s", body, sec, st, want)
			}
		}
	}

	// A describe-access-entry or list-associated-access-policies payload of
	// null is an error for that entry, not an empty object.
	runner := &fakeRunner{fn: func(args []string) ([]byte, error) {
		switch args[1] {
		case "describe-cluster":
			return json.Marshal(map[string]any{"cluster": map[string]any{"name": "shop-eks", "endpoint": endpoint}})
		case "list-access-entries":
			return json.Marshal(map[string]any{"accessEntries": []any{"arn:aws:iam::123456789012:role/a"}})
		case "describe-access-entry":
			return json.Marshal(map[string]any{"accessEntry": map[string]any{"principalArn": "arn:aws:iam::123456789012:role/a"}})
		case "list-associated-access-policies":
			return []byte(`{}`), nil
		case "list-pod-identity-associations":
			return json.Marshal(map[string]any{"associations": []any{}})
		}
		return nil, errors.New("unexpected")
	}}
	res, err := Collect(context.Background(), Options{Snapshot: testSnapshot("k8s:mal"), ClusterName: "shop-eks", ExpectedEndpoint: endpoint, Runner: runner})
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	if st := res.Supplement.SectionStatus(observation.AWSSectionAccessEntries); st.Status != observation.AWSStatusPartial || !strings.Contains(st.Reason, "list_associated_access_policies:malformed") {
		t.Fatalf("access_entries with policies {} = %+v, want PARTIAL", st)
	}
}

// Bug: saved mode marked iam_roles COMPLETE while pod_identity_associations
// was NOT_COLLECTED; live mode named the wrong cause.
func TestCollectIAMRolesIncompleteWhenPodIdentityIncomplete(t *testing.T) {
	const (
		endpoint = "https://PIGAP.gr7.ap-northeast-2.eks.amazonaws.com"
		roleARN  = "arn:aws:iam::123456789012:role/app-role"
	)
	roleDoc := map[string]any{"Role": map[string]any{"RoleName": "app-role", "Arn": roleARN, "AssumeRolePolicyDocument": testTrustPolicy()}}

	dir := t.TempDir()
	writeRawFile(t, dir, "describe-cluster.json", mustJSON(t, map[string]any{"cluster": map[string]any{"name": "shop-eks", "endpoint": endpoint}}))
	writeRawFile(t, dir, "list-access-entries.json", mustJSON(t, map[string]any{"accessEntries": []any{}}))
	writeRawFile(t, dir, "iam-roles.json", mustJSON(t, roleDoc))
	saved, err := Collect(context.Background(), Options{Snapshot: completeCollections(testSnapshot("k8s:pigap", roleARN)), ExpectedEndpoint: endpoint, InputDir: dir})
	if err != nil {
		t.Fatalf("saved Collect: %v", err)
	}
	if st := saved.Supplement.SectionStatus(observation.AWSSectionPodIdentityAssociations); st.Status != observation.AWSStatusNotCollected {
		t.Fatalf("pod_identity_associations = %+v, want NOT_COLLECTED", st)
	}
	if st := saved.Supplement.SectionStatus(observation.AWSSectionIAMRoles); st.Status != observation.AWSStatusPartial || st.Reason != "pod_identity_associations_incomplete" {
		t.Fatalf("saved iam_roles = %+v, want PARTIAL/pod_identity_associations_incomplete", st)
	}
	if len(saved.Supplement.IAMRoles) != 1 {
		t.Fatalf("saved iam_roles items = %+v", saved.Supplement.IAMRoles)
	}

	runner := &fakeRunner{fn: func(args []string) ([]byte, error) {
		switch args[1] {
		case "describe-cluster":
			return json.Marshal(map[string]any{"cluster": map[string]any{"name": "shop-eks", "endpoint": endpoint}})
		case "list-access-entries":
			return json.Marshal(map[string]any{"accessEntries": []any{}})
		case "list-pod-identity-associations":
			return nil, ErrForbidden
		case "get-role":
			return json.Marshal(roleDoc)
		}
		return nil, errors.New("unexpected")
	}}
	for _, roles := range [][]string{{roleARN}, nil} {
		live, err := Collect(context.Background(), Options{Snapshot: completeCollections(testSnapshot("k8s:pigap", roles...)), ClusterName: "shop-eks", ExpectedEndpoint: endpoint, Runner: runner})
		if err != nil {
			t.Fatalf("live Collect: %v", err)
		}
		if st := live.Supplement.SectionStatus(observation.AWSSectionIAMRoles); st.Status != observation.AWSStatusPartial || st.Reason != "pod_identity_associations_incomplete" {
			t.Fatalf("live iam_roles (targets %v) = %+v, want PARTIAL/pod_identity_associations_incomplete", roles, st)
		}
	}
}

// Bug: saved files from another cluster or region were attached under the
// requested --aws-cluster / --aws-region.
func TestCollectSavedClusterNameAndRegionMustMatch(t *testing.T) {
	const endpoint = "https://OFF.gr7.us-west-2.eks.amazonaws.com"
	dir := t.TempDir()
	writeRawFile(t, dir, "describe-cluster.json", mustJSON(t, map[string]any{"cluster": map[string]any{
		"name":     "offline-eks",
		"arn":      "arn:aws:eks:us-west-2:123456789012:cluster/offline-eks",
		"endpoint": endpoint,
	}}))
	for _, tc := range []struct {
		name, cluster, region, wantErr string
	}{
		{"other cluster", "other-eks", "", "aws_cluster_name_mismatch"},
		{"other region", "", "ap-northeast-2", "aws_region_mismatch"},
		{"both match", "offline-eks", "us-west-2", ""},
		{"cluster ARN", "arn:aws:eks:us-west-2:123456789012:cluster/offline-eks", "", ""},
	} {
		res, err := Collect(context.Background(), Options{Snapshot: testSnapshot("k8s:off"), ClusterName: tc.cluster, Region: tc.region, InputDir: dir})
		if tc.wantErr != "" {
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("%s: err = %v, want %s", tc.name, err, tc.wantErr)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%s: Collect: %v", tc.name, err)
		}
		if res.Supplement.ClusterName != "offline-eks" || res.Supplement.Region != "us-west-2" || res.Supplement.AccountID != "123456789012" {
			t.Fatalf("%s: envelope = %q %q %q", tc.name, res.Supplement.ClusterName, res.Supplement.Region, res.Supplement.AccountID)
		}
	}
}

// Bug: one unrelated or odd item in a saved file aborted the whole collection.
func TestCollectSavedOddItemsSkippedAndTargetsPartial(t *testing.T) {
	const (
		endpoint   = "https://ODD.gr7.ap-northeast-2.eks.amazonaws.com"
		irsaRole   = "arn:aws:iam::123456789012:role/app-role"
		podIDRole  = "arn:aws:iam::123456789012:role/pod-id-role"
		profileARN = "arn:aws:iam::123456789012:instance-profile/node-profile"
		instID     = "i-0123456789abcdef0"
	)
	snap := completeCollections(testSnapshot("k8s:odd", irsaRole))
	snap.Resources = append(snap.Resources, &observation.Resource{
		Ref:        observation.ResourceRef{Kind: "Node", Name: "n1", UID: "node-1"},
		Properties: map[string]any{"spec": map[string]any{"providerID": "aws:///ap-northeast-2a/" + instID}},
	})

	dir := t.TempDir()
	writeRawFile(t, dir, "describe-cluster.json", mustJSON(t, map[string]any{"cluster": map[string]any{"name": "odd-eks", "endpoint": endpoint}}))
	writeRawFile(t, dir, "list-access-entries.json", mustJSON(t, map[string]any{"accessEntries": []any{}}))
	writeRawFile(t, dir, "list-pod-identity-associations.json", mustJSON(t, map[string]any{"associations": []any{map[string]any{"associationId": "a-1"}}}))
	writeRawFile(t, dir, "pod-identity-associations.json", mustJSON(t, []any{
		map[string]any{"association": map[string]any{"associationId": "a-1", "namespace": "shop", "serviceAccount": "api", "roleArn": podIDRole}},
		map[string]any{"association": map[string]any{"associationId": "a-unlisted"}},
	}))
	// `aws iam list-roles` shape, with an unrelated role lacking a trust policy
	writeRawFile(t, dir, "iam-roles.json", mustJSON(t, map[string]any{"Roles": []any{
		map[string]any{"RoleName": "app-role", "Arn": irsaRole, "AssumeRolePolicyDocument": url.PathEscape(string(mustJSON(t, testTrustPolicy())))},
		map[string]any{"RoleName": "unrelated", "Arn": "arn:aws:iam::123456789012:role/unrelated"},
		map[string]any{"RoleName": "pod-id-role", "Arn": podIDRole, "AssumeRolePolicyDocument": testTrustPolicy()},
	}}))
	writeRawFile(t, dir, "ec2-instances.json", mustJSON(t, map[string]any{"Reservations": []any{map[string]any{"Instances": []any{
		map[string]any{"InstanceId": instID, "IamInstanceProfile": map[string]any{"Arn": profileARN}, "MetadataOptions": map[string]any{"HttpTokens": "required"}},
		map[string]any{"PrivateIpAddress": "10.0.0.9"},
	}}}}))
	writeRawFile(t, dir, "iam-instance-profiles.json", mustJSON(t, map[string]any{"InstanceProfiles": []any{
		map[string]any{"InstanceProfileName": "node-profile", "Arn": profileARN, "Roles": []any{}},
		map[string]any{"InstanceProfileName": "no-arn"},
	}}))

	res, err := Collect(context.Background(), Options{Snapshot: snap, ExpectedEndpoint: endpoint, InputDir: dir})
	if err != nil {
		t.Fatalf("Collect with odd saved items: %v", err)
	}
	for _, sec := range []string{
		observation.AWSSectionIAMRoles,
		observation.AWSSectionPodIdentityAssociations,
		observation.AWSSectionEC2Instances,
		observation.AWSSectionIAMInstanceProfiles,
	} {
		if !res.Supplement.HasCompleteSection(sec) {
			t.Fatalf("%s = %+v, want COMPLETE", sec, res.Supplement.SectionStatus(sec))
		}
	}
	if len(res.Supplement.IAMRoles) != 2 || len(res.Supplement.PodIdentityAssociations) != 1 || len(res.Supplement.EC2Instances) != 1 || len(res.Supplement.IAMInstanceProfiles) != 1 {
		t.Fatalf("unexpected items: %+v", res.Supplement)
	}

	// A malformed target item leaves its section PARTIAL, never a fatal abort.
	writeRawFile(t, dir, "iam-roles.json", mustJSON(t, map[string]any{"Roles": []any{
		map[string]any{"RoleName": "app-role", "Arn": irsaRole},
		map[string]any{"RoleName": "pod-id-role", "Arn": podIDRole, "AssumeRolePolicyDocument": testTrustPolicy()},
	}}))
	writeRawFile(t, dir, "pod-identity-associations.json", mustJSON(t, map[string]any{"association": map[string]any{"associationId": "a-1", "namespace": "shop"}}))
	writeRawFile(t, dir, "iam-instance-profiles.json", mustJSON(t, map[string]any{"InstanceProfile": map[string]any{"Arn": profileARN}}))
	res, err = Collect(context.Background(), Options{Snapshot: snap, ExpectedEndpoint: endpoint, InputDir: dir})
	if err != nil {
		t.Fatalf("Collect with malformed target items: %v", err)
	}
	for sec, want := range map[string]string{
		observation.AWSSectionIAMRoles:                "iam_role_parse_failed",
		observation.AWSSectionPodIdentityAssociations: "pod_identity_association_parse_failed",
		observation.AWSSectionIAMInstanceProfiles:     "iam_instance_profile_parse_failed",
	} {
		if st := res.Supplement.SectionStatus(sec); st.Status != observation.AWSStatusPartial || !strings.Contains(st.Reason, want) {
			t.Fatalf("%s = %+v, want PARTIAL with %s", sec, st, want)
		}
	}
}

func utf16File(s string, bom []byte, order binary.ByteOrder) []byte {
	out := append([]byte(nil), bom...)
	for _, u := range utf16.Encode([]rune(s)) {
		var b [2]byte
		order.PutUint16(b[:], u)
		out = append(out, b[:]...)
	}
	return out
}

// Bug: saved files with a UTF-8 BOM or in UTF-16 (Windows PowerShell 5.1 `>`)
// aborted with an invalid character error.
func TestCollectSavedFilesBOMAndUTF16(t *testing.T) {
	const (
		endpoint = "https://ENC.gr7.ap-northeast-2.eks.amazonaws.com"
		roleARN  = "arn:aws:iam::123456789012:role/app-role"
	)
	dir := t.TempDir()
	bomUTF8 := append([]byte{0xEF, 0xBB, 0xBF}, mustJSON(t, map[string]any{"cluster": map[string]any{"name": "enc-eks", "endpoint": endpoint}})...)
	writeRawFile(t, dir, "describe-cluster.json", bomUTF8)
	writeRawFile(t, dir, "list-access-entries.json", utf16File("{\r\n  \"accessEntries\": []\r\n}\r\n", []byte{0xFF, 0xFE}, binary.LittleEndian))
	writeRawFile(t, dir, "list-pod-identity-associations.json", utf16File(`{"associations": []}`, []byte{0xFE, 0xFF}, binary.BigEndian))
	writeRawFile(t, dir, "iam-roles/app.json", utf16File(string(mustJSON(t, map[string]any{"Role": map[string]any{
		"RoleName": "app-role", "Arn": roleARN, "AssumeRolePolicyDocument": testTrustPolicy(),
	}})), []byte{0xFF, 0xFE}, binary.LittleEndian))
	res, err := Collect(context.Background(), Options{Snapshot: completeCollections(testSnapshot("k8s:enc", roleARN)), ExpectedEndpoint: endpoint, InputDir: dir})
	if err != nil {
		t.Fatalf("Collect BOM/UTF-16 saved files: %v", err)
	}
	for _, sec := range []string{observation.AWSSectionCluster, observation.AWSSectionAccessEntries, observation.AWSSectionPodIdentityAssociations, observation.AWSSectionIAMRoles} {
		if !res.Supplement.HasCompleteSection(sec) {
			t.Fatalf("%s = %+v, want COMPLETE", sec, res.Supplement.SectionStatus(sec))
		}
	}
	if res.Supplement.ClusterName != "enc-eks" || len(res.Supplement.IAMRoles) != 1 {
		t.Fatalf("unexpected supplement: %+v", res.Supplement)
	}
	if _, err := decodeSavedText([]byte{0xFF, 0xFE, '{'}); err == nil {
		t.Fatal("odd-length UTF-16 must be an error")
	}
}

// Bug: a describe-access-entry result for another principal was attached.
func TestCollectAccessEntryPrincipalMismatchSkipped(t *testing.T) {
	const (
		endpoint = "https://AEM.gr7.ap-northeast-2.eks.amazonaws.com"
		roleA    = "arn:aws:iam::123456789012:role/admin-a"
		roleB    = "arn:aws:iam::123456789012:role/reader-b"
	)
	runner := &fakeRunner{fn: func(args []string) ([]byte, error) {
		switch args[1] {
		case "describe-cluster":
			return json.Marshal(map[string]any{"cluster": map[string]any{"name": "shop-eks", "endpoint": endpoint}})
		case "list-access-entries":
			return json.Marshal(map[string]any{"accessEntries": []any{roleA, roleB}})
		case "describe-access-entry":
			if args[len(args)-1] == roleA {
				return json.Marshal(map[string]any{"accessEntry": map[string]any{"principalArn": "arn:aws:iam::123456789012:role/someone-else"}})
			}
			// IAM names are case-insensitive: a case-only difference is the same principal.
			return json.Marshal(map[string]any{"accessEntry": map[string]any{"principalArn": "arn:aws:iam::123456789012:role/Reader-B"}})
		case "list-associated-access-policies":
			return json.Marshal(map[string]any{"associatedAccessPolicies": []any{}})
		case "list-pod-identity-associations":
			return json.Marshal(map[string]any{"associations": []any{}})
		}
		return nil, errors.New("unexpected")
	}}
	res, err := Collect(context.Background(), Options{Snapshot: testSnapshot("k8s:aem"), ClusterName: "shop-eks", ExpectedEndpoint: endpoint, Runner: runner})
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	if st := res.Supplement.SectionStatus(observation.AWSSectionAccessEntries); st.Status != observation.AWSStatusPartial || st.Reason != "access_entry_principal_mismatch" {
		t.Fatalf("access_entries = %+v, want PARTIAL/access_entry_principal_mismatch", st)
	}
	if len(res.Supplement.AccessEntries) != 1 || !strings.EqualFold(res.Supplement.AccessEntries[0].PrincipalARN, roleB) {
		t.Fatalf("access entries = %+v", res.Supplement.AccessEntries)
	}
}

// K15a: the Pod Identity association options are projected (an absent
// disableSessionTags stays absent, not false) and the target role is an
// iam get-role target; a cross-account target role that cannot be read
// leaves iam_roles PARTIAL.
func TestCollectPodIdentityOptionsAndTargetRole(t *testing.T) {
	const (
		endpoint   = "https://PIO.gr7.ap-northeast-2.eks.amazonaws.com"
		sourceRole = "arn:aws:iam::123456789012:role/pi-source"
		webRole    = "arn:aws:iam::123456789012:role/pi-web"
		targetRole = "arn:aws:iam::210987654321:role/pi-target"
	)
	describe := map[string]any{
		"a-1": map[string]any{"association": map[string]any{
			"associationId": "a-1", "namespace": "shop", "serviceAccount": "api", "roleArn": sourceRole,
			"targetRoleArn": targetRole, "disableSessionTags": true, "externalId": "CANARY-EXTERNAL-ID",
			"tags": map[string]any{"k": "CANARY-TAG"},
		}},
		"a-2": map[string]any{"association": map[string]any{
			"associationId": "a-2", "namespace": "shop", "serviceAccount": "web", "roleArn": webRole,
		}},
	}
	role := func(name, arn string) map[string]any {
		return map[string]any{"Role": map[string]any{"RoleName": name, "Arn": arn, "AssumeRolePolicyDocument": testTrustPolicy()}}
	}
	var gotRoles []string
	runner := &fakeRunner{fn: func(args []string) ([]byte, error) {
		switch strings.Join(args[:2], " ") {
		case "eks describe-cluster":
			return json.Marshal(map[string]any{"cluster": map[string]any{
				"name": "pio", "arn": "arn:aws:eks:ap-northeast-2:123456789012:cluster/pio", "endpoint": endpoint,
				"accessConfig": map[string]any{"authenticationMode": "API"},
			}})
		case "eks list-access-entries":
			return json.Marshal(map[string]any{"accessEntries": []any{}})
		case "eks list-pod-identity-associations":
			return json.Marshal(map[string]any{"associations": []any{
				map[string]any{"associationId": "a-1"}, map[string]any{"associationId": "a-2"},
			}})
		case "eks describe-pod-identity-association":
			return json.Marshal(describe[args[len(args)-1]])
		case "iam get-role":
			name := args[len(args)-1]
			gotRoles = append(gotRoles, name)
			switch name {
			case "pi-source":
				return json.Marshal(role(name, sourceRole))
			case "pi-web":
				return json.Marshal(role(name, webRole))
			}
			// get-role reads the caller's account only: another account's
			// role is not found there
			return nil, ErrNotFound
		}
		t.Fatalf("unexpected aws CLI invocation: %v", args)
		return nil, nil
	}}
	res, err := Collect(context.Background(), Options{Snapshot: completeCollections(testSnapshot("k8s:pio")), ClusterName: "pio", ExpectedEndpoint: endpoint, Runner: runner})
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	if !res.Supplement.PodIdentityOptionsCollected() {
		t.Fatal("supplement does not carry the fields marker")
	}
	api := res.Supplement.FindPodIdentityAssociations("shop", "api")
	if len(api) != 1 || api[0].TargetRoleARN != targetRole || api[0].DisableSessionTags == nil || !*api[0].DisableSessionTags {
		t.Fatalf("options of a-1 not projected: %+v", api)
	}
	web := res.Supplement.FindPodIdentityAssociations("shop", "web")
	if len(web) != 1 || web[0].TargetRoleARN != "" || web[0].DisableSessionTags != nil {
		t.Fatalf("a-2 has no options, got %+v", web)
	}
	if strings.Join(gotRoles, ",") != "pi-source,pi-web,pi-target" {
		t.Fatalf("get-role targets = %v, want the source, target and web roles", gotRoles)
	}
	if st := res.Supplement.SectionStatus(observation.AWSSectionIAMRoles); st.Status != observation.AWSStatusPartial || !strings.Contains(st.Reason, "iam_get_role:not_found") {
		t.Fatalf("iam_roles = %+v, want PARTIAL (cross-account target role unreadable)", st)
	}
	raw, err := wire.Canonical(res.Doc)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "CANARY") {
		t.Fatalf("unapproved association fields leaked: %s", raw)
	}

	// saved files: the same projection, and the saved target role is kept
	dir := t.TempDir()
	writeRawFile(t, dir, "describe-cluster.json", mustJSON(t, map[string]any{"cluster": map[string]any{
		"name": "pio", "arn": "arn:aws:eks:ap-northeast-2:123456789012:cluster/pio", "endpoint": endpoint,
		"accessConfig": map[string]any{"authenticationMode": "API"},
	}}))
	writeRawFile(t, dir, "list-pod-identity-associations.json", mustJSON(t, map[string]any{"associations": []any{map[string]any{"associationId": "a-1"}}}))
	writeRawFile(t, dir, "pod-identity-associations/a-1.json", mustJSON(t, describe["a-1"]))
	writeRawFile(t, dir, "iam-roles.json", mustJSON(t, []any{role("pi-source", sourceRole), role("pi-target", targetRole)}))
	saved, err := Collect(context.Background(), Options{Snapshot: completeCollections(testSnapshot("k8s:pio")), ExpectedEndpoint: endpoint, InputDir: dir})
	if err != nil {
		t.Fatalf("Collect saved: %v", err)
	}
	if a := saved.Supplement.FindPodIdentityAssociations("shop", "api"); len(a) != 1 || a[0].TargetRoleARN != targetRole || a[0].DisableSessionTags == nil || !*a[0].DisableSessionTags {
		t.Fatalf("saved options not projected: %+v", a)
	}
	if _, ok := saved.Supplement.FindIAMRoleByARN(targetRole); !ok || !saved.Supplement.HasCompleteSection(observation.AWSSectionIAMRoles) {
		t.Fatalf("saved target role not kept: %+v %+v", saved.Supplement.IAMRoles, saved.Supplement.SectionStatus(observation.AWSSectionIAMRoles))
	}
}

// K15b: the IAM OIDC provider of the cluster's issuer. NoSuchEntity is a
// confirmed absence (an exists=false entry in a COMPLETE section), unlike
// a provider that could not be looked up (no entry, section not COMPLETE).
func TestCollectOIDCProviderLive(t *testing.T) {
	const (
		endpoint = "https://OIDC.gr7.ap-northeast-2.eks.amazonaws.com"
		issuer   = "https://oidc.eks.ap-northeast-2.amazonaws.com/id/ABC"
		wantARN  = "arn:aws:iam::123456789012:oidc-provider/oidc.eks.ap-northeast-2.amazonaws.com/id/ABC"
	)
	for _, tc := range []struct {
		name       string
		cluster    map[string]any
		answer     func() ([]byte, error)
		wantStatus string
		wantReason string
		wantEntry  *bool // nil: no entry
	}{
		{"present", nil, func() ([]byte, error) {
			return json.Marshal(map[string]any{"Url": "OIDC.EKS.ap-northeast-2.amazonaws.com/id/ABC/", "ClientIDList": []any{"sts.amazonaws.com", "a"}})
		}, observation.AWSStatusComplete, "", boolp(true)},
		{"not found", nil, func() ([]byte, error) { return nil, ErrNotFound }, observation.AWSStatusComplete, "", boolp(false)},
		{"forbidden", nil, func() ([]byte, error) { return nil, ErrForbidden }, observation.AWSStatusForbidden, "iam_get_open_id_connect_provider_forbidden", nil},
		{"other error", nil, func() ([]byte, error) { return nil, errors.New("aws_cli_error") }, observation.AWSStatusError, "iam_get_open_id_connect_provider_aws_cli_error", nil},
		{"another provider's url", nil, func() ([]byte, error) {
			return json.Marshal(map[string]any{"Url": "oidc.eks.ap-northeast-2.amazonaws.com/id/OTHER"})
		}, observation.AWSStatusError, "oidc_provider_url_mismatch", nil},
		{"no issuer", map[string]any{"name": "oidc", "arn": "arn:aws:eks:ap-northeast-2:123456789012:cluster/oidc", "endpoint": endpoint}, nil,
			observation.AWSStatusComplete, "cluster_oidc_issuer_absent", nil},
		{"no cluster arn", map[string]any{"name": "oidc", "endpoint": endpoint, "identity": map[string]any{"oidc": map[string]any{"issuer": issuer}}}, nil,
			observation.AWSStatusNotCollected, "oidc_provider_arn_unresolved", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cl := tc.cluster
			if cl == nil {
				cl = map[string]any{"name": "oidc", "arn": "arn:aws:eks:ap-northeast-2:123456789012:cluster/oidc", "endpoint": endpoint,
					"identity": map[string]any{"oidc": map[string]any{"issuer": issuer}}}
			}
			asked := ""
			runner := &fakeRunner{fn: func(args []string) ([]byte, error) {
				switch strings.Join(args[:2], " ") {
				case "eks describe-cluster":
					return json.Marshal(map[string]any{"cluster": cl})
				case "eks list-access-entries":
					return json.Marshal(map[string]any{"accessEntries": []any{}})
				case "eks list-pod-identity-associations":
					return json.Marshal(map[string]any{"associations": []any{}})
				case "iam get-open-id-connect-provider":
					if tc.answer == nil {
						t.Fatalf("provider looked up without an issuer or cluster ARN: %v", args)
					}
					asked = args[len(args)-1]
					return tc.answer()
				}
				t.Fatalf("unexpected aws CLI invocation: %v", args)
				return nil, nil
			}}
			res, err := Collect(context.Background(), Options{Snapshot: testSnapshot("k8s:oidc"), ClusterName: "oidc", ExpectedEndpoint: endpoint, Runner: runner})
			if err != nil {
				t.Fatalf("Collect: %v", err)
			}
			if tc.answer != nil && asked != wantARN {
				t.Fatalf("looked up %q, want %q", asked, wantARN)
			}
			st := res.Supplement.SectionStatus(observation.AWSSectionOIDCProviders)
			if st.Status != tc.wantStatus || st.Reason != tc.wantReason {
				t.Fatalf("oidc_providers = %+v, want %s %q", st, tc.wantStatus, tc.wantReason)
			}
			p, ok := res.Supplement.FindOIDCProviderByARN(wantARN)
			switch {
			case tc.wantEntry == nil && (ok || len(res.Supplement.OIDCProviders) > 0):
				t.Fatalf("unexpected entry %+v", res.Supplement.OIDCProviders)
			case tc.wantEntry != nil && (!ok || p.Exists != *tc.wantEntry):
				t.Fatalf("entry = %+v, %v; want exists=%v", p, ok, *tc.wantEntry)
			case tc.wantEntry != nil && *tc.wantEntry && strings.Join(p.ClientIDList, ",") != "a,sts.amazonaws.com":
				t.Fatalf("client_id_list = %v", p.ClientIDList)
			}
		})
	}
}

func TestCollectOIDCProviderSavedFiles(t *testing.T) {
	const (
		endpoint = "https://OIDC.gr7.cn-north-1.eks.amazonaws.com.cn"
		wantARN  = "arn:aws-cn:iam::123456789012:oidc-provider/oidc.eks.cn-north-1.amazonaws.com.cn/id/ABC"
	)
	getOut := func(url string) map[string]any {
		return map[string]any{"Url": url, "ClientIDList": []any{"sts.amazonaws.com"}, "ThumbprintList": []any{"CANARY-THUMBPRINT"}}
	}
	list := func(arns ...string) map[string]any {
		var items []any
		for _, a := range arns {
			items = append(items, map[string]any{"Arn": a})
		}
		return map[string]any{"OpenIDConnectProviderList": items}
	}
	other := "arn:aws-cn:iam::123456789012:oidc-provider/oidc.eks.cn-north-1.amazonaws.com.cn/id/OTHER"
	for _, tc := range []struct {
		name       string
		files      map[string]any
		wantStatus string
		wantReason string
		wantEntry  *bool
	}{
		{"get output", map[string]any{"oidc-provider.json": getOut("oidc.eks.cn-north-1.amazonaws.com.cn/id/ABC")}, observation.AWSStatusComplete, "", boolp(true)},
		{"get output among others", map[string]any{"oidc-providers/a.json": getOut("oidc.eks.cn-north-1.amazonaws.com.cn/id/OTHER"), "oidc-providers/b.json": getOut("oidc.eks.cn-north-1.amazonaws.com.cn/id/ABC")}, observation.AWSStatusComplete, "", boolp(true)},
		{"not in the account's list", map[string]any{"list-open-id-connect-providers.json": list(other)}, observation.AWSStatusComplete, "", boolp(false)},
		{"listed without details", map[string]any{"list-open-id-connect-providers.json": list(strings.ToUpper(wantARN))}, observation.AWSStatusNotCollected, "saved_oidc_provider_details_missing", nil},
		{"only another cluster's provider", map[string]any{"oidc-provider.json": getOut("oidc.eks.cn-north-1.amazonaws.com.cn/id/OTHER")}, observation.AWSStatusNotCollected, "saved_oidc_provider_missing", nil},
		{"malformed list", map[string]any{"list-open-id-connect-providers.json": map[string]any{"Providers": []any{}}}, observation.AWSStatusError, "list_open_id_connect_providers_malformed", nil},
		{"no files", nil, observation.AWSStatusNotCollected, "saved_file_not_present", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			writeRawFile(t, dir, "describe-cluster.json", mustJSON(t, map[string]any{"cluster": map[string]any{
				"name": "oidc", "arn": "arn:aws-cn:eks:cn-north-1:123456789012:cluster/oidc", "endpoint": endpoint,
				"identity": map[string]any{"oidc": map[string]any{"issuer": "https://oidc.eks.cn-north-1.amazonaws.com.cn/id/ABC"}},
			}}))
			for rel, v := range tc.files {
				writeRawFile(t, dir, rel, mustJSON(t, v))
			}
			res, err := Collect(context.Background(), Options{Snapshot: testSnapshot("k8s:oidc"), ExpectedEndpoint: endpoint, InputDir: dir})
			if err != nil {
				t.Fatalf("Collect: %v", err)
			}
			st := res.Supplement.SectionStatus(observation.AWSSectionOIDCProviders)
			if st.Status != tc.wantStatus || st.Reason != tc.wantReason {
				t.Fatalf("oidc_providers = %+v, want %s %q", st, tc.wantStatus, tc.wantReason)
			}
			p, ok := res.Supplement.FindOIDCProviderByARN(wantARN)
			if tc.wantEntry == nil {
				if ok || len(res.Supplement.OIDCProviders) > 0 {
					t.Fatalf("unexpected entry %+v", res.Supplement.OIDCProviders)
				}
			} else if !ok || p.Exists != *tc.wantEntry {
				t.Fatalf("entry = %+v, %v; want exists=%v", p, ok, *tc.wantEntry)
			}
			raw, _ := wire.Canonical(res.Doc)
			if strings.Contains(string(raw), "CANARY") {
				t.Fatalf("thumbprints leaked: %s", raw)
			}
		})
	}
}

// Without an EKS endpoint to match (a tunnel, a proxy, or no recorded
// API server at all) the collection does not abort: the cluster section is
// kept and every section that depends on the match is NOT_COLLECTED
// (cluster_endpoint_unverified), without calling AWS for them.
func TestCollectEndpointUnverifiableKeepsClusterOnly(t *testing.T) {
	const endpoint = "https://TUN.gr7.ap-northeast-2.eks.amazonaws.com"
	cluster := map[string]any{"cluster": map[string]any{
		"name": "tun", "arn": "arn:aws:eks:ap-northeast-2:123456789012:cluster/tun", "endpoint": endpoint,
		"identity": map[string]any{"oidc": map[string]any{"issuer": "https://oidc.eks.ap-northeast-2.amazonaws.com/id/TUN"}},
	}}
	check := func(t *testing.T, res *Result, wantCheck string) {
		t.Helper()
		if res.EndpointCheck != wantCheck {
			t.Fatalf("EndpointCheck = %q, want %q", res.EndpointCheck, wantCheck)
		}
		if !res.Supplement.HasCompleteSection(observation.AWSSectionCluster) || res.Supplement.Cluster == nil {
			t.Fatalf("cluster section not kept: %+v", res.Supplement.SectionStatus(observation.AWSSectionCluster))
		}
		for _, sec := range endpointDependentSections {
			if st := res.Supplement.SectionStatus(sec); st.Status != observation.AWSStatusNotCollected || st.Reason != "cluster_endpoint_unverified" {
				t.Fatalf("%s = %+v, want NOT_COLLECTED cluster_endpoint_unverified", sec, st)
			}
		}
	}
	snap := func() *observation.Snapshot {
		return completeCollections(testSnapshot("k8s:tun", "arn:aws:iam::123456789012:role/irsa"))
	}
	for _, tc := range []struct{ name, expected, want string }{
		{"tunnel", "https://127.0.0.1:6443", EndpointNotEKS},
		{"proxy", "https://k8s-proxy.example.com/clusters/tun", EndpointNotEKS},
		{"no recorded server", "", EndpointAbsent},
	} {
		t.Run("live "+tc.name, func(t *testing.T) {
			runner := &fakeRunner{fn: func(args []string) ([]byte, error) {
				if strings.Join(args[:2], " ") == "eks describe-cluster" {
					return json.Marshal(cluster)
				}
				t.Fatalf("AWS called for a dependent section: %v", args)
				return nil, nil
			}}
			res, err := Collect(context.Background(), Options{Snapshot: snap(), ClusterName: "tun", ExpectedEndpoint: tc.expected, Runner: runner})
			if err != nil {
				t.Fatalf("Collect: %v", err)
			}
			check(t, res, tc.want)
		})
		t.Run("saved "+tc.name, func(t *testing.T) {
			dir := t.TempDir()
			writeRawFile(t, dir, "describe-cluster.json", mustJSON(t, cluster))
			writeRawFile(t, dir, "list-access-entries.json", mustJSON(t, map[string]any{"accessEntries": []any{}}))
			writeRawFile(t, dir, "list-pod-identity-associations.json", mustJSON(t, map[string]any{"associations": []any{}}))
			writeRawFile(t, dir, "iam-roles/irsa.json", mustJSON(t, map[string]any{"Role": map[string]any{"RoleName": "irsa", "Arn": "arn:aws:iam::123456789012:role/irsa", "AssumeRolePolicyDocument": testTrustPolicy()}}))
			writeRawFile(t, dir, "list-open-id-connect-providers.json", mustJSON(t, map[string]any{"OpenIDConnectProviderList": []any{}}))
			res, err := Collect(context.Background(), Options{Snapshot: snap(), ExpectedEndpoint: tc.expected, InputDir: dir})
			if err != nil {
				t.Fatalf("Collect: %v", err)
			}
			check(t, res, tc.want)
		})
	}

	// two different EKS hosts are still a mismatch that stops the collection
	dir := t.TempDir()
	writeRawFile(t, dir, "describe-cluster.json", mustJSON(t, cluster))
	if _, err := Collect(context.Background(), Options{Snapshot: snap(), ExpectedEndpoint: "https://OTHER.gr7.ap-northeast-2.eks.amazonaws.com", InputDir: dir}); err == nil || !strings.Contains(err.Error(), "aws_cluster_endpoint_mismatch") {
		t.Fatalf("EKS host mismatch: err = %v", err)
	}
	if _, err := Collect(context.Background(), Options{Snapshot: snap(), ExpectedEndpoint: "not a url", InputDir: dir}); err == nil || !strings.Contains(err.Error(), "aws_expected_endpoint_invalid") {
		t.Fatalf("invalid expected endpoint: err = %v", err)
	}
	for _, tc := range []struct {
		url  string
		want bool
	}{
		{"https://ABC.gr7.ap-northeast-2.eks.amazonaws.com", true},
		{"https://abc.cn-north-1.eks.amazonaws.com.cn:443/", true},
		{"https://eks.amazonaws.com", false},
		{"https://127.0.0.1:6443", false},
		{"https://abc.eks.amazonaws.com.evil.example", false},
	} {
		if got := IsEKSEndpoint(tc.url); got != tc.want {
			t.Errorf("IsEKSEndpoint(%q) = %v, want %v", tc.url, got, tc.want)
		}
	}
}

func boolp(b bool) *bool { return &b }
