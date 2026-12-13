package awscollect

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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
	for _, sec := range []string{observation.AWSSectionCluster, observation.AWSSectionAccessEntries, observation.AWSSectionIAMRoles} {
		if !res.Supplement.HasCompleteSection(sec) {
			t.Fatalf("section %s not complete: %+v", sec, res.Supplement.SectionStatus(sec))
		}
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
}

func TestCollectCrossAccountRoleARNMismatchRejected(t *testing.T) {
	runner := &fakeRunner{fn: func(args []string) ([]byte, error) {
		if args[0] == "eks" && args[1] == "describe-cluster" {
			return json.Marshal(map[string]any{"cluster": map[string]any{"name": "shop", "endpoint": "https://a.eks.amazonaws.com"}})
		}
		if args[0] == "eks" && args[1] == "list-access-entries" {
			return json.Marshal(map[string]any{"accessEntries": []any{}})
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
