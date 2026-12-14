package engine

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
	"github.com/kubeseek-project/kubeseek/engine/internal/catalog"
	"github.com/kubeseek-project/kubeseek/engine/internal/connection"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
	"github.com/kubeseek-project/kubeseek/engine/internal/operators"
)

const testIRSARoleARN = "arn:aws:iam::123456789012:role/eks-app-role"

func eksIRSACluster(t *testing.T, extra ...any) *observation.Context {
	t.Helper()
	node := synObj("v1", "Node", "", "ip-10-0-1-10.ec2.internal", map[string]any{
		"spec": map[string]any{"providerID": "aws:///us-east-1a/i-0123456789abcdef0"},
		"status": map[string]any{
			"addresses":   []any{map[string]any{"type": "InternalIP", "address": "10.0.1.10"}},
			"allocatable": map[string]any{"pods": "110", "cpu": "4", "memory": "8Gi"},
			"nodeInfo":    map[string]any{"containerRuntimeVersion": "containerd://1.7.0", "operatingSystem": "linux"},
			"conditions":  []any{map[string]any{"type": "Ready", "status": "True"}},
		},
	}, map[string]any{"eks.amazonaws.com/nodegroup": "ng-1"})
	defaultNS := synObj("v1", "Namespace", "", "default", map[string]any{}, map[string]any{"kubernetes.io/metadata.name": "default"})
	apiSvc := synObj("v1", "Service", "default", "kubernetes", map[string]any{
		"spec": map[string]any{
			"clusterIP": "10.96.0.1",
			"ports":     []any{map[string]any{"name": "https", "port": wire.NewInt(443), "protocol": "TCP", "targetPort": wire.NewInt(6443)}},
		},
	}, nil)
	apiEP := synObj("v1", "Endpoints", "default", "kubernetes", map[string]any{
		"subsets": []any{map[string]any{
			"addresses": []any{map[string]any{"ip": "10.0.1.1"}},
			"ports":     []any{map[string]any{"name": "https", "port": wire.NewInt(6443), "protocol": "TCP"}},
		}},
	}, nil)
	ns := synObj("v1", "Namespace", "", "app", map[string]any{}, map[string]any{"kubernetes.io/metadata.name": "app"})
	irsaSA := synObj("v1", "ServiceAccount", "app", "irsa-sa", map[string]any{
		"metadata": map[string]any{
			"annotations": map[string]any{"eks.amazonaws.com/role-arn": testIRSARoleARN},
		},
		"automountServiceAccountToken": false,
	}, nil)
	plainSA := synObj("v1", "ServiceAccount", "app", "attacker-sa", map[string]any{}, nil)
	attackerPod := synPod("app", "attacker", "ip-10-0-1-10.ec2.internal", "attacker-sa", "10.244.0.5")
	rows := []any{node, defaultNS, apiSvc, apiEP, ns, irsaSA, plainSA, attackerPod}
	rows = append(rows, extra...)
	return synSnapshot(t, []string{
		"K8S::Node", "K8S::Pod", "K8S::Namespace", "K8S::ServiceAccount",
		"K8S::Service", "K8S::Endpoints", "K8S::CustomResourceDefinition",
		"K8S::Role", "K8S::ClusterRole", "K8S::RoleBinding", "K8S::ClusterRoleBinding",
		"K8S::NetworkPolicy", "K8S::ValidatingAdmissionPolicy", "K8S::ValidatingAdmissionPolicyBinding",
		"K8S::MutatingAdmissionPolicy", "K8S::MutatingAdmissionPolicyBinding",
		"K8S::ValidatingWebhookConfiguration", "K8S::MutatingWebhookConfiguration",
		"K8S::ResourceQuota", "K8S::LimitRange",
	}, rows...)
}

func irsaPod(name, sa, audience string, mountInSecondContainerOnly bool) map[string]any {
	pod := synPod("app", name, "ip-10-0-1-10.ec2.internal", sa, "10.244.0.20")
	spec := pod["properties"].(map[string]any)["spec"].(map[string]any)
	vol := map[string]any{
		"name": "aws-iam-token",
		"projected": map[string]any{
			"sources": []any{
				map[string]any{
					"serviceAccountToken": map[string]any{
						"audience":          audience,
						"expirationSeconds": wire.NewInt(86400),
						"path":              "token",
					},
				},
			},
		},
	}
	spec["volumes"] = append(spec["volumes"].([]any), vol)
	mount := map[string]any{
		"name":      "aws-iam-token",
		"mountPath": "/var/run/secrets/eks.amazonaws.com/serviceaccount",
		"readOnly":  true,
	}
	cs := spec["containers"].([]any)
	if mountInSecondContainerOnly {
		sidecar := map[string]any{
			"name":         "aws-sidecar",
			"image":        "app:latest",
			"volumeMounts": []any{mount},
		}
		spec["containers"] = append(cs, sidecar)
		st, _ := pod["properties"].(map[string]any)["status"].(map[string]any)
		css, _ := st["containerStatuses"].([]any)
		st["containerStatuses"] = append(css, map[string]any{
			"name": "aws-sidecar", "ready": true, "started": true, "state": map[string]any{"running": map[string]any{}},
		})
	} else {
		c0 := cs[0].(map[string]any)
		c0["volumeMounts"] = append(c0["volumeMounts"].([]any), mount)
	}
	return pod
}

func roleGrant(name, apiGroup, resource, verb string) []any {
	role := synObj("rbac.authorization.k8s.io/v1", "Role", "app", name, map[string]any{
		"rules": []any{map[string]any{
			"apiGroups": []any{apiGroup},
			"resources": []any{resource},
			"verbs":     []any{verb},
		}},
	}, nil)
	rb := synObj("rbac.authorization.k8s.io/v1", "RoleBinding", "app", name, map[string]any{
		"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": name},
		"subjects": []any{map[string]any{"kind": "ServiceAccount", "namespace": "app", "name": "attacker-sa"}},
	}, nil)
	return []any{role, rb}
}

func assertCloudIdentityProjection(t *testing.T, pr *PathRun, pathLabel string) {
	t.Helper()
	var projected []connection.Projected
	for _, mr := range pr.Models {
		for _, c := range mr.Candidates {
			if !c.Witness() {
				continue
			}
			steps := make([][2]string, len(c.Steps))
			for i, st := range c.Steps {
				steps[i] = [2]string{st.Step, st.Action}
			}
			projected = append(projected, connection.Project(connection.Witness{
				EffectKey: "CLOUD_WEB_IDENTITY_TOKEN_OBTAINED",
				Choices:   c.Choices,
				Steps:     steps,
			})...)
		}
	}
	if len(projected) == 0 {
		t.Fatalf("%s produced no projected connections", pathLabel)
	}
	foundTarget := false
	for _, p := range projected {
		if p.Status != connection.Verifiable {
			t.Fatalf("%s unverifiable projection: %+v", pathLabel, p)
		}
		tgt, _ := p.Object["target"].(map[string]any)
		if tgt["kind"] == "CloudIdentity" && tgt["id"] == testIRSARoleARN && tgt["provider"] == "aws" && tgt["mechanism"] == "eks_irsa" && tgt["service_account_uid"] != "" {
			foundTarget = true
		}
	}
	if !foundTarget {
		t.Fatalf("%s expected CloudIdentity target %s, got %+v", pathLabel, testIRSARoleARN, projected)
	}
}

func TestKubeSeek072IRSAExistingPodP001(t *testing.T) {
	// Mounted sts.amazonaws.com projected volume -> TRUE
	oc := eksIRSACluster(t, irsaPod("irsa-app", "irsa-sa", "sts.amazonaws.com", false))
	pr := runPathAll(t, oc, "KubeSeek-072", "p001")
	if pr.Result.Value != evaluate.True {
		t.Fatalf("p001 with sts.amazonaws.com mount: got %s (%v)", pr.Result.Value.Letter(), stepOutcomes(pr))
	}
	assertCloudIdentityProjection(t, pr, "p001")

	// Another audience (e.g. "vault") -> UNKNOWN: the SA may set it with
	// eks.amazonaws.com/audience (not collected) and the role's OIDC provider
	// may accept it
	ocWrongAud := eksIRSACluster(t, irsaPod("irsa-app", "irsa-sa", "vault", false))
	pr = runPathAll(t, ocWrongAud, "KubeSeek-072", "p001")
	if pr.Result.Value != evaluate.Unknown {
		t.Fatalf("p001 wrong audience: got %s (%v)", pr.Result.Value.Letter(), stepOutcomes(pr))
	}

	// Container isolation: only sidecar mounts aws-iam-token; app container must NOT appear as source
	ocMulti := eksIRSACluster(t, irsaPod("multi-app", "irsa-sa", "sts.amazonaws.com", true))
	pr = runPathAll(t, ocMulti, "KubeSeek-072", "p001")
	if pr.Result.Value != evaluate.True {
		t.Fatalf("p001 multi-container: got %s (%v)", pr.Result.Value.Letter(), stepOutcomes(pr))
	}
	for _, mr := range pr.Models {
		for _, c := range mr.Candidates {
			if !c.Witness() {
				continue
			}
			entry, _ := c.Choices["entry"].(map[string]any)
			ex, _ := entry["execution"].(map[string]any)
			cr, _ := ex["container_ref"].(map[string]any)
			if cr["name"] != "aws-sidecar" {
				t.Fatalf("p001 witness matched non-mounting container %v", cr["name"])
			}
		}
	}

	// Incomplete ServiceAccount collection -> UNKNOWN (never false F)
	ocIncomplete := eksIRSACluster(t)
	ocIncomplete.Snapshot.Collections["K8S::ServiceAccount"].Status = "partial"
	pr = runPathAll(t, ocIncomplete, "KubeSeek-072", "p001")
	if pr.Result.Value != evaluate.Unknown {
		t.Fatalf("p001 incomplete SA collection: got %s, want U", pr.Result.Value.Letter())
	}

	// subPathExpr on projected token volume mount -> UNKNOWN (never false T)
	podExpr := irsaPod("irsa-subpathexpr", "irsa-sa", "sts.amazonaws.com", false)
	csExpr := podExpr["properties"].(map[string]any)["spec"].(map[string]any)["containers"].([]any)
	vmsExpr := csExpr[0].(map[string]any)["volumeMounts"].([]any)
	vmsExpr[len(vmsExpr)-1].(map[string]any)["subPathExpr"] = "$(TOKEN_FILE)"
	pr = runPathAll(t, eksIRSACluster(t, podExpr), "KubeSeek-072", "p001")
	if pr.Result.Value != evaluate.Unknown {
		t.Fatalf("p001 subPathExpr mount: got %s, want U (%v)", pr.Result.Value.Letter(), stepOutcomes(pr))
	}

	// Container in Waiting / unconfirmed run state -> UNKNOWN (never false T)
	podWaiting := irsaPod("irsa-waiting", "irsa-sa", "sts.amazonaws.com", false)
	waitName := podWaiting["properties"].(map[string]any)["spec"].(map[string]any)["containers"].([]any)[0].(map[string]any)["name"]
	podWaiting["properties"].(map[string]any)["status"] = map[string]any{
		"phase": "Pending",
		"containerStatuses": []any{map[string]any{
			"name": waitName, "ready": false, "started": false,
			"state": map[string]any{"waiting": map[string]any{"reason": "ImagePullBackOff"}},
		}},
	}
	pr = runPathAll(t, eksIRSACluster(t, podWaiting), "KubeSeek-072", "p001")
	if pr.Result.Value != evaluate.Unknown {
		t.Fatalf("p001 waiting container: got %s, want U (%v)", pr.Result.Value.Letter(), stepOutcomes(pr))
	}

	// Deprecated spec.serviceAccount alias (without serviceAccountName) -> TRUE
	podLegacySA := irsaPod("irsa-legacy-sa", "irsa-sa", "sts.amazonaws.com", false)
	specLegacy := podLegacySA["properties"].(map[string]any)["spec"].(map[string]any)
	delete(specLegacy, "serviceAccountName")
	specLegacy["serviceAccount"] = "irsa-sa"
	pr = runPathAll(t, eksIRSACluster(t, podLegacySA), "KubeSeek-072", "p001")
	if pr.Result.Value != evaluate.True {
		t.Fatalf("p001 spec.serviceAccount alias: got %s, want T (%v)", pr.Result.Value.Letter(), stepOutcomes(pr))
	}

	// Mirror Pod without ServiceAccount must not inherit default SA's IRSA binding -> FALSE
	defaultIRSASA := synObj("v1", "ServiceAccount", "app", "default", map[string]any{
		"metadata": map[string]any{"annotations": map[string]any{"eks.amazonaws.com/role-arn": testIRSARoleARN}},
	}, nil)
	mirrorPod := irsaPod("static-mirror", "", "sts.amazonaws.com", false)
	mProps := mirrorPod["properties"].(map[string]any)
	mProps["metadata"] = map[string]any{"annotations": map[string]any{"kubernetes.io/config.mirror": "mirror-hash"}}
	delete(mProps["spec"].(map[string]any), "serviceAccountName")
	pr = runPathAll(t, eksIRSACluster(t, defaultIRSASA, mirrorPod), "KubeSeek-072", "p001")
	if pr.Result.Value != evaluate.False {
		t.Fatalf("p001 mirror pod without SA: got %s, want F (%v)", pr.Result.Value.Letter(), stepOutcomes(pr))
	}
}

func TestKubeSeek072IRSATokenRequestP002(t *testing.T) {
	// Without serviceaccounts/token create -> FALSE
	pr := runPathAll(t, eksIRSACluster(t), "KubeSeek-072", "p002")
	if pr.Result.Value != evaluate.False {
		t.Fatalf("p002 without grant: got %s (%v)", pr.Result.Value.Letter(), stepOutcomes(pr))
	}

	// With serviceaccounts/token create -> TRUE
	oc := eksIRSACluster(t, roleGrant("mint-token", "", "serviceaccounts/token", "create")...)
	pr = runPathAll(t, oc, "KubeSeek-072", "p002")
	if pr.Result.Value != evaluate.True {
		t.Fatalf("p002 with grant: got %s (%v)", pr.Result.Value.Letter(), stepOutcomes(pr))
	}
	assertCloudIdentityProjection(t, pr, "p002")
}

func TestKubeSeek072IRSACreatePodP003(t *testing.T) {
	// Without pods create -> FALSE
	pr := runPathAll(t, eksIRSACluster(t), "KubeSeek-072", "p003")
	if pr.Result.Value != evaluate.False {
		t.Fatalf("p003 without grant: got %s (%v)", pr.Result.Value.Letter(), stepOutcomes(pr))
	}

	// With pods create -> TRUE (even though irsa-sa has automountServiceAccountToken: false)
	oc := eksIRSACluster(t, roleGrant("create-pods", "", "pods", "create")...)
	pr = runPathAll(t, oc, "KubeSeek-072", "p003")
	if pr.Result.Value != evaluate.True {
		t.Fatalf("p003 with grant: got %s (%v)", pr.Result.Value.Letter(), stepOutcomes(pr))
	}
	assertCloudIdentityProjection(t, pr, "p003")
	// Proposal must only mount the cloud web identity token volume (no unneeded kube-root-ca.crt / kubeseek-token)
	for _, mr := range pr.Models {
		for _, c := range mr.Candidates {
			if !c.Witness() {
				continue
			}
			prop, _ := c.Choices["s01.proposal"].(map[string]any)
			body, _ := prop["body"].(map[string]any)
			spec, _ := body["spec"].(map[string]any)
			vols, _ := spec["volumes"].([]any)
			if len(vols) != 1 || vols[0].(map[string]any)["name"] != "kubeseek-cloud-web-identity" {
				t.Fatalf("p003 proposal volumes = %v, want only kubeseek-cloud-web-identity", vols)
			}
		}
	}
}

func TestKubeSeek072IRSACreateControllerP004(t *testing.T) {
	// Without controller create -> FALSE
	pr := runPathAll(t, eksIRSACluster(t), "KubeSeek-072", "p004")
	if pr.Result.Value != evaluate.False {
		t.Fatalf("p004 without grant: got %s (%v)", pr.Result.Value.Letter(), stepOutcomes(pr))
	}

	// With deployments create -> TRUE
	oc := eksIRSACluster(t, roleGrant("create-deploys", "apps", "deployments", "create")...)
	pr = runPathAll(t, oc, "KubeSeek-072", "p004")
	if pr.Result.Value != evaluate.True {
		t.Fatalf("p004 with grant: got %s (%v)", pr.Result.Value.Letter(), stepOutcomes(pr))
	}
	assertCloudIdentityProjection(t, pr, "p004")
}

func TestKubeSeek072IRSAExecInPodP005(t *testing.T) {
	// With pods/exec create targeting Pod WITH sts.amazonaws.com projected volume -> TRUE
	extra := append([]any{irsaPod("irsa-app", "irsa-sa", "sts.amazonaws.com", false)}, roleGrant("exec-pods", "", "pods/exec", "create")...)
	pr := runPathAll(t, eksIRSACluster(t, extra...), "KubeSeek-072", "p005")
	if pr.Result.Value != evaluate.True {
		t.Fatalf("p005 with grant and mounted token: got %s (%v)", pr.Result.Value.Letter(), stepOutcomes(pr))
	}
	assertCloudIdentityProjection(t, pr, "p005")

	// With pods/exec create targeting Pod WITHOUT sts.amazonaws.com volume -> FALSE
	extraNoToken := append([]any{synPod("app", "irsa-no-token", "ip-10-0-1-10.ec2.internal", "irsa-sa", "10.244.0.21")}, roleGrant("exec-pods", "", "pods/exec", "create")...)
	pr = runPathAll(t, eksIRSACluster(t, extraNoToken...), "KubeSeek-072", "p005")
	if pr.Result.Value != evaluate.False {
		t.Fatalf("p005 without mounted token: got %s (%v)", pr.Result.Value.Letter(), stepOutcomes(pr))
	}
}

func TestKubeSeek072IRSATrustPolicyWithAWSSupplement(t *testing.T) {
	const (
		issuer = "https://oidc.eks.us-east-1.amazonaws.com/id/EXAMPLED123"
		fedARN = "arn:aws:iam::123456789012:oidc-provider/oidc.eks.us-east-1.amazonaws.com/id/EXAMPLED123"
		subKey = "oidc.eks.us-east-1.amazonaws.com/id/EXAMPLED123:sub"
		audKey = "oidc.eks.us-east-1.amazonaws.com/id/EXAMPLED123:aud"
	)
	withTrust := func(subPattern string) *observation.Context {
		oc := eksIRSACluster(t, irsaPod("irsa-app", "irsa-sa", "sts.amazonaws.com", false))
		oc.AttachAWSSupplement(&observation.AWSSupplement{
			ClusterID:        oc.Snapshot.ClusterID,
			SHA256:           "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			CollectionSource: observation.AWSSourceCLI,
			Collections: map[string]observation.AWSCollectionStatus{
				observation.AWSSectionCluster:       {Status: observation.AWSStatusComplete},
				observation.AWSSectionAccessEntries: {Status: observation.AWSStatusComplete},
				observation.AWSSectionIAMRoles:      {Status: observation.AWSStatusComplete},
			},
			Cluster: &observation.AWSClusterInfo{
				Name:       "eks-test",
				OIDCIssuer: issuer,
			},
			IAMRoles: []observation.AWSIAMRole{
				{
					RoleName: "eks-app-role",
					ARN:      testIRSARoleARN,
					AssumeRolePolicyDocument: map[string]any{
						"Version": "2012-10-17",
						"Statement": []any{
							map[string]any{
								"Effect":    "Allow",
								"Principal": map[string]any{"Federated": fedARN},
								"Action":    "sts:AssumeRoleWithWebIdentity",
								"Condition": map[string]any{
									"StringEquals": map[string]any{
										audKey: "sts.amazonaws.com",
										subKey: subPattern,
									},
								},
							},
						},
					},
				},
			},
		})
		return oc
	}

	// Trust policy allows app/irsa-sa -> TRUE
	prAllow := runPathAll(t, withTrust("system:serviceaccount:app:irsa-sa"), "KubeSeek-072", "p001")
	if prAllow.Result.Value != evaluate.True {
		t.Fatalf("p001 with allowing trust policy: got %s (%v)", prAllow.Result.Value.Letter(), stepOutcomes(prAllow))
	}

	// Trust policy only allows a different SA -> FALSE (p001 and p002)
	prDeny := runPathAll(t, withTrust("system:serviceaccount:app:different-sa"), "KubeSeek-072", "p001")
	if prDeny.Result.Value != evaluate.False {
		t.Fatalf("p001 with mismatched trust policy: got %s (%v)", prDeny.Result.Value.Letter(), stepOutcomes(prDeny))
	}

	ocP002Deny := eksIRSACluster(t, roleGrant("mint-token", "", "serviceaccounts/token", "create")...)
	ocP002Deny.AttachAWSSupplement(withTrust("system:serviceaccount:app:different-sa").AWSSupplement)
	prP002Deny := runPathAll(t, ocP002Deny, "KubeSeek-072", "p002")
	if prP002Deny.Result.Value != evaluate.False {
		t.Fatalf("p002 with mismatched trust policy: got %s (%v)", prP002Deny.Result.Value.Letter(), stepOutcomes(prP002Deny))
	}

	// Trust policy with unobservable aws:SourceIp condition -> UNKNOWN: the
	// read trust policy decides the role, so it is neither denied to FALSE
	// nor claimed TRUE.
	ocUnobs := withTrust("system:serviceaccount:app:irsa-sa")
	stmt0 := ocUnobs.AWSSupplement.IAMRoles[0].AssumeRolePolicyDocument["Statement"].([]any)[0].(map[string]any)
	stmt0["Condition"].(map[string]any)["IpAddress"] = map[string]any{"aws:SourceIp": "10.0.0.0/8"}
	prUnobs := runPathAll(t, ocUnobs, "KubeSeek-072", "p001")
	if prUnobs.Result.Value != evaluate.Unknown {
		t.Fatalf("p001 with unobservable aws:SourceIp condition: got %s, want U (%v)", prUnobs.Result.Value.Letter(), stepOutcomes(prUnobs))
	}
}

// TestManagedEKSAuthorizationEndToEnd exercises the full engine execution
// pipeline (including model reuse, refutation cover, and assumption tracking)
// on a managed EKS cluster where kube-apiserver --authorization-mode is absent.
func TestManagedEKSAuthorizationEndToEnd(t *testing.T) {
	managedEKS := func(extra ...any) *observation.Context {
		node := synObj("v1", "Node", "", "ip-10-0-1-10.ec2.internal", map[string]any{
			"spec": map[string]any{"providerID": "aws:///us-east-1a/i-0123456789abcdef0"},
			"status": map[string]any{
				"addresses":   []any{map[string]any{"type": "InternalIP", "address": "10.0.1.10"}},
				"allocatable": map[string]any{"pods": "110", "cpu": "4", "memory": "8Gi"},
				"nodeInfo":    map[string]any{"containerRuntimeVersion": "containerd://1.7.0", "operatingSystem": "linux"},
				"conditions":  []any{map[string]any{"type": "Ready", "status": "True"}},
			},
		}, map[string]any{"eks.amazonaws.com/nodegroup": "ng-1"})
		defaultNS := synObj("v1", "Namespace", "", "default", map[string]any{}, map[string]any{"kubernetes.io/metadata.name": "default"})
		apiSvc := synObj("v1", "Service", "default", "kubernetes", map[string]any{
			"spec": map[string]any{
				"clusterIP": "10.96.0.1",
				"ports":     []any{map[string]any{"name": "https", "port": wire.NewInt(443), "protocol": "TCP", "targetPort": wire.NewInt(6443)}},
			},
		}, nil)
		apiEP := synObj("v1", "Endpoints", "default", "kubernetes", map[string]any{
			"subsets": []any{map[string]any{
				"addresses": []any{map[string]any{"ip": "10.0.1.1"}},
				"ports":     []any{map[string]any{"name": "https", "port": wire.NewInt(6443), "protocol": "TCP"}},
			}},
		}, nil)
		ns := synObj("v1", "Namespace", "", "app", map[string]any{}, map[string]any{"kubernetes.io/metadata.name": "app"})
		sa := synObj("v1", "ServiceAccount", "app", "attacker-sa", map[string]any{}, nil)
		irsaSA := synObj("v1", "ServiceAccount", "app", "irsa-sa", map[string]any{
			"metadata":                     map[string]any{"annotations": map[string]any{"eks.amazonaws.com/role-arn": testIRSARoleARN}},
			"automountServiceAccountToken": false,
		}, nil)
		pod := synPod("app", "attacker", "ip-10-0-1-10.ec2.internal", "attacker-sa", "10.244.0.5")
		secret := synObj("v1", "Secret", "app", "db-cred", map[string]any{"type": "Opaque"}, nil)
		rows := append([]any{node, defaultNS, apiSvc, apiEP, ns, sa, irsaSA, pod, secret}, extra...)
		// Managed EKS: components.process_arguments is NOT collectable (nil deletes default)
		return synSnapshotWith(t, []string{
			"K8S::Node", "K8S::Pod", "K8S::Namespace", "K8S::ServiceAccount", "K8S::Secret",
			"K8S::Service", "K8S::Endpoints", "K8S::CustomResourceDefinition",
			"K8S::Role", "K8S::ClusterRole", "K8S::RoleBinding", "K8S::ClusterRoleBinding",
			"K8S::NetworkPolicy", "K8S::ValidatingAdmissionPolicy", "K8S::ValidatingAdmissionPolicyBinding",
			"K8S::MutatingAdmissionPolicy", "K8S::MutatingAdmissionPolicyBinding",
			"K8S::ValidatingWebhookConfiguration", "K8S::MutatingWebhookConfiguration",
			"K8S::ResourceQuota", "K8S::LimitRange",
		}, map[string]any{"components.process_arguments": nil}, rows...)
	}

	runMode := func(oc *observation.Context, mode, def, path string) *PathRun {
		cat, err := catalog.Load(nil)
		if err != nil {
			t.Fatal(err)
		}
		sp := filepath.Join(t.TempDir(), "sel.json")
		if err := os.WriteFile(sp, []byte(`{"mode":"KEYS","keys":[{"definition_ref":"builtin:`+def+`","path_id":"`+path+`"}]}`), 0o600); err != nil {
			t.Fatal(err)
		}
		sel, err := cat.ResolveSelection(sp)
		if err != nil {
			t.Fatal(err)
		}
		plan, err := LoadModelPlan()
		if err != nil {
			t.Fatal(err)
		}
		models, err := ResolveModels(mode, plan)
		if err != nil {
			t.Fatal(err)
		}
		r, err := Execute(context.Background(), oc, cat, sel, Options{
			Models: models, Started: time.Now(), ModelPlan: plan, MaxCandidates: 256,
		})
		if err != nil {
			t.Fatal(err)
		}
		return r.Definitions[0].Paths[0]
	}

	// 1. Unprivileged SA on managed EKS (KubeSeek-015/p001 Secret read):
	//    NONE must stay U; AUTO (GENERAL+VULNERABLE) must confirm F with EKS_AUTHORIZER_CHAIN_DEFAULT
	ocUnpriv := managedEKS()
	prNone := runMode(ocUnpriv, "NONE", "KubeSeek-015", "p001")
	if prNone.Result.Value != evaluate.Unknown {
		t.Fatalf("managed EKS NONE KubeSeek-015/p001: got %s, want U", prNone.Result.Value.Letter())
	}
	prAuto := runMode(ocUnpriv, "AUTO", "KubeSeek-015", "p001")
	if prAuto.Result.Value != evaluate.False {
		t.Fatalf("managed EKS AUTO KubeSeek-015/p001: got %s (%v), want F", prAuto.Result.Value.Letter(), stepOutcomes(prAuto))
	}
	hasEKSAsm := false
	for _, a := range prAuto.Result.Assumptions {
		if a == operators.EKSAuthorizerChainDefault {
			hasEKSAsm = true
		}
	}
	if !hasEKSAsm {
		t.Fatalf("managed EKS AUTO KubeSeek-015/p001 missing %s in result assumptions: %v (reason=%s models=%d m0=%+v steps=%v)",
			operators.EKSAuthorizerChainDefault, prAuto.Result.Assumptions, prAuto.Result.Reason, len(prAuto.Models), prAuto.Models[0].Result, stepOutcomes(prAuto))
	}

	// 2. Privileged SA on managed EKS (RBAC grants secrets get):
	//    BOTH NONE and AUTO must be T without needing EKS_AUTHORIZER_CHAIN_DEFAULT
	ocPriv := managedEKS(roleGrant("read-secrets", "", "secrets", "get")...)
	prPrivNone := runMode(ocPriv, "NONE", "KubeSeek-015", "p001")
	if prPrivNone.Result.Value != evaluate.True {
		t.Fatalf("managed EKS NONE privileged KubeSeek-015/p001: got %s, want T", prPrivNone.Result.Value.Letter())
	}
	prPrivAuto := runMode(ocPriv, "AUTO", "KubeSeek-015", "p001")
	if prPrivAuto.Result.Value != evaluate.True {
		t.Fatalf("managed EKS AUTO privileged KubeSeek-015/p001: got %s, want T", prPrivAuto.Result.Value.Letter())
	}

	// 3. Unprivileged SA on managed EKS (KubeSeek-072/p002 IRSA TokenRequest):
	//    NONE must stay U; AUTO must confirm F with EKS_AUTHORIZER_CHAIN_DEFAULT
	pr072None := runMode(ocUnpriv, "NONE", "KubeSeek-072", "p002")
	if pr072None.Result.Value != evaluate.Unknown {
		t.Fatalf("managed EKS NONE KubeSeek-072/p002: got %s, want U", pr072None.Result.Value.Letter())
	}
	pr072Auto := runMode(ocUnpriv, "AUTO", "KubeSeek-072", "p002")
	if pr072Auto.Result.Value != evaluate.False {
		t.Fatalf("managed EKS AUTO KubeSeek-072/p002: got %s, want F", pr072Auto.Result.Value.Letter())
	}
	has072Asm := false
	for _, a := range pr072Auto.Result.Assumptions {
		if a == operators.EKSAuthorizerChainDefault {
			has072Asm = true
		}
	}
	if !has072Asm {
		t.Fatalf("managed EKS AUTO KubeSeek-072/p002 missing %s in result assumptions: %v", operators.EKSAuthorizerChainDefault, pr072Auto.Result.Assumptions)
	}

	// 4. Mixed-row case on managed EKS: 1 Secret denied by EKS_AUTHORIZER_CHAIN_DEFAULT,
	//    1 Secret allowed by RBAC -> TRUE without EKS_AUTHORIZER_CHAIN_DEFAULT.
	roleNamed := synObj("rbac.authorization.k8s.io/v1", "Role", "app", "read-one-secret", map[string]any{
		"rules": []any{map[string]any{
			"apiGroups":     []any{""},
			"resources":     []any{"secrets"},
			"resourceNames": []any{"allowed-cred"},
			"verbs":         []any{"get"},
		}},
	}, nil)
	rbNamed := synObj("rbac.authorization.k8s.io/v1", "RoleBinding", "app", "read-one-secret", map[string]any{
		"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "read-one-secret"},
		"subjects": []any{map[string]any{"kind": "ServiceAccount", "namespace": "app", "name": "attacker-sa"}},
	}, nil)
	allowedSecret := synObj("v1", "Secret", "app", "allowed-cred", map[string]any{"type": "Opaque"}, nil)
	ocMixed := managedEKS(roleNamed, rbNamed, allowedSecret)
	prMixed := runMode(ocMixed, "AUTO", "KubeSeek-015", "p001")
	if prMixed.Result.Value != evaluate.True {
		t.Fatalf("managed EKS mixed-row KubeSeek-015/p001: got %s, want T", prMixed.Result.Value.Letter())
	}
	for _, a := range prMixed.Result.Assumptions {
		if a == operators.EKSAuthorizerChainDefault {
			t.Fatalf("managed EKS mixed-row T witness must not carry %s: %v", operators.EKSAuthorizerChainDefault, prMixed.Result.Assumptions)
		}
	}

	// 5. Full default+cloud catalog invariant check on managed EKS with aws-supplement:
	//    - No NONE verdict may flip (T->F or F->T) under AUTO
	//    - No NONE path may carry EKS_AUTHORIZER_CHAIN_DEFAULT
	//    - Every path decided F under AUTO that was U under NONE MUST record an assumption
	//      (proving no pruning/caching/wrapper silently drops EKS_AUTHORIZER_CHAIN_DEFAULT)
	awsAuthCM := synObj("v1", "ConfigMap", "kube-system", "aws-auth", map[string]any{}, nil)
	ocFull := managedEKS(awsAuthCM, irsaPod("irsa-app", "irsa-sa", "sts.amazonaws.com", false))
	ocFull.Snapshot.Collections["K8S::ConfigMap"] = &observation.Collection{Key: "K8S::ConfigMap", Status: observation.CollectionComplete}
	if cm := ocFull.Snapshot.ByUID[awsAuthCM["uid"].(string)]; cm != nil {
		cm.Supplement = &observation.SupplementItem{Fields: map[string]any{
			"scenarioCapturedAwsAuth": map[string]any{
				"state": "PRESENT",
				"value": map[string]any{
					"profile": "eks-aws-auth/v1",
					"map_roles": []any{map[string]any{
						"rolearn":  "arn:aws:iam::123456789012:role/eks-node-role",
						"username": "system:node:{{EC2PrivateDNSName}}",
						"groups":   []any{"system:bootstrappers", "system:nodes"},
					}},
				},
			},
		}}
	}
	ocFull.AttachAWSSupplement(&observation.AWSSupplement{
		ClusterID:           ocFull.Snapshot.ClusterID,
		SHA256:              "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		CollectionSource:    observation.AWSSourceCLI,
		UnverifiedOnLiveEKS: true,
		Collections: map[string]observation.AWSCollectionStatus{
			observation.AWSSectionCluster:       {Status: observation.AWSStatusComplete},
			observation.AWSSectionAccessEntries: {Status: observation.AWSStatusComplete},
			observation.AWSSectionIAMRoles:      {Status: observation.AWSStatusComplete},
		},
		Cluster: &observation.AWSClusterInfo{
			Name:               "eks-full-test",
			AuthenticationMode: "API_AND_CONFIG_MAP",
			OIDCIssuer:         "https://oidc.eks.us-east-1.amazonaws.com/id/EXAMPLED123",
		},
		AccessEntries: []observation.AWSAccessEntry{{
			PrincipalARN: "arn:aws:iam::123456789012:role/eks-admin",
			Username:     "eks-admin",
			AssociatedPolicies: []observation.AWSAssociatedAccessPolicy{{
				PolicyARN: "arn:aws:eks::aws:cluster-access-policy/AmazonEKSClusterAdminPolicy",
				ScopeType: "cluster",
			}},
		}},
		IAMRoles: []observation.AWSIAMRole{{
			RoleName: "eks-app-role",
			ARN:      testIRSARoleARN,
			AssumeRolePolicyDocument: map[string]any{
				"Version": "2012-10-17",
				"Statement": []any{map[string]any{
					"Effect":    "Allow",
					"Principal": map[string]any{"Federated": "arn:aws:iam::123456789012:oidc-provider/oidc.eks.us-east-1.amazonaws.com/id/EXAMPLED123"},
					"Action":    "sts:AssumeRoleWithWebIdentity",
					"Condition": map[string]any{"StringEquals": map[string]any{
						"oidc.eks.us-east-1.amazonaws.com/id/EXAMPLED123:aud": "sts.amazonaws.com",
						"oidc.eks.us-east-1.amazonaws.com/id/EXAMPLED123:sub": "system:serviceaccount:app:irsa-sa",
					}},
				}},
			},
		}},
	})
	cat, err := catalog.Load(nil)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := LoadModelPlan()
	if err != nil {
		t.Fatal(err)
	}
	sel, err := cat.ResolveSelection("")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cat.ApplyCloudPaths(sel, "auto", "EKS", "aws"); err != nil {
		t.Fatal(err)
	}
	mNone, err := ResolveModels("NONE", plan)
	if err != nil {
		t.Fatal(err)
	}
	mAuto, err := ResolveModels("AUTO", plan)
	if err != nil {
		t.Fatal(err)
	}
	rNone, err := Execute(context.Background(), ocFull, cat, sel, Options{Models: mNone, Started: time.Now(), ModelPlan: plan, MaxCandidates: 64})
	if err != nil {
		t.Fatal(err)
	}
	rAuto, err := Execute(context.Background(), ocFull, cat, sel, Options{Models: mAuto, Started: time.Now(), ModelPlan: plan, MaxCandidates: 64})
	if err != nil {
		t.Fatal(err)
	}
	noneByPath := map[string]*PathRun{}
	for _, d := range rNone.Definitions {
		for _, p := range d.Paths {
			key := d.Selected.Definition.ID + "/" + p.Decl.ID
			noneByPath[key] = p
			for _, a := range p.Result.Assumptions {
				if a == operators.EKSAuthorizerChainDefault {
					t.Errorf("%s: NONE model leaked %s", key, a)
				}
			}
		}
	}
	var checked, flippedUtoF, flippedUtoT int
	for _, d := range rAuto.Definitions {
		for _, p := range d.Paths {
			checked++
			key := d.Selected.Definition.ID + "/" + p.Decl.ID
			np := noneByPath[key]
			if np.Result.Value == evaluate.True && p.Result.Value != evaluate.True {
				t.Errorf("%s: NONE=T regressed to AUTO=%s", key, p.Result.Value.Letter())
			}
			if np.Result.Value == evaluate.False && p.Result.Value != evaluate.False {
				t.Errorf("%s: NONE=F flipped to AUTO=%s", key, p.Result.Value.Letter())
			}
			if np.Result.Value == evaluate.Unknown && p.Result.Value == evaluate.False {
				flippedUtoF++
				if len(p.Result.Assumptions) == 0 {
					t.Errorf("%s: NONE=U -> AUTO=F without any recorded assumption (reason=%s)", key, p.Result.Reason)
				}
			}
			if np.Result.Value == evaluate.Unknown && p.Result.Value == evaluate.True {
				flippedUtoT++
				if len(p.Result.Assumptions) == 0 {
					t.Errorf("%s: NONE=U -> AUTO=T without any recorded assumption (reason=%s)", key, p.Result.Reason)
				}
			}
		}
	}
	if checked != 401 {
		t.Fatalf("expected 401 evaluated paths (382 default + 19 cloud), got %d", checked)
	}
	if flippedUtoF == 0 {
		t.Fatalf("expected managed EKS AUTO to resolve some NONE=U paths to F via EKS_AUTHORIZER_CHAIN_DEFAULT, got 0")
	}
	t.Logf("managed EKS full catalog: paths=%d U->F=%d U->T=%d", checked, flippedUtoF, flippedUtoT)
}
