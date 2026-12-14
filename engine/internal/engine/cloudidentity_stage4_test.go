package engine

import (
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
	"github.com/kubeseek-project/kubeseek/engine/internal/connection"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
)

const (
	testPodIdentityRoleARN = "arn:aws:iam::123456789012:role/eks-pod-identity-role"
	testNodeIAMRoleARN     = "arn:aws:iam::123456789012:role/eks-node-instance-role"
	testInstanceProfileARN = "arn:aws:iam::123456789012:instance-profile/eks-node-profile"
	testEC2InstanceID      = "i-0123456789abcdef0"
)

var stage4Collections = []string{
	"K8S::Node", "K8S::Pod", "K8S::Namespace", "K8S::ServiceAccount",
	"K8S::Service", "K8S::Endpoints", "K8S::CustomResourceDefinition",
	"K8S::Role", "K8S::ClusterRole", "K8S::RoleBinding", "K8S::ClusterRoleBinding",
	"K8S::NetworkPolicy", "K8S::ValidatingAdmissionPolicy", "K8S::ValidatingAdmissionPolicyBinding",
	"K8S::MutatingAdmissionPolicy", "K8S::MutatingAdmissionPolicyBinding",
	"K8S::ValidatingWebhookConfiguration", "K8S::MutatingWebhookConfiguration",
	"K8S::ResourceQuota", "K8S::LimitRange",
}

func int64Ptr(v int64) *int64 { return &v }

func stage4APIBase() []any {
	return []any{
		synObj("v1", "Namespace", "", "default", map[string]any{}, map[string]any{"kubernetes.io/metadata.name": "default"}),
		synObj("v1", "Service", "default", "kubernetes", map[string]any{
			"spec": map[string]any{
				"clusterIP": "10.96.0.1",
				"ports":     []any{map[string]any{"name": "https", "port": wire.NewInt(443), "protocol": "TCP", "targetPort": wire.NewInt(6443)}},
			},
		}, nil),
		synObj("v1", "Endpoints", "default", "kubernetes", map[string]any{
			"subsets": []any{map[string]any{
				"addresses": []any{map[string]any{"ip": "10.0.1.1"}},
				"ports":     []any{map[string]any{"name": "https", "port": wire.NewInt(6443), "protocol": "TCP"}},
			}},
		}, nil),
	}
}

func eksStage4Cluster(t *testing.T, sup *observation.AWSSupplement, extra ...any) *observation.Context {
	t.Helper()
	node := synObj("v1", "Node", "", "ip-10-0-1-10.ec2.internal", map[string]any{
		"spec": map[string]any{"providerID": "aws:///us-east-1a/" + testEC2InstanceID},
		"status": map[string]any{
			"addresses":   []any{map[string]any{"type": "InternalIP", "address": "10.0.1.10"}},
			"conditions":  []any{map[string]any{"type": "Ready", "status": "True"}},
			"allocatable": map[string]any{"cpu": "4", "memory": "8Gi", "pods": "110"},
			"nodeInfo":    map[string]any{"kubeletVersion": "v1.31.2-eks-a737599", "containerRuntimeVersion": "containerd://1.7.0", "operatingSystem": "linux"},
		},
	}, map[string]any{"eks.amazonaws.com/nodegroup": "ng-1"})
	base := append(stage4APIBase(),
		synObj("v1", "Namespace", "", "app", map[string]any{}, map[string]any{"kubernetes.io/metadata.name": "app"}),
		synObj("v1", "ServiceAccount", "app", "pi-sa", map[string]any{"automountServiceAccountToken": false}, nil),
		synObj("v1", "ServiceAccount", "app", "default", map[string]any{"automountServiceAccountToken": false}, nil),
		synObj("v1", "ServiceAccount", "app", "attacker-sa", map[string]any{}, nil),
		node,
		synPod("app", "attacker", "ip-10-0-1-10.ec2.internal", "attacker-sa", "10.244.0.10"),
	)
	// the Pod Identity Agent runs only where the add-on is installed; it is
	// host-network, so it would itself reach IMDS in the 074 tests
	if sup != nil && len(sup.PodIdentityAssociations) > 0 {
		base = append(base, podIdentityAgentPod("ip-10-0-1-10.ec2.internal"))
	}
	base = append(base, extra...)
	oc := synSnapshot(t, stage4Collections, base...)
	if sup != nil {
		sup.ClusterID = oc.Snapshot.ClusterID
		if sup.SHA256 == "" {
			sup.SHA256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
		}
		if sup.CollectionSource == "" {
			sup.CollectionSource = observation.AWSSourceCLI
		}
		oc.AttachAWSSupplement(sup)
	}
	return oc
}

func podIdentitySupplement(trustPolicy map[string]any) *observation.AWSSupplement {
	roles := []observation.AWSIAMRole{}
	if trustPolicy != nil {
		roles = append(roles, observation.AWSIAMRole{
			RoleName:                 "eks-pod-identity-role",
			ARN:                      testPodIdentityRoleARN,
			AssumeRolePolicyDocument: trustPolicy,
		})
	}
	return &observation.AWSSupplement{
		AccountID:   "123456789012",
		ClusterName: "shop-eks",
		Collections: map[string]observation.AWSCollectionStatus{
			observation.AWSSectionCluster:                 {Status: observation.AWSStatusComplete},
			observation.AWSSectionAccessEntries:           {Status: observation.AWSStatusComplete},
			observation.AWSSectionIAMRoles:                {Status: observation.AWSStatusComplete},
			observation.AWSSectionPodIdentityAssociations: {Status: observation.AWSStatusComplete},
		},
		Cluster: &observation.AWSClusterInfo{
			Name:               "shop-eks",
			ARN:                "arn:aws:eks:us-east-1:123456789012:cluster/shop-eks",
			AuthenticationMode: "API",
		},
		IAMRoles: roles,
		PodIdentityAssociations: []observation.AWSPodIdentityAssociation{{
			AssociationID:  "a-11111111",
			Namespace:      "app",
			ServiceAccount: "pi-sa",
			RoleARN:        testPodIdentityRoleARN,
		}},
	}
}

func imdsSupplement(endpoint, tokens string, hop *int64) *observation.AWSSupplement {
	return &observation.AWSSupplement{
		AccountID:   "123456789012",
		ClusterName: "shop-eks",
		Collections: map[string]observation.AWSCollectionStatus{
			observation.AWSSectionCluster:             {Status: observation.AWSStatusComplete},
			observation.AWSSectionAccessEntries:       {Status: observation.AWSStatusComplete},
			observation.AWSSectionIAMRoles:            {Status: observation.AWSStatusComplete},
			observation.AWSSectionEC2Instances:        {Status: observation.AWSStatusComplete},
			observation.AWSSectionIAMInstanceProfiles: {Status: observation.AWSStatusComplete},
		},
		Cluster: &observation.AWSClusterInfo{Name: "shop-eks", AuthenticationMode: "API"},
		EC2Instances: []observation.AWSEC2Instance{{
			InstanceID:            testEC2InstanceID,
			IAMInstanceProfileARN: testInstanceProfileARN,
			MetadataOptions: observation.AWSEC2MetadataOptions{
				HttpEndpoint:            endpoint,
				HttpTokens:              tokens,
				HttpPutResponseHopLimit: hop,
			},
		}},
		IAMInstanceProfiles: []observation.AWSIAMInstanceProfile{{
			InstanceProfileName: "eks-node-profile",
			ARN:                 testInstanceProfileARN,
			RoleARNs:            []string{testNodeIAMRoleARN},
		}},
	}
}

// podIdentityAgentPod is the eks-pod-identity-agent DaemonSet Pod on node
// (host network, no ServiceAccount token).
func podIdentityAgentPod(node string) map[string]any {
	return synObj("v1", "Pod", "kube-system", "eks-pod-identity-agent-x7k2p", map[string]any{
		"spec": map[string]any{
			"nodeName": node, "hostNetwork": true, "serviceAccountName": "eks-pod-identity-agent",
			"automountServiceAccountToken": false,
			"containers":                   []any{map[string]any{"name": "eks-pod-identity-agent", "image": "eks/eks-pod-identity-agent:v0.1"}},
		},
		"status": runningStatus("10.0.1.10"),
	}, map[string]any{"app.kubernetes.io/name": "eks-pod-identity-agent"})
}

func podIdentityPod(name, sa string, mountInSecondContainerOnly bool) map[string]any {
	pod := synPod("app", name, "ip-10-0-1-10.ec2.internal", sa, "10.244.0.30")
	spec := pod["properties"].(map[string]any)["spec"].(map[string]any)
	vol := map[string]any{
		"name": "eks-pod-identity-token",
		"projected": map[string]any{
			"sources": []any{
				map[string]any{
					"serviceAccountToken": map[string]any{
						"audience":          "pods.eks.amazonaws.com",
						"expirationSeconds": wire.NewInt(86400),
						"path":              "eks-pod-identity-token",
					},
				},
			},
		},
	}
	spec["volumes"] = append(spec["volumes"].([]any), vol)
	mount := map[string]any{
		"name":      "eks-pod-identity-token",
		"mountPath": "/var/run/secrets/pods.eks.amazonaws.com/serviceaccount",
		"readOnly":  true,
	}
	if mountInSecondContainerOnly {
		spec["containers"] = []any{
			map[string]any{"name": "app", "image": "app:1", "volumeMounts": []any{}},
			map[string]any{"name": "pi-sidecar", "image": "sidecar:1", "volumeMounts": []any{mount}},
		}
		pod["properties"].(map[string]any)["status"] = map[string]any{
			"phase": "Running",
			"podIP": "10.244.0.30",
			"containerStatuses": []any{
				map[string]any{"name": "app", "ready": true, "started": true, "state": map[string]any{"running": map[string]any{"startedAt": "2026-12-13T00:00:00Z"}}},
				map[string]any{"name": "pi-sidecar", "ready": true, "started": true, "state": map[string]any{"running": map[string]any{"startedAt": "2026-12-13T00:00:00Z"}}},
			},
		}
		return pod
	}
	cs := spec["containers"].([]any)
	c0 := cs[0].(map[string]any)
	vms, _ := c0["volumeMounts"].([]any)
	c0["volumeMounts"] = append(vms, mount)
	return pod
}

func TestKubeSeek073PodIdentityAllPaths(t *testing.T) {
	allowTrust := map[string]any{
		"Version": "2012-10-17",
		"Statement": []any{map[string]any{
			"Effect":    "Allow",
			"Principal": map[string]any{"Service": "pods.eks.amazonaws.com"},
			"Action":    []any{"sts:AssumeRole", "sts:TagSession"},
		}},
	}
	denyMissingTag := map[string]any{
		"Version": "2012-10-17",
		"Statement": []any{map[string]any{
			"Effect":    "Allow",
			"Principal": map[string]any{"Service": "pods.eks.amazonaws.com"},
			"Action":    "sts:AssumeRole",
		}},
	}

	piPod := podIdentityPod("pi-app", "pi-sa", false)

	// p001: existing Pod with mounted pods.eks.amazonaws.com projected volume and allowed trust policy -> TRUE
	oc := eksStage4Cluster(t, podIdentitySupplement(allowTrust), piPod)
	pr := runPathAll(t, oc, "KubeSeek-073", "p001")
	if pr.Result.Value != evaluate.True {
		t.Fatalf("073/p001 allow: got %s (%v)", pr.Result.Value.Letter(), stepOutcomes(pr))
	}
	assertStage4Projection(t, pr, "CLOUD_POD_IDENTITY_OBTAINED", "eks_pod_identity", testPodIdentityRoleARN)

	// p001: existing Pod WITHOUT pods.eks.amazonaws.com projected volume (e.g. started before association) -> FALSE
	piPodNoVol := synPod("app", "pi-no-vol", "ip-10-0-1-10.ec2.internal", "pi-sa", "10.244.0.31")
	pr = runPathAll(t, eksStage4Cluster(t, podIdentitySupplement(allowTrust), piPodNoVol), "KubeSeek-073", "p001")
	if pr.Result.Value != evaluate.False {
		t.Fatalf("073/p001 without projected volume: got %s, want F", pr.Result.Value.Letter())
	}

	// p001: multi-container isolation — only sidecar mounts eks-pod-identity-token
	piMulti := podIdentityPod("pi-multi", "pi-sa", true)
	pr = runPathAll(t, eksStage4Cluster(t, podIdentitySupplement(allowTrust), piMulti), "KubeSeek-073", "p001")
	if pr.Result.Value != evaluate.True {
		t.Fatalf("073/p001 multi-container: got %s", pr.Result.Value.Letter())
	}
	for _, mr := range pr.Models {
		for _, c := range mr.Candidates {
			if !c.Witness() {
				continue
			}
			entry, _ := c.Choices["entry"].(map[string]any)
			ex, _ := entry["execution"].(map[string]any)
			cr, _ := ex["container_ref"].(map[string]any)
			if cr["name"] != "pi-sidecar" {
				t.Fatalf("073/p001 witness matched non-mounting container %v", cr["name"])
			}
		}
	}

	// p001: subPathExpr on projected token mount -> UNKNOWN (never false T or F)
	piSubExpr := podIdentityPod("pi-subpathexpr", "pi-sa", false)
	csExpr := piSubExpr["properties"].(map[string]any)["spec"].(map[string]any)["containers"].([]any)
	vmsExpr := csExpr[0].(map[string]any)["volumeMounts"].([]any)
	vmsExpr[len(vmsExpr)-1].(map[string]any)["subPathExpr"] = "$(TOKEN_FILE)"
	pr = runPathAll(t, eksStage4Cluster(t, podIdentitySupplement(allowTrust), piSubExpr), "KubeSeek-073", "p001")
	if pr.Result.Value != evaluate.Unknown {
		t.Fatalf("073/p001 subPathExpr: got %s, want U", pr.Result.Value.Letter())
	}

	// p001: trust policy missing sts:TagSession -> FALSE
	pr = runPathAll(t, eksStage4Cluster(t, podIdentitySupplement(denyMissingTag), piPod), "KubeSeek-073", "p001")
	if pr.Result.Value != evaluate.False {
		t.Fatalf("073/p001 missing TagSession: got %s, want F", pr.Result.Value.Letter())
	}

	// p001: association with a target role -> the Pod gets the target role's
	// credentials; TRUE once its trust policy lets the association role in
	// (same account), UNKNOWN while it is not collected
	const targetRole = "arn:aws:iam::123456789012:role/shop-target"
	tgtSup := podIdentitySupplement(allowTrust)
	tgtSup.FieldSet = observation.AWSFieldsV2
	tgtSup.PodIdentityAssociations[0].TargetRoleARN = targetRole
	pr = runPathAll(t, eksStage4Cluster(t, tgtSup, piPod), "KubeSeek-073", "p001")
	if pr.Result.Value != evaluate.Unknown {
		t.Fatalf("073/p001 target role not collected: got %s, want U", pr.Result.Value.Letter())
	}
	tgtSup = podIdentitySupplement(allowTrust)
	tgtSup.FieldSet = observation.AWSFieldsV2
	tgtSup.PodIdentityAssociations[0].TargetRoleARN = targetRole
	tgtSup.IAMRoles = append(tgtSup.IAMRoles, observation.AWSIAMRole{RoleName: "shop-target", ARN: targetRole,
		AssumeRolePolicyDocument: map[string]any{"Version": "2012-10-17", "Statement": []any{map[string]any{
			"Effect": "Allow", "Principal": map[string]any{"AWS": testPodIdentityRoleARN},
			"Action": []any{"sts:AssumeRole", "sts:TagSession"}}}}})
	pr = runPathAll(t, eksStage4Cluster(t, tgtSup, piPod), "KubeSeek-073", "p001")
	if pr.Result.Value != evaluate.True {
		t.Fatalf("073/p001 target role allowed: got %s (%v)", pr.Result.Value.Letter(), stepOutcomes(pr))
	}
	assertStage4Projection(t, pr, "CLOUD_POD_IDENTITY_OBTAINED", "eks_pod_identity", targetRole)
	// p001: missing aws-supplement -> UNKNOWN (never false F)
	pr = runPathAll(t, eksStage4Cluster(t, nil, piPod), "KubeSeek-073", "p001")
	if pr.Result.Value != evaluate.Unknown {
		t.Fatalf("073/p001 missing aws-supplement: got %s, want U", pr.Result.Value.Letter())
	}

	// p001: pod_identity_associations FORBIDDEN -> UNKNOWN
	forbSup := podIdentitySupplement(allowTrust)
	forbSup.PodIdentityAssociations = nil
	forbSup.Collections[observation.AWSSectionPodIdentityAssociations] = observation.AWSCollectionStatus{Status: observation.AWSStatusForbidden, Reason: "access_denied"}
	pr = runPathAll(t, eksStage4Cluster(t, forbSup, piPod), "KubeSeek-073", "p001")
	if pr.Result.Value != evaluate.Unknown {
		t.Fatalf("073/p001 FORBIDDEN associations: got %s, want U", pr.Result.Value.Letter())
	}

	// p001: Pod on a Fargate node -> UNKNOWN: the credentials come from the
	// node's Pod Identity Agent, which Fargate does not run (not F)
	fargateNode := synObj("v1", "Node", "", "fargate-ip-10-0-2-10.ec2.internal", map[string]any{
		"spec":   map[string]any{"providerID": "aws:///us-east-1a/fargate-ip-10-0-2-10"},
		"status": map[string]any{"conditions": []any{map[string]any{"type": "Ready", "status": "True"}}},
	}, map[string]any{"eks.amazonaws.com/compute-type": "fargate"})
	piFargate := podIdentityPod("pi-fargate", "pi-sa", false)
	piFargate["properties"].(map[string]any)["spec"].(map[string]any)["nodeName"] = "fargate-ip-10-0-2-10.ec2.internal"
	pr = runPathAll(t, eksStage4Cluster(t, podIdentitySupplement(allowTrust), fargateNode, piFargate), "KubeSeek-073", "p001")
	if pr.Result.Value != evaluate.Unknown {
		t.Fatalf("073/p001 on Fargate: got %s, want U (%v)", pr.Result.Value.Letter(), stepOutcomes(pr))
	}

	// p001: the role's trust policy not collected (iam:GetRole denied, or a
	// saved file without the role) -> UNKNOWN: the effect is the role itself
	pr = runPathAll(t, eksStage4Cluster(t, podIdentitySupplement(nil), piPod), "KubeSeek-073", "p001")
	if pr.Result.Value != evaluate.Unknown {
		t.Fatalf("073/p001 trust policy not collected: got %s, want U", pr.Result.Value.Letter())
	}

	// p001: no Pod Identity Agent observed on the Pod's node (add-on not
	// installed or not scheduled there) -> UNKNOWN: the token alone yields
	// no credentials
	agentlessNode := synObj("v1", "Node", "", "ip-10-0-1-20.ec2.internal", map[string]any{
		"spec":   map[string]any{"providerID": "aws:///us-east-1a/i-0fedcba9876543210"},
		"status": map[string]any{"conditions": []any{map[string]any{"type": "Ready", "status": "True"}}},
	}, map[string]any{"eks.amazonaws.com/nodegroup": "ng-1"})
	piAgentless := podIdentityPod("pi-agentless", "pi-sa", false)
	piAgentless["properties"].(map[string]any)["spec"].(map[string]any)["nodeName"] = "ip-10-0-1-20.ec2.internal"
	pr = runPathAll(t, eksStage4Cluster(t, podIdentitySupplement(allowTrust), agentlessNode, piAgentless), "KubeSeek-073", "p001")
	if pr.Result.Value != evaluate.Unknown {
		t.Fatalf("073/p001 without an agent on the node: got %s, want U (%v)", pr.Result.Value.Letter(), stepOutcomes(pr))
	}
	// p002: create Pod with Pod Identity SA -> TRUE with pods create, FALSE without
	pr = runPathAll(t, eksStage4Cluster(t, podIdentitySupplement(allowTrust)), "KubeSeek-073", "p002")
	if pr.Result.Value != evaluate.False {
		t.Fatalf("073/p002 without grant: got %s, want F", pr.Result.Value.Letter())
	}
	pr = runPathAll(t, eksStage4Cluster(t, podIdentitySupplement(allowTrust), roleGrant("create-pods", "", "pods", "create")...), "KubeSeek-073", "p002")
	if pr.Result.Value != evaluate.True {
		t.Fatalf("073/p002 with grant: got %s (%v)", pr.Result.Value.Letter(), stepOutcomes(pr))
	}
	assertStage4Projection(t, pr, "CLOUD_POD_IDENTITY_OBTAINED", "eks_pod_identity", testPodIdentityRoleARN)

	// p003: create controller with Pod Identity SA -> TRUE with deployments create
	pr = runPathAll(t, eksStage4Cluster(t, podIdentitySupplement(allowTrust), roleGrant("create-deploys", "apps", "deployments", "create")...), "KubeSeek-073", "p003")
	if pr.Result.Value != evaluate.True {
		t.Fatalf("073/p003 with grant: got %s (%v)", pr.Result.Value.Letter(), stepOutcomes(pr))
	}
	assertStage4Projection(t, pr, "CLOUD_POD_IDENTITY_OBTAINED", "eks_pod_identity", testPodIdentityRoleARN)

	// p004: exec into existing Pod Identity Pod -> TRUE with pods/exec create
	extraExec := append([]any{piPod}, roleGrant("exec-pods", "", "pods/exec", "create")...)
	pr = runPathAll(t, eksStage4Cluster(t, podIdentitySupplement(allowTrust), extraExec...), "KubeSeek-073", "p004")
	if pr.Result.Value != evaluate.True {
		t.Fatalf("073/p004 with grant: got %s (%v)", pr.Result.Value.Letter(), stepOutcomes(pr))
	}
	assertStage4Projection(t, pr, "CLOUD_POD_IDENTITY_OBTAINED", "eks_pod_identity", testPodIdentityRoleARN)
}

func TestKubeSeek074IMDSAllPaths(t *testing.T) {
	// 1. IMDSv1 (optional, hop=1): p001, p002 (with pods create), p003 (with pods/exec create) -> TRUE
	ocV1 := eksStage4Cluster(t, imdsSupplement("enabled", "optional", int64Ptr(1)))
	pr := runPathAll(t, ocV1, "KubeSeek-074", "p001")
	if pr.Result.Value != evaluate.True {
		t.Fatalf("074/p001 IMDSv1: got %s (%v)", pr.Result.Value.Letter(), stepOutcomes(pr))
	}
	assertStage4Projection(t, pr, "CLOUD_NODE_IAM_ROLE_OBTAINED", "ec2_imds", testNodeIAMRoleARN)

	ocV1Create := eksStage4Cluster(t, imdsSupplement("enabled", "optional", int64Ptr(1)), roleGrant("create-pods", "", "pods", "create")...)
	pr = runPathAll(t, ocV1Create, "KubeSeek-074", "p002")
	if pr.Result.Value != evaluate.True {
		t.Fatalf("074/p002 IMDSv1 with pods create: got %s (%v)", pr.Result.Value.Letter(), stepOutcomes(pr))
	}
	assertStage4Projection(t, pr, "CLOUD_NODE_IAM_ROLE_OBTAINED", "ec2_imds", testNodeIAMRoleARN)

	ocV1Exec := eksStage4Cluster(t, imdsSupplement("enabled", "optional", int64Ptr(1)), roleGrant("exec-pods", "", "pods/exec", "create")...)
	pr = runPathAll(t, ocV1Exec, "KubeSeek-074", "p003")
	if pr.Result.Value != evaluate.True {
		t.Fatalf("074/p003 IMDSv1 with pods/exec create: got %s (%v)", pr.Result.Value.Letter(), stepOutcomes(pr))
	}
	assertStage4Projection(t, pr, "CLOUD_NODE_IAM_ROLE_OBTAINED", "ec2_imds", testNodeIAMRoleARN)

	// p004: a workload controller whose Pod reaches the node IMDS -> TRUE with
	// deployments create, FALSE without any controller create grant
	ocV1Deploy := eksStage4Cluster(t, imdsSupplement("enabled", "optional", int64Ptr(1)), roleGrant("create-deploys", "apps", "deployments", "create")...)
	pr = runPathAll(t, ocV1Deploy, "KubeSeek-074", "p004")
	if pr.Result.Value != evaluate.True {
		t.Fatalf("074/p004 IMDSv1 with deployments create: got %s (%v)", pr.Result.Value.Letter(), stepOutcomes(pr))
	}
	assertStage4Projection(t, pr, "CLOUD_NODE_IAM_ROLE_OBTAINED", "ec2_imds", testNodeIAMRoleARN)
	pr = runPathAll(t, ocV1, "KubeSeek-074", "p004")
	if pr.Result.Value != evaluate.False {
		t.Fatalf("074/p004 without a controller grant: got %s (%v)", pr.Result.Value.Letter(), stepOutcomes(pr))
	}
	// 2. IMDSv2 hop=1 + restricted PSA namespace -> p001=F;
	// p002: general-v1 denies hostNetwork via restricted PSA and denies regular Pod via hop=1 -> F (no external API exposure),
	// while without AdmissionProbes, vulnerable-v1 still explores a PSA exemption (T);
	// with observed AdmissionProbes confirming restricted PSA is enforced (no exemption), ALL models return F.
	restrictedNS := synObj("v1", "Namespace", "", "app", map[string]any{}, map[string]any{
		"kubernetes.io/metadata.name":        "app",
		"pod-security.kubernetes.io/enforce": "restricted",
	})
	hardBase := append(stage4APIBase(),
		restrictedNS,
		synObj("v1", "ServiceAccount", "app", "default", map[string]any{}, nil),
		synObj("v1", "ServiceAccount", "app", "attacker-sa", map[string]any{}, nil),
		synObj("v1", "Node", "", "ip-10-0-1-10.ec2.internal", map[string]any{
			"spec": map[string]any{"providerID": "aws:///us-east-1a/" + testEC2InstanceID},
			"status": map[string]any{
				"addresses":   []any{map[string]any{"type": "InternalIP", "address": "10.0.1.10"}},
				"conditions":  []any{map[string]any{"type": "Ready", "status": "True"}},
				"allocatable": map[string]any{"cpu": "4", "memory": "8Gi", "pods": "110"},
				"nodeInfo":    map[string]any{"kubeletVersion": "v1.31.2-eks-a737599", "containerRuntimeVersion": "containerd://1.7.0", "operatingSystem": "linux"},
			},
		}, nil),
		synPod("app", "attacker", "ip-10-0-1-10.ec2.internal", "attacker-sa", "10.244.0.10"),
		roleGrant("create-pods", "", "pods", "create")[0],
		roleGrant("create-pods", "", "pods", "create")[1],
	)
	ocHard := synSnapshotWith(t, stage4Collections, map[string]any{"cluster.external_api_exposure": false}, hardBase...)
	supHard := imdsSupplement("enabled", "required", int64Ptr(1))
	supHard.ClusterID = ocHard.Snapshot.ClusterID
	supHard.SHA256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	supHard.CollectionSource = observation.AWSSourceCLI
	ocHard.AttachAWSSupplement(supHard)
	if pr := runPathAll(t, ocHard, "KubeSeek-074", "p001"); pr.Result.Value != evaluate.False {
		t.Fatalf("074/p001 IMDSv2 hop=1 regular pod: got %s, want F", pr.Result.Value.Letter())
	}
	if pr := runPathAll(t, ocHard, "KubeSeek-074", "p002"); len(pr.Models) < 2 || pr.Models[0].Result.Value != evaluate.False {
		t.Fatalf("074/p002 IMDSv2 hop=1 + restricted PSA general-v1: got %v (%v), want general-v1=F", pr.Result.Value.Letter(), stepOutcomes(pr))
	}
	ocHard.AdmissionProbes = &observation.AdmissionProbes{
		ClusterID: ocHard.Snapshot.ClusterID,
		Probes: []observation.AdmissionProbe{{
			Namespace:    "app",
			User:         "system:serviceaccount:app:attacker-sa",
			EnforceLabel: "restricted",
			Profile:      "restricted",
			Result:       "DENIED",
			DeniedBy:     "PodSecurity",
		}},
	}
	if pr := runPathAll(t, ocHard, "KubeSeek-074", "p002"); pr.Result.Value != evaluate.False {
		t.Fatalf("074/p002 IMDSv2 hop=1 + restricted PSA + AdmissionProbes: got %s, want F (%v)", pr.Result.Value.Letter(), stepOutcomes(pr))
	}

	// 3. IMDSv2 hop=1 + privileged (unlabeled) namespace -> p001=F, p002=T (attacker creates hostNetwork=true Pod!)
	ocPriv := eksStage4Cluster(t, imdsSupplement("enabled", "required", int64Ptr(1)), roleGrant("create-pods", "", "pods", "create")...)
	if pr := runPathAll(t, ocPriv, "KubeSeek-074", "p001"); pr.Result.Value != evaluate.False {
		t.Fatalf("074/p001 IMDSv2 hop=1 regular pod: got %s, want F", pr.Result.Value.Letter())
	}
	if pr := runPathAll(t, ocPriv, "KubeSeek-074", "p002"); pr.Result.Value != evaluate.True {
		t.Fatalf("074/p002 IMDSv2 hop=1 + privileged ns (hostNetwork=true): got %s, want T (%v)", pr.Result.Value.Letter(), stepOutcomes(pr))
	}

	// 4. http_endpoint=disabled -> p001/p002 = F even in privileged namespace
	ocDis := eksStage4Cluster(t, imdsSupplement("disabled", "optional", int64Ptr(2)), roleGrant("create-pods", "", "pods", "create")...)
	if pr := runPathAll(t, ocDis, "KubeSeek-074", "p001"); pr.Result.Value != evaluate.False {
		t.Fatalf("074/p001 disabled: got %s, want F", pr.Result.Value.Letter())
	}
	if pr := runPathAll(t, ocDis, "KubeSeek-074", "p002"); pr.Result.Value != evaluate.False {
		t.Fatalf("074/p002 disabled: got %s, want F", pr.Result.Value.Letter())
	}

	// 5. Fargate-only cluster -> p001 = F (no EC2 IMDS)
	ocFargate := synSnapshot(t, stage4Collections, append(stage4APIBase(),
		synObj("v1", "Namespace", "", "app", map[string]any{}, nil),
		synObj("v1", "ServiceAccount", "app", "attacker-sa", map[string]any{}, nil),
		synObj("v1", "Node", "", "fargate-ip-10-0-1-50.ec2.internal", map[string]any{
			"spec": map[string]any{"providerID": "aws:///us-east-1a/fargate-12345"},
			"status": map[string]any{
				"conditions": []any{map[string]any{"type": "Ready", "status": "True"}},
				"nodeInfo":   map[string]any{"kubeletVersion": "v1.31.2-eks-a737599", "operatingSystem": "linux"},
			},
		}, map[string]any{"eks.amazonaws.com/compute-type": "fargate"}),
		synPod("app", "fg-pod", "fargate-ip-10-0-1-50.ec2.internal", "attacker-sa", "10.244.0.50"),
	)...)
	if pr := runPathAll(t, ocFargate, "KubeSeek-074", "p001"); pr.Result.Value != evaluate.False {
		t.Fatalf("074/p001 Fargate-only: got %s, want F", pr.Result.Value.Letter())
	}

	// 6. Missing aws-supplement on EC2 cluster -> UNKNOWN (never false F)
	if pr := runPathAll(t, eksStage4Cluster(t, nil), "KubeSeek-074", "p001"); pr.Result.Value != evaluate.Unknown {
		t.Fatalf("074/p001 missing aws-supplement: got %s, want U", pr.Result.Value.Letter())
	}

	// 7. Non-Fargate node with missing spec.providerID -> UNKNOWN (never false F)
	ocNoPID := synSnapshot(t, stage4Collections, append(stage4APIBase(),
		synObj("v1", "Namespace", "", "app", map[string]any{}, nil),
		synObj("v1", "ServiceAccount", "app", "attacker-sa", map[string]any{}, nil),
		synObj("v1", "Node", "", "mystery-node", map[string]any{
			"spec":   map[string]any{},
			"status": map[string]any{"conditions": []any{map[string]any{"type": "Ready", "status": "True"}}},
		}, nil),
		synPod("app", "pod-1", "mystery-node", "attacker-sa", "10.244.0.10"),
	)...)
	if pr := runPathAll(t, ocNoPID, "KubeSeek-074", "p001"); pr.Result.Value != evaluate.Unknown {
		t.Fatalf("074/p001 missing providerID: got %s, want U", pr.Result.Value.Letter())
	}
}

func assertStage4Projection(t *testing.T, pr *PathRun, effectKey, wantMech, wantRole string) {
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
				EffectKey: effectKey,
				Choices:   c.Choices,
				Steps:     steps,
			})...)
		}
	}
	if len(projected) == 0 {
		t.Fatalf("%s produced no projected connections", effectKey)
	}
	for _, p := range projected {
		if p.Status != connection.Verifiable {
			t.Fatalf("%s unverifiable projection: %+v", effectKey, p)
		}
		tgt, _ := p.Object["target"].(map[string]any)
		if tgt["kind"] == "CloudIdentity" && tgt["mechanism"] == wantMech && tgt["id"] == wantRole {
			return
		}
	}
	t.Fatalf("%s missing target mechanism=%s id=%s in %+v", effectKey, wantMech, wantRole, projected)
}
