package operators

import (
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
)

const (
	ncrNode     = "ip-10-0-1-5.ap-northeast-2.compute.internal"
	ncrInstance = "i-0abc1234567890def"
	ncrProfile  = "arn:aws:iam::123456789012:instance-profile/eks-node"
	ncrRole     = "arn:aws:iam::123456789012:role/eks-node-role"
)

type ncrCase struct {
	internalDNS string // "" omits status.addresses
	tokens      string
	hop         int64
	authMode    string
	entries     []observation.AWSAccessEntry
	noAWS       bool
	roleARN     string
}

func ncrContext(c ncrCase) (*observation.Context, *observation.Resource) {
	nodeProps := map[string]any{"spec": map[string]any{"providerID": "aws:///ap-northeast-2a/" + ncrInstance}}
	if c.internalDNS != "" {
		nodeProps["status"] = map[string]any{"addresses": []any{
			map[string]any{"type": "InternalIP", "address": "10.0.1.5"},
			map[string]any{"type": "InternalDNS", "address": c.internalDNS},
		}}
	}
	node := &observation.Resource{
		Ref:        observation.ResourceRef{ClusterID: "k8s:eks", APIVersion: "v1", Kind: "Node", Name: ncrNode, UID: "n-1"},
		Properties: nodeProps,
	}
	pod := &observation.Resource{
		Ref:    observation.ResourceRef{ClusterID: "k8s:eks", APIVersion: "v1", Kind: "Pod", Namespace: "app", Name: "web", UID: "pod-web"},
		Labels: map[string]any{"app": "web"},
		Properties: map[string]any{
			"spec": map[string]any{"nodeName": ncrNode, "containers": []any{map[string]any{"name": "app"}}},
			"status": map[string]any{"phase": "Running", "podIP": "10.0.1.20", "containerStatuses": []any{map[string]any{
				"name": "app", "ready": true, "started": true,
				"state": map[string]any{"running": map[string]any{"startedAt": "2026-12-14T00:00:00Z"}},
			}}},
		},
	}
	oc := imdsTestContext(pod, node)
	oc.Snapshot.Collections["K8S::ConfigMap"] = &observation.Collection{Status: observation.CollectionComplete}
	if c.noAWS {
		return oc, pod
	}
	role := c.roleARN
	if role == "" {
		role = ncrRole
	}
	hop := c.hop
	oc.AWSSupplement = &observation.AWSSupplement{
		Collections: map[string]observation.AWSCollectionStatus{
			observation.AWSSectionCluster:             {Status: observation.AWSStatusComplete},
			observation.AWSSectionAccessEntries:       {Status: observation.AWSStatusComplete},
			observation.AWSSectionEC2Instances:        {Status: observation.AWSStatusComplete},
			observation.AWSSectionIAMInstanceProfiles: {Status: observation.AWSStatusComplete},
		},
		Cluster:       &observation.AWSClusterInfo{Name: "c", AuthenticationMode: c.authMode},
		AccessEntries: c.entries,
		EC2Instances: []observation.AWSEC2Instance{{InstanceID: ncrInstance, IAMInstanceProfileARN: ncrProfile,
			MetadataOptions: observation.AWSEC2MetadataOptions{HttpEndpoint: "enabled", HttpTokens: c.tokens, HttpPutResponseHopLimit: &hop}}},
		IAMInstanceProfiles: []observation.AWSIAMInstanceProfile{{ARN: ncrProfile, RoleARNs: []string{role}}},
	}
	return oc, pod
}

func ncrAuth(pod *observation.Resource) map[string]any {
	return map[string]any{"kind": facts.NodeCloudRoleAuth, "obtained": true,
		"execution": map[string]any{"pod_ref": pod.Ref.Wire(), "container_ref": map[string]any{"name": "app"}}}
}

func nodeEntry(arn, typ, username string) observation.AWSAccessEntry {
	return observation.AWSAccessEntry{PrincipalARN: arn, Type: typ, Username: username}
}

func TestNodeCloudRoleUsable(t *testing.T) {
	ec2Entry := []observation.AWSAccessEntry{nodeEntry(ncrRole, "EC2_LINUX", "system:node:{{EC2PrivateDNSName}}")}
	cases := []struct {
		name   string
		c      ncrCase
		want   evaluate.Value
		reason string
	}{
		{"IMDS open, EC2_LINUX entry, named by private DNS", ncrCase{internalDNS: ncrNode, tokens: "optional", hop: 2, authMode: "API", entries: ec2Entry},
			evaluate.True, "node_identity_from_node_cloud_role"},
		{"EC2_LINUX entry without a username still maps", ncrCase{internalDNS: ncrNode, tokens: "required", hop: 2, authMode: "API",
			entries: []observation.AWSAccessEntry{nodeEntry(ncrRole, "EC2_LINUX", "")}}, evaluate.True, "node_identity_from_node_cloud_role"},
		{"IMDSv2 hop limit 1 blocks the Pod", ncrCase{internalDNS: ncrNode, tokens: "required", hop: 1, authMode: "API", entries: ec2Entry},
			evaluate.False, "ec2_imdsv2_hop_limit_1_blocks_pod"},
		{"role not mapped, every mapping source read", ncrCase{internalDNS: ncrNode, tokens: "optional", hop: 2, authMode: "API"},
			evaluate.False, "eks_node_role_not_mapped"},
		{"role mapped to a non-node user", ncrCase{internalDNS: ncrNode, tokens: "optional", hop: 2, authMode: "API",
			entries: []observation.AWSAccessEntry{nodeEntry(ncrRole, "STANDARD", "ops")}}, evaluate.False, "eks_node_role_not_mapped_to_node_identity"},
		{"session name template is not evaluated", ncrCase{internalDNS: ncrNode, tokens: "optional", hop: 2, authMode: "API",
			entries: []observation.AWSAccessEntry{nodeEntry(ncrRole, "EC2", "system:node:{{SessionName}}")}}, evaluate.Unknown, "eks_node_username_template_unsupported"},
		{"Node not named by its private DNS name", ncrCase{internalDNS: "other.compute.internal", tokens: "optional", hop: 2, authMode: "API", entries: ec2Entry},
			evaluate.Unknown, "eks_node_name_not_private_dns"},
		{"Node addresses not observed", ncrCase{tokens: "optional", hop: 2, authMode: "API", entries: ec2Entry},
			evaluate.Unknown, "eks_node_private_dns_not_observed"},
		{"no AWS supplement", ncrCase{internalDNS: ncrNode, noAWS: true},
			evaluate.Unknown, "eks_aws_supplement_not_collected"},
		{"role with a path, access entry without it", ncrCase{internalDNS: ncrNode, tokens: "optional", hop: 2, authMode: "API",
			roleARN: "arn:aws:iam::123456789012:role/nodes/eks-node-role", entries: ec2Entry}, evaluate.Unknown, "eks_access_entry_role_path_match_unverified"},
	}
	for _, tc := range cases {
		oc, pod := ncrContext(tc.c)
		r := nodeCloudRoleUsable(testEnv{oc}, ncrNode, ncrAuth(pod))
		if r.Value != tc.want || r.Reason != tc.reason {
			t.Errorf("%s: got %s (%s), want %s (%s)", tc.name, r.Value.Letter(), r.Reason, tc.want.Letter(), tc.reason)
		}
	}
}

// The node identity check hands a cloud role start to the cloud role
// decision and keeps the other starts as they were.
func TestNodeSubjectUsableDispatchesCloudRole(t *testing.T) {
	oc, pod := ncrContext(ncrCase{internalDNS: ncrNode, tokens: "required", hop: 1, authMode: "API",
		entries: []observation.AWSAccessEntry{nodeEntry(ncrRole, "EC2_LINUX", "")}})
	op := map[string]any{"username": "system:node:" + ncrNode, "groups": []any{"system:nodes"}, "authentication": ncrAuth(pod)}
	if r := nodeSubjectUsable(testEnv{oc}, map[string]any{"operator": op}); r.Value != evaluate.False || r.Reason != "ec2_imdsv2_hop_limit_1_blocks_pod" {
		t.Fatalf("cloud role start: got %s (%s)", r.Value.Letter(), r.Reason)
	}
	op["authentication"] = map[string]any{"kind": "NODE_CLIENT_CREDENTIAL", "obtained": true, "evidence": "privileged_container"}
	if r := nodeSubjectUsable(testEnv{oc}, map[string]any{"operator": op}); r.Value != evaluate.True {
		t.Fatalf("host access start: got %s (%s)", r.Value.Letter(), r.Reason)
	}
}

func TestRoleARNWithoutPath(t *testing.T) {
	for in, want := range map[string]string{
		"arn:aws:iam::1:role/a/b/name": "arn:aws:iam::1:role/name",
		"arn:aws:iam::1:role/name":     "arn:aws:iam::1:role/name",
		"arn:aws:iam::1:user/x":        "arn:aws:iam::1:user/x",
	} {
		if got := roleARNWithoutPath(in); got != want {
			t.Errorf("%s: got %s, want %s", in, got, want)
		}
	}
}
