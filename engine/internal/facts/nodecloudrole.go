package facts

import (
	"strings"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
)

// NodeCloudRoleAuth is the authentication kind of a node identity reached
// through the node's cloud role: a Pod on an EC2 node reads the node's IAM
// instance profile role from the instance metadata service, and EKS maps that
// role to the kubelet identity system:node:<node> (access entry type
// EC2_LINUX or EC2_WINDOWS, or an aws-auth row with the username template
// system:node:{{EC2PrivateDNSName}}). The credentials' session name is the
// instance id, so the identity is the node's own: only the same node.
//
// The foothold only names the Pod and its node; identity.node_subject_usable
// decides whether the start holds (IMDS reachable, the role mapped to the
// node identity, the Node named by the instance's private DNS name).
const NodeCloudRoleAuth = "NODE_CLOUD_ROLE"

// nodeCloudRoleFootholds: every live Pod on an EC2 node is a potential holder
// of the node identity through the node's cloud role. Only when the run
// applies the cloud identity paths. Pods the AWS supplement shows cannot
// reach the metadata service at all (no instance profile, endpoint disabled,
// IMDSv2 with hop limit 1 from the Pod network) are left out: that is the
// same decided false the check would reach.
func nodeCloudRoleFootholds(env *Env) []Foothold {
	if env.Ctx == nil || !env.Ctx.CloudIdentityPaths {
		return nil
	}
	cid := env.Ctx.Snapshot.ClusterID
	aws := env.Ctx.AWSSupplement
	var out []Foothold
	for _, pod := range env.Index.Kind("Pod") {
		spec := PodSpec(pod)
		if spec == nil || isUnknown(spec) {
			continue
		}
		node := strOf(get(spec, "nodeName"))
		if node == "" {
			continue
		}
		n := env.Index.Find("Node", "", node)
		if n == nil {
			continue
		}
		instanceID, ec2 := nodeEC2Instance(n)
		if !ec2 {
			continue
		}
		container := heldContainer(pod, spec)
		if container == "" {
			continue
		}
		if instanceID != "" && imdsClosedToPod(aws, instanceID, spec) {
			continue
		}
		exec := map[string]any{"pod_ref": pod.Ref.Wire(), "container_ref": map[string]any{"name": container},
			"node_ref": n.Ref.Wire()}
		podPos := map[string]any{"kind": "POD_NETWORK", "pod_ref": pod.Ref.Wire(), "namespace": pod.Ref.Namespace,
			"node_name": node, "resource_ref": pod.Ref.Wire()}
		auth := map[string]any{"kind": NodeCloudRoleAuth, "evidence": "imds_node_role", "state": "UNRESOLVED",
			"obtained": true, "source_pod_ref": pod.Ref.Wire(), "execution": exec, "instance_id": instanceID}
		op := map[string]any{"kind": "User",
			"resource_ref": map[string]any{"cluster_id": cid, "apiVersion": "rbac.authorization.k8s.io/v1", "kind": "User",
				"namespace": "", "name": "system:node:" + node, "uid": ""},
			"username": "system:node:" + node, "groups": []any{"system:nodes", "system:authenticated"},
			"authentication": auth, "node_ref": n.Ref.Wire()}
		out = append(out, Foothold{Operator: op, Source: podPos})
	}
	return out
}

// nodeEC2Instance: the node is (or may be) an EC2 instance. An observed
// providerID naming an instance gives its id; an unobserved providerID keeps
// the node with no id (the check leaves it undecided); an observed providerID
// of anything else (a Fargate node, another provider) is not an EC2 node.
func nodeEC2Instance(n *observation.Resource) (string, bool) {
	if isUnknown(n.Properties) || isUnknown(get(n.Properties, "spec")) || isUnknown(get(n.Properties, "spec", "providerID")) {
		return "", true
	}
	pid := strings.TrimSpace(strOf(get(n.Properties, "spec", "providerID")))
	if pid == "" {
		return "", true
	}
	if id, ok := observation.ExtractEC2InstanceIDFromProviderID(pid); ok {
		return id, true
	}
	return "", false
}

// heldContainer picks the container an attacker holding the Pod runs in: a
// privileged one when the Pod shares the host PID namespace (it can join the
// host network namespace), else a running one, else one whose run state is
// undecided. "" when no container of the Pod runs.
func heldContainer(pod *observation.Resource, spec map[string]any) string {
	cs := RunningContainerSpecs(spec)
	pick := func(want func(map[string]any) bool) string {
		for _, state := range []string{RunRunning, RunUnresolved} {
			for _, c := range cs {
				name := strOf(c["name"])
				if want(c) && ContainerRunState(pod, name) == state {
					return name
				}
			}
		}
		return ""
	}
	if spec["hostPID"] == true {
		if name := pick(func(c map[string]any) bool { return get(c, "securityContext", "privileged") == true }); name != "" {
			return name
		}
	}
	return pick(func(map[string]any) bool { return true })
}

// imdsClosedToPod: the collected instance shows the Pod cannot obtain the
// node role at all. Only decided cases: an instance without an instance
// profile, the metadata endpoint disabled, or IMDSv2 required with hop limit
// 1 for a Pod outside the host network namespace that cannot join it.
func imdsClosedToPod(aws *observation.AWSSupplement, instanceID string, spec map[string]any) bool {
	if aws == nil {
		return false
	}
	inst, ok := aws.FindEC2InstanceByID(instanceID)
	if !ok {
		return false
	}
	if inst.IAMInstanceProfileARN == "" {
		return true
	}
	mo := inst.MetadataOptions
	if mo.HttpEndpoint == "disabled" {
		return true
	}
	if mo.HttpEndpoint != "enabled" || mo.HttpTokens != "required" || mo.HttpPutResponseHopLimit == nil {
		return false
	}
	if *mo.HttpPutResponseHopLimit > 1 || spec["hostNetwork"] == true {
		return false
	}
	if spec["hostPID"] == true {
		for _, c := range RunningContainerSpecs(spec) {
			if get(c, "securityContext", "privileged") == true {
				return false
			}
		}
	}
	return true
}
