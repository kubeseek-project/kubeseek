package engine

import (
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
)

// nodeCloudRoleCluster: the stage-4 EKS cluster (one EC2 node, a running Pod
// on it) with the node role mapped by an EC2_LINUX access entry and the Node
// named by its private DNS name.
func nodeCloudRoleCluster(t *testing.T, cloudPaths, privateDNS bool, hop int64) *observation.Context {
	t.Helper()
	sup := imdsSupplement("enabled", "required", int64Ptr(hop))
	sup.AccessEntries = []observation.AWSAccessEntry{{PrincipalARN: testNodeIAMRoleARN, Type: "EC2_LINUX",
		Username: "system:node:{{EC2PrivateDNSName}}", KubernetesGroups: []string{"system:nodes"}}}
	oc := eksStage4Cluster(t, sup)
	for _, r := range oc.Snapshot.Resources {
		if r.Ref.Kind != "Node" || !privateDNS {
			continue
		}
		status, _ := r.Properties["status"].(map[string]any)
		addrs, _ := status["addresses"].([]any)
		status["addresses"] = append(addrs, map[string]any{"type": "InternalDNS", "address": r.Ref.Name})
	}
	oc.CloudIdentityPaths = cloudPaths
	return oc
}

// A Pod that reaches its node's metadata service holds the node identity
// through the node role, so 041 starts from it, only with the cloud identity
// paths on; without them 041 is as before.
func TestKubeSeek041NodeCloudRoleStart(t *testing.T) {
	cases := []struct {
		name       string
		cloudPaths bool
		privateDNS bool
		hop        int64
		want       evaluate.Value
	}{
		{"cloud identity paths off", false, true, 2, evaluate.False},
		{"IMDS reachable, role mapped, Node named by private DNS", true, true, 2, evaluate.True},
		{"IMDSv2 hop limit 1 closes the metadata service to the Pod", true, true, 1, evaluate.False},
		{"Node private DNS name not observed", true, false, 2, evaluate.Unknown},
	}
	// p001 (TokenRequest for the Pod's ServiceAccount); the cluster has no
	// Secret a Pod references, so p002 has no target either way
	for _, tc := range cases {
		pr := runPathAll(t, nodeCloudRoleCluster(t, tc.cloudPaths, tc.privateDNS, tc.hop), "KubeSeek-041", "p001")
		if pr.Result.Value != tc.want {
			t.Errorf("%s: got %s, want %s (%v)", tc.name, pr.Result.Value.Letter(), tc.want.Letter(), stepOutcomes(pr))
		}
	}
}
