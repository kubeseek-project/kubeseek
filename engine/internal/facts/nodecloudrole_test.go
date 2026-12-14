package facts

import (
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
)

func ncrFactsContext(providerID string, cloudPaths bool, mo *observation.AWSEC2MetadataOptions, hostNetwork bool) *observation.Context {
	node := &observation.Resource{
		Ref:        observation.ResourceRef{ClusterID: "k8s:eks", APIVersion: "v1", Kind: "Node", Name: "node-1", UID: "n-1"},
		Properties: map[string]any{"spec": map[string]any{"providerID": providerID}},
	}
	pod := &observation.Resource{
		Ref: observation.ResourceRef{ClusterID: "k8s:eks", APIVersion: "v1", Kind: "Pod", Namespace: "app", Name: "web", UID: "pod-web"},
		Properties: map[string]any{
			"spec": map[string]any{"nodeName": "node-1", "hostNetwork": hostNetwork, "containers": []any{map[string]any{"name": "app"}}},
			"status": map[string]any{"phase": "Running", "containerStatuses": []any{map[string]any{
				"name": "app", "state": map[string]any{"running": map[string]any{}}}}},
		},
	}
	all := []*observation.Resource{node, pod}
	byUID := map[string]*observation.Resource{}
	for _, r := range all {
		byUID[r.Ref.UID] = r
	}
	oc := &observation.Context{
		Snapshot: &observation.Snapshot{ClusterID: "k8s:eks", Resources: all, ByUID: byUID,
			Collections: map[string]*observation.Collection{
				"K8S::Node": {Status: observation.CollectionComplete},
				"K8S::Pod":  {Status: observation.CollectionComplete},
			}},
		CloudIdentityPaths: cloudPaths,
	}
	if mo != nil {
		oc.AWSSupplement = &observation.AWSSupplement{EC2Instances: []observation.AWSEC2Instance{{
			InstanceID: "i-0abc1234567890def", IAMInstanceProfileARN: "arn:aws:iam::1:instance-profile/p", MetadataOptions: *mo}}}
	}
	return oc
}

func cloudRoleFeet(oc *observation.Context) []Foothold {
	var out []Foothold
	for _, f := range NodeFootholds(&Env{Ctx: oc, Index: IndexOf(oc)}) {
		if auth, _ := f.Operator["authentication"].(map[string]any); auth["kind"] == NodeCloudRoleAuth {
			out = append(out, f)
		}
	}
	return out
}

func TestNodeCloudRoleFootholds(t *testing.T) {
	ec2 := "aws:///ap-northeast-2a/i-0abc1234567890def"
	hop := func(n int64) *int64 { return &n }
	open := &observation.AWSEC2MetadataOptions{HttpEndpoint: "enabled", HttpTokens: "optional", HttpPutResponseHopLimit: hop(2)}
	closed := &observation.AWSEC2MetadataOptions{HttpEndpoint: "enabled", HttpTokens: "required", HttpPutResponseHopLimit: hop(1)}
	cases := []struct {
		name       string
		providerID string
		cloudPaths bool
		mo         *observation.AWSEC2MetadataOptions
		hostNet    bool
		want       int
	}{
		{"cloud identity paths off", ec2, false, open, false, 0},
		{"EC2 node, IMDS open", ec2, true, open, false, 1},
		{"EC2 node, no supplement: undecided start", ec2, true, nil, false, 1},
		{"IMDSv2 hop limit 1 from the Pod network", ec2, true, closed, false, 0},
		{"IMDSv2 hop limit 1, host network", ec2, true, closed, true, 1},
		{"metadata endpoint disabled", ec2, true, &observation.AWSEC2MetadataOptions{HttpEndpoint: "disabled"}, true, 0},
		{"Fargate node", "aws:///ap-northeast-2a/fargate-ip-10-0-1-5", true, open, false, 0},
		{"other provider", "gce://p/z/n", true, nil, false, 0},
	}
	for _, tc := range cases {
		feet := cloudRoleFeet(ncrFactsContext(tc.providerID, tc.cloudPaths, tc.mo, tc.hostNet))
		if len(feet) != tc.want {
			t.Errorf("%s: %d cloud role starts, want %d", tc.name, len(feet), tc.want)
			continue
		}
		if tc.want == 1 {
			op := feet[0].Operator
			if op["username"] != "system:node:node-1" {
				t.Errorf("%s: username %v", tc.name, op["username"])
			}
			auth, _ := op["authentication"].(map[string]any)
			exec, _ := auth["execution"].(map[string]any)
			if get(exec, "container_ref", "name") != "app" {
				t.Errorf("%s: execution %v", tc.name, exec)
			}
		}
	}
}
