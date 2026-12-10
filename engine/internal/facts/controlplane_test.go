package facts

import "testing"

// Managed-service markers without a visible control plane make the
// cluster MANAGED; a visible control plane is SELF_MANAGED; a providerID alone
// decides nothing.
func TestClassifyControlPlane(t *testing.T) {
	node := func(labels map[string]string, pid string) ControlPlaneNode {
		return ControlPlaneNode{Labels: labels, ProviderID: pid}
	}
	cases := []struct {
		name              string
		in                ControlPlaneInputs
		hosting, provider string
		cloud             string
	}{
		{"EKS version", ControlPlaneInputs{GitVersion: "v1.33.4-eks-a1b2c3d",
			Nodes: []ControlPlaneNode{node(map[string]string{"eks.amazonaws.com/nodegroup": "ng"}, "aws:///ap-northeast-2a/i-1")}},
			HostingManaged, "EKS", "aws"},
		{"GKE label", ControlPlaneInputs{Nodes: []ControlPlaneNode{node(map[string]string{"cloud.google.com/gke-nodepool": "p"}, "gce://proj/zone/n")}},
			HostingManaged, "GKE", "gce"},
		{"AKS label", ControlPlaneInputs{GitVersion: "v1.33.2",
			Nodes: []ControlPlaneNode{node(map[string]string{"kubernetes.azure.com/cluster": "MC_x"}, "azure:///subscriptions/s/vm")}},
			HostingManaged, "AKS", "azure"},
		{"kubeadm on EC2", ControlPlaneInputs{GitVersion: "v1.36.6",
			Nodes: []ControlPlaneNode{node(map[string]string{"node-role.kubernetes.io/control-plane": ""}, "aws:///z/i-2")}},
			HostingSelfManaged, "", "aws"},
		{"captured apiserver options", ControlPlaneInputs{GitVersion: "v1.36.6", APIServerVisible: true, APIServerSource: "captured_apiserver_options"},
			HostingSelfManaged, "", ""},
		{"providerID only", ControlPlaneInputs{Nodes: []ControlPlaneNode{node(nil, "aws:///z/i-3")}},
			HostingUnknown, "", "aws"},
		{"conflicting markers", ControlPlaneInputs{GitVersion: "v1.33.4-eks-1",
			Nodes: []ControlPlaneNode{node(map[string]string{"cloud.google.com/gke-nodepool": "p"}, "")}},
			HostingUnknown, "", ""},
	}
	for _, c := range cases {
		p := ClassifyControlPlane(c.in)
		if p.Hosting != c.hosting || p.Provider != c.provider || p.CloudProvider != c.cloud || len(p.Evidence) == 0 && c.hosting != HostingUnknown {
			t.Errorf("%s: %+v", c.name, p)
		}
	}
}
