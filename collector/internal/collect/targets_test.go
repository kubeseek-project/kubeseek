package collect

import "testing"

// The traffic-policy kinds the collector lists must cover every kind the
// engine's policy plane counts (operators/netplane.go), in both Calico API
// groups: Calico 3.30+ serves its CRDs in projectcalico.org.
func TestTrafficPolicyKind(t *testing.T) {
	cases := []struct {
		group, kind string
		want        bool
	}{
		{"crd.projectcalico.org", "NetworkPolicy", true},
		{"projectcalico.org", "GlobalNetworkPolicy", true},
		{"crd.projectcalico.org", "HostEndpoint", true},
		{"projectcalico.org", "HostEndpoint", true},
		{"projectcalico.org", "StagedNetworkPolicy", false},
		{"networking.k8s.io", "NetworkPolicy", false},
		{"projectcalico.org", "IPPool", false},
	}
	for _, c := range cases {
		if got := trafficPolicyKind(c.group, c.kind); got != c.want {
			t.Errorf("%s/%s: got %v, want %v", c.group, c.kind, got, c.want)
		}
	}
}
