package native

import "testing"

// Provider builds (EKS, GKE) are releases, not pre-releases: a range takes
// them as it takes other distribution builds, when it allows build metadata.
func TestVersionSuffixes(t *testing.T) {
	min, _ := ParseVersion("1.33.0")
	max, _ := ParseVersion("1.33.13")
	strict := VersionRange{Min: min, Max: max}
	dist := VersionRange{Min: min, Max: max, AllowBuildMetadata: true}
	cases := []struct {
		in               string
		strict, dist     bool
		pre, vendor, out string
	}{
		{"v1.33.4", true, true, "", "", "1.33.4"},
		{"v1.33.4-eks-a1b2c3d", false, true, "", "eks-a1b2c3d", "1.33.4-eks-a1b2c3d"},
		{"v1.33.2-gke.1234000", false, true, "", "gke.1234000", "1.33.2-gke.1234000"},
		{"v1.33.4+k3s1", false, true, "", "", "1.33.4+k3s1"},
		{"v1.33.0-rc.1", false, false, "rc.1", "", "1.33.0-rc.1"},
		{"v1.33.0-alpha.2", false, false, "alpha.2", "", "1.33.0-alpha.2"},
		{"v1.33.0-beta.0", false, false, "beta.0", "", "1.33.0-beta.0"},
		{"v1.33.14-eks-x", false, false, "", "eks-x", "1.33.14-eks-x"},
	}
	for _, c := range cases {
		v, err := ParseVersion(c.in)
		if err != nil {
			t.Fatalf("%s: %v", c.in, err)
		}
		if v.Pre != c.pre || v.Vendor != c.vendor || v.String() != c.out {
			t.Errorf("%s: %+v %s", c.in, v, v)
		}
		if strict.Covers(v) != c.strict || dist.Covers(v) != c.dist {
			t.Errorf("%s: covers strict=%v dist=%v", c.in, strict.Covers(v), dist.Covers(v))
		}
	}
}
