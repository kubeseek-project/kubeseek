package versions

import (
	"strings"
	"testing"
)

func TestParseAndSupport(t *testing.T) {
	cases := []struct {
		in     string
		ok     bool
		reason string
	}{
		{"v1.36.6", true, ""},
		{"1.34.0", true, ""},
		{"v1.34.13", true, ""},
		{"v1.35.10", true, ""},
		{"v1.37.2", true, ""},
		{"v1.33.13", true, ""},
		{"v1.36.7", false, "kubernetes_patch_not_verified:v1.36.7"},
		{"v1.37.3", false, "kubernetes_patch_not_verified:v1.37.3"},
		{"v1.38.0", false, "kubernetes_family_not_supported:1.38"},
		{"v1.32.9", false, "kubernetes_family_not_supported:1.32"},
		{"v1.36.0-rc.1", false, "kubernetes_prerelease_not_supported:v1.36.0-rc.1"},
		{"v1.36.0-alpha.2", false, "kubernetes_prerelease_not_supported:v1.36.0-alpha.2"},
		{"v1.36.0-beta.0", false, "kubernetes_prerelease_not_supported:v1.36.0-beta.0"},
		{"v1.36.0-alpha.2.31+0123abcd", false, "kubernetes_prerelease_not_supported:v1.36.0-alpha.2.31+0123abcd"},
		{"v1.36.6+k3s1", true, ""},
		{"1.36", true, ""},
		// provider builds of a release: checked by their patch
		{"v1.33.4-eks-a1b2c3d", true, ""},
		{"v1.33.2-gke.1234000", true, ""},
		{"v1.36.7-eks-x", false, "kubernetes_patch_not_verified:v1.36.7-eks-x"},
		{"v1.38.0-gke.100", false, "kubernetes_family_not_supported:1.38"},
	}
	for _, c := range cases {
		v, err := Parse(c.in)
		if err != nil {
			t.Fatalf("%s: %v", c.in, err)
		}
		if ok, why := Support(v); ok != c.ok || why != c.reason {
			t.Errorf("%s: got %v %q", c.in, ok, why)
		}
		if want := "v" + strings.TrimPrefix(c.in, "v"); c.in != "1.34.0" && c.in != "1.36" && v.String() != want {
			t.Errorf("%s: String() %s", c.in, v.String())
		}
	}
	if v, _ := Parse("v1.33.4-eks-a1b2c3d"); v.Pre != "" || v.Vendor != "eks-a1b2c3d" || v.Patch != 4 {
		t.Errorf("EKS: %+v", v)
	}
	if v, _ := Parse("v1.36.0-rc.1"); v.Pre != "rc.1" || v.Vendor != "" {
		t.Errorf("rc: %+v", v)
	}
	for _, s := range []string{"alpha", "alpha.1", "beta.0", "rc.2"} {
		if !IsPrerelease(s) {
			t.Errorf("%s is a pre-release", s)
		}
	}
	for _, s := range []string{"eks-a1b2c3d", "gke.1234000", "alphabet.1", "rc1", ""} {
		if IsPrerelease(s) {
			t.Errorf("%s is not a pre-release", s)
		}
	}
	for _, bad := range []string{"", "v1", "v1.x.2", "1.36.6.1", "v1.036.1"} {
		if _, err := Parse(bad); err == nil {
			t.Errorf("%q must not parse", bad)
		}
	}
}

func TestGateDefault(t *testing.T) {
	cases := []struct {
		gate           string
		minor          int
		enabled, known bool
	}{
		{"ServiceAccountNodeAudienceRestriction", 31, false, true},
		{"ServiceAccountNodeAudienceRestriction", 32, false, true},
		{"ServiceAccountNodeAudienceRestriction", 33, true, true},
		{"ServiceAccountNodeAudienceRestriction", 37, true, true},
		{"ServiceAccountNodeAudienceRestriction", 38, false, false},
		{"KubeletEnsureSecretPulledImages", 34, false, true},
		{"KubeletEnsureSecretPulledImages", 35, true, true},
		{"MutatingAdmissionPolicy", 35, false, true},
		{"MutatingAdmissionPolicy", 36, true, true},
		{"NoSuchGate", 36, false, false},
	}
	for _, c := range cases {
		if e, k := GateDefault(c.gate, c.minor); e != c.enabled || k != c.known {
			t.Errorf("%s@1.%d: got %v %v", c.gate, c.minor, e, k)
		}
	}
}

// LockToDefault rows (k8s.io/kubernetes pkg/features).
func TestGateLocked(t *testing.T) {
	cases := []struct {
		gate   string
		minor  int
		locked bool
	}{
		{"AuthorizeNodeWithSelectors", 33, false},
		{"AuthorizeNodeWithSelectors", 34, true},
		{"AuthorizeNodeWithSelectors", 37, true},
		{"MutatingAdmissionPolicy", 36, false},
		{"KubeletFineGrainedAuthz", 35, false},
		{"KubeletFineGrainedAuthz", 36, true},
		{"InPlacePodVerticalScaling", 35, true},
		{"ImageVolume", 36, true},
		{"NodeDeclaredFeatures", 36, false},
		{"NodeDeclaredFeatures", 37, true},
		{"PodLevelResources", 37, false},
		{"AuthorizeNodeWithSelectors", 38, false},
	}
	for _, c := range cases {
		if got := GateLocked(c.gate, c.minor); got != c.locked {
			t.Errorf("%s@1.%d: locked %v", c.gate, c.minor, got)
		}
	}
	if e, k := GateDefault("AuthorizeNodeWithSelectors", 33); !e || !k {
		t.Errorf("AuthorizeNodeWithSelectors@1.33: beta, on by default")
	}
	if e, k := GateDefault("PodLevelResources", 33); e || !k {
		t.Errorf("PodLevelResources@1.33: alpha, off")
	}
}
