// Package versions resolves Kubernetes component versions against the
// supported release families and answers feature-gate defaults per
// version.
package versions

import (
	"fmt"
	"strconv"
	"strings"
)

// Version is a parsed Kubernetes release version (vMAJOR.MINOR.PATCH with
// optional pre-release, vendor suffix and build metadata). At most one of
// Pre and Vendor is set: both come from the text after the first "-".
type Version struct {
	Major, Minor, Patch int
	Pre, Build          string
	// Vendor is a provider build suffix ("eks-a1b2c3d", "gke.1234000"): a
	// release of the same patch built by the provider, not a pre-release
	Vendor string
}

// IsPrerelease reports whether the text after a version's "-" marks a
// Kubernetes pre-release. Kubernetes cuts only alpha, beta and rc
// pre-releases ("1.36.0-alpha.2", "-beta.0", "-rc.1", and development
// builds such as "-alpha.2.31+abc"); anything else after "-" is a vendor
// build of a release (EKS "-eks-…", GKE "-gke.…").
func IsPrerelease(suffix string) bool {
	id, _, _ := strings.Cut(suffix, ".")
	return id == "alpha" || id == "beta" || id == "rc"
}

// SplitSuffix splits the text after a version's "-" into a pre-release or
// a vendor suffix (one of them is empty).
func SplitSuffix(suffix string) (pre, vendor string) {
	if IsPrerelease(suffix) {
		return suffix, ""
	}
	return "", suffix
}

// Parse reads "v1.36.6", "1.36.6", "v1.36.6-rc.0", "v1.36.6+k3s1" or a
// vendor build "v1.33.4-eks-a1b2c3d". Kubernetes /version may also report
// a two-part "1.36" (emulation); Parse accepts it with Patch -1.
func Parse(s string) (Version, error) {
	t := strings.TrimPrefix(strings.TrimSpace(s), "v")
	var v Version
	if i := strings.IndexByte(t, '+'); i >= 0 {
		v.Build, t = t[i+1:], t[:i]
	}
	if i := strings.IndexByte(t, '-'); i >= 0 {
		v.Pre, v.Vendor = SplitSuffix(t[i+1:])
		t = t[:i]
	}
	parts := strings.Split(t, ".")
	if len(parts) < 2 || len(parts) > 3 {
		return Version{}, fmt.Errorf("version %q: want MAJOR.MINOR[.PATCH]", s)
	}
	nums := []*int{&v.Major, &v.Minor, &v.Patch}
	v.Patch = -1
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || (len(p) > 1 && p[0] == '0') {
			return Version{}, fmt.Errorf("version %q: bad component %q", s, p)
		}
		*nums[i] = n
	}
	return v, nil
}

// Family is "MAJOR.MINOR".
func (v Version) Family() string { return fmt.Sprintf("%d.%d", v.Major, v.Minor) }

func (v Version) String() string {
	s := v.Family()
	if v.Patch >= 0 {
		s += fmt.Sprintf(".%d", v.Patch)
	}
	if v.Pre != "" {
		s += "-" + v.Pre
	}
	if v.Vendor != "" {
		s += "-" + v.Vendor
	}
	if v.Build != "" {
		s += "+" + v.Build
	}
	return "v" + s
}

// patchRange is the verified patch interval of one release family.
type patchRange struct{ min, max int }

// supported lists the release families this engine evaluates and the patch
// ranges it has been checked against (1.34.0-13, 1.35.0-10, 1.36.0-6,
// 1.37.0-2; 1.33 is kept for compatibility).
var supported = map[string]patchRange{
	"1.33": {0, 13},
	"1.34": {0, 13},
	"1.35": {0, 10},
	"1.36": {0, 6},
	"1.37": {0, 2},
}

// Support reports whether a component binary version is inside the
// verified ranges. A pre-release, an unknown family or a patch past the
// verified range is unsupported; reason names which. A vendor build is
// checked by its release patch: it is taken to behave as upstream there.
func Support(v Version) (bool, string) {
	r, ok := supported[v.Family()]
	switch {
	case v.Major != 1 || !ok:
		return false, "kubernetes_family_not_supported:" + v.Family()
	case v.Pre != "":
		return false, "kubernetes_prerelease_not_supported:" + v.String()
	case v.Patch >= 0 && (v.Patch < r.min || v.Patch > r.max):
		return false, "kubernetes_patch_not_verified:" + v.String()
	}
	return true, ""
}
