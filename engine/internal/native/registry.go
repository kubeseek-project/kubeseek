// Package native verifies, selects and talks to local evaluator helpers.
package native

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/kubeseek-project/kubeseek/contracts/wire"
	"github.com/kubeseek-project/kubeseek/engine/internal/contract"
	"github.com/kubeseek-project/kubeseek/engine/internal/versions"
)

// VersionRange is an inclusive patch range.
type VersionRange struct {
	Min, Max           Version
	AllowBuildMetadata bool
}

// Capability is one registered operation of a helper.
type Capability struct {
	ID, Operation, Protocol, Mode, Component string
	// ProcessLifetime is kept as registered; "request": one
	// helper process per request, which is how the engine runs helpers
	ProcessLifetime                 string
	Versions                        []VersionRange
	RequestPhases, ResultPhases     []string
	SDK                             []string // module@version
	ResponseLibrary                 []string
	FeatureProfiles, NativeProfiles []string
	SourceVersionBinding            string
	Raw                             map[string]any
}

// Helper is one verified registry entry.
type Helper struct {
	ID           string
	Path         string
	SHA256       string
	OS, Arch     string
	Protocols    []string
	Capabilities []*Capability
}

// Registry is a verified helper registry.
type Registry struct {
	Path    string
	SHA256  string
	Helpers []*Helper
}

// FileSHA256 hashes a file.
func FileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// VerifyHelper checks an explicitly configured helper and its expected hash.
func VerifyHelper(path, want string) (string, error) {
	got, err := FileSHA256(path)
	if err != nil {
		return "", fmt.Errorf("native_helper_unavailable: %v", err)
	}
	if want != "" && got != want {
		return "", fmt.Errorf("native_helper_sha256_mismatch: %s has %s, expected %s", path, got, want)
	}
	return got, nil
}

func strList(v any) []string {
	var out []string
	if list, ok := v.([]any); ok {
		for _, x := range list {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
	}
	return out
}

func sdkList(v any) []string {
	var out []string
	if list, ok := v.([]any); ok {
		for _, x := range list {
			if m, ok := x.(map[string]any); ok {
				mod, _ := m["module"].(string)
				ver, _ := m["version"].(string)
				out = append(out, mod+"@"+ver)
			}
		}
	}
	return out
}

// LoadRegistry reads the registry, validates its schema and verifies every
// referenced artifact, manifest and static profile by SHA-256 relative to
// the registry directory.
func LoadRegistry(path string) (*Registry, error) {
	v, raw, err := wire.ReadFile(path, wire.Limits{})
	if err != nil {
		return nil, fmt.Errorf("native_registry_invalid: %v", err)
	}
	doc, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("native_registry_invalid: not an object")
	}
	if err := contract.Validate(contract.SchemaNativeRegistry, doc); err != nil {
		return nil, fmt.Errorf("native_registry_invalid: %v", err)
	}
	reg := &Registry{Path: path, SHA256: wire.SHA256Hex(raw)}
	dir, err := filepath.Abs(filepath.Dir(path))
	if err != nil {
		return nil, fmt.Errorf("native_registry_invalid: %v", err)
	}
	verify := func(rel, want, what string) (string, error) {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if r, err := filepath.Rel(dir, p); err != nil || r == ".." || strings.HasPrefix(r, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
			return "", fmt.Errorf("native_registry_invalid: %s path escapes the registry directory", what)
		}
		if _, err := VerifyHelper(p, want); err != nil {
			return "", fmt.Errorf("native_registry_invalid: %s: %v", what, err)
		}
		return p, nil
	}
	seen := map[string]bool{}
	for i, h := range doc["helpers"].([]any) {
		hm := h.(map[string]any)
		id, _ := hm["id"].(string)
		if seen[id] {
			return nil, fmt.Errorf("native_registry_invalid: duplicate helper id %s", id)
		}
		seen[id] = true
		art, _ := hm["artifact"].(map[string]any)
		rel, _ := art["path"].(string)
		want, _ := art["sha256"].(string)
		p, err := verify(rel, want, "helper "+id)
		if err != nil {
			return nil, err
		}
		for _, k := range []string{"source_manifest", "audit_manifest"} {
			if m, ok := hm[k].(map[string]any); ok {
				mp, _ := m["path"].(string)
				ms, _ := m["sha256"].(string)
				if _, err := verify(mp, ms, fmt.Sprintf("helper %s %s", id, k)); err != nil {
					return nil, err
				}
			}
		}
		helper := &Helper{ID: id, Path: p, SHA256: want, Protocols: strList(hm["protocols"])}
		helper.OS, _ = art["host_os"].(string)
		helper.Arch, _ = art["host_arch"].(string)
		for j, c := range hm["capabilities"].([]any) {
			cm := c.(map[string]any)
			cp, err := parseCapability(cm)
			if err != nil {
				return nil, fmt.Errorf("native_registry_invalid: helper %d capability %d: %v", i, j, err)
			}
			if !contains(helper.Protocols, cp.Protocol) {
				return nil, fmt.Errorf("native_registry_invalid: capability %s uses unregistered protocol %s", cp.ID, cp.Protocol)
			}
			for _, k := range []string{"static_profile"} {
				if m, ok := cm[k].(map[string]any); ok {
					mp, _ := m["path"].(string)
					ms, _ := m["sha256"].(string)
					if _, err := verify(mp, ms, "capability "+cp.ID+" "+k); err != nil {
						return nil, err
					}
				}
			}
			if pp, ok := cm["public_projection"].(map[string]any); ok {
				mp, _ := pp["path"].(string)
				ms, _ := pp["sha256"].(string)
				if _, err := verify(mp, ms, "capability "+cp.ID+" public_projection"); err != nil {
					return nil, err
				}
			}
			helper.Capabilities = append(helper.Capabilities, cp)
		}
		reg.Helpers = append(reg.Helpers, helper)
	}
	return reg, nil
}

func parseCapability(cm map[string]any) (*Capability, error) {
	c := &Capability{Raw: cm, RequestPhases: strList(cm["request_phases"]), ResultPhases: strList(cm["result_phases"]),
		SDK: sdkList(cm["sdk"]), ResponseLibrary: strList(cm["response_library"])}
	c.ID, _ = cm["id"].(string)
	c.Operation, _ = cm["operation"].(string)
	c.Protocol, _ = cm["protocol"].(string)
	c.Mode, _ = cm["mode"].(string)
	c.ProcessLifetime, _ = cm["process_lifetime"].(string)
	c.Component, _ = cm["component"].(string)
	c.SourceVersionBinding, _ = cm["source_version_binding"].(string)
	if p, ok := cm["profiles"].(map[string]any); ok {
		c.FeatureProfiles, c.NativeProfiles = strList(p["feature"]), strList(p["native"])
	}
	for _, r := range cm["versions"].([]any) {
		rm := r.(map[string]any)
		mn, err := ParseVersion(fmt.Sprint(rm["min"]))
		if err != nil {
			return nil, err
		}
		mx, err := ParseVersion(fmt.Sprint(rm["max"]))
		if err != nil {
			return nil, err
		}
		if mx.Less(mn) {
			return nil, fmt.Errorf("version range %s..%s is inverted", mn, mx)
		}
		ab, _ := rm["allow_build_metadata"].(bool)
		c.Versions = append(c.Versions, VersionRange{Min: mn, Max: mx, AllowBuildMetadata: ab})
	}
	return c, nil
}

// ---- versions ---------------------------------------------------------

// Version is a Kubernetes release version. Pre-release, vendor suffix and
// build metadata are kept so that ranges can refuse them explicitly.
type Version struct {
	Major, Minor, Patch int
	Pre, Build          string
	Vendor              string // provider build suffix (versions.SplitSuffix)
}

func (v Version) String() string {
	s := fmt.Sprintf("%d.%d.%d", v.Major, v.Minor, v.Patch)
	if v.Pre != "" {
		s += "-" + v.Pre
	}
	if v.Vendor != "" {
		s += "-" + v.Vendor
	}
	if v.Build != "" {
		s += "+" + v.Build
	}
	return s
}

// Less compares major.minor.patch.
func (v Version) Less(o Version) bool {
	if v.Major != o.Major {
		return v.Major < o.Major
	}
	if v.Minor != o.Minor {
		return v.Minor < o.Minor
	}
	return v.Patch < o.Patch
}

// Line returns "1.36".
func (v Version) Line() string { return fmt.Sprintf("%d.%d", v.Major, v.Minor) }

// ParseVersion accepts "1.36.6", "v1.36.6", "v1.36.6-rc.1", "v1.36.6+abc"
// and vendor builds such as "v1.33.4-eks-a1b2c3d" (the same pre-release
// rule as versions.Parse).
func ParseVersion(s string) (Version, error) {
	s = strings.TrimPrefix(strings.TrimSpace(s), "v")
	var v Version
	if i := strings.IndexByte(s, '+'); i >= 0 {
		v.Build, s = s[i+1:], s[:i]
	}
	if i := strings.IndexByte(s, '-'); i >= 0 {
		v.Pre, v.Vendor = versions.SplitSuffix(s[i+1:])
		s = s[:i]
	}
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return Version{}, fmt.Errorf("version %q is not major.minor.patch", s)
	}
	nums := make([]int, 3)
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return Version{}, fmt.Errorf("version %q has an invalid component", s)
		}
		nums[i] = n
	}
	v.Major, v.Minor, v.Patch = nums[0], nums[1], nums[2]
	return v, nil
}

// Covers reports whether a range admits v. Pre-releases are never covered;
// a distribution build (build metadata or a vendor suffix) only when the
// range allows it, since the helper runs upstream code.
func (r VersionRange) Covers(v Version) bool {
	if v.Pre != "" || ((v.Build != "" || v.Vendor != "") && !r.AllowBuildMetadata) {
		return false
	}
	return !v.Less(r.Min) && !r.Max.Less(v)
}

// ---- selection --------------------------------------------------------

// Selection is the chosen helper for one operation call.
type Selection struct {
	Helper     *Helper
	Capability *Capability
}

// Query describes what an operation needs from an evaluator.
type Query struct {
	Operation string // capability operation, e.g. "mode/pod-resource-accounting"
	Component string // apiserver, kubelet, scheduler, controller-manager, implementation
	Version   Version
	OS, Arch  string
	Phase     string
}

// SelectReasons explain why no evaluator was chosen.
const (
	NoEvaluator      = "native_evaluator_not_registered"
	PlatformMismatch = "native_evaluator_platform_unavailable"
	VersionUncovered = "native_evaluator_version_unsupported"
	PhaseUnsupported = "native_evaluator_phase_unsupported"
)

// Select picks the first registered capability matching operation,
// component, observed version, platform and phase. It never falls back to
// another version.
func (r *Registry) Select(q Query) (*Selection, string) {
	reason := NoEvaluator
	for _, h := range r.Helpers {
		for _, c := range h.Capabilities {
			if c.Operation != q.Operation || c.Component != q.Component {
				continue
			}
			if h.OS != q.OS || h.Arch != q.Arch {
				reason = PlatformMismatch
				continue
			}
			covered := false
			for _, vr := range c.Versions {
				if vr.Covers(q.Version) {
					covered = true
				}
			}
			if !covered {
				if reason != PlatformMismatch {
					reason = VersionUncovered
				}
				continue
			}
			if q.Phase != "" && !contains(c.RequestPhases, q.Phase) {
				reason = PhaseUnsupported
				continue
			}
			return &Selection{Helper: h, Capability: c}, ""
		}
	}
	return nil, reason
}
