package catalog

import (
	"fmt"
	"strings"

	"github.com/kubeseek-project/kubeseek/contracts/wire"
	"github.com/kubeseek-project/kubeseek/engine/internal/contract"
)

// CloudScopeFile is the built-in cloud identity path scope, pinned by the
// source lock.
const CloudScopeFile = "cloud-scope.json"

// CloudPathsMode values for --cloud-paths.
const (
	CloudPathsAuto = "auto"
	CloudPathsOn   = "on"
	CloudPathsOff  = "off"
)

// CloudPathEntry is one declared cloud identity path and the cloud providers
// whose adapter implements it.
type CloudPathEntry struct {
	Key       Key
	Providers []string
}

// CloudPathsDecision records whether cloud identity paths were applied to a
// run and why. Reports serialize this under control_plane.cloud_paths.
type CloudPathsDecision struct {
	Status     string // APPLIED or NOT_APPLICABLE
	Mode       string // auto, on, off
	Reason     string // aws_evidence_detected, no_cloud_evidence, adapter_not_implemented, forced_on, forced_off, explicit_selection, explicit_selection_without_cloud_paths
	Provider   string // detected provider/cloud when relevant (e.g. aws, GKE, AKS)
	PathsAdded int    // number of cloud identity paths evaluated
	Unverified bool   // true while live EKS verification has not been completed
}

// Applied reports whether the run evaluates cloud identity paths.
func (d *CloudPathsDecision) Applied() bool { return d != nil && d.Status == "APPLIED" }

// Wire renders the decision for reports and digests.
func (d *CloudPathsDecision) Wire() map[string]any {
	if d == nil {
		return nil
	}
	out := map[string]any{
		"status":                 d.Status,
		"mode":                   d.Mode,
		"reason":                 d.Reason,
		"paths_added":            d.PathsAdded,
		"unverified_on_live_eks": d.Unverified,
	}
	if d.Provider != "" {
		out["provider"] = d.Provider
	} else {
		out["provider"] = nil
	}
	return out
}

func (c *Catalog) loadCloudDefault() error {
	raw, err := contract.Policy(CloudScopeFile)
	if err != nil {
		return err
	}
	v, err := wire.Decode(raw, wire.Limits{})
	if err != nil {
		return fmt.Errorf("cloud_scope_invalid: %v", err)
	}
	doc, ok := v.(map[string]any)
	if !ok {
		return fmt.Errorf("cloud_scope_invalid: document is not an object")
	}
	if doc["format"] != "kubeseek.cloud-scope.v1" {
		return fmt.Errorf("cloud_scope_invalid: unexpected format %v", doc["format"])
	}
	paths, _ := doc["paths"].([]any)
	c.cloudPathSet = map[Key]bool{}
	seen := map[Key]bool{}
	for _, p := range paths {
		m, ok := p.(map[string]any)
		if !ok {
			return fmt.Errorf("cloud_scope_invalid: path entry is not an object")
		}
		id, _ := m["id"].(string)
		pid, _ := m["path_id"].(string)
		k := Key{DefinitionRef: "builtin:" + id, PathID: pid}
		d := c.ByRef[k.DefinitionRef]
		if d == nil {
			return fmt.Errorf("cloud_scope_invalid: unknown definition %s", k.DefinitionRef)
		}
		if _, ok := d.Path(pid); !ok {
			return fmt.Errorf("cloud_scope_invalid: unknown path %s", k)
		}
		if seen[k] {
			return fmt.Errorf("cloud_scope_invalid: duplicate key %s", k)
		}
		seen[k] = true
		var provs []string
		if rawProvs, ok := m["providers"].([]any); ok {
			for _, rp := range rawProvs {
				if s, ok := rp.(string); ok && s != "" {
					provs = append(provs, s)
				}
			}
		}
		c.CloudDefault = append(c.CloudDefault, CloudPathEntry{Key: k, Providers: provs})
		c.cloudPathSet[k] = true
	}
	return nil
}

// IsCloudPath reports whether key is one of the built-in cloud identity paths.
func (c *Catalog) IsCloudPath(k Key) bool {
	return c != nil && c.cloudPathSet[k]
}

// ApplyCloudPaths resolves per-scan cloud identity path selection against the
// cluster's detected control-plane/cloud provider and --cloud-paths mode.
//
// In default selections (DEFAULT_382 / AUTO_CONFIGURED):
//   - auto: appends matching cloud identity paths when AWS evidence is present
//     (provider EKS or cloudProvider aws); marks GKE/AKS as adapter_not_implemented;
//     marks clusters with no cloud evidence as no_cloud_evidence.
//   - on:   appends all cloud identity paths regardless of cluster evidence.
//   - off:  does not append cloud identity paths.
//
// In explicit KEYS selections:
//   - auto/on: keeps the explicitly selected keys as requested.
//   - off:     refuses an explicit selection that names a cloud identity path.
func (c *Catalog) ApplyCloudPaths(sel *Selection, mode, provider, cloudProvider string) (*CloudPathsDecision, error) {
	if mode == "" {
		mode = CloudPathsAuto
	}
	mode = strings.ToLower(strings.TrimSpace(mode))
	switch mode {
	case CloudPathsAuto, CloudPathsOn, CloudPathsOff:
	default:
		return nil, fmt.Errorf("cloud_paths_invalid: unsupported --cloud-paths value %q (use auto, on or off)", mode)
	}
	if sel == nil {
		return nil, fmt.Errorf("cloud_paths_invalid: nil selection")
	}

	detected := detectedCloudLabel(provider, cloudProvider)

	if sel.Mode == "KEYS" {
		nCloud := 0
		for _, k := range sel.Keys {
			if c.IsCloudPath(k) {
				nCloud++
			}
		}
		if mode == CloudPathsOff && nCloud > 0 {
			return nil, fmt.Errorf("cloud_paths_conflict: --cloud-paths off cannot be combined with explicit cloud identity path selection")
		}
		if nCloud > 0 {
			return &CloudPathsDecision{
				Status:     "APPLIED",
				Mode:       mode,
				Reason:     "explicit_selection",
				Provider:   detected,
				PathsAdded: nCloud,
				Unverified: true,
			}, nil
		}
		reason := "explicit_selection_without_cloud_paths"
		if mode == CloudPathsOff {
			reason = "forced_off"
		}
		return &CloudPathsDecision{
			Status:   "NOT_APPLICABLE",
			Mode:     mode,
			Reason:   reason,
			Provider: detected,
		}, nil
	}

	// Default selections: DEFAULT_382 or AUTO_CONFIGURED.
	switch mode {
	case CloudPathsOff:
		return &CloudPathsDecision{
			Status:   "NOT_APPLICABLE",
			Mode:     CloudPathsOff,
			Reason:   "forced_off",
			Provider: detected,
		}, nil
	case CloudPathsOn:
		added := appendCloudKeys(sel, c.CloudDefault, "")
		return &CloudPathsDecision{
			Status:     "APPLIED",
			Mode:       CloudPathsOn,
			Reason:     "forced_on",
			Provider:   detected,
			PathsAdded: added,
			Unverified: true,
		}, nil
	}

	// mode == CloudPathsAuto
	switch {
	case provider == "EKS" || cloudProvider == "aws":
		added := appendCloudKeys(sel, c.CloudDefault, "aws")
		return &CloudPathsDecision{
			Status:     "APPLIED",
			Mode:       CloudPathsAuto,
			Reason:     "aws_evidence_detected",
			Provider:   "aws",
			PathsAdded: added,
			Unverified: true,
		}, nil
	case provider == "GKE" || cloudProvider == "gce":
		return &CloudPathsDecision{
			Status:   "NOT_APPLICABLE",
			Mode:     CloudPathsAuto,
			Reason:   "adapter_not_implemented",
			Provider: detected,
		}, nil
	case provider == "AKS" || cloudProvider == "azure":
		return &CloudPathsDecision{
			Status:   "NOT_APPLICABLE",
			Mode:     CloudPathsAuto,
			Reason:   "adapter_not_implemented",
			Provider: detected,
		}, nil
	default:
		return &CloudPathsDecision{
			Status: "NOT_APPLICABLE",
			Mode:   CloudPathsAuto,
			Reason: "no_cloud_evidence",
		}, nil
	}
}

func detectedCloudLabel(provider, cloudProvider string) string {
	if provider != "" {
		return provider
	}
	return cloudProvider
}

func appendCloudKeys(sel *Selection, entries []CloudPathEntry, filterProvider string) int {
	have := map[Key]bool{}
	for _, k := range sel.Keys {
		have[k] = true
	}
	added := 0
	for _, e := range entries {
		if filterProvider != "" && !entrySupportsProvider(e.Providers, filterProvider) {
			continue
		}
		if have[e.Key] {
			continue
		}
		have[e.Key] = true
		sel.Keys = append(sel.Keys, e.Key)
		added++
	}
	return added
}

func entrySupportsProvider(providers []string, want string) bool {
	for _, p := range providers {
		if p == want {
			return true
		}
	}
	return false
}
