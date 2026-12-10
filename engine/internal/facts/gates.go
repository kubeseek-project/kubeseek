package facts

import (
	"strings"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/engine/internal/versions"
)

// GateState is a resolved feature gate of one component instance.
// When Decided is false, Status/Reason say why (INPUT_MISSING for a missing
// observation, ENGINE_UNSUPPORTED for a version outside the verified range
// or a default the gate table does not cover).
type GateState struct {
	Gate, Component, Node string
	Enabled, Decided      bool
	Basis                 string // EXPLICIT_OPTION, VERSION_DEFAULT or LOCKED_DEFAULT
	Version               string
	// VendorBuild is the provider suffix of the version a default was
	// taken from (versions.Version.Vendor): the default is upstream's for
	// that patch, assumed to hold for the provider's build
	VendorBuild    string
	Status, Reason string
}

// Detail renders the state for result details.
func (g GateState) Detail() map[string]any {
	d := map[string]any{"gate": g.Gate, "component": g.Component, "basis": g.Basis, "enabled": g.Enabled}
	if g.Node != "" {
		d["node"] = g.Node
	}
	if g.Version != "" {
		d["version"] = g.Version
	}
	if g.Basis == "VERSION_DEFAULT" || g.Basis == "LOCKED_DEFAULT" {
		d["source"] = versions.GateSource
		if g.VendorBuild != "" {
			d["vendor_build"] = g.VendorBuild
			d["vendor_build_basis"] = VendorUpstreamDefaults
		}
	}
	return d
}

// VendorUpstreamDefaults marks a gate default read for a provider build
// (EKS "-eks-…", GKE "-gke.…") from the upstream release of the same patch.
const VendorUpstreamDefaults = "UPSTREAM_DEFAULTS_OF_SAME_PATCH"

func gateUnresolved(g GateState, status, reason string) GateState {
	g.Status, g.Reason = status, reason
	return g
}

// FeatureGate resolves a gate: an explicitly observed setting wins; when
// the component's gate settings are observed and do not name the gate, the
// default of its (emulated) version applies.
func FeatureGate(oc *observation.Context, component, node, gate string) GateState {
	g := GateState{Gate: gate, Component: component, Node: node}
	// a gate locked to its default in the component's (emulated) version
	// takes no --feature-gates value: the version alone decides it
	if cv := VersionOf(oc, component, node); cv.Observed {
		if ok, _ := versions.Support(cv.Binary); ok {
			if gv := cv.GateVersion(); gv.Major == 1 && versions.GateLocked(gate, gv.Minor) {
				if on, known := versions.GateDefault(gate, gv.Minor); known {
					g.Enabled, g.Decided, g.Basis, g.Version = on, true, "LOCKED_DEFAULT", cv.Binary.String()
					g.VendorBuild = cv.Binary.Vendor
					return g
				}
			}
		}
	}
	explicit, set, why := explicitGate(oc, component, node, gate)
	if why != "" {
		return gateUnresolved(g, "INPUT_MISSING", why)
	}
	if set {
		g.Enabled, g.Decided, g.Basis = explicit, true, "EXPLICIT_OPTION"
		return g
	}
	cv := VersionOf(oc, component, node)
	if !cv.Observed {
		return gateUnresolved(g, "INPUT_MISSING", cv.Reason)
	}
	g.Version = cv.Binary.String()
	if ok, why := versions.Support(cv.Binary); !ok {
		return gateUnresolved(g, "ENGINE_UNSUPPORTED", component+":"+why)
	}
	gv := cv.GateVersion()
	on, known := versions.GateDefault(gate, gv.Minor)
	if !known || gv.Major != 1 {
		return gateUnresolved(g, "ENGINE_UNSUPPORTED", "feature_gate_default_unknown:"+gate+"@"+gv.Family())
	}
	g.Enabled, g.Decided, g.Basis, g.VendorBuild = on, true, "VERSION_DEFAULT", cv.Binary.Vendor
	return g
}

// explicitGate reads a component's observed gate settings. set reports an
// explicit value for the gate; a non-empty reason means the settings are
// not observed, so the default cannot be relied on.
func explicitGate(oc *observation.Context, component, node, gate string) (enabled, set bool, reason string) {
	if component == Kubelet {
		return kubeletGate(oc, node, gate)
	}
	opts, ok, why := OptionsOf(oc, component)
	if !ok {
		return false, false, why
	}
	switch opts.State("feature-gates") {
	case "PRESENT":
		v, ok := parseGates(opts.Options["feature-gates"])[gate]
		return v, ok, ""
	case "ABSENT_IN_API":
		return false, false, ""
	}
	return false, false, "feature_gates_not_observed:" + component
}

// kubeletGate reads featureGates from the node-bound effective kubelet
// configuration.
func kubeletGate(oc *observation.Context, node, gate string) (bool, bool, string) {
	n := IndexOf(oc).Find("Node", "", node)
	f := supplementField(n, "scenarioCapturedKubeletConfiguration")
	if f == nil {
		return false, false, "kubelet_feature_gates_not_observed:" + node
	}
	states, _ := get(f, "value", "field_states").(map[string]any)
	settings, _ := get(f, "value", "settings").(map[string]any)
	if strOf(states["featureGates."+gate]) == "PRESENT" {
		v, ok := settings["featureGates."+gate].(bool)
		return v, ok, ""
	}
	switch strOf(states["featureGates"]) {
	case "PRESENT":
		v, ok := parseGates(settings["featureGates"])[gate]
		return v, ok, ""
	case "ABSENT_IN_API":
		return false, false, ""
	}
	return false, false, "kubelet_feature_gates_not_observed:" + node
}

// parseGates reads a --feature-gates value: a map, "A=true,B=false", or a
// list of "A=true" items.
func parseGates(v any) map[string]bool {
	out := map[string]bool{}
	add := func(s string) {
		for _, kv := range strings.Split(s, ",") {
			k, val, ok := strings.Cut(strings.TrimSpace(kv), "=")
			if !ok {
				continue
			}
			switch strings.ToLower(strings.TrimSpace(val)) {
			case "true":
				out[strings.TrimSpace(k)] = true
			case "false":
				out[strings.TrimSpace(k)] = false
			}
		}
	}
	switch x := v.(type) {
	case map[string]any:
		for k, b := range x {
			if bb, ok := b.(bool); ok {
				out[k] = bb
			}
		}
	case string:
		add(x)
	case []any:
		for _, it := range x {
			add(strOf(it))
		}
	}
	return out
}

// AdmissionPluginEnabled reports whether a kube-apiserver admission plugin
// runs, from the captured --enable/--disable-admission-plugins (and the
// legacy --admission-control list). defaultOn is the plugin's default.
func AdmissionPluginEnabled(oc *observation.Context, plugin string, defaultOn bool) (enabled, known bool, reason string) {
	opts, ok, why := OptionsOf(oc, APIServer)
	if !ok {
		return false, false, why
	}
	has := func(opt string) (bool, bool) {
		switch opts.State(opt) {
		case "PRESENT":
			for _, p := range listOf(opts.Options[opt]) {
				if p == plugin {
					return true, true
				}
			}
			return false, true
		case "ABSENT_IN_API":
			return false, true
		}
		return false, false
	}
	legacy, lk := has("admission-control")
	if lk && opts.State("admission-control") == "PRESENT" {
		return legacy, true, ""
	}
	en, ek := has("enable-admission-plugins")
	dis, dk := has("disable-admission-plugins")
	if !ek || !dk || !lk {
		return false, false, "admission_plugin_options_not_observed"
	}
	switch {
	case dis:
		return false, true, ""
	case en:
		return true, true, ""
	}
	return defaultOn, true, ""
}

func listOf(v any) []string {
	switch x := v.(type) {
	case []any:
		out := make([]string, 0, len(x))
		for _, it := range x {
			out = append(out, strOf(it))
		}
		return out
	case string:
		return strings.Split(x, ",")
	}
	return nil
}
