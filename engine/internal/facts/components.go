package facts

import (
	"sort"
	"strings"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
	"github.com/kubeseek-project/kubeseek/engine/internal/versions"
)

// Component names used by version-bound evaluation.
const (
	APIServer         = "kube-apiserver"
	Kubelet           = "kubelet"
	Scheduler         = "kube-scheduler"
	ControllerManager = "kube-controller-manager"
)

// ComponentVersion is the observed version of one component instance. A
// kubelet is per node; the control-plane components are cluster-wide and
// must agree across replicas.
type ComponentVersion struct {
	Component string
	Node      string
	Binary    versions.Version
	// Emulation is the emulated (compatibility) version when observed;
	// feature-gate defaults follow it.
	Emulation *versions.Version
	Source    string
	Observed  bool
	Reason    string // why it is not observed
}

// GateVersion is the version whose feature-gate defaults apply.
func (c ComponentVersion) GateVersion() versions.Version {
	if c.Emulation != nil {
		return *c.Emulation
	}
	return c.Binary
}

func notObserved(component, node, reason string) ComponentVersion {
	return ComponentVersion{Component: component, Node: node, Reason: reason}
}

// VersionOf resolves a component version. Sources:
//   - kube-apiserver: supplement api_metadata.kubernetes_version (/version:
//     gitVersion, emulationMajor/Minor);
//   - kubelet: the bound Node's status.nodeInfo.kubeletVersion (a Pod's
//     apiVersion is never a kubelet version);
//   - kube-scheduler / kube-controller-manager: the component metric
//     observation v2 (build git_version, compatibility emulation) of the
//     component Pods; replicas reporting different versions are unresolved.
func VersionOf(oc *observation.Context, component, node string) ComponentVersion {
	switch component {
	case APIServer:
		return apiserverVersion(oc)
	case Kubelet:
		return kubeletVersion(oc, node)
	case Scheduler, ControllerManager:
		return controlPlaneVersion(oc, component)
	}
	return notObserved(component, node, "component_unknown:"+component)
}

func apiserverVersion(oc *observation.Context) ComponentVersion {
	if oc.Supplement == nil {
		return notObserved(APIServer, "", "apiserver_version_not_observed")
	}
	kv, _ := get(oc.Supplement.Doc, "api_metadata", "kubernetes_version").(map[string]any)
	if kv["state"] != "PRESENT" {
		return notObserved(APIServer, "", "apiserver_version_not_observed")
	}
	bin, err := versions.Parse(strOf(get(kv, "value", "gitVersion")))
	if err != nil {
		return notObserved(APIServer, "", "apiserver_version_invalid")
	}
	cv := ComponentVersion{Component: APIServer, Binary: bin, Source: "api_metadata.kubernetes_version", Observed: true}
	maj, mnr := strOf(get(kv, "value", "emulationMajor")), strOf(get(kv, "value", "emulationMinor"))
	if maj != "" && mnr != "" {
		em, err := versions.Parse(maj + "." + mnr)
		if err != nil {
			return notObserved(APIServer, "", "apiserver_emulation_version_invalid")
		}
		cv.Emulation = &em
	}
	return cv
}

func kubeletVersion(oc *observation.Context, node string) ComponentVersion {
	n := IndexOf(oc).Find("Node", "", node)
	if n == nil {
		return notObserved(Kubelet, node, "node_not_observed:"+node)
	}
	raw := strOf(get(n.Properties, "status", "nodeInfo", "kubeletVersion"))
	if raw == "" {
		return notObserved(Kubelet, node, "kubelet_version_not_observed:"+node)
	}
	v, err := versions.Parse(raw)
	if err != nil {
		return notObserved(Kubelet, node, "kubelet_version_invalid:"+node)
	}
	return ComponentVersion{Component: Kubelet, Node: node, Binary: v, Source: "Node.status.nodeInfo.kubeletVersion", Observed: true}
}

// ComponentFeatures returns a control-plane component's feature rows
// (kubernetes_feature_enabled: name → {stage, enabled}) from its captured
// metric observation; ok is false when they are not observed or replicas
// disagree.
func ComponentFeatures(oc *observation.Context, component string) (map[string]any, bool) {
	var found map[string]any
	for _, pod := range IndexOf(oc).Kind("Pod") {
		f := supplementField(pod, "scenarioCapturedComponentMetricObservation")
		if f == nil || strOf(get(f, "value", "component")) != component {
			continue
		}
		feat, _ := get(f, "value", "metrics", "features").(map[string]any)
		rows, _ := feat["value"].(map[string]any)
		if strOf(feat["state"]) != "PRESENT" || len(rows) == 0 {
			return nil, false
		}
		if found != nil && wire.MustDigest(found) != wire.MustDigest(rows) {
			return nil, false
		}
		found = rows
	}
	return found, found != nil
}

func controlPlaneVersion(oc *observation.Context, component string) ComponentVersion {
	var found []ComponentVersion
	for _, pod := range IndexOf(oc).Kind("Pod") {
		f := supplementField(pod, "scenarioCapturedComponentMetricObservation")
		if f == nil || strOf(get(f, "value", "component")) != component ||
			strOf(get(f, "value", "profile")) != "component-feature-observation/v2" {
			continue
		}
		m, _ := get(f, "value", "metrics").(map[string]any)
		if strOf(get(m, "build", "state")) != "PRESENT" {
			continue
		}
		bin, err := versions.Parse(strOf(get(m, "build", "value", "git_version")))
		if err != nil {
			return notObserved(component, "", "component_version_invalid:"+component)
		}
		cv := ComponentVersion{Component: component, Binary: bin, Source: "component-feature-observation/v2", Observed: true}
		if strOf(get(m, "compatibility", "state")) == "PRESENT" {
			if em, err := versions.Parse(strOf(get(m, "compatibility", "value", "emulation"))); err == nil {
				cv.Emulation = &em
			}
		}
		found = append(found, cv)
	}
	if len(found) == 0 {
		return notObserved(component, "", "component_version_not_observed:"+component)
	}
	for _, c := range found[1:] {
		if c.Binary != found[0].Binary || c.GateVersion() != found[0].GateVersion() {
			return notObserved(component, "", "component_versions_differ:"+component)
		}
	}
	return found[0]
}

func supplementField(r *observation.Resource, name string) map[string]any {
	if r == nil || r.Supplement == nil {
		return nil
	}
	f, _ := r.Supplement.Fields[name].(map[string]any)
	if f == nil || f["state"] != "PRESENT" {
		return nil
	}
	return f
}

// ComponentOptions are a component's statically captured command-line
// options (supplement component-public-options-v1 on its Pods). States
// holds each option's state (PRESENT, ABSENT_IN_API, ...); an option not
// in States was not captured. Replicas must agree.
type ComponentOptions struct {
	Options map[string]any
	States  map[string]string
	// Raw is the captured value (component-level fields such as
	// authorization_config_reference_state)
	Raw map[string]any
}

// scalarEqual compares captured scalar fields (string, bool, nil); any
// other shape counts as different.
func scalarEqual(a, b any) bool {
	switch x := a.(type) {
	case nil:
		return b == nil
	case string:
		y, ok := b.(string)
		return ok && x == y
	case bool:
		y, ok := b.(bool)
		return ok && x == y
	}
	return false
}

// State returns an option's captured state ("" when not captured).
func (o ComponentOptions) State(opt string) string { return o.States[opt] }

// OptionsOf returns the captured options of a cluster-wide component.
func OptionsOf(oc *observation.Context, component string) (ComponentOptions, bool, string) {
	var found []ComponentOptions
	var keys []string
	for _, pod := range IndexOf(oc).Kind("Pod") {
		f := supplementField(pod, "scenarioCapturedComponentOptions")
		if f == nil || strOf(get(f, "value", "component")) != component {
			continue
		}
		val, _ := f["value"].(map[string]any)
		co := ComponentOptions{States: map[string]string{}, Raw: val}
		co.Options, _ = val["options"].(map[string]any)
		st, _ := val["option_states"].(map[string]any)
		for k, v := range st {
			co.States[k] = strOf(v)
		}
		found = append(found, co)
		keys = append(keys, pod.Ref.Namespace+"/"+pod.Ref.Name)
	}
	if len(found) == 0 {
		return ComponentOptions{}, false, "component_options_not_observed:" + component
	}
	sort.Strings(keys)
	for _, c := range found[1:] {
		if !sameOptions(c, found[0]) {
			return ComponentOptions{}, false, "component_options_differ:" + strings.Join(keys, ",")
		}
	}
	return found[0], true, ""
}

func sameOptions(a, b ComponentOptions) bool {
	if len(a.States) != len(b.States) {
		return false
	}
	for _, k := range []string{"authentication_config_reference_state", "authorization_config_reference_state", "configuration_file_reference_present"} {
		if !scalarEqual(a.Raw[k], b.Raw[k]) {
			return false
		}
	}
	for k, v := range a.States {
		if b.States[k] != v {
			return false
		}
	}
	return wire.MustDigest(a.Options) == wire.MustDigest(b.Options)
}
