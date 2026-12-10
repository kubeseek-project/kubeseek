package facts

import (
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

func res(kind, ns, name string, props map[string]any) map[string]any {
	return map[string]any{"api_version": "v1", "kind": kind, "namespace": ns, "name": name, "uid": "uid-" + kind + "-" + name,
		"resource_version": "1", "id": "x", "type": "K8S::" + kind, "properties": props, "source_refs": []any{"x"},
		"snapshot_id": "s", "execution_verified": false, "labels": map[string]any{}, "owner_references": []any{}, "observation_status": "KNOWN"}
}

func nodeWith(name, kubelet string) map[string]any {
	ni := map[string]any{}
	if kubelet != "" {
		ni["kubeletVersion"] = kubelet
	}
	return res("Node", "", name, map[string]any{"status": map[string]any{"nodeInfo": ni}})
}

func metricObs(component, version, emulation string) map[string]any {
	return map[string]any{"state": "PRESENT", "value": map[string]any{"profile": "component-feature-observation/v2", "component": component,
		"metrics": map[string]any{
			"build":         map[string]any{"state": "PRESENT", "value": map[string]any{"git_version": version}},
			"compatibility": map[string]any{"state": "PRESENT", "value": map[string]any{"binary": version, "emulation": emulation}}}}}
}

func kubeletCfg(gates map[string]any) map[string]any {
	st := map[string]any{"featureGates": "ABSENT_IN_API"}
	set := map[string]any{}
	if gates != nil {
		st["featureGates"], set["featureGates"] = "PRESENT", gates
	}
	return map[string]any{"state": "PRESENT", "value": map[string]any{"field_states": st, "settings": set}}
}

// mixedCluster is a mixed-version layout: API server 1.37.2
// (emulating 1.36), scheduler and controller-manager 1.36.6, kubelet
// 1.34.13 on node A and 1.35.10 on node B, a workload bound to each node.
// fields attaches supplement fields to resources by "Kind/name".
func mixedCluster(t *testing.T, kubeletA string, fields map[string]map[string]any, apiserver map[string]any) *observation.Context {
	cols := map[string]any{}
	for _, k := range []string{"K8S::core::Node", "K8S::core::Pod"} {
		cols[k] = map[string]any{"status": "COMPLETE", "count": wire.NewInt(0), "reason": nil}
	}
	rows := []any{nodeWith("a", kubeletA), nodeWith("b", "v1.35.10"),
		res("Pod", "app", "on-a", map[string]any{"spec": map[string]any{"nodeName": "a"}}),
		res("Pod", "app", "on-b", map[string]any{"spec": map[string]any{"nodeName": "b"}}),
		res("Pod", "kube-system", "kube-scheduler-cp", map[string]any{"spec": map[string]any{"nodeName": "a"}}),
		res("Pod", "kube-system", "kube-controller-manager-cp", map[string]any{"spec": map[string]any{"nodeName": "a"}})}
	doc := map[string]any{"format": "kubeseek.snapshot.v1", "snapshot_id": "s", "cluster_id": "c", "collected_at": "x",
		"sources": map[string]any{}, "resources": map[string]any{}, "datasets": map[string]any{},
		"inventory": map[string]any{"collections": cols, "resources": rows}}
	if _, err := wire.Seal(doc); err != nil {
		t.Fatal(err)
	}
	snap, err := observation.ParseSnapshot(doc)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range snap.Resources {
		if f, ok := fields[r.Ref.Kind+"/"+r.Ref.Name]; ok {
			r.Supplement = &observation.SupplementItem{Ref: r.Ref, Fields: f}
		}
	}
	sup := &observation.Supplement{Doc: map[string]any{"api_metadata": map[string]any{}}}
	if apiserver != nil {
		sup.Doc["api_metadata"] = map[string]any{"kubernetes_version": map[string]any{"state": "PRESENT", "value": apiserver}}
	}
	return &observation.Context{Snapshot: snap, Supplement: sup, SnapshotSHA: snap.SHA256, ContextSHA: snap.SHA256}
}

func standardFields() map[string]map[string]any {
	return map[string]map[string]any{
		"Pod/kube-scheduler-cp":          {"scenarioCapturedComponentMetricObservation": metricObs(Scheduler, "v1.36.6", "1.36")},
		"Pod/kube-controller-manager-cp": {"scenarioCapturedComponentMetricObservation": metricObs(ControllerManager, "v1.36.6", "1.36")},
		"Node/a":                         {"scenarioCapturedKubeletConfiguration": kubeletCfg(nil)},
		"Node/b":                         {"scenarioCapturedKubeletConfiguration": kubeletCfg(nil)},
	}
}

var api1372 = map[string]any{"gitVersion": "v1.37.2", "emulationMajor": "1", "emulationMinor": "36"}

func TestMixedVersionComponents(t *testing.T) {
	oc := mixedCluster(t, "v1.34.13", standardFields(), api1372)
	want := map[string]string{APIServer: "v1.37.2", Scheduler: "v1.36.6", ControllerManager: "v1.36.6"}
	for c, v := range want {
		if got := VersionOf(oc, c, ""); !got.Observed || got.Binary.String() != v {
			t.Errorf("%s: %+v", c, got)
		}
	}
	if a, b := VersionOf(oc, Kubelet, "a"), VersionOf(oc, Kubelet, "b"); a.Binary.String() != "v1.34.13" || b.Binary.String() != "v1.35.10" {
		t.Fatalf("kubelets: %s %s", a.Binary, b.Binary)
	}
	if g := VersionOf(oc, APIServer, "").GateVersion(); g.Family() != "1.36" {
		t.Fatalf("API server gates must follow the emulated version, got %s", g.Family())
	}
}

// A kubelet-version-dependent gate decides per node; removing node A's
// version observation leaves only A unresolved (INPUT_MISSING), and a
// version the engine has not verified leaves only A unsupported.
func TestMixedVersionKubeletGate(t *testing.T) {
	const gate = "KubeletEnsureSecretPulledImages" // off in 1.34, on from 1.35
	oc := mixedCluster(t, "v1.34.13", standardFields(), api1372)
	a, b := FeatureGate(oc, Kubelet, "a", gate), FeatureGate(oc, Kubelet, "b", gate)
	if !a.Decided || a.Enabled || a.Basis != "VERSION_DEFAULT" || !b.Decided || !b.Enabled {
		t.Fatalf("per-node defaults: a=%+v b=%+v", a, b)
	}

	missing := mixedCluster(t, "", standardFields(), api1372)
	if a := FeatureGate(missing, Kubelet, "a", gate); a.Decided || a.Status != "INPUT_MISSING" || a.Reason != "kubelet_version_not_observed:a" {
		t.Errorf("A without version: %+v", a)
	}
	if b := FeatureGate(missing, Kubelet, "b", gate); !b.Decided || !b.Enabled {
		t.Errorf("B must stay decided: %+v", b)
	}

	unverified := mixedCluster(t, "v1.34.14", standardFields(), api1372)
	if a := FeatureGate(unverified, Kubelet, "a", gate); a.Decided || a.Status != "ENGINE_UNSUPPORTED" || a.Reason != "kubelet:kubernetes_patch_not_verified:v1.34.14" {
		t.Errorf("A outside the verified range: %+v", a)
	}
	if b := FeatureGate(unverified, Kubelet, "b", gate); !b.Decided || !b.Enabled {
		t.Errorf("B must stay decided: %+v", b)
	}

	// a provider build decides by its release's default and says so
	eks := mixedCluster(t, "v1.34.13-eks-a1b2c3d", standardFields(), api1372)
	if a := FeatureGate(eks, Kubelet, "a", gate); !a.Decided || a.Enabled || a.Basis != "VERSION_DEFAULT" ||
		a.VendorBuild != "eks-a1b2c3d" || a.Version != "v1.34.13-eks-a1b2c3d" ||
		a.Detail()["vendor_build_basis"] != VendorUpstreamDefaults {
		t.Errorf("EKS kubelet: %+v %v", a, a.Detail())
	}
	if b := FeatureGate(eks, Kubelet, "b", gate); b.VendorBuild != "" || b.Detail()["vendor_build"] != nil {
		t.Errorf("upstream node B carries no vendor mark: %+v", b)
	}
	if a := FeatureGate(mixedCluster(t, "v1.34.13-rc.1", standardFields(), api1372), Kubelet, "a", gate); a.Decided ||
		a.Reason != "kubelet:kubernetes_prerelease_not_supported:v1.34.13-rc.1" {
		t.Errorf("a pre-release stays unsupported: %+v", a)
	}

	// an explicit node-bound setting wins over the version default
	f := standardFields()
	f["Node/a"] = map[string]any{"scenarioCapturedKubeletConfiguration": kubeletCfg(map[string]any{gate: true})}
	if a := FeatureGate(mixedCluster(t, "v1.34.13", f, api1372), Kubelet, "a", gate); !a.Decided || !a.Enabled || a.Basis != "EXPLICIT_OPTION" {
		t.Errorf("explicit kubelet gate: %+v", a)
	}
	// without the node's configuration the defaults cannot be relied on
	f = standardFields()
	delete(f, "Node/a")
	if a := FeatureGate(mixedCluster(t, "v1.34.13", f, api1372), Kubelet, "a", gate); a.Decided || a.Reason != "kubelet_feature_gates_not_observed:a" {
		t.Errorf("unobserved kubelet gates: %+v", a)
	}
}

func apiserverOptions(states map[string]any, opts map[string]any) map[string]any {
	return map[string]any{"scenarioCapturedComponentOptions": map[string]any{"state": "PRESENT", "value": map[string]any{
		"component": APIServer, "option_states": states, "options": opts}}}
}

func TestAPIServerGateAndPlugins(t *testing.T) {
	const gate = "MutatingAdmissionPolicy" // off in 1.35, on from 1.36
	base := map[string]any{"feature-gates": "ABSENT_IN_API", "enable-admission-plugins": "PRESENT",
		"disable-admission-plugins": "ABSENT_IN_API", "admission-control": "ABSENT_IN_API"}
	opts := map[string]any{"enable-admission-plugins": []any{"NodeRestriction"}}
	f := standardFields()
	f["Pod/kube-scheduler-cp"] = apiserverOptions(base, opts) // reuse a Pod slot as the API server Pod
	oc := mixedCluster(t, "v1.34.13", f, api1372)
	if g := FeatureGate(oc, APIServer, "", gate); !g.Decided || !g.Enabled {
		t.Errorf("emulated 1.36 default: %+v", g)
	}
	// LOCKED_DEFAULT on a GKE API server: no --feature-gates needed
	gke := map[string]any{"gitVersion": "v1.36.6-gke.1234000"}
	if g := FeatureGate(mixedCluster(t, "v1.34.13", map[string]map[string]any{}, gke), APIServer, "", "AuthorizeNodeWithSelectors"); !g.Decided ||
		!g.Enabled || g.Basis != "LOCKED_DEFAULT" || g.VendorBuild != "gke.1234000" || g.Detail()["vendor_build"] != "gke.1234000" {
		t.Errorf("GKE locked gate: %+v", g)
	}
	em135 := map[string]any{"gitVersion": "v1.36.6", "emulationMajor": "1", "emulationMinor": "35"}
	if g := FeatureGate(mixedCluster(t, "v1.34.13", f, em135), APIServer, "", gate); !g.Decided || g.Enabled {
		t.Errorf("emulated 1.35 default: %+v", g)
	}
	if on, known, _ := AdmissionPluginEnabled(oc, "NodeRestriction", false); !on || !known {
		t.Error("NodeRestriction listed in --enable-admission-plugins")
	}
	if on, known, _ := AdmissionPluginEnabled(oc, "AlwaysPullImages", false); on || !known {
		t.Error("an unlisted default-off plugin is off")
	}
	explicit := map[string]any{"feature-gates": "PRESENT", "enable-admission-plugins": "ABSENT_IN_API",
		"disable-admission-plugins": "ABSENT_IN_API", "admission-control": "ABSENT_IN_API"}
	f["Pod/kube-scheduler-cp"] = apiserverOptions(explicit, map[string]any{"feature-gates": "MutatingAdmissionPolicy=false,Other=true"})
	oc = mixedCluster(t, "v1.34.13", f, api1372)
	if g := FeatureGate(oc, APIServer, "", gate); !g.Decided || g.Enabled || g.Basis != "EXPLICIT_OPTION" {
		t.Errorf("explicit --feature-gates: %+v", g)
	}
	if on, known, _ := AdmissionPluginEnabled(oc, "NodeRestriction", false); on || !known {
		t.Error("NodeRestriction is not a default plugin")
	}
	delete(f, "Pod/kube-scheduler-cp")
	if g := FeatureGate(mixedCluster(t, "v1.34.13", f, api1372), APIServer, "", gate); g.Decided || g.Status != "INPUT_MISSING" {
		t.Errorf("unobserved API server options: %+v", g)
	}
}

func TestControlPlaneReplicasMustAgree(t *testing.T) {
	f := standardFields()
	f["Pod/kube-controller-manager-cp"] = map[string]any{"scenarioCapturedComponentMetricObservation": metricObs(Scheduler, "v1.35.10", "1.35")}
	oc := mixedCluster(t, "v1.34.13", f, api1372)
	if v := VersionOf(oc, Scheduler, ""); v.Observed || v.Reason != "component_versions_differ:kube-scheduler" {
		t.Errorf("differing replicas: %+v", v)
	}
	if v := VersionOf(oc, ControllerManager, ""); v.Observed {
		t.Errorf("no controller-manager observation: %+v", v)
	}
}
