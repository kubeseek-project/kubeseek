package facts

import (
	"sort"
	"strings"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
)

// Control plane hosting: whether the cluster's control plane is run
// by a managed Kubernetes service, which decides why its components'
// options cannot be collected. Classified from observations only:
//   - managed-service markers: the API server version suffix (EKS
//     "-eks-", GKE "-gke.") and node labels the services set
//     (eks.amazonaws.com/*, cloud.google.com/gke-*, kubernetes.azure.com/*);
//   - control plane visibility: a node labelled
//     node-role.kubernetes.io/control-plane (or master), a kube-apiserver Pod
//     in kube-system, or captured kube-apiserver options;
//   - node spec.providerID names the cloud the nodes run on (a self-managed
//     cluster on EC2 is also aws://, so it is evidence, not a verdict).
//
// A visible control plane is SELF_MANAGED; otherwise a managed-service marker
// makes it MANAGED; otherwise UNKNOWN.
const (
	HostingManaged     = "MANAGED"
	HostingSelfManaged = "SELF_MANAGED"
	HostingUnknown     = "UNKNOWN"
)

// ControlPlaneNode is the part of a node the classification reads.
type ControlPlaneNode struct {
	Labels     map[string]string
	ProviderID string
}

// ControlPlaneInputs are the observations the classification reads.
type ControlPlaneInputs struct {
	GitVersion       string
	Nodes            []ControlPlaneNode
	APIServerVisible bool   // a kube-apiserver Pod or captured kube-apiserver options
	APIServerSource  string // what made it visible
}

// ControlPlaneProfile is the classification.
type ControlPlaneProfile struct {
	Provider      string // EKS, GKE, AKS or ""
	Hosting       string
	CloudProvider string // aws, gce, azure or "" (from providerID)
	Evidence      []string
}

// Wire renders the profile.
func (p ControlPlaneProfile) Wire() map[string]any {
	ev := make([]any, len(p.Evidence))
	for i, e := range p.Evidence {
		ev[i] = e
	}
	out := map[string]any{"hosting": p.Hosting, "evidence": ev, "provider": nil, "cloud_provider": nil}
	if p.Provider != "" {
		out["provider"] = p.Provider
	}
	if p.CloudProvider != "" {
		out["cloud_provider"] = p.CloudProvider
	}
	return out
}

// ClassifyControlPlane classifies observations (shared by the engine and the
// live probe command).
func ClassifyControlPlane(in ControlPlaneInputs) ControlPlaneProfile {
	evidence := map[string]bool{}
	providers := map[string]bool{}
	clouds := map[string]bool{}
	switch v := in.GitVersion; {
	case strings.Contains(v, "-eks-"):
		providers["EKS"], evidence["api_server_version:"+v] = true, true
	case strings.Contains(v, "-gke."):
		providers["GKE"], evidence["api_server_version:"+v] = true, true
	}
	visible := in.APIServerVisible
	if visible {
		evidence["control_plane_visible:"+in.APIServerSource] = true
	}
	for _, n := range in.Nodes {
		for k := range n.Labels {
			switch {
			case strings.HasPrefix(k, "eks.amazonaws.com/"):
				providers["EKS"], evidence["node_label:"+k] = true, true
			case strings.HasPrefix(k, "cloud.google.com/gke-"):
				providers["GKE"], evidence["node_label:"+k] = true, true
			case strings.HasPrefix(k, "kubernetes.azure.com/"):
				providers["AKS"], evidence["node_label:"+k] = true, true
			case k == "node-role.kubernetes.io/control-plane" || k == "node-role.kubernetes.io/master":
				visible, evidence["control_plane_visible:node_label:"+k] = true, true
			}
		}
		for prefix, cloud := range map[string]string{"aws://": "aws", "gce://": "gce", "azure://": "azure"} {
			if strings.HasPrefix(n.ProviderID, prefix) {
				clouds[cloud], evidence["node_provider_id:"+prefix] = true, true
			}
		}
	}
	p := ControlPlaneProfile{Hosting: HostingUnknown}
	if len(providers) == 1 {
		for k := range providers {
			p.Provider = k
		}
	} else if len(providers) > 1 {
		evidence["conflicting_managed_service_markers"] = true
	}
	if len(clouds) == 1 {
		for k := range clouds {
			p.CloudProvider = k
		}
	}
	switch {
	case visible:
		p.Hosting = HostingSelfManaged
	case p.Provider != "":
		p.Hosting = HostingManaged
	}
	for e := range evidence {
		p.Evidence = append(p.Evidence, e)
	}
	sort.Strings(p.Evidence)
	return p
}

// ControlPlaneProfileOf classifies the snapshot's observations.
func ControlPlaneProfileOf(oc *observation.Context) ControlPlaneProfile {
	in := ControlPlaneInputs{}
	if oc.Supplement != nil {
		in.GitVersion, _ = APIServerVersion(&Env{Ctx: oc})
	}
	ix := IndexOf(oc)
	for _, n := range ix.Kind("Node") {
		labels := map[string]string{}
		for k, v := range n.Labels {
			labels[k] = strOf(v)
		}
		in.Nodes = append(in.Nodes, ControlPlaneNode{Labels: labels, ProviderID: strOf(get(n.Properties, "spec", "providerID"))})
	}
	for _, p := range ix.InNamespace("Pod", "kube-system") {
		if strOf(p.Labels["component"]) == APIServer || strings.HasPrefix(p.Ref.Name, APIServer+"-") {
			in.APIServerVisible, in.APIServerSource = true, "pod:"+p.Ref.Name
			break
		}
	}
	if !in.APIServerVisible {
		if _, ok, _ := OptionsOf(oc, APIServer); ok {
			in.APIServerVisible, in.APIServerSource = true, "captured_apiserver_options"
		}
	}
	return ClassifyControlPlane(in)
}
