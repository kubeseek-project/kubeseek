// Package workload reads the workload structure of a snapshot: the
// controller owners of an object, the Pod spec of a Pod or a Pod template,
// and the node infrastructure Pods (per-node daemons with host access and
// control plane static Pods).
//
// The action recommender and the engine's posture checks mark node
// infrastructure with the same code (docs/posture-checks-design.md 5.7).
package workload

import (
	"sort"
	"strings"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
)

// Ref is a controller owner as the ownerReferences of an object name it.
// Namespace is the namespace of the owned object (an owner reference does
// not carry one; a cluster-scoped owner keeps it too).
type Ref struct {
	APIVersion string
	Kind       string
	Namespace  string
	Name       string
	UID        string
}

// RefOf is the reference of an observed object.
func RefOf(r *observation.Resource) Ref {
	return Ref{APIVersion: r.Ref.APIVersion, Kind: r.Ref.Kind, Namespace: r.Ref.Namespace, Name: r.Ref.Name, UID: r.Ref.UID}
}

// ControllerOwner is the owner reference with controller true.
func ControllerOwner(r *observation.Resource) (Ref, bool) {
	arr, _ := r.Row["owner_references"].([]any)
	for _, v := range arr {
		m, _ := v.(map[string]any)
		if c, _ := m["controller"].(bool); !c {
			continue
		}
		return Ref{APIVersion: str(m, "apiVersion"), Kind: str(m, "kind"), Namespace: r.Ref.Namespace,
			Name: str(m, "name"), UID: str(m, "uid")}, true
	}
	return Ref{}, false
}

// maxOwners bounds an owner chain (ownerReferences can form a cycle).
const maxOwners = 8

// OwnerChain is the object and every controller above it (Pod → ReplicaSet
// → Deployment → an operator's custom resource ...). An owner that is not in
// the snapshot ends the chain: it is the last element.
func OwnerChain(snap *observation.Snapshot, r *observation.Resource) []Ref {
	out := []Ref{RefOf(r)}
	res := r
	for i := 0; i < maxOwners && res != nil; i++ {
		owner, ok := ControllerOwner(res)
		if !ok {
			break
		}
		out = append(out, owner)
		res = snap.ByUID[owner.UID]
	}
	return out
}

// templatePaths are where a Pod template is written in a workload's
// properties (a PodTemplate keeps "template" at the top; workloads have it
// under spec, and a CronJob nests a job template).
var templatePaths = [][]string{
	{"template"}, {"spec", "template"},
	{"jobTemplate", "spec", "template"}, {"spec", "jobTemplate", "spec", "template"},
}

// PodTemplate is the Pod template of a workload's properties; nil when it
// has none.
func PodTemplate(props map[string]any) map[string]any {
	for _, p := range templatePaths {
		var cur any = props
		for _, k := range p {
			m, _ := cur.(map[string]any)
			cur = m[k]
		}
		if m, ok := cur.(map[string]any); ok {
			return m
		}
	}
	return nil
}

// PodSpec is the Pod spec of a Pod, or of a workload's Pod template; nil
// when the object has none.
func PodSpec(r *observation.Resource) map[string]any {
	if r.Ref.Kind == "Pod" {
		spec, _ := r.Properties["spec"].(map[string]any)
		return spec
	}
	spec, _ := PodTemplate(r.Properties)["spec"].(map[string]any)
	return spec
}

// ---- node infrastructure ----

// Kinds of node infrastructure Pods: a Pod of a DaemonSet with host access
// settings (a per-node daemon: CNI, kube-proxy, node agents), or a control
// plane static Pod. The namespace name is not used: it is not fixed and
// anyone who may create a Namespace can copy it.
const (
	InfraDaemonSet    = "daemonset_host_access"
	InfraControlPlane = "control_plane"
)

// controlPlaneComponents are the kubeadm control plane static Pods (their
// "component" label).
var controlPlaneComponents = map[string]bool{
	"kube-apiserver": true, "kube-controller-manager": true, "kube-scheduler": true, "etcd": true,
}

// ControlPlane reports whether a Pod is a control plane component (kubeadm
// labels: tier=control-plane, or a component label naming one).
func ControlPlane(pod *observation.Resource) bool {
	if s, _ := pod.Labels["tier"].(string); s == "control-plane" {
		return true
	}
	s, _ := pod.Labels["component"].(string)
	return controlPlaneComponents[s]
}

// hostCapabilities are the capabilities that reach the node (the setting
// table rows W-02 and W-04, policy/setting-impact.yaml).
var hostCapabilities = map[string]bool{
	"ALL": true, "SYS_ADMIN": true, "SYS_MODULE": true, "SYS_RAWIO": true, "DAC_READ_SEARCH": true,
	"BPF": true, "SYS_PTRACE": true, "NET_ADMIN": true,
}

// HostAccess lists the host access settings of a Pod spec: privileged or
// hostProcess containers, host namespaces, hostPath volumes and the
// capabilities that reach the node. It is sorted and empty when the spec
// has none.
func HostAccess(spec map[string]any) []string {
	if spec == nil {
		return nil
	}
	set := map[string]bool{}
	for _, f := range []string{"hostPID", "hostIPC", "hostNetwork"} {
		if b, _ := spec[f].(bool); b {
			set[f] = true
		}
	}
	if hostProcess(spec["securityContext"]) {
		set["hostProcess"] = true
	}
	vols, _ := spec["volumes"].([]any)
	for _, v := range vols {
		m, _ := v.(map[string]any)
		if hp, ok := m["hostPath"].(map[string]any); ok {
			set["hostPath "+str(hp, "path")] = true
		}
	}
	for _, list := range []string{"initContainers", "containers", "ephemeralContainers"} {
		cs, _ := spec[list].([]any)
		for _, c := range cs {
			cm, _ := c.(map[string]any)
			sc, _ := cm["securityContext"].(map[string]any)
			if b, _ := sc["privileged"].(bool); b {
				set["privileged"] = true
			}
			if hostProcess(sc) {
				set["hostProcess"] = true
			}
			caps, _ := sc["capabilities"].(map[string]any)
			add, _ := caps["add"].([]any)
			for _, a := range add {
				s, _ := a.(string)
				s = strings.TrimPrefix(strings.ToUpper(s), "CAP_")
				if hostCapabilities[s] {
					set["capabilities.add "+s] = true
				}
			}
		}
	}
	out := make([]string, 0, len(set))
	for s := range set {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

func hostProcess(sc any) bool {
	m, _ := sc.(map[string]any)
	w, _ := m["windowsOptions"].(map[string]any)
	b, _ := w["hostProcess"].(bool)
	return b
}

// NodeInfrastructure reports whether a Pod is a node infrastructure Pod:
// kind is InfraControlPlane or InfraDaemonSet ("" when it is neither),
// owner the DaemonSet and settings its host access settings.
func NodeInfrastructure(snap *observation.Snapshot, pod *observation.Resource) (kind string, owner *Ref, settings []string) {
	if ControlPlane(pod) {
		return InfraControlPlane, nil, nil
	}
	for _, o := range OwnerChain(snap, pod)[1:] {
		if o.Kind != "DaemonSet" {
			continue
		}
		if s := HostAccess(PodSpec(pod)); len(s) > 0 {
			ds := o
			return InfraDaemonSet, &ds, s
		}
	}
	return "", nil, nil
}

// WorkloadNodeInfrastructure is NodeInfrastructure for a workload judged by
// its Pod template (or the object a fix changes): a DaemonSet whose Pod
// template has host access settings, or a control plane static Pod.
func WorkloadNodeInfrastructure(r *observation.Resource) string {
	switch r.Ref.Kind {
	case "DaemonSet":
		if len(HostAccess(PodSpec(r))) > 0 {
			return InfraDaemonSet
		}
	case "Pod":
		if ControlPlane(r) {
			return InfraControlPlane
		}
	}
	return ""
}

func str(m map[string]any, k string) string { s, _ := m[k].(string); return s }
