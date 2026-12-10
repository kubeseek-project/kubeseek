package cluster

import (
	"sync"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/recommend/adapter"
)

// ---- workloads and nodes (fix points stage 2) ----

// controlPlaneComponents are the kubeadm control plane static Pods (their
// "component" label).
var controlPlaneComponents = map[string]bool{
	"kube-apiserver": true, "kube-controller-manager": true, "kube-scheduler": true, "etcd": true,
}

type podIndex struct {
	once     sync.Once
	byOwner  map[string][]*observation.Resource // top owner Kind/ns/name -> Pods
	byMirror map[string][]*observation.Resource // node name -> mirror Pods
}

func (ix *Index) pods() *podIndex {
	ix.podIx.once.Do(func() {
		ix.podIx.byOwner = map[string][]*observation.Resource{}
		ix.podIx.byMirror = map[string][]*observation.Resource{}
		for _, r := range ix.Snap.Resources {
			if r.Ref.Kind != "Pod" {
				continue
			}
			if node, ok := MirrorNode(r); ok {
				ix.podIx.byMirror[node] = append(ix.podIx.byMirror[node], r)
			}
			for _, o := range ix.ownerChain(r) {
				k := refKey(o)
				ix.podIx.byOwner[k] = append(ix.podIx.byOwner[k], r)
			}
		}
	})
	return &ix.podIx
}

// ownerChain is the Pod and every controller above it (Pod → ReplicaSet →
// Deployment → an operator's custom resource ...). A workload controller
// can itself be owned by an operator object, so a Pod belongs to each.
func (ix *Index) ownerChain(r *observation.Resource) []adapter.Ref {
	out := []adapter.Ref{RefOf(r)}
	res := r
	for i := 0; i < 8 && res != nil; i++ {
		owner, ok := controllerOwner(res)
		if !ok {
			break
		}
		out = append(out, owner)
		res = ix.Snap.ByUID[owner.UID]
	}
	return out
}

func refKey(r adapter.Ref) string { return r.Kind + "/" + r.Namespace + "/" + r.Name }

// PodsOfWorkload returns the observed Pods owned, directly or through other
// controllers, by the workload (a Pod is also its own workload).
func (ix *Index) PodsOfWorkload(w adapter.Ref) []*observation.Resource {
	return ix.pods().byOwner[refKey(w)]
}

// MirrorPodsOfNode returns the observed mirror Pods of a node's static Pods.
func (ix *Index) MirrorPodsOfNode(node string) []*observation.Resource {
	return ix.pods().byMirror[node]
}

// MirrorNode reports the node of a mirror Pod (its controller owner is the
// Node: the Pod is the API copy of a static Pod manifest on that node).
func MirrorNode(pod *observation.Resource) (string, bool) {
	o, ok := controllerOwner(pod)
	if !ok || o.Kind != "Node" {
		return "", false
	}
	return o.Name, true
}

// PodAutomountSet reports whether a Pod spec sets
// automountServiceAccountToken (the Pod field wins over its ServiceAccount's).
func PodAutomountSet(pod *observation.Resource) bool {
	spec, _ := pod.Properties["spec"].(map[string]any)
	_, set := spec["automountServiceAccountToken"].(bool)
	return set
}

// TemplateAutomountSet is PodAutomountSet for a workload's pod template.
func TemplateAutomountSet(w *observation.Resource) bool {
	t := podTemplate(w.Properties)
	spec, _ := t["spec"].(map[string]any)
	_, set := spec["automountServiceAccountToken"].(bool)
	return set
}

// PodSpec is the Pod spec of a Pod, or of a workload's Pod template; nil
// when the object has none.
func PodSpec(r *observation.Resource) map[string]any {
	if r.Ref.Kind == "Pod" {
		spec, _ := r.Properties["spec"].(map[string]any)
		return spec
	}
	spec, _ := podTemplate(r.Properties)["spec"].(map[string]any)
	return spec
}

// NodeOf is the node a Pod is scheduled on ("" when not scheduled).
func NodeOf(pod *observation.Resource) string {
	spec, _ := pod.Properties["spec"].(map[string]any)
	return str(spec, "nodeName")
}

// Nodes is the number of observed Nodes.
func (ix *Index) Nodes() int {
	n := 0
	for _, r := range ix.Snap.Resources {
		if r.Ref.Kind == "Node" {
			n++
		}
	}
	return n
}

// Bindings are the observed RoleBindings and ClusterRoleBindings.
func (ix *Index) Bindings() []*observation.Resource { return ix.bindings }

// NamespaceLabel is a label of an observed Namespace; ok is false when the
// Namespace is not observed.
func (ix *Index) NamespaceLabel(ns, label string) (value string, ok bool) {
	r, found := ix.Find("Namespace", "", ns)
	if !found {
		return "", false
	}
	v, _ := r.Labels[label].(string)
	return v, true
}

// Namespaces are the names of the observed Namespaces.
func (ix *Index) Namespaces() []string {
	var out []string
	for _, r := range ix.Snap.Resources {
		if r.Ref.Kind == "Namespace" {
			out = append(out, r.Ref.Name)
		}
	}
	return out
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
