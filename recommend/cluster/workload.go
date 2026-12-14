package cluster

import (
	"sync"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/workload"
	"github.com/kubeseek-project/kubeseek/recommend/adapter"
)

// ---- workloads and nodes (fix points stage 2) ----

type podIndex struct {
	once     sync.Once
	byOwner  map[string][]*observation.Resource // top owner Kind/ns/name -> Pods
	byMirror map[string][]*observation.Resource // node name -> mirror Pods
	byNode   map[string][]*observation.Resource // node name -> Pods on it
}

func (ix *Index) pods() *podIndex {
	ix.podIx.once.Do(func() {
		ix.podIx.byOwner = map[string][]*observation.Resource{}
		ix.podIx.byMirror = map[string][]*observation.Resource{}
		ix.podIx.byNode = map[string][]*observation.Resource{}
		for _, r := range ix.Snap.Resources {
			if r.Ref.Kind != "Pod" {
				continue
			}
			mirror, isMirror := MirrorNode(r)
			if isMirror {
				ix.podIx.byMirror[mirror] = append(ix.podIx.byMirror[mirror], r)
			}
			if node := NodeOf(r); node != "" {
				ix.podIx.byNode[node] = append(ix.podIx.byNode[node], r)
			} else if isMirror {
				ix.podIx.byNode[mirror] = append(ix.podIx.byNode[mirror], r)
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
	chain := workload.OwnerChain(ix.Snap, r)
	out := make([]adapter.Ref, len(chain))
	out[0] = RefOf(r)
	for i, o := range chain[1:] {
		out[i+1] = adapterRef(o)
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

// PodsOnNode returns the observed Pods scheduled on the node (spec.nodeName;
// a mirror Pod without it by its Node owner).
func (ix *Index) PodsOnNode(node string) []*observation.Resource {
	return ix.pods().byNode[node]
}

// podCollection is the snapshot collection key of Pods.
const podCollection = "K8S::core::Pod"

// PodsDecided reports whether the snapshot's Pod collection is complete, so
// that the Pods it lists on a node are all the Pods there.
func (ix *Index) PodsDecided() bool {
	c := ix.Snap.Collections[podCollection]
	if c == nil {
		return false
	}
	ok, _ := c.Decided(func() int { return ix.Snap.ObjectsOf(podCollection) })
	return ok
}

// PodFinished reports whether a Pod has ended (phase Succeeded or Failed):
// its containers no longer run.
func PodFinished(pod *observation.Resource) bool {
	status, _ := pod.Properties["status"].(map[string]any)
	switch str(status, "phase") {
	case "Succeeded", "Failed":
		return true
	}
	return false
}

// HostNetwork reports whether a Pod runs in its node's network namespace.
func HostNetwork(pod *observation.Resource) bool {
	spec, _ := pod.Properties["spec"].(map[string]any)
	b, _ := spec["hostNetwork"].(bool)
	return b
}

// AWSCredentialsInjected reports whether every container and init container
// of a Pod carries, by environment variable name, both an AWS credential
// source other than the instance metadata service (IRSA web identity token
// file, EKS Pod Identity container credentials URI, or static access keys)
// and the AWS region. Such a Pod does not need IMDS for credentials or
// region. Only the variable names are read (the snapshot keeps no values);
// a ServiceAccount's IRSA annotation alone is not enough, because the
// webhook adds the variables only to Pods made after it was set.
func AWSCredentialsInjected(pod *observation.Resource) bool {
	spec, _ := pod.Properties["spec"].(map[string]any)
	n := 0
	for _, key := range []string{"containers", "initContainers"} {
		cs, _ := spec[key].([]any)
		for _, cv := range cs {
			c, _ := cv.(map[string]any)
			names := map[string]bool{}
			env, _ := c["env"].([]any)
			for _, ev := range env {
				e, _ := ev.(map[string]any)
				names[str(e, "name")] = true
			}
			cred := names["AWS_WEB_IDENTITY_TOKEN_FILE"] || names["AWS_CONTAINER_CREDENTIALS_FULL_URI"] ||
				(names["AWS_ACCESS_KEY_ID"] && names["AWS_SECRET_ACCESS_KEY"])
			region := names["AWS_REGION"] || names["AWS_DEFAULT_REGION"]
			if !cred || !region {
				return false
			}
			n++
		}
	}
	return n > 0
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
func PodSpec(r *observation.Resource) map[string]any { return workload.PodSpec(r) }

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
func ControlPlane(pod *observation.Resource) bool { return workload.ControlPlane(pod) }
