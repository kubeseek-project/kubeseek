package cluster

import (
	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/workload"
	"github.com/kubeseek-project/kubeseek/recommend/adapter"
)

// ---- node infrastructure ----
//
// The classification is contracts/workload's, shared with the engine's
// posture checks (docs/posture-checks-design.md 5.7).

// Kinds of node infrastructure Pods (workload.InfraDaemonSet and
// workload.InfraControlPlane).
const (
	InfraDaemonSet    = workload.InfraDaemonSet
	InfraControlPlane = workload.InfraControlPlane
)

// HostAccess lists the host access settings of a Pod spec
// (workload.HostAccess).
func HostAccess(spec map[string]any) []string { return workload.HostAccess(spec) }

// NodeInfrastructure reports whether a Pod is a node infrastructure Pod:
// kind is InfraControlPlane or InfraDaemonSet ("" when it is neither),
// owner the DaemonSet and settings its host access settings.
func (ix *Index) NodeInfrastructure(pod *observation.Resource) (kind string, owner *adapter.Ref, settings []string) {
	kind, o, settings := workload.NodeInfrastructure(ix.Snap, pod)
	if o != nil {
		r := adapterRef(*o)
		owner = &r
	}
	return kind, owner, settings
}

// WorkloadNodeInfrastructure is NodeInfrastructure for the object a fix
// changes: a DaemonSet whose Pod template has host access settings, or a
// control plane static Pod.
func WorkloadNodeInfrastructure(r *observation.Resource) string {
	return workload.WorkloadNodeInfrastructure(r)
}

func adapterRef(r workload.Ref) adapter.Ref {
	return adapter.Ref{APIVersion: r.APIVersion, Kind: r.Kind, Namespace: r.Namespace, Name: r.Name, UID: r.UID}
}
