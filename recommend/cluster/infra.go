package cluster

import (
	"sort"
	"strings"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/recommend/adapter"
)

// ---- node infrastructure ----

// Kinds of node infrastructure Pods: a Pod of a DaemonSet with host access
// settings (a per-node daemon: CNI, kube-proxy, node agents), or a control
// plane static Pod. The namespace name is not used: it is not fixed and
// anyone who may create a Namespace can copy it.
const (
	InfraDaemonSet    = "daemonset_host_access"
	InfraControlPlane = "control_plane"
)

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
func (ix *Index) NodeInfrastructure(pod *observation.Resource) (kind string, owner *adapter.Ref, settings []string) {
	if ControlPlane(pod) {
		return InfraControlPlane, nil, nil
	}
	for _, o := range ix.ownerChain(pod)[1:] {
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

// WorkloadNodeInfrastructure is NodeInfrastructure for the object a fix
// changes: a DaemonSet whose Pod template has host access settings, or a
// control plane static Pod.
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
