package operators

import (
	"strings"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
)

// Fix points: the workload and node
// settings a host-side true result rests on.
//
// WORKLOAD_SECURITY names the settings of an observed container that give it
// the host route a result rests on; changing all of them makes the result
// false by the operator's own refutation (each list follows the rule that
// decides F). An execution the attacker defined, or one of a hypothetical
// state, has none: its spec is a proposal, and what let it in is the
// admission of its namespace. The Pod is folded into the workload
// controller whose template carries the settings.
//
// NODE_SETTING names a node's kubelet setting (staticPodPath); when the
// setting is not observed and the path's model plan assumes the kubeadm
// default, the enabler says so (Detail "assumed").

// workloadOwnerKinds are the controllers a Pod is folded into (owners above
// them, such as operator custom resources, are not followed).
var workloadOwnerKinds = map[string]bool{"Deployment": true, "ReplicaSet": true, "DaemonSet": true, "StatefulSet": true,
	"Job": true, "CronJob": true, "ReplicationController": true}

// observedExec: the execution is an observed container (not attacker
// defined, not of a hypothetical state).
func observedExec(exec map[string]any) bool {
	return exec != nil && exec["hypothetical"] != true && exec["attacker_defined"] != true && exec["observed"] != false
}

// workloadOwner returns the object whose Pod template sets the Pod's spec:
// the top workload controller, the Pod itself when it has none, and for a
// mirror Pod the Pod with the name of its node (its manifest is a node file).
// An owner that is not observed is named by its owner reference.
func workloadOwner(oc *observation.Context, pod *observation.Resource) (map[string]any, string) {
	cur, ref := pod, pod.Ref.Wire()
	for i := 0; i < 8; i++ {
		var om map[string]any
		for _, x := range asList(cur.Row["owner_references"]) {
			if m, _ := x.(map[string]any); m != nil && m["controller"] == true {
				om = m
			}
		}
		if om == nil {
			break
		}
		kind := str(om["kind"])
		if kind == "Node" {
			return pod.Ref.Wire(), str(om["name"])
		}
		if !workloadOwnerKinds[kind] {
			break
		}
		var next *observation.Resource
		if oc != nil && oc.Snapshot != nil {
			next = oc.Snapshot.ByUID[str(om["uid"])]
		}
		if next == nil {
			return map[string]any{"cluster_id": pod.Ref.ClusterID, "kind": kind,
				"namespace": cur.Ref.Namespace, "name": str(om["name"]), "uid": str(om["uid"])}, ""
		}
		cur, ref = next, next.Ref.Wire()
	}
	return ref, ""
}

func refKeyOf(o map[string]any) string {
	return str(o["kind"]) + "/" + str(o["namespace"]) + "/" + str(o["name"])
}

// internEnablers shares one list per context and key: a path decides the
// same setting in many states.
func internEnablers(oc *observation.Context, key string, build func() *evaluate.Enablers) *evaluate.Enablers {
	ik := enablerKey{oc, key}
	enablerMu.Lock()
	e, ok := enablerCache[ik]
	enablerMu.Unlock()
	if ok {
		return e
	}
	e = build()
	enablerMu.Lock()
	if len(enablerCache) > 16384 {
		enablerCache = map[enablerKey]*evaluate.Enablers{}
	}
	enablerCache[ik] = e
	enablerMu.Unlock()
	return e
}

// workloadEnabler is the WORKLOAD_SECURITY enabler of an observed
// container: all of settings must change (nil when there are none or the
// execution is not observed).
func workloadEnabler(env Env, exec map[string]any, settings []string, request string) *evaluate.Enablers {
	if len(settings) == 0 || !observedExec(exec) {
		return nil
	}
	pod := podOfExec(env, exec)
	if pod == nil {
		return nil
	}
	oc := ctxOf(env)
	owner, node := workloadOwner(oc, pod)
	cname := str(get(exec, "container_ref", "name"))
	key := "WORKLOAD_SECURITY|" + refKeyOf(owner) + "|" + cname + "|" + strings.Join(settings, ",")
	return internEnablers(oc, key+"\x00"+request, func() *evaluate.Enablers {
		d := map[string]any{"container": cname, "settings": strsAny(settings)}
		if node != "" {
			d["static_pod_of_node"] = node
		}
		return &evaluate.Enablers{List: []*evaluate.Enabler{{Kind: "WORKLOAD_SECURITY", Key: key, Objects: []map[string]any{owner},
			Detail: d, Request: request, Fix: "remove_host_access_settings"}}}
	})
}

// staticPodPathEnabler is the NODE_SETTING enabler of a node's static Pod
// directory: an empty staticPodPath disables static Pods. assumed
// names the model plan assumption that stands for an unobserved setting.
func staticPodPathEnabler(env Env, node *observation.Resource, dir, assumed, request string) *evaluate.Enablers {
	if node == nil || dir == "" {
		return nil
	}
	oc := ctxOf(env)
	key := "NODE_SETTING|Node//" + node.Ref.Name + "|staticPodPath=" + dir
	return internEnablers(oc, key+"\x00"+assumed+"\x00"+request, func() *evaluate.Enablers {
		d := map[string]any{"settings": []any{"staticPodPath=" + dir}}
		if assumed != "" {
			d["assumed"] = assumed
		}
		return &evaluate.Enablers{List: []*evaluate.Enabler{{Kind: "NODE_SETTING", Key: key, Objects: []map[string]any{node.Ref.Wire()},
			Detail: d, Request: request, Fix: "disable_static_pod_path"}}}
	})
}

// withEnablers sets a true result's enablers (each necessary: changing any
// one makes the result false). The result must be one the caller made. One
// list is shared as interned; several are joined.
func withEnablers(r *evaluate.Result, lists ...*evaluate.Enablers) *evaluate.Result {
	if r == nil || r.Value != evaluate.True {
		return r
	}
	var one *evaluate.Enablers
	var all []*evaluate.Enabler
	n := 0
	for _, l := range lists {
		if l == nil || len(l.List) == 0 {
			continue
		}
		n++
		one = l
		all = append(all, l.List...)
	}
	switch {
	case n == 1:
		r.Enablers = one
	case n > 1:
		r.Enablers = &evaluate.Enablers{List: all}
	}
	return r
}

// mountLabel names a host mount of a container.
func mountLabel(kind, hostPath, volume string, readOnly bool) string {
	s := kind + " " + hostPath + " (volume " + volume
	if readOnly {
		s += ", read-only"
	}
	return s + ")"
}

// hostFileSettings lists the host routes of an observed container to a host
// file, following the rules that refute the access (host.file_access): for
// a write, the privileged flag, the host PID namespace, a PersistentVolume
// route, the writable host mounts that cover the file (any writable one when
// the file's path is unknown) and raw block devices (hostWriteRefuted);
// for a read, every host route (hostFilesystemUnreachable). ok is false when
// the spec, a volume or a claim is not observed: removing the listed
// settings would not be known to refute the access.
func hostFileSettings(env Env, exec, file map[string]any, write bool) ([]string, bool) {
	if !observedExec(exec) {
		return nil, false
	}
	pod := podOfExec(env, exec)
	if pod == nil {
		return nil, false
	}
	spec := facts.PodSpec(pod)
	if spec == nil || isUnknownMarker(spec) {
		return nil, false
	}
	p := str(file["host_path"])
	if file["path_collected"] == false {
		p = ""
	}
	type hv struct{ kind, path string }
	vols := map[string]hv{}
	raw := map[string]map[string]any{}
	for _, v := range asList(spec["volumes"]) {
		vm, _ := v.(map[string]any)
		if vm == nil || isUnknownMarker(vm) {
			return nil, false
		}
		name := str(vm["name"])
		raw[name] = vm
		if claim := str(get(vm, "persistentVolumeClaim", "claimName")); claim != "" {
			hp, known := claimHostPath(env, pod.Ref.Namespace, claim)
			if !known {
				return nil, false
			}
			if hp != "" {
				vols[name] = hv{"persistentVolumeClaim " + claim + " ->", hp}
			}
			continue
		}
		if hostBackedVolume(vm) {
			return nil, false
		}
		if hp, ok := vm["hostPath"].(map[string]any); ok {
			vols[name] = hv{"hostPath", str(hp["path"])}
		}
	}
	var out []string
	if spec["hostPID"] == true {
		out = append(out, "hostPID")
	}
	if via, ok := exec["host_path_via_pv"].(map[string]any); ok {
		out = append(out, mountLabel("persistentVolumeClaim "+str(via["claim"])+" ->", str(via["path"]), str(via["claim"]), via["read_only"] == true))
	}
	cname := str(get(exec, "container_ref", "name"))
	if !write && cname == "" {
		return nil, false // a read is refuted only for a known container
	}
	privileged, caps, devices := false, []string(nil), false
	for _, c := range containersOf(spec) {
		if cname != "" && str(c["name"]) != cname {
			continue
		}
		if isUnknownMarker(c) {
			return nil, false
		}
		sc, _ := c["securityContext"].(map[string]any)
		if isUnknownMarker(sc) {
			return nil, false
		}
		if sc["privileged"] == true {
			privileged = true
		}
		caps = append(caps, strs(get(sc, "capabilities", "add"))...)
		if ds, _ := c["volumeDevices"].([]any); len(ds) > 0 {
			devices = true
		}
		for _, m := range asList(c["volumeMounts"]) {
			mm, _ := m.(map[string]any)
			v, ok := vols[str(mm["name"])]
			if !ok {
				if vm := raw[str(mm["name"])]; !write && (vm == nil || hostBackedVolume(vm)) {
					// a read is refuted only when no mount may be host-backed
					// (any claim, ephemeral or CSI volume; an unknown volume)
					return nil, false
				}
				continue
			}
			ro := mm["readOnly"] == true
			if write && (ro || (p != "" && !covers(v.path, p))) {
				continue // neither covers nor writes the file
			}
			out = append(out, mountLabel(v.kind, v.path, str(mm["name"]), ro))
		}
	}
	if privileged {
		out = append([]string{"privileged"}, out...)
	}
	if !write && len(caps) > 0 {
		out = append(out, "capabilities.add "+strings.Join(caps, ","))
	}
	if devices {
		out = append(out, "volumeDevices")
	}
	return out, len(out) > 0
}

// capSources: what gives the container a capability (privileged, ALL, the
// capability itself).
func (f hostFeatures) capSources(capName string) []string {
	var out []string
	if f.privileged {
		out = append(out, "privileged")
	}
	if f.allCaps {
		out = append(out, "capabilities.add ALL")
	}
	if f.caps[capName] && capName != "ALL" {
		out = append(out, "capabilities.add "+capName)
	}
	return out
}

// settings lists the host-control features any() counts (removing all of
// them refutes host.root_capability: no_host_control_feature).
func (f hostFeatures) settings() []string {
	var out []string
	if f.privileged {
		out = append(out, "privileged")
	}
	if f.hostPID {
		out = append(out, "hostPID")
	}
	for _, c := range []string{"ALL", "SYS_ADMIN", "SYS_MODULE", "DAC_READ_SEARCH"} {
		if f.caps[c] {
			out = append(out, "capabilities.add "+c)
		}
	}
	return append(out, f.hostMounts...)
}
