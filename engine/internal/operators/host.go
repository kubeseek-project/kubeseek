package operators

import (
	"path"
	"strconv"
	"strings"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
)

func init() {
	Register("authn.anonymous", authnAnonymous)
	Register("host.file_exists", hostFileExists)
	registerRowTest("host.file_exists", RowTest{Arg: "target", Possible: hostFileExistsPossible})
	RegisterMissingAware("host.file_access", hostFileAccess)
	Register("execution.interface_supported", executionInterfaceSupported)
}

// authnAnonymous: the target accepts an unauthenticated request. For the
// API server the observed anonymous-auth state decides; unresolved state
// can only be bridged by the approved API_ANONYMOUS_AUTH assumption.
func authnAnonymous(env Env, args map[string]any) *evaluate.Result {
	if args["request_has_client_credential"] == true {
		return evaluate.Decided(false, "request_carries_client_credential", nil)
	}
	tgt, _ := args["target"].(map[string]any)
	ref := refOf(tgt)
	if ref != nil && str(ref["kind"]) == "APIServer" {
		oc := ctxOf(env)
		state, ev := facts.AnonymousState(&facts.Env{Ctx: oc, Index: facts.IndexOf(oc)})
		switch state {
		case "ENABLED":
			return evaluate.Decided(true, "apiserver_anonymous_enabled", nil)
		case "DISABLED":
			return evaluate.Decided(false, "apiserver_anonymous_disabled", nil)
		}
		if r := eksAnonymousDefault(env, oc); r != nil {
			return r
		}
		if r := assumed(env, "API_ANONYMOUS_AUTH", "anonymous_auth_assumed", nil); r != nil {
			return r
		}
		return evaluate.Unresolved(evaluate.StatusInputMissing, "apiserver_anonymous_state_unresolved:"+ev, nil)
	}
	_, isEndpoint := tgt["node_ref"].(map[string]any)
	if _, ok := tgt["kubelet_endpoint"]; ok || isEndpoint || (ref != nil && str(ref["kind"]) == "Pod") {
		// only the effective configuration bound to the target node
		// decides; a cluster-wide configuration source (the kubeadm
		// kubelet-config ConfigMap) is not proof of any node's setting
		const key = "authentication.anonymous.enabled"
		node := kubeletTargetNode(env, tgt)
		if node != nil {
			if enabled, ok := nodeKubeletSetting(node, key).(bool); ok {
				d := map[string]any{"basis": "NODE_KUBELET_CONFIGURATION", "node": node.Ref.Wire()}
				if !enabled {
					return evaluate.Decided(false, "kubelet_anonymous_disabled_on_node", d)
				}
				return kubeletAnonymousAuthorized(env, node, args["request"], d)
			}
		}
		// API_ANONYMOUS_AUTH covers the API endpoint only (model
		// plan apply_only_if); no model assumption bridges a kubelet
		reason := "kubelet_anonymous_auth_not_observed"
		if node == nil {
			reason = "kubelet_target_node_unresolved"
		} else if _, ok := clusterKubeletSetting(env, key).(bool); ok {
			reason = "kubelet_anonymous_auth_only_in_cluster_configuration_source"
		}
		return evaluate.Unresolved(evaluate.StatusInputMissing, reason, nil)
	}
	return evaluate.Unresolved(evaluate.StatusInputInvalid, "anonymous_target_unsupported", nil)
}

// kubeletAnonymousAuthorized: an anonymous request
// the node's kubelet authenticates is then authorized by the kubelet's
// authorization.mode — AlwaysAllow admits it; Webhook asks the API server
// (SubjectAccessReview) whether system:anonymous may use the node resource
// the path maps to (nodes/proxy for /run, /exec, /attach and the other
// endpoints without a dedicated subresource; the verb from the HTTP
// method). An unobserved mode is undecided.
func kubeletAnonymousAuthorized(env Env, node *observation.Resource, request any, d map[string]any) *evaluate.Result {
	mode, ok := nodeKubeletSetting(node, "authorization.mode").(string)
	if !ok {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "kubelet_authorization_mode_not_observed", d)
	}
	d["authorization_mode"] = mode
	switch mode {
	case "AlwaysAllow":
		return evaluate.Decided(true, "kubelet_anonymous_enabled_authorization_alwaysallow", d)
	case "Webhook":
	default:
		return evaluate.Unresolved(evaluate.StatusInputMissing, "kubelet_authorization_mode_unsupported:"+mode, d)
	}
	req, _ := request.(map[string]any)
	path := str(req["endpoint"])
	sub := kubeletPathSubresource(path)
	fine := kubeletFineGrainedSubresource(path, node, ctxOf(env))
	verb := "get"
	switch strings.ToUpper(str(req["http_method"])) {
	case "POST":
		verb = "create"
	case "PUT", "PATCH":
		verb = "update"
	case "DELETE":
		verb = "delete"
	}
	anon := Subject{User: "system:anonymous", Groups: []string{"system:unauthenticated"}, Anonymous: true}
	check := func(s string) *evaluate.Result {
		return authorize(env, facts.Observed(ctxOf(env)), anon, Request{Verb: verb, Resource: "nodes", Subresource: s, Name: node.Ref.Name}, "kubelet_webhook")
	}
	r := check(sub)
	if r.Value == evaluate.True {
		out := evaluate.Decided(true, "kubelet_anonymous_authorized_by_webhook", d)
		out.Assumptions = append([]string(nil), r.Assumptions...)
		return out
	}
	if fine.sub == "" {
		return r
	}
	// KubeletFineGrainedAuthz: the kubelet asks for the dedicated
	// subresource first and allows the request when either is allowed
	d["fine_grained_subresource"] = fine.sub
	f := check(fine.sub)
	switch {
	case !fine.gate.Decided:
		if f.Value == evaluate.False {
			return r
		}
		return evaluate.Unresolved(fine.gate.Status, "kubelet_fine_grained_authz_undecided:"+fine.gate.Reason, d)
	case !fine.gate.Enabled:
		return r
	case f.Value == evaluate.True:
		out := evaluate.Decided(true, "kubelet_anonymous_authorized_by_webhook", d)
		out.Assumptions = append([]string(nil), f.Assumptions...)
		return out
	}
	return evaluate.Combine([]*evaluate.Result{r, f}, false, nil)
}

// kubeletPathSubresource maps a kubelet API path to the nodes subresource
// the kubelet authorizes it with (pkg/kubelet/server/auth.go, the same in
// 1.33-1.37): /stats, /metrics, /logs, /checkpoint, /statusz and /flagz
// have their own; every other path (/run, /exec, /spec, ...) is proxy.
func kubeletPathSubresource(path string) string {
	switch {
	case kubeletSubpath(path, "/stats/"):
		return "stats"
	case kubeletSubpath(path, "/metrics"):
		return "metrics"
	case kubeletSubpath(path, "/logs/"):
		return "log"
	case kubeletSubpath(path, "/checkpoint/"):
		return "checkpoint"
	case kubeletSubpath(path, "/statusz"):
		return "statusz"
	case kubeletSubpath(path, "/flagz"):
		return "configz"
	}
	return "proxy"
}

type kubeletFine struct {
	sub  string
	gate facts.GateState
}

// kubeletFineGrainedSubresource: with KubeletFineGrainedAuthz (the node's
// own kubelet version and settings decide it) /pods, /runningpods,
// /healthz, /configz and, from 1.37, /allocatedPods are first authorized
// with their own subresource.
func kubeletFineGrainedSubresource(path string, node *observation.Resource, oc *observation.Context) kubeletFine {
	var sub string
	switch {
	case kubeletSubpath(path, "/allocatedPods"):
		cv := facts.VersionOf(oc, facts.Kubelet, node.Ref.Name)
		if !cv.Observed {
			return kubeletFine{sub: "pods", gate: facts.GateState{Status: evaluate.StatusInputMissing, Reason: cv.Reason}}
		}
		if cv.GateVersion().Minor < 37 {
			return kubeletFine{}
		}
		sub = "pods"
	case kubeletSubpath(path, "/pods"), kubeletSubpath(path, "/runningpods/"):
		sub = "pods"
	case kubeletSubpath(path, "/healthz"):
		sub = "healthz"
	case kubeletSubpath(path, "/configz"):
		sub = "configz"
	default:
		return kubeletFine{}
	}
	return kubeletFine{sub: sub, gate: facts.FeatureGate(oc, facts.Kubelet, node.Ref.Name, "KubeletFineGrainedAuthz")}
}

// kubeletSubpath is the kubelet's isSubpath.
func kubeletSubpath(subpath, path string) bool {
	path = strings.TrimSuffix(path, "/")
	return subpath == path || (strings.HasPrefix(subpath, path) && len(subpath) > len(path) && subpath[len(path)] == '/')
}

// kubeletTargetNode resolves the Node whose kubelet a target addresses: a
// kubelet endpoint (or a target carrying one) names its node, a Pod runs
// on its spec.nodeName.
func kubeletTargetNode(env Env, tgt map[string]any) *observation.Resource {
	ix := facts.IndexOf(ctxOf(env))
	nr, _ := tgt["node_ref"].(map[string]any)
	if nr == nil {
		if ke, ok := tgt["kubelet_endpoint"].(map[string]any); ok {
			nr, _ = ke["node_ref"].(map[string]any)
		}
	}
	if nr == nil {
		if ref := refOf(tgt); ref != nil && str(ref["kind"]) == "Pod" {
			if p := ix.Find("Pod", str(ref["namespace"]), str(ref["name"])); p != nil {
				if n := str(get(facts.PodSpec(p), "nodeName")); n != "" {
					nr = map[string]any{"name": n}
				}
			}
		}
	}
	if nr == nil || str(nr["name"]) == "" {
		return nil
	}
	n := ix.Find("Node", "", str(nr["name"]))
	if n == nil || (str(nr["uid"]) != "" && str(nr["uid"]) != n.Ref.UID) {
		return nil
	}
	return n
}

// kubeletConfigSetting reads one setting of a captured kubelet
// configuration field, or nil when it is not PRESENT.
func kubeletConfigSetting(r *observation.Resource, key string) any {
	if r == nil || r.Supplement == nil {
		return nil
	}
	f, _ := r.Supplement.Fields["scenarioCapturedKubeletConfiguration"].(map[string]any)
	if str(f["state"]) != "PRESENT" || str(get(f, "value", "field_states", key)) != "PRESENT" {
		return nil
	}
	return get(f, "value", "settings", key)
}

// nodeKubeletSetting reads the effective kubelet configuration captured for
// one Node (a scenarioCapturedKubeletConfiguration field on the Node item,
// whose embedded binding the input binder checked against that Node).
func nodeKubeletSetting(node *observation.Resource, key string) any {
	return kubeletConfigSetting(node, key)
}

// clusterKubeletSetting reads one setting of the cluster kubelet
// configuration source (the kubeadm kubelet-config ConfigMap), or nil. It
// is reported as context only, never as a node's effective setting.
func clusterKubeletSetting(env Env, key string) any {
	return kubeletConfigSetting(facts.IndexOf(ctxOf(env)).Find("ConfigMap", "kube-system", "kubelet-config"), key)
}

// hostFileExists: the selected host file exists on the node. Observed host
// file metadata decides; otherwise only HOST_FILE_EXISTS bridges it.
func hostFileExists(env Env, args map[string]any) *evaluate.Result {
	tgt, _ := args["target"].(map[string]any)
	if tgt == nil {
		return evaluate.Unresolved(evaluate.StatusInputInvalid, "target_argument_invalid", nil)
	}
	if e, ok := tgt["exists"].(bool); ok {
		return evaluate.Decided(e, "host_file_observed", nil)
	}
	if r := assumed(env, "HOST_FILE_EXISTS", "host_file_exists_assumed", nil); r != nil {
		return r
	}
	return evaluate.Unresolved(evaluate.StatusInputMissing, "host_file_not_observed", nil)
}

// hostFileExistsPossible is hostFileExists' row test: only a row observed to
// exist, or a row without observed existence under an approved
// HOST_FILE_EXISTS, makes it true.
func hostFileExistsPossible(row map[string]any, approved func(string) bool) bool {
	if e, ok := row["exists"].(bool); ok {
		return e
	}
	return approved("HOST_FILE_EXISTS")
}

// hostFileAccess: the execution can read the host file (mount, DAC/LSM).
// A true access of an observed container names the container's host routes
// to the file (fix points, WORKLOAD_SECURITY); a declared start capability
// has none of its own (the node's static Pod directory is the setting of the
// manifest's consumption, static.manifest_consumed).
func hostFileAccess(env Env, args map[string]any) *evaluate.Result {
	r, file := hostFileAccessEval(env, args)
	if r == nil || r.Value != evaluate.True || strings.HasPrefix(r.Reason, "static_manifest_write_capability") {
		return r
	}
	exec, _ := args["execution"].(map[string]any)
	write := isWriteRequest(args["request"])
	if s, known := hostFileSettings(env, exec, file, write); known && len(s) > 0 {
		return withEnablers(r, workloadEnabler(env, exec, s, hostFileRequest(file, write)))
	}
	return r
}

// hostFileRequest labels what a host file access allowed.
func hostFileRequest(file map[string]any, write bool) string {
	what := str(file["host_path"])
	if what == "" || file["path_collected"] == false {
		what = str(file["purpose"])
	}
	if write {
		return "write host file " + what
	}
	return "read host file " + what
}

func hostFileAccessEval(env Env, args map[string]any) (*evaluate.Result, map[string]any) {
	// the request path may be unresolved when the collector did not record
	// it; the file and the execution themselves must be resolved
	for _, k := range []string{"target", "execution", "state"} {
		if m, ok := args[k].(Missing); ok {
			return evaluate.Unresolved(statusOr(m.Status), m.Reason, map[string]any{"argument": m.Ref}), nil
		}
	}
	tgt, _ := args["target"].(map[string]any)
	exec, _ := args["execution"].(map[string]any)
	if tgt == nil || exec == nil {
		return evaluate.Unresolved(evaluate.StatusInputInvalid, "argument_invalid", nil), nil
	}
	if req, _ := args["request"].(map[string]any); str(req["operation"]) == "write_static_manifest" {
		// the file the manifest write produces: a new file in the node's
		// static Pod directory unless the row is an observed manifest there
		f, sp := staticManifestFile(env, tgt)
		if sp.result != nil {
			return sp.result, nil
		}
		r := hostFileAccessTo(env, args, exec, f)
		if sp.assumed != nil && r.Value != evaluate.False {
			r = r.Clone()
			as := append([]string(nil), r.Assumptions...)
			for _, a := range sp.assumed.Assumptions {
				if !contains(as, a) {
					as = append(as, a)
				}
			}
			r.Assumptions = as
		}
		return r, f
	}
	return hostFileAccessTo(env, args, exec, tgt), tgt
}

func hostFileAccessTo(env Env, args map[string]any, exec, tgt map[string]any) *evaluate.Result {
	if c, ok := args["capability"].(map[string]any); ok && str(c["capability"]) == "STATIC_POD_MANIFEST_WRITE" && isWriteRequest(args["request"]) {
		if r := staticManifestWriteCapability(env, c, tgt); r != nil {
			return r
		}
	}
	if ok, why := hostFilesystemUnreachable(env, exec); ok {
		r := evaluate.Decided(false, "execution_has_no_host_filesystem_route", map[string]any{"basis": why})
		// whatever the file is; an attacker pod is judged by its namespace
		// alone, an observed one by its own spec
		r.DependsOn = []string{"execution"}
		if strings.HasPrefix(why, "namespace_pod_security_") {
			r.DependsOn = []string{"execution.hypothetical", "execution.attacker_defined", "execution.observed",
				"execution.namespace", "execution.pod_ref.namespace"}
		}
		return r
	}
	// Privileged-root rule: a privileged root container on a standard runtime
	// and a Linux node reads and writes any host file without a hostPath
	// (it mounts the node's disks and enters host namespaces)
	if v, _ := privilegedHostRoot(env, exec); v == "T" {
		return evaluate.Decided(true, "privileged_host_root_file_access", map[string]any{"basis": "privileged_host_root"})
	}
	if via, ok := exec["host_path_via_pv"].(map[string]any); ok {
		// the PV's hostPath must cover the file; the mount is read-only
		if p := str(tgt["host_path"]); p != "" && !covers(str(via["path"]), p) {
			return evaluate.Decided(false, "pv_hostpath_does_not_cover_file", map[string]any{"path": p, "pv_path": via["path"]})
		}
		if isWriteRequest(args["request"]) && via["read_only"] == true {
			return evaluate.Decided(false, "pv_mount_read_only", nil)
		}
	}
	if str(tgt["basis"]) == facts.TokenFileBasis && !isWriteRequest(args["request"]) {
		if r := tokenFileRead(env, exec, tgt); r != nil {
			if r.Value == evaluate.Unknown {
				if a := assumed(env, "HOST_FILE_ACCESS", "host_file_access_assumed:"+r.Reason, r.Details); a != nil {
					return a
				}
			}
			return r
		}
	}
	if isWriteRequest(args["request"]) {
		if r := hostWriteRefuted(env, exec, tgt); r != nil {
			return r
		}
		if covered, known := writableMountCovers(env, exec, tgt); known && !covered {
			// no writable mount of the container covers the file: only a
			// host-root route (a privileged container mounting the node's
			// disk, the host PID namespace's /proc/<pid>/root) writes it
			return hostRootWrite(env, exec)
		}
		// HOST_FILE_ACCESS models a selected file *read* only: a write is
		// decided by observed DAC; what stays unobserved (DAC metadata, the
		// container user, LSM/ACL) only the path's HOST_WRITE_ACCESS
		// assumption bridges — never a read-only mount or an observed denial
		r := hostWriteDAC(env, exec, tgt)
		if r.Value == evaluate.Unknown {
			if a := assumed(env, "HOST_WRITE_ACCESS", "host_write_access_assumed:"+r.Reason, r.Details); a != nil {
				return a
			}
		}
		return r
	}
	if r := assumed(env, "HOST_FILE_ACCESS", "host_file_access_assumed", nil); r != nil {
		return r
	}
	return evaluate.Unresolved(evaluate.StatusInputMissing, "host_file_permissions_not_observed", nil)
}

// staticManifestWriteCapability (KubeSeek-043): a declared start capability
// to write into the static Pod manifest directory of a node covers a file of
// that node directly inside the node's staticPodPath — given, not derived.
// The directory is the node's effective kubelet setting; unobserved, only
// the model plan's STATIC_POD_CONFIG (the kubeadm directory) bridges it, as
// for the manifest itself. A file elsewhere is not covered (nil: decided
// as without the capability); an unknown file path is undecided.
func staticManifestWriteCapability(env Env, c, tgt map[string]any) *evaluate.Result {
	if str(get(c, "file", "node_ref", "name")) != str(get(tgt, "node_ref", "name")) {
		return nil
	}
	p := str(tgt["host_path"])
	if p == "" || tgt["path_collected"] == false {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "static_manifest_write_target_path_unknown", nil)
	}
	node := kubeletTargetNode(env, map[string]any{"node_ref": tgt["node_ref"]})
	if node == nil {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "capability_node_unresolved", nil)
	}
	clean := path.Clean(p)
	inside := func(dir string) bool {
		return path.Dir(clean) == path.Clean(dir) && !strings.HasPrefix(path.Base(clean), ".")
	}
	d := map[string]any{"basis": "H7_DECLARED_START_CAPABILITY", "path": p, "node": node.Ref.Wire()}
	if dir, ok := nodeKubeletSetting(node, "staticPodPath").(string); ok {
		d["static_pod_path"] = dir
		if dir != "" && inside(dir) {
			return evaluate.Decided(true, "static_manifest_write_capability", d)
		}
		return nil
	}
	const kubeadmDir = "/etc/kubernetes/manifests"
	if inside(kubeadmDir) {
		d["static_pod_path"] = kubeadmDir
		if a := assumed(env, "STATIC_POD_CONFIG", "static_manifest_write_capability_kubeadm_path_assumed", d); a != nil {
			return a
		}
	}
	return evaluate.Unresolved(evaluate.StatusInputMissing, "node_static_pod_path_not_observed", d)
}

// executionInterfaceSupported: the kubelet exposes the standard exec
// interface for the container.
func executionInterfaceSupported(env Env, args map[string]any) *evaluate.Result {
	// observed: the node's container runtime implements the CRI exec and
	// run streaming interfaces the kubelet serves (containerd, CRI-O)
	if exec, ok := args["execution"].(map[string]any); ok {
		if rt := nodeRuntime(env, exec); rt != "" {
			if strings.HasPrefix(rt, "containerd://") || strings.HasPrefix(rt, "cri-o://") {
				return evaluate.Decided(true, "cri_runtime_supports_exec", map[string]any{"runtime": rt})
			}
		}
	}
	if r := assumed(env, "KUBELET_EXEC_ENDPOINT", "kubelet_exec_endpoint_assumed", nil); r != nil {
		return r
	}
	if gate(env, "STANDARD_EXEC_SUPPORT") {
		r := evaluate.Decided(true, "standard_exec_support", map[string]any{"basis": "SCOPE_GATE"})
		r.Assumptions = []string{"STANDARD_EXEC_SUPPORT"}
		return r
	}
	return evaluate.Unresolved(evaluate.StatusInputMissing, "kubelet_exec_interface_not_observed", nil)
}

// hostFilesystemUnreachable proves that an observed container cannot reach
// any host file: its pod spec is fully observed, the container mounts no
// hostPath volume, is not privileged, adds no capability and the pod does
// not share the host PID namespace. Attacker-defined executions are not
// judged here (their spec is a proposal, not an observation).
func hostFilesystemUnreachable(env Env, exec map[string]any) (bool, string) {
	if exec["host_path_via_pv"] != nil {
		// the host path arrives through a PersistentVolume; the Pod
		// spec holds only a PVC volume, which no Pod Security level forbids
		return false, ""
	}
	if exec["hypothetical"] == true || exec["attacker_defined"] == true || exec["observed"] == false {
		// an attacker-chosen pod: the namespace's enforced Pod Security
		// level forbids every host route (hostPath, privileged, hostPID)
		ns := str(exec["namespace"])
		if ns == "" {
			if pr, ok := exec["pod_ref"].(map[string]any); ok {
				ns = str(pr["namespace"])
			}
		}
		n := facts.IndexOf(ctxOf(env)).Find("Namespace", "", ns)
		if n == nil {
			return false, ""
		}
		switch level := str(n.Labels["pod-security.kubernetes.io/enforce"]); level {
		case "baseline", "restricted":
			// decisive only when the PodSecurity configuration is observed
			// (no exemptions); an uncollected configuration is decided by the
			// admission step itself, not refuted here
			if psaConfiguration(ctxOf(env)) == psaConfigDefault {
				return true, "namespace_pod_security_" + level + "_forbids_host_access"
			}
		}
		return false, ""
	}
	pod := podOfExec(env, exec)
	if pod == nil {
		return false, ""
	}
	spec := facts.PodSpec(pod)
	if spec == nil || isUnknownMarker(spec) || spec["hostPID"] == true {
		return false, ""
	}
	cref, _ := exec["container_ref"].(map[string]any)
	cname := str(cref["name"])
	var ctr map[string]any
	for _, c := range containersOf(spec) {
		if str(c["name"]) == cname {
			ctr = c
		}
	}
	if ctr == nil || isUnknownMarker(ctr) {
		return false, ""
	}
	sc, _ := ctr["securityContext"].(map[string]any)
	if isUnknownMarker(sc) || sc["privileged"] == true {
		return false, ""
	}
	if caps, _ := sc["capabilities"].(map[string]any); len(strs(caps["add"])) > 0 || isUnknownMarker(caps) {
		return false, ""
	}
	vols := map[string]map[string]any{}
	vl, ok := spec["volumes"].([]any)
	if !ok && spec["volumes"] != nil {
		return false, ""
	}
	for _, v := range vl {
		vm, _ := v.(map[string]any)
		if vm == nil || isUnknownMarker(vm) {
			return false, ""
		}
		vols[str(vm["name"])] = vm
	}
	mounts, ok := ctr["volumeMounts"].([]any)
	if !ok && ctr["volumeMounts"] != nil {
		return false, ""
	}
	for _, m := range mounts {
		mm, _ := m.(map[string]any)
		v, found := vols[str(mm["name"])]
		if !found || v["hostPath"] != nil || hostBackedVolume(v) {
			return false, ""
		}
	}
	if devs, _ := ctr["volumeDevices"].([]any); len(devs) > 0 {
		return false, ""
	}
	return true, "observed_container_without_host_mount_or_privilege"
}

// hostBackedVolume: a volume that may be a host directory behind
// another API — a claim (bound to a hostPath or local PersistentVolume), a
// generic ephemeral volume (it creates a claim) or an inline CSI volume (a
// driver may expose host paths).
func hostBackedVolume(v map[string]any) bool {
	return v["persistentVolumeClaim"] != nil || v["ephemeral"] != nil || v["csi"] != nil
}

func nodeRuntime(env Env, exec map[string]any) string {
	ix := facts.IndexOf(ctxOf(env))
	name := ""
	if n, ok := exec["node_ref"].(map[string]any); ok {
		name = str(n["name"])
	}
	if name == "" {
		name = str(exec["node_name"])
	}
	n := ix.Find("Node", "", name)
	if n == nil {
		return ""
	}
	return str(get(n.Properties, "status", "nodeInfo", "containerRuntimeVersion"))
}

// isWriteRequest: the request writes a host file.
func isWriteRequest(v any) bool {
	m, _ := v.(map[string]any)
	switch str(m["operation"]) {
	case "write_file", "write_static_manifest":
		return true
	}
	return false
}

// hostWriteRefuted: an observed container cannot write a host file
// whose observed path no hostPath mount of the container covers, or that
// only read-only mounts cover. Permissions inside writable mounts are not
// observed and are left to the existing rules.
func hostWriteRefuted(env Env, exec, file map[string]any) *evaluate.Result {
	if exec["hypothetical"] == true || exec["attacker_defined"] == true || exec["observed"] == false {
		return nil
	}
	p := str(file["host_path"])
	pod := podOfExec(env, exec)
	if pod == nil {
		return nil
	}
	spec := facts.PodSpec(pod)
	if spec == nil || isUnknownMarker(spec) {
		return nil
	}
	// other host routes than a spec hostPath: a PersistentVolume
	// route, the host PID namespace (/proc/<pid>/root) and a
	// privileged container (host devices) can reach the file without any
	// covering hostPath, so no refutation here
	if exec["host_path_via_pv"] != nil || spec["hostPID"] == true {
		return nil
	}
	hostVols := map[string]string{}
	for _, v := range asList(spec["volumes"]) {
		vm, _ := v.(map[string]any)
		if isUnknownMarker(vm) {
			return nil
		}
		if claim := str(get(vm, "persistentVolumeClaim", "claimName")); claim != "" {
			// an observed claim bound to an observed volume: a hostPath or
			// local volume is a host directory route, another volume source
			// none (KubeSeek-044: an app's claim is bound to a local
			// volume under /srv)
			hp, known := claimHostPath(env, pod.Ref.Namespace, claim)
			if !known {
				return nil // the claim may be host-backed
			}
			if hp != "" {
				hostVols[str(vm["name"])] = hp
			}
			continue
		}
		if hostBackedVolume(vm) {
			return nil // an ephemeral or CSI volume may be host-backed
		}
		if hp, ok := vm["hostPath"].(map[string]any); ok {
			hostVols[str(vm["name"])] = str(hp["path"])
		}
	}
	cname := str(get(exec, "container_ref", "name"))
	covering, writable, writableAny := 0, 0, 0
	for _, c := range containersOf(spec) {
		if cname != "" && str(c["name"]) != cname {
			continue
		}
		if isUnknownMarker(c) || get(c, "securityContext", "privileged") == true {
			return nil
		}
		if devs, _ := c["volumeDevices"].([]any); len(devs) > 0 {
			return nil // a raw block device may be a host disk
		}
		for _, m := range asList(c["volumeMounts"]) {
			mm, _ := m.(map[string]any)
			hp, ok := hostVols[str(mm["name"])]
			if !ok {
				continue
			}
			if mm["readOnly"] != true {
				writableAny++
			}
			if p == "" || !covers(hp, p) {
				continue
			}
			covering++
			if mm["readOnly"] != true {
				writable++
			}
		}
	}
	if p == "" {
		// the file's path is not collected, but no route of this
		// container writes any host file: no writable hostPath mount, not
		// privileged, no host PID, no host-backed volume
		if writableAny == 0 {
			return evaluate.Decided(false, "no_writable_host_mount", nil)
		}
		return nil
	}
	d := map[string]any{"path": p}
	switch {
	case covering == 0:
		r := evaluate.Decided(false, "no_hostpath_mount_covers_file", d)
		return r
	case writable == 0:
		return evaluate.Decided(false, "covering_hostpath_mounts_read_only", d)
	}
	return nil
}

// writableMountCovers reports whether a writable host mount of an observed
// container (a hostPath volume, a claim bound to a hostPath or local
// volume, a PersistentVolume route) covers the file. known is false when
// the container, its spec, a claim or the file's path is not observed.
func writableMountCovers(env Env, exec, file map[string]any) (covered, known bool) {
	if exec["hypothetical"] == true || exec["attacker_defined"] == true || exec["observed"] == false {
		return false, false
	}
	p := str(file["host_path"])
	if p == "" {
		return false, false
	}
	if via, ok := exec["host_path_via_pv"].(map[string]any); ok {
		return covers(str(via["path"]), p) && via["read_only"] != true, true
	}
	pod := podOfExec(env, exec)
	if pod == nil {
		return false, false
	}
	spec := facts.PodSpec(pod)
	if spec == nil || isUnknownMarker(spec) {
		return false, false
	}
	hostVols := map[string]string{}
	for _, v := range asList(spec["volumes"]) {
		vm, _ := v.(map[string]any)
		if isUnknownMarker(vm) {
			return false, false
		}
		if claim := str(get(vm, "persistentVolumeClaim", "claimName")); claim != "" {
			hp, ok := claimHostPath(env, pod.Ref.Namespace, claim)
			if !ok {
				return false, false
			}
			if hp != "" {
				hostVols[str(vm["name"])] = hp
			}
			continue
		}
		if hostBackedVolume(vm) {
			return false, false
		}
		if hp, ok := vm["hostPath"].(map[string]any); ok {
			hostVols[str(vm["name"])] = str(hp["path"])
		}
	}
	cname := str(get(exec, "container_ref", "name"))
	for _, c := range containersOf(spec) {
		if cname != "" && str(c["name"]) != cname {
			continue
		}
		if isUnknownMarker(c) {
			return false, false
		}
		for _, m := range asList(c["volumeMounts"]) {
			mm, _ := m.(map[string]any)
			if hp, ok := hostVols[str(mm["name"])]; ok && mm["readOnly"] != true && covers(hp, p) {
				return true, true
			}
		}
	}
	return false, true
}

// hostRootWrite decides a host file write whose only route is host root
// (KubeSeek-044, privileged-root scope): a privileged container mounts the node's disk
// and a host PID namespace reaches /proc/<pid>/root, both only as uid 0.
// The privileged-root rule decides an observed root (T, handled before) and a sandbox or Windows
// node (F); an unconfirmed user is bridged only by the path's
// HOST_ROOT_CAPABILITY or HOST_ESCAPE_PROFILE, never by HOST_WRITE_ACCESS
// (that one covers the permissions of an existing writable mount).
func hostRootWrite(env Env, exec map[string]any) *evaluate.Result {
	d := map[string]any{"route": "host_root"}
	if v, why := privilegedHostRoot(env, exec); v == "F" {
		d["privileged_root"] = why
		return evaluate.Decided(false, why, d)
	} else if why != "" {
		d["privileged_root"] = why
	}
	spec, c, attacker := execSpec(env, exec)
	if spec != nil && c != nil && facts.ContainerUID(spec, c, attacker) == facts.UIDNonRoot {
		return evaluate.Decided(false, "host_root_route_needs_root_user", d)
	}
	for _, key := range []string{"HOST_ROOT_CAPABILITY", "HOST_ESCAPE_PROFILE"} {
		if r := assumed(env, key, "host_root_write_assumed", d); r != nil {
			return r
		}
	}
	return evaluate.Unresolved(evaluate.StatusInputMissing, "host_root_write_user_not_observed", d)
}

// claimHostPath resolves an observed PersistentVolumeClaim to its bound
// observed PersistentVolume: the host directory of a hostPath or local
// volume, "" for a volume source that is no host directory. known is false
// when the claim, its binding or the volume is not observed, or the volume
// is a CSI volume (a driver may expose host paths).
func claimHostPath(env Env, ns, claim string) (string, bool) {
	ix := facts.IndexOf(ctxOf(env))
	pvc := ix.Find("PersistentVolumeClaim", ns, claim)
	if pvc == nil {
		return "", false
	}
	vn := str(get(pvc.Properties, "spec", "volumeName"))
	if vn == "" {
		return "", false
	}
	pv := ix.Find("PersistentVolume", "", vn)
	if pv == nil {
		return "", false
	}
	spec, _ := pv.Properties["spec"].(map[string]any)
	if spec == nil || isUnknownMarker(spec) || spec["csi"] != nil {
		return "", false
	}
	for _, k := range []string{"hostPath", "local"} {
		if p := str(get(spec, k, "path")); p != "" {
			return p, true
		}
	}
	return "", true
}

// hostWriteDAC: discretionary access for a write by an observed
// container to an observed file (mode and owner from host.files). The
// container's effective uid/gid come from its securityContext (pod level as
// fallback); an image default user is not observed. Root writes through
// DAC unless CAP_DAC_OVERRIDE is dropped. A DAC denial is F (LSM and ACLs
// only add denials); a DAC permission stays U because LSM and ACLs are not
// observed.
func hostWriteDAC(env Env, exec, file map[string]any) *evaluate.Result {
	if exec["hypothetical"] == true || exec["attacker_defined"] == true {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "host_file_permissions_not_observed", nil)
	}
	mode, okMode := octalMode(file["mode"])
	owner, _ := file["owner"].(map[string]any)
	fuid, okU := numberOf(owner["uid"])
	fgid, okG := numberOf(owner["gid"])
	if !okMode || !okU || !okG {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "host_file_permissions_not_observed", nil)
	}
	pod := podOfExec(env, exec)
	if pod == nil {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "execution_pod_not_observed", nil)
	}
	spec := facts.PodSpec(pod)
	psc, _ := spec["securityContext"].(map[string]any)
	cname := str(get(exec, "container_ref", "name"))
	var csc map[string]any
	for _, c := range containersOf(spec) {
		if str(c["name"]) == cname {
			csc, _ = c["securityContext"].(map[string]any)
		}
	}
	pick := func(k string) (int64, bool) {
		if v, ok := numberOf(csc[k]); ok {
			return v, true
		}
		return numberOf(psc[k])
	}
	uid, okUID := pick("runAsUser")
	if !okUID {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "container_user_not_observed", nil)
	}
	d := map[string]any{"uid": uid, "file_uid": fuid, "file_gid": fgid, "mode": strconv.FormatInt(int64(mode), 8)}
	allowed := false
	switch {
	case uid == 0 && (csc["privileged"] == true || !dropsDACOverride(csc)):
		allowed = true // CAP_DAC_OVERRIDE bypasses the permission bits
	case uid == fuid:
		// the owner class is checked first and is exclusive — this holds
		// for root without CAP_DAC_OVERRIDE writing a root-owned file too
		allowed = mode&0o200 != 0
	case mode&0o022 == 0:
		allowed = false // neither group nor others may write: membership is irrelevant
	default:
		groups := map[int64]bool{}
		if g, ok := pick("runAsGroup"); ok {
			groups[g] = true
		} else {
			return evaluate.Unresolved(evaluate.StatusInputMissing, "container_group_not_observed", d)
		}
		if g, ok := numberOf(psc["fsGroup"]); ok {
			groups[g] = true
		}
		for _, g := range asList(psc["supplementalGroups"]) {
			if v, ok := numberOf(g); ok {
				groups[v] = true
			}
		}
		if groups[fgid] {
			allowed = mode&0o020 != 0
		} else {
			allowed = mode&0o002 != 0
			// with the default supplementalGroupsPolicy Merge the process
			// also gets the groups the image's /etc/group lists for its uid,
			// which are not observed
			if !allowed && mode&0o020 != 0 && str(psc["supplementalGroupsPolicy"]) != "Strict" {
				return evaluate.Unresolved(evaluate.StatusInputMissing, "image_supplemental_groups_not_observed", d)
			}
		}
	}
	if !allowed {
		return evaluate.Decided(false, "dac_denies_write", d)
	}
	return evaluate.Unresolved(evaluate.StatusInputMissing, "lsm_and_acl_not_observed", d)
}

// dropsDACOverride: the container lacks CAP_DAC_OVERRIDE. The runtime
// drops first and adds after: drop [ALL] with add [DAC_OVERRIDE]
// keeps it.
func dropsDACOverride(sc map[string]any) bool {
	for _, c := range strs(get(sc, "capabilities", "add")) {
		if c == "ALL" || c == "DAC_OVERRIDE" || c == "CAP_DAC_OVERRIDE" {
			return false
		}
	}
	for _, c := range strs(get(sc, "capabilities", "drop")) {
		if c == "ALL" || c == "DAC_OVERRIDE" || c == "CAP_DAC_OVERRIDE" {
			return true
		}
	}
	return false
}

func octalMode(v any) (int64, bool) {
	if s, ok := v.(string); ok {
		n, err := strconv.ParseInt(strings.TrimPrefix(s, "0o"), 8, 32)
		return n, err == nil
	}
	return 0, false
}
