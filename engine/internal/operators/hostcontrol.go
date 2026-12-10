package operators

import (
	"strings"

	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
)

func init() {
	Register("host.root_capability", withHostControlFix(hostRootCapability, "root"))
	Register("kernel.module_load_permitted", withHostControlFix(kernelMethod("module_load"), "module_load"))
	Register("kernel.cgroup_v1_helper_permitted", withHostControlFix(kernelMethod("cgroup_v1"), "cgroup_v1"))
	Register("kernel.core_pattern_helper_permitted", withHostControlFix(kernelMethod("core_pattern"), "core_pattern"))
	Register("kernel.host_ptrace_permitted", withHostControlFix(kernelMethod("ptrace"), "ptrace"))
	Register("kernel.host_pid_enter_permitted", withHostControlFix(hostPIDEnter, "host_pid_enter"))
}

// withHostControlFix names the settings a true host-control result of an
// observed container rests on (fix points, WORKLOAD_SECURITY), following
// the rule that refutes it: host root needs any host-control feature (all
// of them must go); a kernel method needs each of its requirements (each is
// a setting of its own: removing it alone refutes the method).
func withHostControlFix(fn Func, method string) Func {
	return func(env Env, args map[string]any) *evaluate.Result {
		r := fn(env, args)
		if r == nil || r.Value != evaluate.True {
			return r
		}
		exec, _ := args["execution"].(map[string]any)
		if exec == nil {
			in, _ := args["inputs"].(map[string]any)
			exec, _ = in["execution"].(map[string]any)
		}
		f, ok := featuresOf(env, exec)
		if !ok {
			return r
		}
		var needs [][]string
		switch method {
		case "root":
			needs = [][]string{f.settings()}
		case "module_load":
			needs = [][]string{f.capSources("SYS_MODULE")}
		case "cgroup_v1":
			needs = [][]string{f.capSources("SYS_ADMIN")}
		case "core_pattern":
			// a privileged container, or a writable /proc/sys hostPath with
			// CAP_SYS_ADMIN: both routes must go
			s := []string{}
			if f.privileged {
				s = append(s, "privileged")
			}
			if f.has("SYS_ADMIN") {
				s = append(s, f.procSysMounts...)
			}
			needs = [][]string{s}
		case "ptrace":
			needs = [][]string{{"hostPID"}, f.capSources("SYS_PTRACE")}
		case "host_pid_enter":
			needs = [][]string{{"hostPID"}, f.capSources("SYS_ADMIN")}
		}
		var lists []*evaluate.Enablers
		for _, s := range needs {
			lists = append(lists, workloadEnabler(env, exec, s, "host control: "+method))
		}
		return withEnablers(r, lists...)
	}
}

// hostPIDEnter (KubeSeek-064 p002): a process in the host PID namespace
// enters the namespaces of host PID 1 (nsenter -t 1 -a: setns into its
// mount, UTS, IPC, network and PID namespaces), which needs CAP_SYS_ADMIN
// and acts only for a root process (Kubernetes grants capabilities to
// root; a non-root container has none effective). A privileged root
// container on a standard runtime and a Linux node does so without an
// assumption (privileged-root rule: no seccomp, LSM or capability restriction applies); with
// only CAP_SYS_ADMIN added, the seccomp and LSM profile of the node decide
// and only the path's HOST_ESCAPE_PROFILE bridges them. A privileged
// container whose user is not observed is U unless the path's
// HOST_ROOT_CAPABILITY bridges it.
func hostPIDEnter(env Env, args map[string]any) *evaluate.Result {
	in, _ := args["inputs"].(map[string]any)
	exec, _ := in["execution"].(map[string]any)
	if exec == nil {
		return evaluate.Unresolved(evaluate.StatusInputInvalid, "execution_argument_invalid", nil)
	}
	f, ok := featuresOf(env, exec)
	if !ok {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "execution_spec_not_observed", nil)
	}
	d := map[string]any{"method": "host_pid_enter", "privileged": f.privileged, "host_pid": f.hostPID}
	switch {
	case f.userNS:
		return evaluate.Decided(false, "user_namespace_isolates_host", d)
	case !f.hostPID:
		return evaluate.Decided(false, "method_requirement_missing:host_pid_namespace", d)
	case !f.has("SYS_ADMIN"):
		return evaluate.Decided(false, "method_requirement_missing:CAP_SYS_ADMIN", d)
	}
	if v, why := privilegedHostRoot(env, exec); v != "" {
		d["privileged_root"] = why
		switch v {
		case "T":
			if f.privileged {
				return evaluate.Decided(true, "privileged_host_pid_enter", d)
			}
		case "F":
			return evaluate.Decided(false, why, d)
		}
	}
	spec, c, attacker := execSpec(env, exec)
	if spec != nil && c != nil && facts.ContainerUID(spec, c, attacker) == facts.UIDNonRoot {
		return evaluate.Decided(false, "container_not_root", d)
	}
	if f.privileged {
		if r := assumed(env, "HOST_ROOT_CAPABILITY", "host_pid_enter_assumed", d); r != nil {
			return r
		}
		return evaluate.Unresolved(evaluate.StatusInputMissing, "container_user_not_observed", d)
	}
	if r := assumed(env, "HOST_ESCAPE_PROFILE", "host_pid_enter_assumed", d); r != nil {
		return r
	}
	return evaluate.Unresolved(evaluate.StatusInputMissing, "host_isolation_not_observed", d)
}

// hostFeatures lists the host-control features of an execution's
// container: privileged, host namespaces, dangerous capabilities and host
// mounts of the root or of runtime sockets. ok is false when the spec is
// not fully observed.
type hostFeatures struct {
	privileged, hostPID, hostIPC, userNS bool
	caps                                 map[string]bool
	allCaps                              bool // capabilities.add contains ALL
	rootMount                            bool
	// a writable hostPath over a host tree whose write makes the writer
	// root on the node (cron, static Pod manifests, kubelet state, procfs)
	sensitiveMount bool
	// a writable hostPath over the host's /proc/sys (the core_pattern
	// sysctl is writable there, not only from a privileged container)
	procSysMount bool
	// hostMounts names the mounts that set rootMount or sensitiveMount;
	// procSysMounts those that set procSysMount (fix points)
	hostMounts, procSysMounts []string
}

// runtimeSockets are the container runtime socket locations (directories
// and socket files; k3s/RKE2 keep containerd under /run/k3s).
var runtimeSockets = []string{"/var/run/containerd", "/run/containerd", "/var/run/docker.sock", "/run/docker.sock",
	"/var/run/crio", "/run/crio", "/var/run/cri-dockerd.sock", "/run/k3s/containerd", "/var/run/k3s/containerd"}

// sensitiveHostTrees: host trees whose write access gives root on the node.
// The CNI plugin binaries and configuration (the kubelet's runtime runs
// them as root for every Pod), kubelet volume plugins (FlexVolume drivers
// run as root) and the runtimes' state and configuration.
var sensitiveHostTrees = []string{"/etc", "/root", "/var/lib/kubelet", "/proc", "/sys", "/usr", "/bin", "/sbin", "/lib",
	"/lib64", "/boot", "/var/spool/cron", "/dev", "/opt/cni", "/var/lib/containerd", "/var/lib/docker", "/var/lib/crio"}

// overlapsTree: the mount is the tree, a parent of it or inside it.
func overlapsTree(mount, tree string) bool {
	return mount == tree || strings.HasPrefix(tree, mount+"/") || strings.HasPrefix(mount, tree+"/")
}

func featuresOf(env Env, exec map[string]any) (hostFeatures, bool) {
	f := hostFeatures{caps: map[string]bool{}}
	spec, _ := exec["pod_spec"].(map[string]any)
	if spec == nil {
		if p := podOfExec(env, exec); p != nil {
			spec, _ = p.Properties["spec"].(map[string]any)
		}
	}
	if spec == nil || isUnknownMarker(spec) {
		return f, false
	}
	f.hostPID, f.hostIPC = spec["hostPID"] == true, spec["hostIPC"] == true
	f.userNS = spec["hostUsers"] == false
	cname := str(get(exec, "container_ref", "name"))
	hostVols := map[string]string{}
	for _, v := range asList(spec["volumes"]) {
		vm, _ := v.(map[string]any)
		if isUnknownMarker(vm) {
			return f, false
		}
		if hp, ok := vm["hostPath"].(map[string]any); ok {
			hostVols[str(vm["name"])] = str(hp["path"])
		}
	}
	found := false
	for _, c := range containersOf(spec) {
		if cname != "" && str(c["name"]) != cname {
			continue
		}
		found = true
		if isUnknownMarker(c) {
			return f, false
		}
		sc, _ := c["securityContext"].(map[string]any)
		if isUnknownMarker(sc) {
			return f, false
		}
		if sc["privileged"] == true {
			f.privileged = true
		}
		for _, cp := range strs(get(sc, "capabilities", "add")) {
			n := strings.TrimPrefix(cp, "CAP_")
			f.caps[n] = true
			if n == "ALL" {
				f.allCaps = true // the runtimes add every capability
			}
		}
		for _, m := range asList(c["volumeMounts"]) {
			mm, _ := m.(map[string]any)
			hp, ok := hostVols[str(mm["name"])]
			if !ok {
				continue
			}
			clean := strings.TrimSuffix(hp, "/")
			control := false
			if clean == "" {
				f.rootMount, control = true, true
			}
			// a socket mount is usually the socket file itself
			for _, s := range runtimeSockets {
				if overlapsTree(clean, s) {
					f.rootMount, control = true, true
				}
			}
			if mm["readOnly"] != true {
				for _, t := range sensitiveHostTrees {
					if clean != "" && overlapsTree(clean, t) {
						f.sensitiveMount, control = true, true
					}
				}
				if clean == "" || overlapsTree(clean, "/proc/sys/kernel") {
					f.procSysMount = true
					f.procSysMounts = append(f.procSysMounts, mountLabel("hostPath", hp, str(mm["name"]), false))
				}
			}
			if control {
				f.hostMounts = append(f.hostMounts, mountLabel("hostPath", hp, str(mm["name"]), mm["readOnly"] == true))
			}
		}
	}
	return f, found
}

func (f hostFeatures) has(cap string) bool { return f.privileged || f.allCaps || f.caps[cap] }

func (f hostFeatures) any() bool {
	return f.privileged || f.allCaps || f.hostPID || f.rootMount || f.sensitiveMount || f.caps["SYS_ADMIN"] ||
		f.caps["SYS_MODULE"] || (f.hostPID && f.caps["SYS_PTRACE"]) || f.caps["DAC_READ_SEARCH"]
}

// hostRootCapability: the execution can act as root on its node.
// F when the observed spec carries no host-control feature (privileged,
// host PID, a root or runtime-socket host mount, SYS_ADMIN, SYS_MODULE,
// DAC_READ_SEARCH) or isolates the container in a user namespace. With a
// feature, whether host isolation (kernel, runtime, LSM) actually permits
// the method is not observable: only the path's approved
// HOST_ROOT_CAPABILITY or HOST_ESCAPE_PROFILE bridges it.
func hostRootCapability(env Env, args map[string]any) *evaluate.Result {
	exec, _ := args["execution"].(map[string]any)
	if exec == nil {
		return evaluate.Unresolved(evaluate.StatusInputInvalid, "execution_argument_invalid", nil)
	}
	f, ok := featuresOf(env, exec)
	if !ok {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "execution_spec_not_observed", nil)
	}
	if f.userNS {
		return evaluate.Decided(false, "user_namespace_isolates_host", nil)
	}
	if !f.any() {
		r := evaluate.Decided(false, "no_host_control_feature", nil)
		r.DependsOn = []string{"execution"}
		return r
	}
	d := map[string]any{"privileged": f.privileged, "host_pid": f.hostPID, "host_root_mount": f.rootMount,
		"all_capabilities": f.allCaps, "sensitive_host_mount": f.sensitiveMount}
	// Privileged-root rule: a privileged root process on a standard runtime
	// and a Linux node is host root without an assumption; a sandbox
	// runtime or a Windows node refutes host control altogether
	if v, why := privilegedHostRoot(env, exec); v != "" {
		d["privileged_root"] = why
		switch v {
		case "T":
			if f.privileged {
				return evaluate.Decided(true, "privileged_host_root", d)
			}
		case "F":
			// a sandbox or Windows refutes the kernel-level features; a
			// writable host mount still reaches host files
			if !f.rootMount && !f.sensitiveMount {
				return evaluate.Decided(false, why, d)
			}
		}
	}
	// host PID with CAP_SYS_PTRACE reaches host root by tracing a host
	// root process; the path's approved PTRACE_POLICY and
	// PTRACE_HOST_TARGET bridge the unobserved kernel policy and target
	// (capabilities act only for a root process)
	if f.hostPID && f.has("SYS_PTRACE") && containerRoot(env, exec) {
		a := assumed(env, "PTRACE_POLICY", "ptrace_host_root_assumed", d)
		b := assumed(env, "PTRACE_HOST_TARGET", "ptrace_host_root_assumed", d)
		if a != nil && b != nil {
			a.Assumptions = append(a.Assumptions, b.Assumptions...)
			return a
		}
	}
	for _, key := range []string{"HOST_ROOT_CAPABILITY", "HOST_ESCAPE_PROFILE"} {
		if r := assumed(env, key, "host_control_method_assumed", d); r != nil {
			return r
		}
	}
	return evaluate.Unresolved(evaluate.StatusInputMissing, "host_isolation_not_observed", d)
}

// execSpec returns the Pod spec of an execution (the row's spec, else the
// observed Pod's) with its node, the container and whether the attacker
// defined it.
func execSpec(env Env, exec map[string]any) (map[string]any, map[string]any, bool) {
	spec, _ := exec["pod_spec"].(map[string]any)
	if spec == nil {
		if p := podOfExec(env, exec); p != nil {
			spec, _ = p.Properties["spec"].(map[string]any)
		}
	}
	if spec == nil || isUnknownMarker(spec) {
		return nil, nil, false
	}
	if str(spec["nodeName"]) == "" {
		if n := str(get(exec, "node_ref", "name")); n != "" {
			cp := make(map[string]any, len(spec)+1)
			for k, v := range spec {
				cp[k] = v
			}
			cp["nodeName"] = n
			spec = cp
		}
	}
	c := facts.ContainerOf(spec, str(get(exec, "container_ref", "name")))
	if c == nil {
		cs := asList(spec["containers"])
		if len(cs) == 1 {
			c, _ = cs[0].(map[string]any)
		}
	}
	return spec, c, exec["attacker_defined"] == true
}

// privilegedHostRoot applies the privileged-root rule to the execution's container: "T", "U"
// or "F" for a privileged container; a sandbox runtime or a Windows node is
// "F" for any container (kernel-level host control); "" when nothing is
// decided.
func privilegedHostRoot(env Env, exec map[string]any) (string, string) {
	spec, c, attacker := execSpec(env, exec)
	if spec == nil || c == nil {
		return "", ""
	}
	ix := facts.IndexOf(ctxOf(env))
	if facts.NodeOS(ix, str(spec["nodeName"])) == "windows" {
		return "F", "windows_node_has_no_host_root_container"
	}
	if rt, why := facts.PodRuntime(ix, spec); rt == facts.RuntimeSandbox {
		return "F", why
	}
	if get(c, "securityContext", "privileged") != true {
		return "", ""
	}
	return facts.PrivilegedHostRoot(ix, spec, c, attacker)
}

// containerRoot: the execution's process runs as uid 0 (observed, or the
// attacker's own container that nothing forbids to run as root).
func containerRoot(env Env, exec map[string]any) bool {
	spec, c, attacker := execSpec(env, exec)
	return spec != nil && c != nil && facts.ContainerUID(spec, c, attacker) == facts.UIDRoot
}

// kernelMethod: one kernel host-control method. A method whose
// required capability or namespace the execution lacks is F; otherwise the
// kernel and LSM policy of the node is not observed — ptrace is bridged by
// the path's PTRACE_POLICY and PTRACE_HOST_TARGET, the other methods by
// HOST_ESCAPE_PROFILE only.
func kernelMethod(method string) Func {
	return func(env Env, args map[string]any) *evaluate.Result {
		in, _ := args["inputs"].(map[string]any)
		exec, _ := in["execution"].(map[string]any)
		if exec == nil {
			return evaluate.Unresolved(evaluate.StatusInputInvalid, "execution_argument_invalid", nil)
		}
		f, ok := featuresOf(env, exec)
		if !ok {
			return evaluate.Unresolved(evaluate.StatusInputMissing, "execution_spec_not_observed", nil)
		}
		if f.userNS {
			return evaluate.Decided(false, "user_namespace_isolates_host", nil)
		}
		var missingNeed string
		switch method {
		case "module_load":
			if !f.has("SYS_MODULE") {
				missingNeed = "CAP_SYS_MODULE"
			}
		case "cgroup_v1":
			if !f.has("SYS_ADMIN") {
				missingNeed = "CAP_SYS_ADMIN"
			}
		case "core_pattern":
			// the sysctl is writable from a privileged container or
			// through a writable hostPath of the host's /proc/sys with
			// CAP_SYS_ADMIN
			if !f.privileged && !(f.procSysMount && f.has("SYS_ADMIN")) {
				missingNeed = "writable_procfs"
			}
		case "ptrace":
			switch {
			case !f.hostPID:
				missingNeed = "host_pid_namespace"
			case !f.has("SYS_PTRACE"):
				missingNeed = "CAP_SYS_PTRACE"
			}
		}
		if missingNeed != "" {
			return evaluate.Decided(false, "method_requirement_missing:"+missingNeed, map[string]any{"method": method})
		}
		d := map[string]any{"method": method}
		if method == "ptrace" {
			a := assumed(env, "PTRACE_POLICY", "ptrace_policy_assumed", d)
			b := assumed(env, "PTRACE_HOST_TARGET", "ptrace_host_target_assumed", d)
			if a != nil && b != nil {
				a.Assumptions = append(a.Assumptions, b.Assumptions...)
				return a
			}
			return evaluate.Unresolved(evaluate.StatusInputMissing, "ptrace_policy_not_observed", d)
		}
		if r := assumed(env, "HOST_ESCAPE_PROFILE", "kernel_method_assumed:"+method, d); r != nil {
			return r
		}
		return evaluate.Unresolved(evaluate.StatusInputMissing, "kernel_method_policy_not_observed:"+method, d)
	}
}
