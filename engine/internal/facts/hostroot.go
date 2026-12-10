package facts

import (
	"strings"

	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

// Privileged containers and host root (the privileged-root rule).
//
// A privileged container is root on its node without any assumption only
// when all of these hold:
//   - its process runs as uid 0: runAsUser 0 (container, else Pod), or the
//     attacker defined the container and nothing forbids root (the attacker
//     chooses an image whose user is root);
//   - the runtime is not a sandbox (gVisor, Kata, ...): no runtimeClassName,
//     or a RuntimeClass whose handler is a standard runtime;
//   - the node runs Linux (Windows has no privileged containers).
//
// Undecided (U): the uid is not observed (the image's USER is not
// collected), the process is not root (privileged allows setuid
// escalation, so runAsNonRoot does not refute either), or the RuntimeClass
// is not observed. Refuted (F): a sandbox runtime or a Windows node.

// Root-user states of a container process.
const (
	UIDRoot    = "ROOT"
	UIDNonRoot = "NON_ROOT"
	UIDUnknown = "UNKNOWN"
)

// ContainerOf returns the named container (regular, init or ephemeral) of
// a Pod spec, or nil.
func ContainerOf(spec map[string]any, name string) map[string]any {
	for _, k := range []string{"containers", "initContainers", "ephemeralContainers"} {
		for _, c := range asAnyList(spec[k]) {
			if cm, ok := c.(map[string]any); ok && strOf(cm["name"]) == name {
				return cm
			}
		}
	}
	return nil
}

// ContainerUID classifies the user a container's process runs as.
func ContainerUID(spec map[string]any, container map[string]any, attackerDefined bool) string {
	csc, _ := container["securityContext"].(map[string]any)
	psc, _ := spec["securityContext"].(map[string]any)
	if isUnknown(csc) || isUnknown(psc) {
		return UIDUnknown
	}
	uid, has := csc["runAsUser"]
	if !has {
		uid, has = psc["runAsUser"]
	}
	if has {
		if n, ok := wire.AsInt64(uid); ok {
			if n == 0 {
				return UIDRoot
			}
			return UIDNonRoot
		}
		return UIDUnknown
	}
	nonRoot := csc["runAsNonRoot"]
	if nonRoot == nil {
		nonRoot = psc["runAsNonRoot"]
	}
	if nonRoot == true {
		return UIDNonRoot
	}
	if attackerDefined {
		return UIDRoot // the attacker's own image runs as root
	}
	return UIDUnknown // the image's USER is not collected
}

// sandboxHandlers are RuntimeClass handlers that run containers in a
// sandbox (a user-space kernel or a VM): host root is not reachable.
var sandboxHandlers = []string{"runsc", "gvisor", "kata", "firecracker", "fc", "clh", "qemu", "sysbox"}

// standardHandlers run containers on the host kernel.
var standardHandlers = map[string]bool{"runc": true, "crun": true, "nvidia": true, "youki": true, "": true}

// Runtime isolation of a Pod.
const (
	RuntimeStandard = "STANDARD"
	RuntimeSandbox  = "SANDBOX"
	RuntimeUnknown  = "UNKNOWN"
)

// PodRuntime classifies the runtime a Pod spec selects.
func PodRuntime(ix *Index, spec map[string]any) (string, string) {
	rc := strOf(spec["runtimeClassName"])
	if rc == "" {
		return RuntimeStandard, "default_runtime_handler"
	}
	obj := ix.Find("RuntimeClass", "", rc)
	if obj == nil {
		return RuntimeUnknown, "runtime_class_not_observed:" + rc
	}
	h := strings.ToLower(strOf(obj.Properties["handler"]))
	if h == "" {
		h = strings.ToLower(strOf(get(obj.Properties, "spec", "handler")))
	}
	for _, s := range sandboxHandlers {
		if strings.Contains(h, s) {
			return RuntimeSandbox, "sandbox_runtime_handler:" + h
		}
	}
	if standardHandlers[h] {
		return RuntimeStandard, "runtime_handler:" + h
	}
	return RuntimeUnknown, "runtime_handler_not_classified:" + h
}

// NodeOS returns the observed operating system of a node ("linux",
// "windows" or "" when not observed).
func NodeOS(ix *Index, node string) string {
	n := ix.Find("Node", "", node)
	if n == nil {
		return ""
	}
	if os := strOf(n.Labels["kubernetes.io/os"]); os != "" {
		return os
	}
	return strOf(get(n.Properties, "status", "nodeInfo", "operatingSystem"))
}

// PrivilegedHostRoot applies the privileged-root rule to one container: "T" (host root without
// an assumption), "U" or "F", with the reason. Callers use it for a
// privileged container only.
func PrivilegedHostRoot(ix *Index, spec map[string]any, container map[string]any, attackerDefined bool) (string, string) {
	if os := NodeOS(ix, strOf(spec["nodeName"])); os == "windows" {
		return "F", "windows_node_has_no_privileged_containers"
	} else if os == "" && strOf(spec["nodeName"]) != "" {
		return "U", "node_os_not_observed"
	}
	rt, why := PodRuntime(ix, spec)
	switch rt {
	case RuntimeSandbox:
		return "F", why
	case RuntimeUnknown:
		return "U", why
	}
	switch ContainerUID(spec, container, attackerDefined) {
	case UIDRoot:
		return "T", "privileged_root_on_standard_runtime"
	case UIDNonRoot:
		return "U", "privileged_non_root_process"
	}
	return "U", "container_uid_not_observed"
}

// NativeSidecars returns the init containers that keep running beside the
// regular containers (restartPolicy Always, Kubernetes native sidecars).
func NativeSidecars(spec map[string]any) []map[string]any {
	var out []map[string]any
	for _, c := range asAnyList(spec["initContainers"]) {
		if cm, ok := c.(map[string]any); ok && strOf(cm["restartPolicy"]) == "Always" {
			out = append(out, cm)
		}
	}
	return out
}

// RunningContainerSpecs lists the containers of a Pod spec that run while
// the Pod runs: the regular containers and the native sidecars. Plain
// init containers have finished before them.
func RunningContainerSpecs(spec map[string]any) []map[string]any {
	var out []map[string]any
	for _, c := range asAnyList(spec["containers"]) {
		if cm, ok := c.(map[string]any); ok {
			out = append(out, cm)
		}
	}
	return append(out, NativeSidecars(spec)...)
}

func isNativeSidecar(spec map[string]any, name string) bool {
	for _, c := range NativeSidecars(spec) {
		if strOf(c["name"]) == name {
			return true
		}
	}
	return false
}
