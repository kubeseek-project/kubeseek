package operators

import (
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
)

func init() {
	Register("runtime.build_allowed", runtimeBuildAllowed)
	Register("execution.request_allowed", runtimeExecutionAllowed)
}

// runtimeSocketAccess: the held container can use the runtime socket on the
// endpoint's node — same node; the socket exists (a hostPath of type
// Socket on a running container: the kubelet checked it); the container may
// connect (an observed root uid, privileged or not: the socket's mode and owner
// are not observed). A read-only socket mount is not modelled.
func runtimeSocketAccess(env Env, actor, target map[string]any) *evaluate.Result {
	if actor == nil || target == nil {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "runtime_capability_unresolved", nil)
	}
	if str(get(actor, "node_ref", "name")) != str(get(target, "node_ref", "name")) {
		return evaluate.Decided(false, "runtime_socket_on_other_node", nil)
	}
	if actor["mount_read_only"] == true {
		return evaluate.Unresolved(evaluate.StatusEngineUnsupported, "read_only_socket_mount_not_modelled", nil)
	}
	if actor["socket_observed"] != true {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "runtime_socket_not_observed", nil)
	}
	exec, _ := actor["execution"].(map[string]any)
	pod := podOfExec(env, exec)
	if pod == nil {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "execution_pod_not_observed", nil)
	}
	spec, _ := pod.Properties["spec"].(map[string]any)
	psc, _ := spec["securityContext"].(map[string]any)
	cname := str(get(exec, "container_ref", "name"))
	for _, c := range containersOf(spec) {
		if str(c["name"]) != cname {
			continue
		}
		sc, _ := c["securityContext"].(map[string]any)
		// privileged or not, a non-root process passes no DAC on the socket
		uid, ok := numberOf(sc["runAsUser"])
		if !ok {
			uid, ok = numberOf(psc["runAsUser"])
		}
		if ok && uid == 0 {
			return evaluate.Decided(true, "root_container_uses_socket", nil)
		}
	}
	return evaluate.Unresolved(evaluate.StatusInputMissing, "runtime_socket_permissions_not_observed", nil)
}

// runtimeBuildAllowed: the runtime the socket serves builds images
// (docker, buildkit). containerd and CRI-O have no build API of their own;
// a build service next to them is not observed, so the build stays U
// (model-plan build_runtime_scope: the presence of containerd alone does
// not imply build).
func runtimeBuildAllowed(env Env, args map[string]any) *evaluate.Result {
	actor, _ := args["actor"].(map[string]any)
	target, _ := args["target"].(map[string]any)
	if r := runtimeSocketAccess(env, actor, target); r.Value != evaluate.True {
		return r
	}
	switch str(actor["runtime"]) {
	case "docker", "buildkit":
		return evaluate.Decided(true, "runtime_build_api_available", map[string]any{"runtime": actor["runtime"], "socket": actor["socket_path"]})
	}
	return evaluate.Unresolved(evaluate.StatusInputMissing, "build_service_not_observed:"+str(actor["runtime"]), nil)
}

// runtimeExecutionAllowed: a container started through the runtime
// socket never reaches the Kubernetes API, so no RBAC or admission applies;
// docker, containerd and CRI-O run containers from a local image. buildkit
// runs build steps, not containers (U).
func runtimeExecutionAllowed(env Env, args map[string]any) *evaluate.Result {
	actor, _ := args["actor"].(map[string]any)
	target, _ := args["target"].(map[string]any)
	if _, ok := args["execution"].(map[string]any); !ok {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "runtime_execution_unresolved", nil)
	}
	if r := runtimeSocketAccess(env, actor, target); r.Value != evaluate.True {
		return r
	}
	switch str(actor["runtime"]) {
	case "docker", "containerd", "cri-o":
		return evaluate.Decided(true, "runtime_runs_local_image_without_admission", map[string]any{"runtime": actor["runtime"]})
	}
	return evaluate.Unresolved(evaluate.StatusEngineUnsupported, "runtime_container_run_not_modelled:"+str(actor["runtime"]), nil)
}
