package facts

import (
	"sort"
	"strings"

	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

// RuntimeSockets maps the standard node paths of container runtime API
// sockets to the runtime they serve.
var RuntimeSockets = map[string]string{
	"/var/run/docker.sock": "docker", "/run/docker.sock": "docker",
	"/run/containerd/containerd.sock": "containerd", "/var/run/containerd/containerd.sock": "containerd",
	"/run/crio/crio.sock": "cri-o", "/var/run/crio/crio.sock": "cri-o",
	"/run/buildkit/buildkitd.sock": "buildkit", "/var/run/buildkit/buildkitd.sock": "buildkit",
	// k3s and RKE2 run their embedded containerd under /run/k3s
	"/run/k3s/containerd/containerd.sock": "containerd", "/var/run/k3s/containerd/containerd.sock": "containerd",
}

func init() {
	Register("facts.runtime_endpoints", runtimeEndpoints)
	generators["build_and_run_local_image"] = buildAndRunLocalImage
}

// RuntimeControl is the RuntimeCapability a held container has: a
// hostPath volume mounted into it whose path is (or contains) a runtime
// socket. socket_observed is true when the volume's type is Socket (the
// kubelet checked the socket exists before starting the container).
// nil when the execution mounts none.
func RuntimeControl(env *Env, exec map[string]any) map[string]any {
	if exec == nil {
		return nil
	}
	pref, _ := exec["pod_ref"].(map[string]any)
	pod := env.Index.Find("Pod", strOf(pref["namespace"]), strOf(pref["name"]))
	if pod == nil {
		return nil
	}
	spec := PodSpec(pod)
	vols := map[string]map[string]any{}
	for _, v := range asSlice(spec["volumes"]) {
		vm, _ := v.(map[string]any)
		if hp, ok := vm["hostPath"].(map[string]any); ok {
			vols[strOf(vm["name"])] = hp
		}
	}
	cname := strOf(get(exec, "container_ref", "name"))
	for _, cm := range RunningContainerSpecs(spec) { // native sidecars too
		if strOf(cm["name"]) != cname {
			continue
		}
		for _, m := range asSlice(cm["volumeMounts"]) {
			mm, _ := m.(map[string]any)
			hp, ok := vols[strOf(mm["name"])]
			if !ok {
				continue
			}
			path := strings.TrimSuffix(strOf(hp["path"]), "/")
			socks := make([]string, 0, len(RuntimeSockets))
			for sock := range RuntimeSockets {
				socks = append(socks, sock)
			}
			sort.Strings(socks)
			if path == "" {
				// the host root: the socket of the node's own CRI runtime
				// (several sockets serve one runtime: pick in sorted order)
				rt, _, _ := strings.Cut(strOf(get(nodeOf(env, exec), "status", "nodeInfo", "containerRuntimeVersion")), "://")
				all := socks
				socks = nil
				for _, sock := range all {
					if RuntimeSockets[sock] == rt && strings.HasPrefix(sock, "/run/") {
						socks = append(socks, sock)
					}
				}
			}
			for _, sock := range socks {
				if path == sock || strings.HasPrefix(sock, path+"/") || path == "" {
					return map[string]any{"kind": "RuntimeCapability", "execution": exec, "node_ref": exec["node_ref"],
						"runtime": RuntimeSockets[sock], "socket_path": sock, "host_path": strOf(hp["path"]),
						"socket_observed": path == sock && strOf(hp["type"]) == "Socket" && exec["observed"] == true,
						"mount_read_only": mm["readOnly"] == true}
				}
			}
		}
	}
	return nil
}

// runtimeEndpoints: the container runtime endpoint of each observed
// Node (status.nodeInfo.containerRuntimeVersion).
func runtimeEndpoints(env *Env) Result {
	cid := env.Ctx.Snapshot.ClusterID
	var rows []map[string]any
	for _, n := range env.Index.Kind("Node") {
		v := strOf(get(n.Properties, "status", "nodeInfo", "containerRuntimeVersion"))
		rt, _, _ := strings.Cut(v, "://")
		rows = append(rows, map[string]any{"kind": "RuntimeEndpoint", "node_ref": n.Ref.Wire(), "runtime": rt, "runtime_version": v,
			"resource_ref": map[string]any{"cluster_id": cid, "apiVersion": "kubeseek.io/v1", "kind": "RuntimeEndpoint",
				"namespace": "", "name": n.Ref.Name + "-runtime", "uid": ""}})
	}
	if ok, why := env.Index.CollectionComplete("Node"); !ok {
		return Incomplete("INPUT_MISSING", why, rows...)
	}
	return Complete(rows...)
}

// buildAndRunLocalImage: build an image through the runtime API of
// the endpoint's node and run a container from it — two runtime requests
// that never pass through the Kubernetes API.
func buildAndRunLocalImage(env *Env, target map[string]any) Result {
	cid := env.Ctx.Snapshot.ClusterID
	img := map[string]any{"cluster_id": cid, "apiVersion": "kubeseek.io/v1", "kind": "ContainerImage", "namespace": "",
		"name": "kubeseek.local/attacker-build:" + wire.MustDigest(target)[:8], "uid": ""}
	return Complete(map[string]any{"action": "build_and_run_local_image", "target_ref": target,
		"build_request": map[string]any{"system": "container-runtime", "operation": "build_image", "endpoint": target,
			"output_image_ref": img, "context": "attacker-defined"},
		"execution_request": map[string]any{"system": "container-runtime", "operation": "run_container", "endpoint": target,
			"image_ref": img, "container": "kubeseek-runtime-run"},
		"user_agent": "kubeseek-proposal"})
}

// runtimeExecutionCandidates: a run_container request applied to a
// hypothetical state starts a container directly on the endpoint's node.
func runtimeExecutionCandidates(env *Env, req map[string]any) (map[string]any, bool) {
	if strOf(req["operation"]) != "run_container" {
		return nil, false
	}
	ep, _ := req["endpoint"].(map[string]any)
	name := strings.TrimSuffix(strOf(ep["name"]), "-runtime")
	n := env.Index.Find("Node", "", name)
	if n == nil {
		return nil, false
	}
	return map[string]any{
		"candidate_id":        wire.MustDigest(map[string]any{"req": req["fingerprint"], "node": n.Ref.UID}),
		"request_fingerprint": req["fingerprint"], "node_ref": n.Ref.Wire(),
		"resource_ref": map[string]any{"cluster_id": env.Ctx.Snapshot.ClusterID, "apiVersion": "kubeseek.io/v1",
			"kind": "RuntimeContainer", "namespace": "", "name": strOf(req["container"]) + "@" + n.Ref.Name, "uid": ""},
		"container_ref": map[string]any{"name": strOf(req["container"])}, "image_ref": req["image_ref"],
		"runtime_direct": true, "attacker_defined": true, "hypothetical": true, "execution_verified": false,
	}, true
}

func nodeOf(env *Env, exec map[string]any) map[string]any {
	nr, _ := exec["node_ref"].(map[string]any)
	if n := env.Index.Find("Node", "", strOf(nr["name"])); n != nil {
		return n.Properties
	}
	return nil
}

// HostControlCapable: the held container has a host-control feature
// (privileged, host PID namespace, an added SYS_ADMIN, SYS_PTRACE or
// SYS_MODULE capability) or its spec is not fully observed.
func HostControlCapable(env *Env, exec map[string]any) bool {
	if exec == nil {
		return false
	}
	pref, _ := exec["pod_ref"].(map[string]any)
	pod := env.Index.Find("Pod", strOf(pref["namespace"]), strOf(pref["name"]))
	if pod == nil {
		return true
	}
	spec := PodSpec(pod)
	if spec == nil || isUnknown(spec) || spec["hostPID"] == true {
		return true
	}
	cname := strOf(get(exec, "container_ref", "name"))
	for _, cm := range RunningContainerSpecs(spec) {
		if strOf(cm["name"]) != cname {
			continue
		}
		sc, _ := cm["securityContext"].(map[string]any)
		if isUnknown(cm) || isUnknown(sc) || sc["privileged"] == true {
			return true
		}
		for _, cp := range asSlice(get(sc, "capabilities", "add")) {
			switch strings.TrimPrefix(strOf(cp), "CAP_") {
			case "SYS_ADMIN", "SYS_PTRACE", "SYS_MODULE", "ALL": // ALL adds every capability
				return true
			}
		}
	}
	return false
}
