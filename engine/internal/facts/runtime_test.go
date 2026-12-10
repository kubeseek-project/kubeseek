package facts

import "testing"

// A container that mounts the host root reaches the node's runtime socket.
// containerd has two sockets under /run (the standard one and the k3s
// embedded one); the chosen socket must not depend on map iteration order,
// or the lineage hash of the same input changes between runs.
func TestRuntimeControlHostRootIsDeterministic(t *testing.T) {
	node := obj("Node", "", "n1", map[string]any{"status": map[string]any{
		"nodeInfo": map[string]any{"containerRuntimeVersion": "containerd://1.7.0"}}})
	pod := obj("Pod", "app", "root", map[string]any{"spec": map[string]any{"nodeName": "n1",
		"volumes":    []any{map[string]any{"name": "host", "hostPath": map[string]any{"path": "/"}}},
		"containers": []any{map[string]any{"name": "c", "volumeMounts": []any{map[string]any{"name": "host", "mountPath": "/host"}}}}},
		"status": running()})
	oc := clusterContext(t, map[string]any{}, node, pod)
	env := &Env{Ctx: oc, Index: IndexOf(oc), State: Observed(oc)}
	exec := map[string]any{"pod_ref": map[string]any{"namespace": "app", "name": "root"},
		"container_ref": map[string]any{"name": "c"}, "node_ref": map[string]any{"name": "n1"}}
	for i := 0; i < 200; i++ {
		rc := RuntimeControl(env, exec)
		if rc == nil {
			t.Fatal("host root mount: no runtime capability")
		}
		if got := strOf(rc["socket_path"]); got != "/run/containerd/containerd.sock" {
			t.Fatalf("run %d: socket_path %q, want the first containerd socket under /run in sorted order", i, got)
		}
	}
}
