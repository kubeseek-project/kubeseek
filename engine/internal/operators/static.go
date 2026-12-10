package operators

import (
	"path"
	"strings"

	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
)

func init() {
	Register("static.manifest_consumed", staticManifestConsumed)
	Register("static.runtime_allows", staticRuntimeAllows)
}

// staticManifestConsumed: the kubelet of the execution's node reads
// the written file as a static Pod manifest. Only the node's own effective
// kubelet configuration decides: the file must be a regular,
// non-hidden entry directly inside its staticPodPath; an empty
// staticPodPath disables static Pods. A cluster-wide configuration source is
// context only. The manifest must be a v1 Pod.
// newStaticManifestName names the manifest file a writer creates on a node
// whose files were not collected.
const newStaticManifestName = "kubeseek-static.yaml"

func staticManifestConsumed(env Env, args map[string]any) *evaluate.Result {
	exec, _ := args["execution"].(map[string]any)
	file, _ := args["target"].(map[string]any)
	manifest, _ := args["proposal"].(map[string]any)
	if exec == nil || file == nil || manifest == nil {
		return evaluate.Unresolved(evaluate.StatusInputInvalid, "argument_invalid", nil)
	}
	if str(manifest["apiVersion"]) != "v1" || str(manifest["kind"]) != "Pod" {
		return evaluate.Decided(false, "manifest_not_a_pod", nil)
	}
	if !sameNodeName(exec["node_ref"], file["node_ref"]) {
		return evaluate.Decided(false, "manifest_on_other_node", nil)
	}
	f, sp := staticManifestFile(env, file)
	if sp.result != nil {
		return sp.result
	}
	d := map[string]any{"static_pod_path": sp.dir, "path": f["host_path"]}
	if f["new_file"] == true {
		d["new_file"] = true
	}
	// fix points (NODE_SETTING): an empty staticPodPath on the node
	// disables static Pods (static_pods_disabled_on_node)
	node := kubeletTargetNode(env, map[string]any{"node_ref": file["node_ref"]})
	if sp.assumed != nil {
		r := sp.assumed.Clone()
		r.Reason = "kubeadm_static_pod_path_assumed"
		for k, v := range d {
			r.Details[k] = v
		}
		return withEnablers(r, staticPodPathEnabler(env, node, sp.dir, "STATIC_POD_CONFIG", "kubelet runs static Pod manifests"))
	}
	r := evaluate.Decided(true, "kubelet_reads_static_pod_path", d)
	return withEnablers(r, staticPodPathEnabler(env, node, sp.dir, "", "kubelet runs static Pod manifests"))
}

func sameNodeName(a, b any) bool {
	am, _ := a.(map[string]any)
	bm, _ := b.(map[string]any)
	return am == nil || bm == nil || str(am["name"]) == "" || str(bm["name"]) == "" || str(am["name"]) == str(bm["name"])
}

// staticPodDir is the static Pod directory of a node as a manifest write
// meets it: dir; or, unobserved, the kubeadm directory under the model
// plan's STATIC_POD_CONFIG (assumed); or the result that decides the write
// without a directory (static Pods disabled, or the directory unknown).
type staticPodDir struct {
	dir     string
	assumed *evaluate.Result
	result  *evaluate.Result
}

const kubeadmStaticPodDir = "/etc/kubernetes/manifests"

// staticManifestFile (KubeSeek-043/044): the file a
// static manifest write produces on the node of the target host file row.
// The writer chooses the file: an observed file directly inside the node's
// static Pod directory is overwritten; any other row (a file elsewhere, a
// file whose path was not collected, a node the host file collection does
// not cover) only places the write on its node, where the writer creates a
// new manifest file in the directory. Only the node's effective
// staticPodPath decides; an empty one disables static Pods.
// host.file_access and static.manifest_consumed both use this file, so the
// write is checked against the path the kubelet reads.
func staticManifestFile(env Env, row map[string]any) (map[string]any, staticPodDir) {
	node := kubeletTargetNode(env, map[string]any{"node_ref": row["node_ref"]})
	if node == nil {
		return nil, staticPodDir{result: evaluate.Unresolved(evaluate.StatusInputMissing, "static_manifest_node_unresolved", nil)}
	}
	var sp staticPodDir
	if dir, ok := nodeKubeletSetting(node, "staticPodPath").(string); ok {
		if dir == "" {
			return nil, staticPodDir{result: evaluate.Decided(false, "static_pods_disabled_on_node", map[string]any{"node": node.Ref.Wire()})}
		}
		sp.dir = path.Clean(dir)
	} else {
		d := map[string]any{"node": node.Ref.Wire(), "static_pod_path": kubeadmStaticPodDir}
		if c, isStr := clusterKubeletSetting(env, "staticPodPath").(string); isStr {
			d["cluster_configuration_source_static_pod_path"] = c // context only
		}
		a := assumed(env, "STATIC_POD_CONFIG", "kubeadm_static_pod_path_assumed", d)
		if a == nil {
			delete(d, "static_pod_path")
			return nil, staticPodDir{result: evaluate.Unresolved(evaluate.StatusInputMissing, "node_static_pod_path_not_observed", d)}
		}
		sp.dir, sp.assumed = kubeadmStaticPodDir, a
	}
	if p := str(row["host_path"]); p != "" && row["path_collected"] != false {
		clean := path.Clean(p)
		if path.Dir(clean) == sp.dir && !strings.HasPrefix(path.Base(clean), ".") {
			return row, sp
		}
	}
	f := make(map[string]any, len(row)+2)
	for k, v := range row {
		switch k {
		case "path_collected", "coverage", "exists", "mode", "owner", "basis", "observed_by", "purpose":
			continue // the row's own file is not the one written
		}
		f[k] = v
	}
	f["host_path"] = path.Join(sp.dir, newStaticManifestName)
	f["exists"] = false
	f["new_file"] = true
	return f, sp
}

// staticRuntimeAllows: the kubelet runs the manifest as a static
// Pod: a v1 Pod with at least one named container whose spec refers to no
// other API object (static Pods cannot: ServiceAccount, Secret, ConfigMap,
// PersistentVolumeClaim, projected tokens, env references), on a node whose
// kubelet is observed Ready.
func staticRuntimeAllows(env Env, args map[string]any) *evaluate.Result {
	exec, _ := args["execution"].(map[string]any)
	manifest, _ := args["proposal"].(map[string]any)
	if exec == nil || manifest == nil {
		return evaluate.Unresolved(evaluate.StatusInputInvalid, "argument_invalid", nil)
	}
	if str(manifest["apiVersion"]) != "v1" || str(manifest["kind"]) != "Pod" {
		return evaluate.Decided(false, "manifest_not_a_pod", nil)
	}
	spec, _ := manifest["spec"].(map[string]any)
	cs, _ := spec["containers"].([]any)
	if len(cs) == 0 {
		return evaluate.Decided(false, "manifest_without_containers", nil)
	}
	for _, c := range cs {
		if str(get(c.(map[string]any), "name")) == "" {
			return evaluate.Decided(false, "manifest_container_unnamed", nil)
		}
	}
	if ref := staticAPIReference(spec); ref != "" {
		return evaluate.Decided(false, "static_pod_refers_to_api_object:"+ref, nil)
	}
	node := kubeletTargetNode(env, map[string]any{"node_ref": exec["node_ref"]})
	if node == nil {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "execution_node_unresolved", nil)
	}
	fenv := &facts.Env{Ctx: ctxOf(env), Index: facts.IndexOf(ctxOf(env))}
	switch facts.NodeReady(fenv, node.Ref.Name) {
	case "True":
		return evaluate.Decided(true, "kubelet_runs_static_pod", map[string]any{"node": node.Ref.Wire()})
	case "":
		return evaluate.Unresolved(evaluate.StatusInputMissing, "node_ready_condition_not_observed", nil)
	}
	return evaluate.Decided(false, "node_not_ready", map[string]any{"node": node.Ref.Wire()})
}

// staticAPIReference names the first API object reference of a pod spec
// that the kubelet cannot resolve for a static Pod:
// volumes and environment drawn from Secrets, ConfigMaps or claims. Static
// Pods bypass admission, so no ServiceAccount token is injected whatever
// automountServiceAccountToken says; fieldRef and resourceFieldRef
// are resolved by the kubelet itself; a ServiceAccount name only
// makes the API server reject the mirror Pod, the kubelet still runs the
// Pod.
func staticAPIReference(spec map[string]any) string {
	for _, v := range asList(spec["volumes"]) {
		vm, _ := v.(map[string]any)
		for _, k := range []string{"secret", "configMap", "persistentVolumeClaim", "projected", "csi", "ephemeral"} {
			if vm[k] != nil {
				return "volume." + k
			}
		}
	}
	for _, c := range containersOf(spec) {
		if c["envFrom"] != nil {
			return "envFrom"
		}
		for _, e := range asList(c["env"]) {
			em, _ := e.(map[string]any)
			for _, k := range []string{"secretKeyRef", "configMapKeyRef"} {
				if get(em, "valueFrom", k) != nil {
					return "env.valueFrom." + k
				}
			}
		}
	}
	if spec["ephemeralContainers"] != nil {
		return "ephemeralContainers"
	}
	return ""
}
