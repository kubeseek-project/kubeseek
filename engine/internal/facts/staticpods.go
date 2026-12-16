package facts

import (
	"strings"

	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

// Static Pod chain (KubeSeek-043/044): a host file write, a static manifest
// written to a node file, and the kubelet's static Pod reconciliation.

// StaticDefinitionAnnotation names the static definition a manifest body
// belongs to; the execution source rebuilds the definition reference from it.
const StaticDefinitionAnnotation = "kubeseek.io/static-definition"

// hostFileTarget returns the facts.host_files row of a target reference.
func hostFileTarget(env *Env, target map[string]any) (map[string]any, Result, bool) {
	res := Produce(env, "facts.host_files")
	uid := strOf(target["uid"])
	if uid == "" {
		return nil, res, false
	}
	if env.Index != nil && env.Index.ctx == env.Ctx {
		r := env.Index.hostFilesByUID[uid]
		return r, res, r != nil
	}
	for _, r := range res.Rows {
		if strOf(get(r, "resource_ref", "uid")) == uid {
			return r, res, true
		}
	}
	return nil, res, false
}

// writeHostFile: overwrite one host file the execution's node holds.
// Whether the execution can write it is host.file_access.
func writeHostFile(env *Env, target map[string]any) Result {
	row, res, ok := hostFileTarget(env, target)
	if !ok {
		if res.Complete {
			return Complete()
		}
		return Incomplete("INPUT_MISSING", "host_file_not_observed")
	}
	if row["basis"] == TokenFileBasis {
		return Complete() // notTokenFileWrite (writeStaticManifest)
	}
	body := map[string]any{"node_ref": row["node_ref"]}
	if p := strOf(row["host_path"]); p != "" {
		body["path"] = p
	}
	return Complete(map[string]any{"action": "write_host_file", "target_ref": target, "system": "host_filesystem",
		"operation": "write_file", "body": body, "user_agent": "kubeseek-proposal"})
}

// writeStaticManifest: write a static Pod manifest into a node
// file. The manifest is the attacker's minimal Pod: one container, no
// ServiceAccount, Secret, ConfigMap or other API object reference (static
// Pods cannot refer to API objects). Whether the kubelet reads the file is
// static.manifest_consumed.
func writeStaticManifest(env *Env, target map[string]any) Result {
	row, res, ok := hostFileTarget(env, target)
	if !ok {
		if res.Complete {
			return Complete()
		}
		return Incomplete("INPUT_MISSING", "host_file_not_observed")
	}
	// notTokenFileWrite: a kubelet Pod token file is no write target. It
	// lies on a memory-backed volume of another Pod outside every static Pod
	// directory; overwriting it gives neither host execution nor
	// persistence, and the kubelet rewrites it when it rotates the token.
	if row["basis"] == TokenFileBasis {
		return Complete()
	}
	node, _ := row["node_ref"].(map[string]any)
	def := "static:" + strOf(node["uid"]) + ":" + strOf(target["uid"])
	name := "kubeseek-static-" + wire.MustDigest(def)[:8]
	manifest := map[string]any{
		"apiVersion": "v1", "kind": "Pod",
		"metadata": map[string]any{"name": name, "namespace": "default",
			"annotations": map[string]any{StaticDefinitionAnnotation: def}},
		"spec": map[string]any{"automountServiceAccountToken": false,
			"containers": []any{map[string]any{"name": "attacker", "image": AttackerImage}}},
	}
	return Complete(map[string]any{"action": "write_static_manifest", "target_ref": target, "system": "host_filesystem",
		"operation": "write_static_manifest", "body": manifest,
		"definition_ref": map[string]any{"cluster_id": env.Ctx.Snapshot.ClusterID, "apiVersion": "kubeseek.io/v1",
			"kind": "StaticPodDefinition", "namespace": "", "name": def, "uid": ""},
		"user_agent": "kubeseek-proposal"})
}

// runStaticPod: the kubelet reconciles the static Pod of a written
// manifest; one proposal per static execution candidate.
func runStaticPod(env *Env, target map[string]any) Result {
	return Complete(map[string]any{"action": "run_static_pod", "target_ref": target, "system": "kubelet",
		"operation": "reconcile_static_pod", "body": map[string]any{}, "user_agent": "kubeseek-proposal"})
}

// staticExecutionCandidates: the static Pods the applied manifest
// writes of a hypothetical state would make the node's kubelet run. One
// candidate per manifest write, on the written file's node; the static Pod
// runs without a ServiceAccount. Whether the kubelet reads the file is not
// decided here.
func staticExecutionCandidates(env *Env, req map[string]any) (map[string]any, bool) {
	if strOf(req["operation"]) != "write_static_manifest" {
		return nil, false
	}
	body, _ := req["body"].(map[string]any)
	def := strOf(get(body, "metadata", "annotations", StaticDefinitionAnnotation))
	target, _ := req["target"].(map[string]any)
	row, _, ok := hostFileTarget(env, target)
	if def == "" || !ok {
		return nil, false
	}
	node, _ := row["node_ref"].(map[string]any)
	nodeName := strOf(node["name"])
	cid := env.Ctx.Snapshot.ClusterID
	ns := strOf(get(body, "metadata", "namespace"))
	if ns == "" {
		ns = "default"
	}
	spec := map[string]any{}
	if s, ok := body["spec"].(map[string]any); ok {
		for k, v := range s {
			spec[k] = v
		}
	}
	spec["nodeName"] = nodeName
	// the mirror Pod of a static Pod is named <name>-<node name>
	podRef := map[string]any{"cluster_id": cid, "apiVersion": "v1", "kind": "Pod", "namespace": ns,
		"name": strOf(get(body, "metadata", "name")) + "-" + strings.ToLower(nodeName), "uid": ""}
	cname := ""
	if cs, _ := spec["containers"].([]any); len(cs) > 0 {
		cname = strOf(get(cs[0].(map[string]any), "name"))
	}
	return map[string]any{
		"candidate_id":          wire.MustDigest(map[string]any{"req": req["fingerprint"], "node": node["uid"]}),
		"request_fingerprint":   req["fingerprint"],
		"static_definition_ref": map[string]any{"cluster_id": cid, "apiVersion": "kubeseek.io/v1", "kind": "StaticPodDefinition", "namespace": "", "name": def, "uid": ""},
		"resource_ref":          podRef, "pod_ref": podRef, "node_ref": node, "namespace": ns,
		"container_ref": map[string]any{"name": cname}, "serviceaccount_ref": nil,
		"pod_spec": spec, "workload_resource": "static_pods", "static": true,
		"network_position": map[string]any{"kind": "POD_NETWORK", "pod_ref": podRef, "namespace": ns, "node_name": nodeName,
			"resource_ref": podRef, "attacker_defined": true, "hypothetical": true},
		"attacker_defined": true, "hypothetical": true, "execution_verified": false,
	}, true
}
