package facts

import (
	"sort"

	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

// containerImageRequests: change the image of a
// regular container of an observed Pod. For the operator and source, one
// candidate per (observed Pod, regular container, pod_verb patch|update).
// targets.pod is the Pod, targets.same_pod_container the container (same
// Pod UID), subjects.kubelet the kubelet of its node. bodies.patched_pod is
// the observed Pod with only that image replaced by the attacker's; the
// checks judge mutability, admission and the kubelet restart.
func containerImageRequests(env *Env) Result {
	variant := strOf(env.Hints["variant"])
	op, _ := env.Hints["operator_ref"].(map[string]any)
	src, _ := env.Hints["source_ref"].(map[string]any)
	if op == nil || src == nil || variant == "" {
		return Incomplete("INPUT_MISSING", "method_request_range_unbounded")
	}
	if variant != "container_image" {
		return Incomplete("ENGINE_UNSUPPORTED", "method_variant_not_implemented:container_image/"+variant)
	}
	cid := env.Ctx.Snapshot.ClusterID
	var rows []map[string]any
	for _, pod := range env.Index.Kind("Pod") {
		spec := PodSpec(pod)
		node := strOf(spec["nodeName"])
		cs, _ := spec["containers"].([]any)
		for i, c := range cs {
			cm, _ := c.(map[string]any)
			name := strOf(cm["name"])
			if name == "" {
				continue
			}
			patched := map[string]any{"apiVersion": "v1", "kind": "Pod",
				"metadata": map[string]any{"name": pod.Ref.Name, "namespace": pod.Ref.Namespace, "labels": pod.Labels},
				"spec":     wire.Clone(spec)}
			pcs := patched["spec"].(map[string]any)["containers"].([]any)
			if pc, ok := pcs[i].(map[string]any); ok {
				pc["image"] = AttackerImage
			}
			for _, verb := range []string{"patch", "update"} {
				lineage := wire.MustDigest(map[string]any{"group": "container_image", "variant": variant, "operator": op, "source": src,
					"pod": pod.Ref.Wire(), "container": name, "verb": verb})
				rows = append(rows, map[string]any{"group_id": "container_image", "variant": variant, "operator_ref": op, "source_ref": src,
					"pod_verb": verb, "target_ref": pod.Ref.Wire(), "candidate_lineage": lineage,
					"candidate_ref": map[string]any{"cluster_id": cid, "kind": "MethodCandidate", "name": lineage, "group_id": "container_image"},
					"request_chain_fingerprint": wire.MustDigest(map[string]any{"verb": verb, "pod": pod.Ref.Wire(), "container": name,
						"image": AttackerImage}),
					"subjects": map[string]any{"kubelet": map[string]any{"kind": "Kubelet", "node_ref": map[string]any{"kind": "Node", "name": node}}},
					"targets": map[string]any{"pod": pod.Ref.Wire(),
						"same_pod_container": map[string]any{"pod_ref": pod.Ref.Wire(), "name": name, "pod_uid": pod.Ref.UID}},
					"container":  name,
					"image":      AttackerImage,
					"bodies":     map[string]any{"patched_pod": patched},
					"patch_body": map[string]any{"spec": map[string]any{"containers": []any{map[string]any{"name": name, "image": AttackerImage}}}},
				})
			}
		}
	}
	sort.SliceStable(rows, func(i, j int) bool { return strOf(rows[i]["candidate_lineage"]) < strOf(rows[j]["candidate_lineage"]) })
	if ok, why := env.Index.CollectionComplete("Pod"); !ok {
		return Incomplete("INPUT_MISSING", why, rows...)
	}
	return Complete(rows...)
}
