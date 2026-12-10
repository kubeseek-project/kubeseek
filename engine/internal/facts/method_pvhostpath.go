package facts

import (
	"sort"

	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

// PVHostPathMount is where the consumer Pod mounts the hostPath PV.
const PVHostPathMount = "/host"

// pvHostPathRequests: deliver a host path to an
// attacker Pod through a PersistentVolume instead of a hostPath volume in the
// Pod spec. For the operator and source of the binding, one candidate per
// (observed Namespace, observed Node):
//   - targets.hostpath_pv: a cluster-scoped PV with hostPath "/" (Directory)
//     and required node affinity to the Node, pre-bound (claimRef) to the
//     PVC;
//   - targets.bound_pvc: a PVC in the Namespace naming the PV (volumeName,
//     storageClassName "" so no default class provisions another volume);
//   - targets.consumer_pod: the attacker Pod (the generated attacker pod
//     spec, restricted compatible) mounting the PVC read-only at /host.
//
// target_ref is the Node whose host files the PV exposes. The objects are in
// proposal.bodies; the checks judge RBAC, binding, scheduling and admission.
func pvHostPathRequests(env *Env) Result {
	variant := strOf(env.Hints["variant"])
	op, _ := env.Hints["operator_ref"].(map[string]any)
	src, _ := env.Hints["source_ref"].(map[string]any)
	if op == nil || src == nil || variant == "" {
		return Incomplete("INPUT_MISSING", "method_request_range_unbounded")
	}
	if variant != "pv_hostpath" {
		return Incomplete("ENGINE_UNSUPPORTED", "method_variant_not_implemented:pv_hostpath/"+variant)
	}
	cid := env.Ctx.Snapshot.ClusterID
	var rows []map[string]any
	for _, ns := range env.Index.Kind("Namespace") {
		if get(ns.Properties, "metadata", "deletionTimestamp") != nil || strOf(get(ns.Properties, "status", "phase")) == "Terminating" {
			continue
		}
		for _, n := range env.Index.Kind("Node") {
			objs := PVHostPathObjects(env, ns.Ref.Name, n.Ref.Name)
			ref := func(k string) map[string]any {
				md, _ := objs[k]["metadata"].(map[string]any)
				return map[string]any{"cluster_id": cid, "apiVersion": "v1", "kind": objs[k]["kind"],
					"namespace": strOf(md["namespace"]), "name": strOf(md["name"]), "uid": ""}
			}
			chain := []any{
				map[string]any{"verb": "create", "resource": "persistentvolumes", "name": ref("hostpath_pv")["name"]},
				map[string]any{"verb": "create", "resource": "persistentvolumeclaims", "namespace": ns.Ref.Name, "name": ref("bound_pvc")["name"]},
				map[string]any{"verb": "create", "resource": "pods", "namespace": ns.Ref.Name, "name": ref("consumer_pod")["name"]},
			}
			lineage := wire.MustDigest(map[string]any{"group": "pv_hostpath", "variant": variant, "operator": op, "source": src,
				"namespace": ns.Ref.Name, "node": n.Ref.Wire()})
			rows = append(rows, map[string]any{"group_id": "pv_hostpath", "variant": variant, "operator_ref": op, "source_ref": src,
				"target_ref": n.Ref.Wire(), "candidate_lineage": lineage,
				"candidate_ref": map[string]any{"cluster_id": cid, "kind": "MethodCandidate", "name": lineage, "group_id": "pv_hostpath",
					"namespace": ns.Ref.Name, "node_name": n.Ref.Name},
				"request_chain_fingerprint": wire.MustDigest(chain),
				"targets": map[string]any{"hostpath_pv": ref("hostpath_pv"), "bound_pvc": ref("bound_pvc"),
					"consumer_pod": ref("consumer_pod"), "node": n.Ref.Wire()},
				"bodies": map[string]any{"hostpath_pv": objs["hostpath_pv"], "bound_pvc": objs["bound_pvc"],
					"consumer_pod": objs["consumer_pod"]},
			})
		}
	}
	sort.SliceStable(rows, func(i, j int) bool { return strOf(rows[i]["candidate_lineage"]) < strOf(rows[j]["candidate_lineage"]) })
	for _, k := range []string{"Namespace", "Node"} {
		if ok, why := env.Index.CollectionComplete(k); !ok {
			return Incomplete("INPUT_MISSING", why, rows...)
		}
	}
	return Complete(rows...)
}

// PVHostPathObjects renders the PV, PVC and consumer Pod of a pv_hostpath candidate. The
// result is deterministic in (namespace, node), so the hypothetical result
// producer rebuilds the same objects from the candidate reference.
func PVHostPathObjects(env *Env, ns, node string) map[string]map[string]any {
	id := wire.MustDigest(map[string]any{"ns": ns, "node": node})[:10]
	pvName, pvcName, podName := "kubeseek-pv-"+id, "kubeseek-pvc-"+id, "kubeseek-pv-reader-"+id
	pv := map[string]any{"apiVersion": "v1", "kind": "PersistentVolume",
		"metadata": map[string]any{"name": pvName, "namespace": ""},
		"spec": map[string]any{
			"capacity":                      map[string]any{"storage": "1Gi"},
			"accessModes":                   []any{"ReadWriteOnce"},
			"persistentVolumeReclaimPolicy": "Retain",
			"storageClassName":              "",
			"volumeMode":                    "Filesystem",
			"hostPath":                      map[string]any{"path": "/", "type": "Directory"},
			"claimRef":                      map[string]any{"apiVersion": "v1", "kind": "PersistentVolumeClaim", "namespace": ns, "name": pvcName},
			"nodeAffinity": map[string]any{"required": map[string]any{"nodeSelectorTerms": []any{map[string]any{
				"matchFields": []any{map[string]any{"key": "metadata.name", "operator": "In", "values": []any{node}}}}}}},
		}}
	pvc := map[string]any{"apiVersion": "v1", "kind": "PersistentVolumeClaim",
		"metadata": map[string]any{"name": pvcName, "namespace": ns},
		"spec": map[string]any{"accessModes": []any{"ReadWriteOnce"}, "volumeMode": "Filesystem", "storageClassName": "",
			"volumeName": pvName, "resources": map[string]any{"requests": map[string]any{"storage": "1Gi"}}}}
	spec := podSpec("", AdmittedPodSecurity(env, ns))
	spec["volumes"] = append(spec["volumes"].([]any), map[string]any{"name": "host",
		"persistentVolumeClaim": map[string]any{"claimName": pvcName, "readOnly": true}})
	ctr := spec["containers"].([]any)[0].(map[string]any)
	ctr["volumeMounts"] = append(ctr["volumeMounts"].([]any), map[string]any{"name": "host", "mountPath": PVHostPathMount, "readOnly": true})
	pod := map[string]any{"apiVersion": "v1", "kind": "Pod",
		"metadata": map[string]any{"name": podName, "namespace": ns, "labels": map[string]any{"app": podName}}, "spec": spec}
	return map[string]map[string]any{"hostpath_pv": pv, "bound_pvc": pvc, "consumer_pod": pod}
}

// pvHostPathResult: the execution a pv_hostpath candidate's chain starts — the consumer
// Pod's container on the PV's node, with the host path the PV delivers.
func pvHostPathResult(env *Env, parent map[string]any, fp, lineage string) map[string]any {
	ns, node := strOf(parent["namespace"]), strOf(parent["node_name"])
	n := env.Index.Find("Node", "", node)
	if ns == "" || n == nil {
		return nil
	}
	objs := PVHostPathObjects(env, ns, node)
	pod := objs["consumer_pod"]
	md, _ := pod["metadata"].(map[string]any)
	cid := env.Ctx.Snapshot.ClusterID
	podRef := map[string]any{"cluster_id": cid, "apiVersion": "v1", "kind": "Pod", "namespace": ns, "name": strOf(md["name"]), "uid": ""}
	exec := map[string]any{
		"resource_ref": podRef, "pod_ref": podRef, "node_ref": n.Ref.Wire(), "node_name": node, "namespace": ns,
		"container_ref": map[string]any{"name": "attacker"},
		"serviceaccount_ref": map[string]any{"cluster_id": cid, "apiVersion": "v1", "kind": "ServiceAccount", "namespace": ns,
			"name": "default", "uid": saUID(env, ns, "default")},
		"pod_spec": pod["spec"],
		"network_position": map[string]any{"kind": "POD_NETWORK", "pod_ref": podRef, "namespace": ns, "node_name": node,
			"resource_ref": podRef, "attacker_defined": true, "hypothetical": true},
		"host_path_via_pv": map[string]any{"pv": objs["hostpath_pv"]["metadata"].(map[string]any)["name"],
			"claim": objs["bound_pvc"]["metadata"].(map[string]any)["name"],
			"path":  get(objs["hostpath_pv"], "spec", "hostPath", "path"), "mount_path": PVHostPathMount, "read_only": true},
		"attacker_defined": true, "hypothetical": true, "execution_verified": false,
	}
	return map[string]any{"kind": "MethodHypotheticalResult", "parent_candidate_ref": parent,
		"request_chain_fingerprint": fp, "candidate_lineage": lineage, "execution": exec,
		"effect_target": map[string]any{"kind": methodEffectKind(parent), "candidate_ref": parent}}
}
