package facts

import (
	"sort"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

// recreatingOwners are the controllers that recreate a removed Pod from a
// template on any schedulable node. DaemonSet Pods are bound to their node;
// a bare Pod is not recreated.
var recreatingOwners = map[string]bool{"ReplicaSet": true, "StatefulSet": true, "Job": true, "ReplicationController": true}

// relocateRequests: move a victim workload's Pod to
// the node the operator's foothold runs on. For the operator and source
// (a Pod network position: the foothold Pod's node is the controlled node
// candidate), one candidate per (observed running Pod on another node,
// removal by eviction or delete): cordon the victim's current node
// (targets.placement_node, node_verb patch), the scheduler places the
// recreated Pod (targets.recreated_pod, the controller's template) and the
// controlled node's execution reads its token. An external source runs on
// no node: empty domain.
func relocateRequests(env *Env) Result {
	variant := strOf(env.Hints["variant"])
	op, _ := env.Hints["operator_ref"].(map[string]any)
	src, _ := env.Hints["source_ref"].(map[string]any)
	if op == nil || src == nil || variant == "" {
		return Incomplete("INPUT_MISSING", "method_request_range_unbounded")
	}
	if variant != "relocate" {
		return Incomplete("ENGINE_UNSUPPORTED", "method_variant_not_implemented:relocate/"+variant)
	}
	if strOf(src["kind"]) != "Pod" {
		return Complete()
	}
	foot := env.Index.Find("Pod", strOf(src["namespace"]), strOf(src["name"]))
	if foot == nil {
		return Incomplete("INPUT_MISSING", "foothold_pod_not_observed")
	}
	cnode := env.Index.Find("Node", "", strOf(PodSpec(foot)["nodeName"]))
	if cnode == nil {
		return Incomplete("INPUT_MISSING", "foothold_node_not_observed")
	}
	cid := env.Ctx.Snapshot.ClusterID
	var rows []map[string]any
	for _, pod := range env.Index.Kind("Pod") {
		vnode := strOf(PodSpec(pod)["nodeName"])
		if pod.Ref.UID == foot.Ref.UID || vnode == "" || vnode == cnode.Ref.Name {
			continue
		}
		vn := env.Index.Find("Node", "", vnode)
		if vn == nil {
			continue
		}
		recreated := map[string]any{"cluster_id": cid, "apiVersion": "v1", "kind": "Pod", "namespace": pod.Ref.Namespace,
			"name": pod.Ref.Name + "-recreated", "uid": "", "owner_of": pod.Ref.Wire()}
		for _, rm := range []struct{ verb, sub string }{{"create", "eviction"}, {"delete", ""}} {
			lineage := wire.MustDigest(map[string]any{"group": "relocate", "variant": variant, "operator": op, "source": src,
				"victim": pod.Ref.Wire(), "removal": rm.verb + "/" + rm.sub, "node": cnode.Ref.Wire()})
			rows = append(rows, map[string]any{"group_id": "relocate", "variant": variant, "operator_ref": op, "source_ref": src,
				"removal_verb": rm.verb, "removal_subresource": rm.sub, "node_verb": "patch",
				"target_ref": pod.Ref.Wire(), "candidate_lineage": lineage,
				"candidate_ref": map[string]any{"cluster_id": cid, "kind": "MethodCandidate", "name": lineage, "group_id": "relocate"},
				"request_chain_fingerprint": wire.MustDigest(map[string]any{"victim": pod.Ref.Wire(), "removal": rm.verb + "/" + rm.sub,
					"cordon": vn.Ref.Wire(), "node": cnode.Ref.Wire()}),
				"subjects": map[string]any{
					"scheduler":                 map[string]any{"kind": "Controller", "name": "kube-scheduler", "component": Scheduler},
					"controlled_node_execution": map[string]any{"kind": "Execution", "pod_ref": foot.Ref.Wire(), "node_ref": cnode.Ref.Wire()}},
				"targets": map[string]any{"victim_pod": pod.Ref.Wire(), "placement_node": vn.Ref.Wire(),
					"controlled_node": cnode.Ref.Wire(), "recreated_pod": recreated},
				"node_patch": map[string]any{"spec": map[string]any{"unschedulable": true}},
				// The cordon narrows the scheduler's candidates; it is the
				// placement check's means (scheduler.controlled_node_placement
				// cordons every node the operator may), not a request the
				// relocation needs authorized
				"optional_requests": []any{map[string]any{"verb": "patch", "api_group": "", "resource": "nodes", "name": vn.Ref.Name}},
			})
		}
	}
	sort.SliceStable(rows, func(i, j int) bool { return strOf(rows[i]["candidate_lineage"]) < strOf(rows[j]["candidate_lineage"]) })
	for _, k := range []string{"Pod", "Node"} {
		if ok, why := env.Index.CollectionComplete(k); !ok {
			return Incomplete("INPUT_MISSING", why, rows...)
		}
	}
	return Complete(rows...)
}

// RecreatingOwner returns the controller owner of a Pod that recreates it
// elsewhere, or "" (with known=false when the owners are not observed).
func RecreatingOwner(env *Env, podNS, podName string) (kind, name string, known bool) {
	pod := env.Index.Find("Pod", podNS, podName)
	if pod == nil {
		return "", "", false
	}
	refs, ok := pod.Row["owner_references"].([]any)
	if !ok {
		return "", "", false
	}
	for _, o := range refs {
		om, _ := o.(map[string]any)
		if om["controller"] == true {
			return strOf(om["kind"]), strOf(om["name"]), true
		}
	}
	return "", "", true
}

// RecreatesPods: the controller kind recreates a removed Pod on any node.
func RecreatesPods(kind string) bool { return recreatingOwners[kind] }

// OwnerTemplate returns the pod template spec of a Pod's controller owner,
// with the scheduler's placement fields as observed (templatePlacement).
func OwnerTemplate(env *Env, podNS, kind, name string) map[string]any {
	o := env.Index.Find(kind, podNS, name)
	if o == nil {
		return nil
	}
	// the inventory keeps a workload's template at top level (WorkloadSpec)
	spec, _ := get(WorkloadSpec(o), "template", "spec").(map[string]any)
	if spec == nil {
		return nil
	}
	return templatePlacement(o, spec)
}

// templatePlacement sets the placement fields the scheduler filters
// nodes by (nodeSelector and affinity for NodeAffinity, tolerations for
// TaintToleration) of a controller's pod template from the supplement's
// field records (spec.template.spec.<field>: PRESENT is the value,
// ABSENT_IN_API none). The inventory projection of a template leaves these
// fields out, so without a record they are known only from the public CEL
// input object or an observed spec; otherwise, or when the value carries
// unknown parts, the field is an unknown marker: the placement is
// undecided rather than taken as unconstrained. The spec itself is returned
// when nothing changes (the observed object is never modified).
func templatePlacement(o *observation.Resource, spec map[string]any) map[string]any {
	_, whole := get(o.Properties, "spec").(map[string]any)
	if o.Supplement != nil {
		if s, ok := get(o.Supplement.Fields, "scenarioCELInput", "value", "object", "spec").(map[string]any); ok && s != nil {
			whole = true
		}
	}
	set := map[string]any{} // field -> value (nil: remove)
	placementField(set, spec, whole, "nodeSelector", supplementRecord(o, "spec.template.spec.nodeSelector"))
	placementField(set, spec, whole, "tolerations", supplementRecord(o, "spec.template.spec.tolerations"))
	placementField(set, spec, whole, "affinity", supplementRecord(o, "spec.template.spec.affinity"))
	if len(set) == 0 {
		return spec
	}
	out := make(map[string]any, len(spec)+len(set))
	for k, v := range spec {
		out[k] = v
	}
	for k, v := range set {
		if v == nil {
			delete(out, k)
		} else {
			out[k] = v
		}
	}
	return out
}

// supplementRecord is a supplement field record of an object (nil when
// absent).
func supplementRecord(o *observation.Resource, key string) map[string]any {
	if o.Supplement == nil {
		return nil
	}
	rec, _ := o.Supplement.Fields[key].(map[string]any)
	return rec
}

// placementField records in set the value one placement field takes.
func placementField(set, spec map[string]any, whole bool, f string, rec map[string]any) {
	v, has := spec[f]
	switch {
	case rec != nil && strOf(rec["state"]) == "PRESENT":
		set[f] = rec["value"]
	case rec != nil && strOf(rec["state"]) == "ABSENT_IN_API":
		if has {
			set[f] = nil
		}
	case has && containsUnknownValue(v), !has && !whole:
		set[f] = map[string]any{"$kubeseek_unknown": true}
	}
}

func containsUnknownValue(v any) bool {
	switch x := v.(type) {
	case map[string]any:
		if isUnknown(x) {
			return true
		}
		for _, e := range x {
			if containsUnknownValue(e) {
				return true
			}
		}
	case []any:
		for _, e := range x {
			if containsUnknownValue(e) {
				return true
			}
		}
	}
	return false
}
