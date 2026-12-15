package operators

import (
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
)

func init() {
	Register("resource.deletion_possible", resourceDeletionPossible)
	Register("sets.distinct_nodes", setsDistinctNodes)
}

// resourceDeletionPossible: an admitted delete request removes the
// target object. The object must be observed in the evaluated state; the
// request must delete exactly that object. Removal happens with the request
// itself only when no finalizer holds the object; observed finalizers only
// mark the object for deletion (their controllers decide later). The API
// omits an empty finalizer list (omitempty), so in an observed object no
// list means none: the object's collection, not the field, tells observed
// from not collected (required-data.md 0). A value that is not a list
// decides nothing. An object already being deleted gains nothing from the
// request.
func resourceDeletionPossible(env Env, args map[string]any) *evaluate.Result {
	tgt, _ := args["target"].(map[string]any)
	req, _ := args["request"].(map[string]any)
	if tgt == nil || req == nil {
		return evaluate.Unresolved(evaluate.StatusInputInvalid, "argument_invalid", nil)
	}
	if str(req["verb"]) != "delete" {
		return evaluate.Decided(false, "request_is_not_delete", map[string]any{"verb": req["verb"]})
	}
	ref := refOf(tgt)
	if ref == nil || !SameRefLoose(refOf(req["target"]), ref) {
		return evaluate.Decided(false, "request_targets_other_object", nil)
	}
	if tgt["hypothetical"] == true || tgt["attacker_defined"] == true {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "target_not_observed", nil)
	}
	obj := facts.IndexOf(ctxOf(env)).Find(str(ref["kind"]), str(ref["namespace"]), str(ref["name"]))
	if obj == nil || (str(ref["uid"]) != "" && obj.Ref.UID != str(ref["uid"])) {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "target_not_in_state", nil)
	}
	md, _ := obj.Properties["metadata"].(map[string]any)
	if md["deletionTimestamp"] != nil {
		return evaluate.Decided(false, "target_already_being_deleted", nil)
	}
	raw := md["finalizers"]
	fins, isList := raw.([]any)
	switch {
	case raw != nil && !isList:
		return evaluate.Unresolved(evaluate.StatusInputMissing, "target_finalizers_not_observed", nil)
	case len(fins) > 0:
		return evaluate.Unresolved(evaluate.StatusInputMissing, "finalizers_hold_object", map[string]any{"finalizers": fins})
	}
	// delete options: a dry run removes nothing;
	// foreground propagation adds the foregroundDeletion finalizer, so the
	// object stays until the garbage collector removed its dependents
	opts, _ := req["body"].(map[string]any)
	if dr := strs(opts["dryRun"]); len(dr) > 0 {
		return evaluate.Decided(false, "dry_run_delete_removes_nothing", nil)
	}
	if str(opts["propagationPolicy"]) == "Foreground" {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "foreground_deletion_waits_for_dependents", nil)
	}
	switch str(ref["kind"]) {
	case "Namespace":
		// the namespace lifecycle keeps spec.finalizers (kubernetes): the
		// namespace controller removes the contents first, and finalizers of
		// those objects can keep it Terminating
		if fs := asList(get(obj.Properties, "spec", "finalizers")); len(fs) > 0 {
			return evaluate.Unresolved(evaluate.StatusInputMissing, "namespace_finalizers_hold_object", map[string]any{"finalizers": fs})
		}
	case "Pod":
		// a scheduled Pod is deleted gracefully: the object stays until its
		// kubelet confirms termination, which an unready node never does
		if node := str(get(obj.Properties, "spec", "nodeName")); node != "" {
			switch facts.NodeReady(&facts.Env{Ctx: ctxOf(env), Index: facts.IndexOf(ctxOf(env))}, node) {
			case "True":
				return evaluate.Decided(true, "pod_removed_after_kubelet_termination", map[string]any{"node": node})
			default:
				return evaluate.Unresolved(evaluate.StatusInputMissing, "pod_deletion_awaits_unready_kubelet", map[string]any{"node": node})
			}
		}
	}
	return evaluate.Decided(true, "delete_removes_object_without_finalizers", nil)
}

// setsDistinctNodes: the node set has at least `count` members that
// differ in every `distinct_by` key (default cluster_id and uid). The set
// rows of context.target_node_sets list their members exactly; a member
// whose key is not observed decides nothing.
func setsDistinctNodes(env Env, args map[string]any) *evaluate.Result {
	set, _ := args["nodes"].(map[string]any)
	if set == nil {
		return evaluate.Unresolved(evaluate.StatusInputInvalid, "nodes_argument_invalid", nil)
	}
	want, ok := numberOf(args["count"])
	if !ok || want < 1 {
		return evaluate.Unresolved(evaluate.StatusInputInvalid, "count_argument_invalid", nil)
	}
	keys := strs(args["distinct_by"])
	if len(keys) == 0 {
		keys = []string{"cluster_id", "uid"}
	}
	members, isList := set["resource_refs"].([]any)
	if !isList {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "node_set_members_not_observed", nil)
	}
	seen := map[string]bool{}
	for _, m := range members {
		mm, _ := m.(map[string]any)
		key := ""
		for _, k := range keys {
			v := str(mm[k])
			if v == "" {
				return evaluate.Unresolved(evaluate.StatusInputMissing, "node_identity_not_observed:"+k, nil)
			}
			key += v + "\x00"
		}
		seen[key] = true
	}
	d := map[string]any{"distinct": int64(len(seen)), "required": want}
	if int64(len(seen)) >= want {
		return evaluate.Decided(true, "node_set_distinct_enough", d)
	}
	return evaluate.Decided(false, "node_set_too_small", d)
}
