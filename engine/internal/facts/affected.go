package facts

import "github.com/kubeseek-project/kubeseek/contracts/wire"

func init() { Register("facts.affected_execution_sets", affectedExecutionSets) }

// affectedExecutionSets (KubeSeek-017·033): the running Pods an availability
// request takes away — scaling a Deployment or StatefulSet to zero or
// deleting it stops the Pods its controller runs (the workload set of
// facts.workload_sets whose top owner it is). One row per request, bound
// by its fingerprint; an unresolved request leaves the domain incomplete.
func affectedExecutionSets(env *Env) Result {
	sets := workloadSets(env)
	complete, status, reason := sets.Complete, sets.Status, sets.Reason
	var rows []map[string]any
	for _, k := range wire.SortedKeys(env.Requests) {
		req, ok := env.Requests[k].(map[string]any)
		if !ok {
			continue
		}
		if hasUnresolved(req) {
			complete, status, reason = false, "INPUT_MISSING", "availability_request_unresolved"
			continue
		}
		res := strOf(req["resource"])
		if res != "deployments" && res != "statefulsets" {
			continue
		}
		ns, name := strOf(req["namespace"]), strOf(req["name"])
		members, nodes := []any{}, []any{}
		var unresolved int64
		for _, s := range sets.Rows {
			w, _ := s["workload_ref"].(map[string]any)
			if strOf(w["namespace"]) != ns || strOf(w["name"]) != name || controllerKindsByName[strOf(w["kind"])].Resource != res {
				continue
			}
			members = append(members, asAnyList(s["members"])...)
			nodes = append(nodes, asAnyList(s["node_refs"])...)
			if n, ok := wire.AsInt64(s["members_unresolved"]); ok {
				unresolved += n
			}
		}
		rows = append(rows, map[string]any{"kind": "AffectedExecutionSet", "request_fingerprint": req["fingerprint"],
			"workload_ref": req["target"], "members": members, "node_refs": nodes, "members_unresolved": unresolved})
	}
	if !complete {
		return Incomplete(status, reason, rows...)
	}
	return Complete(rows...)
}
