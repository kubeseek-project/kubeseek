package facts

func init() {
	Register("facts.availability_targets", availabilityTargets)
	Register("facts.availability_proposals", availabilityProposals)
}

// availabilityTargets: replicated workloads whose service capacity an
// attacker can reduce.
func availabilityTargets(env *Env) Result {
	var rows []map[string]any
	complete, reason := true, ""
	for _, k := range []string{"Deployment", "StatefulSet"} {
		if ok, why := env.Index.CollectionComplete(k); !ok {
			complete, reason = false, why
		}
		for _, r := range env.Index.Kind(k) {
			row := WorkloadRow(r)
			row["replicas"] = get(WorkloadSpec(r), "replicas")
			rows = append(rows, row)
		}
	}
	if !complete {
		return Incomplete("INPUT_MISSING", reason, rows...)
	}
	return Complete(rows...)
}

// availabilityProposals: scale to zero through the scale subresource, set
// replicas to zero with an update, or delete the workload.
func availabilityProposals(env *Env) Result {
	target, _ := env.Hints["target_ref"].(map[string]any)
	if target == nil {
		return Incomplete("INPUT_MISSING", "availability_proposal_range_unbounded")
	}
	w, known := findInState(env, target)
	if w == nil {
		if known {
			return Complete()
		}
		return Incomplete("INPUT_MISSING", "availability_target_not_observed")
	}
	k, ok := controllerKindsByName[w.Ref.Kind]
	if !ok {
		return Complete()
	}
	mk := func(verb, sub string, body map[string]any) map[string]any {
		return map[string]any{"action": "reduce_service_availability", "target_ref": target,
			"request": map[string]any{"verb": verb, "api_group": k.Group, "resource": k.Resource, "subresource": sub,
				"namespace": w.Ref.Namespace, "name": w.Ref.Name, "body": body, "target": target},
			"body": body}
	}
	return Complete(
		mk("patch", "scale", map[string]any{"spec": map[string]any{"replicas": int64(0)}}),
		mk("update", "scale", map[string]any{"apiVersion": "autoscaling/v1", "kind": "Scale",
			"metadata": map[string]any{"name": w.Ref.Name, "namespace": w.Ref.Namespace}, "spec": map[string]any{"replicas": int64(0)}}),
		mk("delete", "", map[string]any{}),
	)
}
