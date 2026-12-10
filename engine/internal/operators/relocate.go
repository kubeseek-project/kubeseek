package operators

import (
	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
)

func init() {
	Register("node.start_control_and_workload_recovery", nodeControlAndRecovery)
	Register("scheduler.controlled_node_placement", controlledNodePlacement)
	Register("credential.relocated_pod_exposure", relocatedPodExposure)
}

func relocateEnv(env Env) *facts.Env {
	oc := ctxOf(env)
	return &facts.Env{Ctx: oc, Index: facts.IndexOf(oc)}
}

// victimOwner resolves the victim Pod and its recreating controller.
func victimOwner(env Env, args map[string]any) (ns, pod, kind, name string, r *evaluate.Result) {
	ref, _ := get(args, "proposal", "targets", "victim_pod").(map[string]any)
	if ref == nil {
		return "", "", "", "", evaluate.Unresolved(evaluate.StatusInputMissing, "victim_pod_unresolved", nil)
	}
	ns, pod = str(ref["namespace"]), str(ref["name"])
	kind, name, known := facts.RecreatingOwner(relocateEnv(env), ns, pod)
	if !known {
		return ns, pod, "", "", evaluate.Unresolved(evaluate.StatusInputMissing, "victim_owner_not_observed", nil)
	}
	if !facts.RecreatesPods(kind) {
		if kind == "" {
			kind = "none"
		}
		return ns, pod, kind, name, evaluate.Decided(false, "victim_not_recreated_elsewhere:"+kind, nil)
	}
	return ns, pod, kind, name, nil
}

// nodeControlAndRecovery: (1) a controller recreates the victim Pod
// on another node (ReplicaSet, StatefulSet, Job, ReplicationController; a
// DaemonSet Pod is bound to its node, a bare Pod is not recreated); (2) an
// eviction is not blocked by a PodDisruptionBudget that allows no
// disruption (a delete bypasses PDBs); (3) the attacker controls the node
// its foothold runs on — the foothold's host-control features under the
// host.root_capability rules: no feature is F, host isolation is
// bridged only by an approved assumption.
func nodeControlAndRecovery(env Env, args map[string]any) *evaluate.Result {
	ns, pod, _, _, r := victimOwner(env, args)
	if r != nil {
		return r
	}
	ix := facts.IndexOf(ctxOf(env))
	ops := []evaluate.Lazy{}
	if str(get(args, "proposal", "removal_subresource")) == "eviction" {
		ops = append(ops, evaluate.Lazy{Eval: func() *evaluate.Result { return pdbAllowsEviction(ix, ns, pod) }})
	}
	exec, _ := get(args, "proposal", "subjects", "controlled_node_execution").(map[string]any)
	ops = append(ops, evaluate.Lazy{Eval: func() *evaluate.Result {
		if exec == nil {
			return evaluate.Unresolved(evaluate.StatusInputMissing, "controlled_node_execution_unresolved", nil)
		}
		return hostRootCapability(env, map[string]any{"execution": exec})
	}})
	res := evaluate.All(ops)
	if res.Value == evaluate.True {
		res.Reason = "controlled_node_and_recreated_workload"
	}
	return res
}

// pdbAllowsEviction follows the eviction subresource:
//   - a Pending, Succeeded or Failed Pod, or one already being deleted, is
//     evicted without consulting budgets;
//   - more than one PodDisruptionBudget selecting the Pod makes the API
//     refuse the eviction;
//   - one budget: disruptionsAllowed > 0 allows it; at 0 an unready Pod is
//     still evicted under unhealthyPodEvictionPolicy AlwaysAllow (under the
//     default IfHealthyBudget the outcome depends on the budget's health
//     counts: undecided); otherwise refused.
func pdbAllowsEviction(ix *facts.Index, ns, pod string) *evaluate.Result {
	p := ix.Find("Pod", ns, pod)
	if p == nil {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "victim_pod_not_observed", nil)
	}
	switch str(facts.PodStatus(p)["phase"]) {
	case "Pending", "Succeeded", "Failed":
		return evaluate.Decided(true, "eviction_ignores_budgets_for_phase", nil)
	}
	if get(p.Properties, "metadata", "deletionTimestamp") != nil {
		return evaluate.Decided(true, "eviction_ignores_budgets_for_deleting_pod", nil)
	}
	if ok, why := ix.CollectionComplete("PodDisruptionBudget"); !ok {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "pod_disruption_budgets_not_collected:"+why, nil)
	}
	var matching []*observation.Resource
	for _, b := range ix.InNamespace("PodDisruptionBudget", ns) {
		sel, _ := get(b.Properties, "spec", "selector").(map[string]any)
		if sel == nil || !SelectorMatches(sel, p.Labels) {
			continue
		}
		matching = append(matching, b)
	}
	switch {
	case len(matching) == 0:
		return evaluate.Decided(true, "eviction_not_blocked", nil)
	case len(matching) > 1:
		names := make([]string, len(matching))
		for i, b := range matching {
			names[i] = b.Ref.Name
		}
		return evaluate.Decided(false, "eviction_refused_multiple_pdbs", map[string]any{"pdbs": strList(names)})
	}
	b := matching[0]
	allowed, ok := numberOf(get(b.Properties, "status", "disruptionsAllowed"))
	if !ok {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "pdb_status_not_observed:"+b.Ref.Name, nil)
	}
	if allowed > 0 {
		return evaluate.Decided(true, "eviction_not_blocked", nil)
	}
	if podIsReady(p) != evaluate.True {
		if str(get(b.Properties, "spec", "unhealthyPodEvictionPolicy")) == "AlwaysAllow" {
			return evaluate.Decided(true, "unready_pod_evicted_always_allow", nil)
		}
		return evaluate.Unresolved(evaluate.StatusInputMissing, "unready_pod_eviction_depends_on_budget_health:"+b.Ref.Name, nil)
	}
	return evaluate.Decided(false, "eviction_blocked_by_pdb:"+b.Ref.Name, nil)
}

// controlledNodePlacement: the scheduler places the
// Pod the controller recreates from its template; the attacker cannot pin
// it, only narrow the scheduler's candidates by cordoning nodes. So:
//   - the controlled node must be feasible for the template
//     (scheduling.allowed: Ready, nodeSelector, required node affinity,
//     taints; F when it is not);
//   - every other observed node must drop out: infeasible for the template,
//     or cordoned by the operator (nodes patch or update allowed by
//     authorization and admission — a node identity only its own Node under
//     NodeRestriction) while the template does not tolerate the cordon;
//   - a node that stays a candidate leaves the choice to the scheduler's
//     scoring, which the inputs do not determine: undecided, not F.
//
// The cordon is this check's means: a cordon the operator may not send
// leaves the node a candidate (the chain authorization, g02, covers only the
// victim's removal).
func controlledNodePlacement(env Env, args map[string]any) *evaluate.Result {
	ns, _, kind, name, r := victimOwner(env, args)
	if r != nil {
		return r
	}
	fe := relocateEnv(env)
	tmpl := facts.OwnerTemplate(fe, ns, kind, name)
	if tmpl == nil || isUnknownMarker(tmpl) {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "owner_template_not_observed", nil)
	}
	node, _ := get(args, "proposal", "targets", "controlled_node").(map[string]any)
	if node == nil {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "controlled_node_unresolved", nil)
	}
	place := func(n map[string]any) *evaluate.Result {
		r := Call(env, "scheduling.allowed", map[string]any{"proposal": map[string]any{
			"body":    map[string]any{"apiVersion": "v1", "kind": "Pod", "metadata": map[string]any{"namespace": ns}, "spec": tmpl},
			"request": map[string]any{"resource": "pods", "verb": "create"}}, "nodes": []any{n}, "state": args["before_state"],
			"template_observed": true})
		if len(r.Operands) == 1 {
			return r.Operands[0] // the one node's own result
		}
		return r
	}
	if res := place(node); res.Value != evaluate.True {
		return res
	}
	d := map[string]any{"node": node}
	if ok, why := fe.Index.CollectionComplete("Node"); !ok {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "placement_candidate_nodes_not_collected:"+why, d)
	}
	cordonTolerated := tolerated(tmpl, map[string]any{"key": "node.kubernetes.io/unschedulable", "effect": "NoSchedule"})
	var cordoned, remaining, undecided []string
	for _, n := range fe.Index.Kind("Node") {
		if n.Ref.Name == str(node["name"]) {
			continue
		}
		feasible := place(n.Ref.Wire())
		if feasible.Value == evaluate.False {
			continue
		}
		c := evaluate.Decided(false, "cordon_tolerated_by_template", nil)
		if !cordonTolerated {
			c = cordonAllowed(env, args, n.Ref.Name)
		}
		switch {
		case c.Value == evaluate.True:
			cordoned = append(cordoned, n.Ref.Name)
		case feasible.Value == evaluate.True && c.Value == evaluate.False:
			remaining = append(remaining, n.Ref.Name)
		default:
			undecided = append(undecided, n.Ref.Name+":"+feasible.Reason+"/"+c.Reason)
		}
	}
	if len(cordoned) > 0 {
		d["cordoned_nodes"] = strList(cordoned)
	}
	switch {
	case len(remaining) > 0:
		d["candidate_nodes"] = strList(remaining)
		return evaluate.Unresolved(evaluate.StatusInputMissing, "scheduler_may_choose_other_node", d)
	case len(undecided) > 0:
		d["undecided_nodes"] = strList(undecided)
		return evaluate.Unresolved(evaluate.StatusInputMissing, "other_node_placement_undecided", d)
	}
	return evaluate.Decided(true, "controlled_node_only_placement", d)
}

// cordonAllowed: the operator may cordon the node (spec.unschedulable by
// patch or update: either verb), authorized and admitted (a node
// identity only its own Node, NodeRestriction).
func cordonAllowed(env Env, args map[string]any, node string) *evaluate.Result {
	subj, ok := SubjectOf(args["operator"])
	if !ok {
		return evaluate.Unresolved(evaluate.StatusInputInvalid, "operator_argument_invalid", nil)
	}
	st, ok := stateOf(args, "before_state")
	if !ok {
		return evaluate.Unresolved(evaluate.StatusInputInvalid, "state_argument_invalid", nil)
	}
	verb := func(v string) evaluate.Lazy {
		return evaluate.Lazy{Eval: func() *evaluate.Result {
			req := map[string]any{"verb": v, "api_group": "", "api_version": "v1", "resource": "nodes", "subresource": "",
				"namespace": "", "name": node, "subject": args["operator"],
				"body": map[string]any{"apiVersion": "v1", "kind": "Node", "metadata": map[string]any{"name": node},
					"spec": map[string]any{"unschedulable": true}}}
			return evaluate.All([]evaluate.Lazy{
				{Eval: func() *evaluate.Result {
					return authorize(env, st, subj, Request{Verb: v, Resource: "nodes", Name: node}, "cordon")
				}},
				{Eval: func() *evaluate.Result { return admissionAllowed(env, map[string]any{"request": req, "state": st}) }},
			})
		}}
	}
	return evaluate.Any([]evaluate.Lazy{verb("patch"), verb("update")})
}

// relocatedPodExposure: the recreated Pod receives its
// ServiceAccount token (automount or a projected token volume; automount
// disabled by the Pod or ServiceAccount without a projected volume is F),
// and the token lands in the kubelet's volume directory on the controlled
// node. Reading it there under the standard bound projected token model is
// the path's projected_token_scope gate.
func relocatedPodExposure(env Env, args map[string]any) *evaluate.Result {
	ns, _, kind, name, r := victimOwner(env, args)
	if r != nil {
		return r
	}
	fe := relocateEnv(env)
	tmpl := facts.OwnerTemplate(fe, ns, kind, name)
	if tmpl == nil {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "owner_template_not_observed", nil)
	}
	if !facts.HasTokenProjection(tmpl) {
		if b, ok := tmpl["automountServiceAccountToken"].(bool); ok && !b {
			return evaluate.Decided(false, "recreated_pod_mounts_no_token", nil)
		}
		sa := str(tmpl["serviceAccountName"])
		if sa == "" {
			sa = "default"
		}
		if s := fe.Index.Find("ServiceAccount", ns, sa); s != nil {
			if b, ok := get(s.Properties, "automountServiceAccountToken").(bool); ok && !b {
				if _, set := tmpl["automountServiceAccountToken"]; !set {
					return evaluate.Decided(false, "serviceaccount_disables_token_automount", nil)
				}
			}
		}
	}
	if gate(env, "projected_token_scope") {
		res := evaluate.Decided(true, "relocated_pod_token_on_controlled_node", map[string]any{"basis": "SCOPE_GATE"})
		res.Assumptions = []string{"projected_token_scope"}
		return res
	}
	return evaluate.Unresolved(evaluate.StatusInputMissing, "node_token_access_not_observed", nil)
}
