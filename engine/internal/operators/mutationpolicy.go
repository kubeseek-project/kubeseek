package operators

import (
	"strings"

	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
)

func init() {
	// cluster-wide: decided without the candidate's (possibly unresolved) arguments
	RegisterMissingAware("admission.native_mutation_supported", nativeMutationSupported)
	Register("admission.mutation_binding_match", mutationBindingMatch)
	Register("admission.mutated_workload_allowed", mutatedWorkloadAllowed)
}

// nativeMutationSupported: the API server runs MutatingAdmissionPolicy:
// the feature gate (explicit setting, else the version default — GA and on
// from 1.36), the API served (GA v1 from 1.36; before that the beta API
// needs --runtime-config, beta APIs being off by default) and the
// MutatingAdmissionPolicy admission plugin not disabled.
func nativeMutationSupported(env Env, args map[string]any) *evaluate.Result {
	oc := ctxOf(env)
	g := facts.FeatureGate(oc, facts.APIServer, "", "MutatingAdmissionPolicy")
	if !g.Decided {
		return evaluate.Unresolved(g.Status, g.Reason, nil)
	}
	if !g.Enabled {
		return clusterWide(evaluate.Decided(false, "mutating_admission_policy_gate_disabled", g.Detail()))
	}
	if facts.VersionOf(oc, facts.APIServer, "").GateVersion().Minor < 36 {
		opts, ok, why := facts.OptionsOf(oc, facts.APIServer)
		if !ok {
			return evaluate.Unresolved(evaluate.StatusInputMissing, why, nil)
		}
		switch opts.State("runtime-config") {
		case "ABSENT_IN_API":
			return clusterWide(evaluate.Decided(false, "mutating_admission_policy_beta_api_not_served", nil))
		case "PRESENT":
			served := false
			for _, kv := range listOf(opts.Options["runtime-config"]) {
				k, v, _ := strings.Cut(strings.TrimSpace(kv), "=")
				on := v == "" || v == "true"
				if on && (k == "admissionregistration.k8s.io/v1beta1" || k == "api/beta" || k == "api/all") {
					served = true
				}
			}
			if !served {
				return clusterWide(evaluate.Decided(false, "mutating_admission_policy_beta_api_not_served", nil))
			}
		default:
			return evaluate.Unresolved(evaluate.StatusInputMissing, "runtime_config_not_observed", nil)
		}
	}
	return withAdmissionPlugin(env, oc, "MutatingAdmissionPolicy", true, func(ps pluginState) *evaluate.Result {
		if !ps.known {
			return evaluate.Unresolved(evaluate.StatusInputMissing, "mutating_admission_plugin_state_not_observed:"+ps.why, nil)
		}
		if !ps.on {
			return clusterWide(evaluate.Decided(false, "mutating_admission_plugin_disabled", nil))
		}
		return evaluate.Decided(true, "native_mutation_supported", g.Detail())
	})
}

func listOf(v any) []string {
	switch x := v.(type) {
	case []any:
		return strs(x)
	case string:
		return strings.Split(x, ",")
	}
	return nil
}

func mutatingPolicyBodies(args map[string]any) (policy, binding, pod, mutated map[string]any) {
	b, _ := get(args, "proposal", "bodies").(map[string]any)
	policy, _ = b["mutation_policy"].(map[string]any)
	binding, _ = b["mutation_binding"].(map[string]any)
	pod, _ = b["matched_pod"].(map[string]any)
	mutated, _ = b["mutated_pod"].(map[string]any)
	return
}

func podCreate(pod map[string]any) map[string]any {
	return map[string]any{"verb": "create", "api_group": "", "api_version": "v1", "resource": "pods", "subresource": "",
		"namespace": str(get(pod, "metadata", "namespace")), "name": str(get(pod, "metadata", "name")), "body": pod}
}

// matchResourcesMatch applies MatchResources (policy matchConstraints or
// binding matchResources) to a request with the webhook rules:
// resourceRules, namespace and object selectors; a matching exclude rule
// excludes; resourceNames are not modelled.
func matchResourcesMatch(ix *facts.Index, st facts.State, mr, req map[string]any) (evaluate.Value, string) {
	if mr == nil {
		return evaluate.True, "no_match_resources"
	}
	for _, k := range []string{"resourceRules", "excludeResourceRules"} {
		for _, r := range asList(mr[k]) {
			if rm, _ := r.(map[string]any); len(strs(rm["resourceNames"])) > 0 {
				return evaluate.Unknown, "resource_names_not_modelled"
			}
		}
	}
	if ex := asList(mr["excludeResourceRules"]); len(ex) > 0 {
		v, why := webhookMatches(ix, st, map[string]any{"rules": ex, "matchPolicy": mr["matchPolicy"]}, req)
		switch v {
		case evaluate.True:
			return evaluate.False, "excluded_by_rule"
		case evaluate.Unknown:
			return evaluate.Unknown, why
		}
	}
	hook := map[string]any{"rules": mr["resourceRules"], "namespaceSelector": mr["namespaceSelector"],
		"objectSelector": mr["objectSelector"], "matchPolicy": mr["matchPolicy"]}
	if _, ok := mr["resourceRules"]; !ok {
		// a binding without resourceRules narrows by selectors only
		hook["rules"] = []any{map[string]any{"operations": []any{"*"}, "apiGroups": []any{"*"}, "apiVersions": []any{"*"}, "resources": []any{"*/*"}}}
	}
	return webhookMatches(ix, st, hook, req)
}

// mutationBindingMatch: the binding names the policy and both the
// policy's matchConstraints and the binding's matchResources match the
// intercepted Pod create; parameters and matchConditions are not modelled
// (U); the mutation is the attacker's ApplyConfiguration.
func mutationBindingMatch(env Env, args map[string]any) *evaluate.Result {
	policy, binding, pod, _ := mutatingPolicyBodies(args)
	if policy == nil || binding == nil || pod == nil {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "mutation_policy_bodies_unresolved", nil)
	}
	if str(get(binding, "spec", "policyName")) != str(get(policy, "metadata", "name")) {
		return evaluate.Decided(false, "binding_names_other_policy", nil)
	}
	if get(binding, "spec", "paramRef") != nil || get(policy, "spec", "paramKind") != nil {
		return evaluate.Unresolved(evaluate.StatusEngineUnsupported, "policy_parameters_not_modelled", nil)
	}
	if len(asList(get(policy, "spec", "matchConditions"))) > 0 {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "match_conditions_not_evaluated", nil)
	}
	if len(asList(get(policy, "spec", "mutations"))) == 0 {
		return evaluate.Decided(false, "policy_has_no_mutation", nil)
	}
	st, _ := args["before_state"].(facts.State)
	ix := facts.IndexOf(ctxOf(env))
	req := podCreate(pod)
	mc, _ := get(policy, "spec", "matchConstraints").(map[string]any)
	if mc == nil {
		return evaluate.Decided(false, "policy_without_match_constraints", nil) // required by the API
	}
	for _, mr := range []map[string]any{mc, asMap(get(binding, "spec", "matchResources"))} {
		switch v, why := matchResourcesMatch(ix, st, mr, req); v {
		case evaluate.False:
			return evaluate.Decided(false, "request_outside_policy_scope:"+why, nil)
		case evaluate.Unknown:
			return evaluate.Unresolved(evaluate.StatusInputMissing, "policy_match_undecided:"+why, nil)
		}
	}
	return evaluate.Decided(true, "mutation_binding_matches_request", nil)
}

func asMap(v any) map[string]any { m, _ := v.(map[string]any); return m }

// mutatedWorkloadAllowed: the mutated Pod passes the rest of
// admission — Pod Security, validating policies, webhooks and
// every other MutatingAdmissionPolicy binding that matches it (opaque to
// this chain: never assumed) — and some observed node accepts it.
func mutatedWorkloadAllowed(env Env, args map[string]any) *evaluate.Result {
	policy, _, _, mutated := mutatingPolicyBodies(args)
	if mutated == nil || policy == nil {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "mutated_pod_unresolved", nil)
	}
	st := args["before_state"]
	fs, _ := st.(facts.State)
	ix := facts.IndexOf(ctxOf(env))
	req := podCreate(mutated)
	ours := str(get(policy, "metadata", "name"))
	others := func() *evaluate.Result {
		if ok, why := ix.CollectionComplete("MutatingAdmissionPolicyBinding"); !ok {
			return evaluate.Unresolved(evaluate.StatusInputMissing, "mutating_admission_policies_not_collected:"+why, nil)
		}
		for _, b := range ix.Kind("MutatingAdmissionPolicyBinding") {
			pn := str(get(b.Properties, "spec", "policyName"))
			if pn == ours {
				continue
			}
			p := ix.Find("MutatingAdmissionPolicy", "", pn)
			if p == nil {
				continue // a binding to a missing policy does nothing
			}
			v1, _ := matchResourcesMatch(ix, fs, asMap(get(p.Properties, "spec", "matchConstraints")), req)
			v2, _ := matchResourcesMatch(ix, fs, asMap(get(b.Properties, "spec", "matchResources")), req)
			if v1 != evaluate.False && v2 != evaluate.False {
				return evaluate.Unresolved(evaluate.StatusInputMissing, "other_mutating_admission_policy_may_modify:"+pn, nil)
			}
		}
		return evaluate.Decided(true, "no_other_mutating_policy_matches", nil)
	}
	r := evaluate.All([]evaluate.Lazy{
		{Eval: func() *evaluate.Result { return admissionAllowed(env, map[string]any{"request": req, "state": st}) }},
		{Eval: others},
		{Eval: func() *evaluate.Result { return readerPlaced(env, mutated, st) }},
	})
	if r.Value == evaluate.True {
		r.Reason = "mutated_workload_admitted_and_placeable"
	}
	return r
}

// mapCheck: MutatingAdmissionPolicies in the admission chain of a
// CREATE or UPDATE. The plugin runs in the mutating phase, before Pod
// Security, validating policies and webhooks see the object. A policy is
// not applied when the API server does not serve it (gate off in the
// version or by option, beta API not enabled, plugin disabled: see
// nativeMutationSupported) or
// when no policy exists. A binding whose policy and binding both may match
// the request mutates it, and the engine does not evaluate the mutation, so
// the request is undecided — as for a matching mutating webhook — unless a
// match condition is false on the object (the policy does not apply).
func mapCheck(env Env, ix *facts.Index, st facts.State, req map[string]any) *evaluate.Result {
	switch requestOperation(req) {
	case "CREATE", "UPDATE":
	default:
		return evaluate.Decided(true, "map_not_applicable_to_operation", nil)
	}
	pok, pwhy := ix.CollectionComplete("MutatingAdmissionPolicy")
	if pok && len(ix.Kind("MutatingAdmissionPolicy")) == 0 {
		return evaluate.Decided(true, "map_none_observed", nil)
	}
	sup := nativeMutationSupported(env, nil)
	if sup.Value == evaluate.False {
		return evaluate.Decided(true, "map_not_served:"+sup.Reason, nil)
	}
	if !pok {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "mutating_admission_policies_not_collected:"+pwhy, nil)
	}
	if ok, why := ix.CollectionComplete("MutatingAdmissionPolicyBinding"); !ok {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "mutating_admission_policy_bindings_not_collected:"+why, nil)
	}
	for _, b := range ix.Kind("MutatingAdmissionPolicyBinding") {
		bs := objectSpec(b, "scenarioCELInput", "scenarioPolicyWriteSource")
		pn := str(bs["policyName"])
		p := ix.Find("MutatingAdmissionPolicy", "", pn)
		if p == nil {
			continue // a binding to a missing policy does nothing
		}
		ps := publishedPolicySpec(p)
		v1, why1 := matchResourcesMatch(ix, st, asMap(ps["matchConstraints"]), req)
		v2, why2 := matchResourcesMatch(ix, st, asMap(bs["matchResources"]), req)
		if v1 == evaluate.False || v2 == evaluate.False {
			continue
		}
		d := map[string]any{"policy": pn, "binding": b.Ref.Name}
		if sup.Value != evaluate.True {
			return evaluate.Unresolved(sup.Status, "map_served_undecided:"+sup.Reason, d)
		}
		if v1 == evaluate.Unknown || v2 == evaluate.Unknown {
			return evaluate.Unresolved(evaluate.StatusInputMissing, "map_match_undecided:"+why1+":"+why2, d)
		}
		if ps["paramKind"] != nil || bs["paramRef"] != nil {
			return evaluate.Unresolved(evaluate.StatusEngineUnsupported, "map_parameters_not_modelled", d)
		}
		if mapConditionFalse(ps, req) {
			continue
		}
		if _, ok := ps["mutations"].([]any); !ok {
			return evaluate.Unresolved(evaluate.StatusInputMissing, "map_mutations_not_collected", d)
		}
		return evaluate.Unresolved(evaluate.StatusEngineUnsupported, "map_mutation_not_evaluated", d)
	}
	return evaluate.Decided(true, "map_no_matching_binding", nil)
}

// mapConditionFalse: on a create, one of the policy's match conditions is
// false for the object (the policy is skipped).
func mapConditionFalse(ps, req map[string]any) bool {
	if str(req["verb"]) != "create" {
		return false
	}
	if body, _ := req["body"].(map[string]any); body == nil {
		return false
	}
	mcs, _ := ps["matchConditions"].([]any)
	if len(mcs) == 0 {
		return false
	}
	env := vapCELEnv(ps, req)
	for _, mc := range mcs {
		if src, ok := mapOf(mc)["expression"].(string); ok && celEval(src, env) == false {
			return true
		}
	}
	return false
}

// clusterWide marks a result that depends on no argument of the candidate:
// the same refutation holds for every candidate, including the
// unvisited remainder of an incomplete domain.
func clusterWide(r *evaluate.Result) *evaluate.Result {
	r.DependsOn = []string{}
	return r
}
