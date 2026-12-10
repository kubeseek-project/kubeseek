package operators

import (
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
)

func init() {
	Register("authorization.allowed", authorizationAllowed)
	Register("recovery.controls", recoveryControls)
	Register("request.reachable", requestReachable)
}

// authorizationAllowed: the actor is authorized for the request (RBAC).
func authorizationAllowed(env Env, args map[string]any) *evaluate.Result {
	return rbacAllowed(env, map[string]any{"subject": args["actor"], "request": args["request"], "state": args["state"]})
}

// recoveryControls: no observed control restores the reduced capacity. A
// HorizontalPodAutoscaler targeting the workload re-scales it; its
// absence (in a complete collection) means the reduction persists.
func recoveryControls(env Env, args map[string]any) *evaluate.Result {
	tgt := refOf(args["target"])
	if tgt == nil {
		return evaluate.Unresolved(evaluate.StatusInputInvalid, "target_argument_invalid", nil)
	}
	req, _ := args["request"].(map[string]any)
	ix := facts.IndexOf(ctxOf(env))
	if str(req["verb"]) == "delete" {
		// an object with a controlling owner (a Pod of a ReplicaSet, a
		// ReplicaSet of a Deployment) is recreated by that controller
		if obj := ix.Find(str(tgt["kind"]), str(tgt["namespace"]), str(tgt["name"])); obj != nil {
			for _, o := range asList(get(obj.Properties, "metadata", "ownerReferences")) {
				if om, _ := o.(map[string]any); om["controller"] == true {
					return evaluate.Decided(false, "controller_recreates_deleted_object", map[string]any{"owner": om["kind"]})
				}
			}
		}
		return evaluate.Decided(true, "deleted_workload_not_restored_by_observed_controls", nil)
	}
	// the HPA controller stops scaling a target whose replicas are 0 while
	// minReplicas is above 0 ("ScalingDisabled"), so scaling to zero is not
	// restored
	toZero := false
	if n, ok := numberOf(get(req, "body", "spec", "replicas")); ok && n == 0 {
		toZero = true
	}
	ok, why := ix.CollectionComplete("HorizontalPodAutoscaler")
	for _, h := range ix.InNamespace("HorizontalPodAutoscaler", str(tgt["namespace"])) {
		st, _ := get(h.Properties, "spec", "scaleTargetRef").(map[string]any)
		if str(st["kind"]) == str(tgt["kind"]) && str(st["name"]) == str(tgt["name"]) {
			if toZero {
				if min, mok := numberOf(get(h.Properties, "spec", "minReplicas")); mok && min == 0 {
					return evaluate.Unresolved(evaluate.StatusInputMissing, "hpa_scale_to_zero_enabled", map[string]any{"hpa": h.Ref.Wire()})
				}
				continue
			}
			return evaluate.Decided(false, "hpa_restores_replicas", map[string]any{"hpa": h.Ref.Wire()})
		}
	}
	if !ok {
		return evaluate.Unresolved(evaluate.StatusInputMissing, why, nil)
	}
	return evaluate.Decided(true, "no_observed_recovery_control", nil)
}

// requestReachable: the request reaches the API server from the source.
func requestReachable(env Env, args map[string]any) *evaluate.Result {
	return apiReachable(env, map[string]any{"source": args["source"], "target": args["kubernetes_api_endpoint"],
		"request": args["request"], "state": args["state"]})
}
