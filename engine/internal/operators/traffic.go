package operators

import (
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
)

func init() { Register("traffic.redirected", trafficRedirected) }

const (
	sliceControllerManager = "endpointslice-controller.k8s.io"
	sliceMirroringManager  = "endpointslicemirroring-controller.k8s.io"
)

// trafficRedirected: after the routing change, kube-proxy sends the
// Service's traffic to the attacker's receiver. kube-proxy programs a
// Service from the EndpointSlices labelled with its name:
//   - Service: a selector selects Pods only; it cannot route to a receiver
//     outside the cluster (F). A receiver Pod is not modelled here (U).
//   - Endpoints: for a Service with a selector the change reaches no slice
//     (the mirroring controller skips such Services) and the endpoints
//     controller rewrites the object: F. For a selectorless Service the
//     endpointslicemirroring controller mirrors it (unless disabled).
//   - EndpointSlice: a slice managed by the endpointslice or mirroring
//     controller is reconciled back — the change routes only until then, so
//     with require_controller_stability it is F; any other slice stays.
func trafficRedirected(env Env, args map[string]any) *evaluate.Result {
	r := trafficRedirectedOn(env, args)
	// the decision reads the routing target, the proposal's receiver and the
	// stability flag against the observed objects; the source (the Service's
	// clients) and the state arguments are not used, so a result covers every
	// client of the same target and receiver
	r.DependsOn = []string{"target", "proposal.receiver_ref", "require_controller_stability"}
	return r
}

func trafficRedirectedOn(env Env, args map[string]any) *evaluate.Result {
	tgt, _ := args["target"].(map[string]any)
	if tgt == nil {
		return evaluate.Unresolved(evaluate.StatusInputInvalid, "target_argument_invalid", nil)
	}
	stable := args["require_controller_stability"] == true
	oc := ctxOf(env)
	ix := facts.IndexOf(oc)
	ref, _ := tgt["resource_ref"].(map[string]any)
	svcRef, _ := tgt["service_ref"].(map[string]any)
	svc := ix.Find("Service", str(svcRef["namespace"]), str(svcRef["name"]))
	recv, _ := get(args, "proposal", "receiver_ref").(map[string]any)
	external := str(recv["kind"]) == "ExternalReceiver"
	switch str(ref["kind"]) {
	case "Service":
		if external {
			return evaluate.Decided(false, "selector_cannot_route_to_external_receiver", nil)
		}
		return evaluate.Unresolved(evaluate.StatusEngineUnsupported, "receiver_pod_selection_not_modelled", nil)
	case "Endpoints":
		if svc == nil {
			if ok, _ := ix.CollectionComplete("Service"); ok {
				return evaluate.Decided(false, "endpoints_without_service", nil)
			}
			return evaluate.Unresolved(evaluate.StatusInputMissing, "service_not_observed", nil)
		}
		if sel, _ := get(svc.Properties, "spec", "selector").(map[string]any); len(sel) > 0 {
			return evaluate.Decided(false, "endpoints_of_selector_service_not_programmed", nil)
		}
		switch v, why := controllerEnabled(oc, "endpointslice-mirroring-controller", "endpointslicemirroring"); v {
		case evaluate.False:
			return evaluate.Decided(false, "endpoints_mirroring_disabled", nil)
		case evaluate.Unknown:
			return evaluate.Unresolved(evaluate.StatusInputMissing, "endpoints_mirroring_state_not_observed:"+why, nil)
		}
		return evaluate.Decided(true, "selectorless_endpoints_mirrored_to_receiver", nil)
	case "EndpointSlice":
		slice := ix.Find("EndpointSlice", str(ref["namespace"]), str(ref["name"]))
		if slice == nil {
			return evaluate.Unresolved(evaluate.StatusInputMissing, "endpointslice_not_observed", nil)
		}
		mgr := str(slice.Labels["endpointslice.kubernetes.io/managed-by"])
		if mgr == sliceControllerManager || mgr == sliceMirroringManager {
			if stable {
				return evaluate.Decided(false, "managed_endpointslice_reconciled", map[string]any{"managed_by": mgr})
			}
			return evaluate.Decided(true, "endpointslice_routes_until_reconcile", map[string]any{"managed_by": mgr})
		}
		if str(slice.Labels["kubernetes.io/service-name"]) == "" {
			return evaluate.Decided(false, "endpointslice_not_bound_to_service", nil)
		}
		return evaluate.Decided(true, "unmanaged_endpointslice_routes_to_receiver", map[string]any{"managed_by": mgr})
	}
	return evaluate.Unresolved(evaluate.StatusInputInvalid, "routing_target_kind_unknown", nil)
}
