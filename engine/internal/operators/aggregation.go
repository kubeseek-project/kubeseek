package operators

import (
	"strings"

	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
)

func init() {
	Register("aggregation.real_group_binding", aggregationGroupBinding)
	Register("aggregation.backend_tls_and_reachability", aggregationBackend)
	Register("aggregation.request_effect_scope", aggregationEffectScope)
}

const automanagedLabel = "kube-aggregator.kubernetes.io/automanaged"

// aggregationGroupBinding: the APIService is an observed
// registration of a group/version whose requests the aggregator proxies.
// A registration the API server manages itself (automanaged: built-in and
// CRD groups) is reconciled by the autoregister controller back to its
// local form, so changing it routes nothing (F).
func aggregationGroupBinding(env Env, args map[string]any) *evaluate.Result {
	ref, _ := get(args, "proposal", "targets", "apiservice").(map[string]any)
	if ref == nil {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "apiservice_unresolved", nil)
	}
	ix := facts.IndexOf(ctxOf(env))
	as := ix.Find("APIService", "", str(ref["name"]))
	if as == nil {
		// unknown rather than absent unless the collection is complete
		if ok, _ := ix.CollectionComplete("APIService"); ok {
			return evaluate.Decided(false, "apiservice_absent", nil)
		}
		return evaluate.Unresolved(evaluate.StatusInputMissing, "apiservice_not_observed", nil)
	}
	switch v := str(as.Labels[automanagedLabel]); v {
	case "":
	case "onstart":
		// synced only when the API server starts: a change persists until a
		// restart
		return evaluate.Unresolved(evaluate.StatusInputMissing, "automanaged_onstart_reverted_on_restart", map[string]any{"automanaged": v})
	default:
		return evaluate.Decided(false, "automanaged_apiservice_reconciled", map[string]any{"automanaged": v})
	}
	group, version := str(get(as.Properties, "spec", "group")), str(get(as.Properties, "spec", "version"))
	if group == "" || version == "" {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "apiservice_group_version_not_observed", nil)
	}
	return evaluate.Decided(true, "aggregated_group_bound", map[string]any{"group": group, "version": version,
		"path": "/apis/" + group + "/" + version})
}

// aggregationBackend: the kube-apiserver reaches the new backend and
// accepts it. The Service selects the foothold Pod, which is Ready; the
// flow from the API server's node to the Pod's target port is allowed by
// the observed policy plane; the change sets insecureSkipTLSVerify, so the
// backend's serving certificate is not verified (otherwise TLS
// compatibility is the path's aggregation_tls gate). An API server whose
// location is not observed (for example a managed control plane) leaves
// reachability undecided.
func aggregationBackend(env Env, args map[string]any) *evaluate.Result {
	backend, _ := get(args, "proposal", "targets", "controlled_backend").(map[string]any)
	patch, _ := get(args, "proposal", "registration_patch").(map[string]any)
	if backend == nil || patch == nil {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "aggregation_backend_unresolved", nil)
	}
	oc := ctxOf(env)
	ix := facts.IndexOf(oc)
	sref, _ := backend["service_ref"].(map[string]any)
	pref, _ := backend["pod_ref"].(map[string]any)
	svc := ix.Find("Service", str(sref["namespace"]), str(sref["name"]))
	pod := ix.Find("Pod", str(pref["namespace"]), str(pref["name"]))
	if svc == nil || pod == nil {
		okS, _ := ix.CollectionComplete("Service")
		okP, _ := ix.CollectionComplete("Pod")
		if okS && okP {
			return evaluate.Decided(false, "backend_service_or_pod_absent", nil)
		}
		return evaluate.Unresolved(evaluate.StatusInputMissing, "backend_service_or_pod_not_observed", nil)
	}
	sel, _ := get(svc.Properties, "spec", "selector").(map[string]any)
	if len(sel) == 0 || !SelectorMatches(map[string]any{"matchLabels": sel}, pod.Labels) {
		return evaluate.Decided(false, "service_does_not_select_backend", nil)
	}
	switch podIsReady(pod) {
	case evaluate.False:
		return evaluate.Decided(false, "backend_pod_not_ready", nil)
	case evaluate.Unknown:
		return evaluate.Unresolved(evaluate.StatusInputMissing, "backend_readiness_not_observed", nil)
	}
	port, ok := backendPortOf(pod.Properties, backend["target_port"], backend["port"])
	if !ok {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "backend_target_port_unresolved", nil)
	}
	apiNode := ""
	for _, p := range ix.InNamespace("Pod", "kube-system") {
		if strings.HasPrefix(p.Ref.Name, "kube-apiserver") || str(p.Labels["component"]) == "kube-apiserver" {
			apiNode = str(facts.PodSpec(p)["nodeName"])
		}
	}
	if apiNode == "" {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "apiserver_location_not_observed", nil)
	}
	src := nodeEnd(ix, map[string]any{"node_ref": map[string]any{"name": apiNode}})
	dst, okd := endOf(ix, map[string]any{"pod_ref": pref})
	if !okd {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "backend_pod_not_observed", nil)
	}
	flow := FlowAllowed(oc, src, dst, port, str(backend["protocol"])).result(map[string]any{"port": port})
	if flow.Value != evaluate.True {
		return flow
	}
	if get(patch, "spec", "insecureSkipTLSVerify") != true {
		if gate(env, "aggregation_tls") {
			r := evaluate.Decided(true, "backend_tls_compatible", map[string]any{"basis": "SCOPE_GATE"})
			r.Assumptions = []string{"aggregation_tls"}
			return r
		}
		return evaluate.Unresolved(evaluate.StatusInputMissing, "backend_tls_not_observed", nil)
	}
	return evaluate.Decided(true, "apiserver_reaches_controlled_backend", map[string]any{"node": apiNode, "port": port})
}

// backendPortOf resolves a Service targetPort (number or container port
// name; unset means the Service port) on the backend Pod.
func backendPortOf(props map[string]any, target, port any) (int64, bool) {
	if target == nil {
		return numberOf(port)
	}
	if n, ok := numberOf(target); ok {
		return n, true
	}
	name := str(target)
	for _, c := range asList(get(props, "spec", "containers")) {
		cm, _ := c.(map[string]any)
		for _, p := range asList(cm["ports"]) {
			pm, _ := p.(map[string]any)
			if str(pm["name"]) == name {
				return numberOf(pm["containerPort"])
			}
		}
	}
	return 0, false
}

// aggregationEffectScope: the effect is bounded to the requests of
// the registered group/version — the backend receives them (with the
// front-proxy identity headers) and controls their responses. It is not an
// administrator identity (YAML claim_limits).
func aggregationEffectScope(env Env, args map[string]any) *evaluate.Result {
	r := aggregationGroupBinding(env, args)
	if r.Value != evaluate.True {
		return r
	}
	return evaluate.Decided(true, "aggregated_requests_and_responses_controlled", r.Details)
}
