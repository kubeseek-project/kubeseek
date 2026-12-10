package facts

import (
	"sort"

	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

// aggregatedAPIRequests: point an APIService at a
// backend the operator already controls — a Service that selects its
// foothold Pod (no backend control beyond the start capability is granted).
// For the operator and a Pod source, one candidate per (observed APIService,
// Service in the foothold's namespace selecting the foothold, Service port,
// registration_verb patch|update). The change sets spec.service to that
// Service and port and insecureSkipTLSVerify (caBundle cleared: the two are
// exclusive). An external source holds no backend: empty domain.
func aggregatedAPIRequests(env *Env) Result {
	variant := strOf(env.Hints["variant"])
	op, _ := env.Hints["operator_ref"].(map[string]any)
	src, _ := env.Hints["source_ref"].(map[string]any)
	if op == nil || src == nil || variant == "" {
		return Incomplete("INPUT_MISSING", "method_request_range_unbounded")
	}
	if variant != "aggregated" {
		return Incomplete("ENGINE_UNSUPPORTED", "method_variant_not_implemented:aggregated_api/"+variant)
	}
	if strOf(src["kind"]) != "Pod" {
		return Complete()
	}
	foot := env.Index.Find("Pod", strOf(src["namespace"]), strOf(src["name"]))
	if foot == nil {
		return Incomplete("INPUT_MISSING", "foothold_pod_not_observed")
	}
	cid := env.Ctx.Snapshot.ClusterID
	var rows []map[string]any
	for _, svc := range env.Index.InNamespace("Service", foot.Ref.Namespace) {
		sel, _ := get(svc.Properties, "spec", "selector").(map[string]any)
		if len(sel) == 0 || !labelsMatch(sel, foot.Labels) {
			continue
		}
		ports, _ := get(svc.Properties, "spec", "ports").([]any)
		for _, as := range env.Index.Kind("APIService") {
			for _, p := range ports {
				pm, _ := p.(map[string]any)
				backend := map[string]any{"service_ref": svc.Ref.Wire(), "pod_ref": foot.Ref.Wire(), "port": pm["port"],
					"target_port": pm["targetPort"], "protocol": protocolOf(pm)}
				patch := map[string]any{"spec": map[string]any{"service": map[string]any{"namespace": svc.Ref.Namespace,
					"name": svc.Ref.Name, "port": pm["port"]}, "insecureSkipTLSVerify": true, "caBundle": nil}}
				for _, verb := range []string{"patch", "update"} {
					lineage := wire.MustDigest(map[string]any{"group": "aggregated_api", "variant": variant, "operator": op, "source": src,
						"apiservice": as.Ref.Wire(), "backend": backend, "verb": verb})
					rows = append(rows, map[string]any{"group_id": "aggregated_api", "variant": variant, "operator_ref": op, "source_ref": src,
						"registration_verb": verb, "target_ref": as.Ref.Wire(), "candidate_lineage": lineage,
						"candidate_ref":             map[string]any{"cluster_id": cid, "kind": "MethodCandidate", "name": lineage, "group_id": "aggregated_api"},
						"request_chain_fingerprint": wire.MustDigest(map[string]any{"apiservice": as.Ref.Wire(), "patch": patch, "verb": verb}),
						"subjects":                  map[string]any{"kube_apiserver": map[string]any{"kind": "Component", "name": APIServer}},
						"targets":                   map[string]any{"apiservice": as.Ref.Wire(), "controlled_backend": backend},
						"registration_patch":        patch,
					})
				}
			}
		}
	}
	sort.SliceStable(rows, func(i, j int) bool { return strOf(rows[i]["candidate_lineage"]) < strOf(rows[j]["candidate_lineage"]) })
	for _, k := range []string{"APIService", "Service"} {
		if ok, why := env.Index.CollectionComplete(k); !ok {
			return Incomplete("INPUT_MISSING", why, rows...)
		}
	}
	return Complete(rows...)
}
