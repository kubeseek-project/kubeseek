package operators

import (
	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
)

// audienceGate is the kube-apiserver feature gate behind the NodeRestriction
// audience check.
const audienceGate = "ServiceAccountNodeAudienceRestriction"

// nodeTokenAudience decides a node's TokenRequest against the
// NodeRestriction admission rule of Kubernetes 1.32+ (release-1.36
// plugin/pkg/admission/noderestriction): with the plugin enabled and
// ServiceAccountNodeAudienceRestriction on, a node may request 0 or 1
// audiences (0 means the empty audience ""), and the audience must be
// declared by the bound Pod — a projected serviceAccountToken source with
// exactly that audience, or a CSIDriver tokenRequests entry of a volume's
// driver — or the node must be RBAC-authorized for the verb
// request-serviceaccounts-token-audience on that audience.
func nodeTokenAudience(env Env, args map[string]any, req map[string]any) *evaluate.Result {
	oc := ctxOf(env)
	aud, n := requestedAudience(req)
	pod := boundPod(oc, args)
	if pod == nil {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "token_request_pod_not_observed", nil)
	}
	active, inactiveReason, unknown := audienceRestrictionActive(oc)
	if !active && unknown == nil {
		return evaluate.Decided(true, "node_authorizer_allows_pod_serviceaccount_token",
			map[string]any{"audience_restriction": inactiveReason})
	}
	if n > 1 {
		if unknown != nil {
			return unknown
		}
		return evaluate.Decided(false, "node_may_request_at_most_one_audience", nil)
	}
	declared, why := podDeclaresAudience(oc, pod, aud)
	if declared {
		return evaluate.Decided(true, "node_authorizer_allows_pod_serviceaccount_token",
			map[string]any{"audience": aud, "audience_declared_by": why})
	}
	if unknown != nil {
		return unknown
	}
	if why != "" {
		return evaluate.Unresolved(evaluate.StatusInputMissing, why, map[string]any{"audience": aud})
	}
	st, ok := stateOf(args, "before_state")
	subj, sok := SubjectOf(req["subject"])
	if !ok || !sok {
		return evaluate.Unresolved(evaluate.StatusInputInvalid, "audience_authorization_arguments_invalid", nil)
	}
	r := authorize(env, st, subj, Request{Verb: "request-serviceaccounts-token-audience", Resource: aud,
		Namespace: str(req["namespace"]), Name: str(req["name"])}, "token_audience")
	if r.Value == evaluate.False {
		return evaluate.Decided(false, "audience_not_declared_by_pod_and_not_authorized",
			map[string]any{"audience": aud, "pod": pod.Ref.Wire()})
	}
	return r
}

// requestedAudience returns the single requested audience ("" for none)
// and how many the request names.
func requestedAudience(req map[string]any) (string, int) {
	auds, _ := get(req, "body", "spec", "audiences").([]any)
	if len(auds) == 0 {
		return "", 0
	}
	return str(auds[0]), len(auds)
}

func boundPod(oc *observation.Context, args map[string]any) *observation.Resource {
	ref, _ := get(args, "proposal", "targets", "pod").(map[string]any)
	if ref == nil {
		ref = refOf(args["target"])
	}
	if ref == nil || str(ref["kind"]) != "Pod" {
		return nil
	}
	p := facts.IndexOf(oc).Find("Pod", str(ref["namespace"]), str(ref["name"]))
	if p == nil || (str(ref["uid"]) != "" && p.Ref.UID != str(ref["uid"])) {
		return nil
	}
	return p
}

// audienceRestrictionActive: the restriction applies when NodeRestriction
// runs (not a default-on plugin) and the gate is enabled. A non-nil unknown
// result means it cannot be told; inactive carries why it does not apply.
func audienceRestrictionActive(oc *observation.Context) (active bool, inactive map[string]any, unknown *evaluate.Result) {
	on, known, why := facts.AdmissionPluginEnabled(oc, "NodeRestriction", false)
	if known && !on {
		return false, map[string]any{"node_restriction_admission": false}, nil
	}
	g := facts.FeatureGate(oc, facts.APIServer, "", audienceGate)
	if g.Decided && !g.Enabled {
		return false, g.Detail(), nil
	}
	if !known {
		return false, nil, evaluate.Unresolved(evaluate.StatusInputMissing, "node_restriction_admission_unresolved:"+why, nil)
	}
	if !g.Decided {
		return false, nil, evaluate.Unresolved(statusOr(g.Status), "feature_gate_unresolved:"+g.Reason, nil)
	}
	return true, nil, nil
}

// inTreeMigratable are inline volume types NodeRestriction translates to
// CSI before looking up the driver's token audiences.
var inTreeMigratable = []string{"awsElasticBlockStore", "gcePersistentDisk", "azureDisk", "azureFile",
	"cinder", "vsphereVolume", "portworxVolume"}

// podDeclaresAudience mirrors podReferencesAudience. A non-empty reason with
// declared=false means a volume's driver audiences could not be resolved.
func podDeclaresAudience(oc *observation.Context, pod *observation.Resource, aud string) (bool, string) {
	ix := facts.IndexOf(oc)
	spec := facts.PodSpec(pod)
	vols, _ := spec["volumes"].([]any)
	unresolved := ""
	note := func(r string) {
		if unresolved == "" {
			unresolved = r
		}
	}
	for _, v := range vols {
		vm, _ := v.(map[string]any)
		srcs, _ := get(vm, "projected", "sources").([]any)
		for _, s := range srcs {
			sm, _ := s.(map[string]any)
			if t, ok := sm["serviceAccountToken"].(map[string]any); ok && str(t["audience"]) == aud {
				return true, "projected_service_account_token:" + str(vm["name"])
			}
		}
		driver, why := volumeDriver(ix, pod, vm)
		if why != "" {
			note(why)
			continue
		}
		if driver == "" {
			continue
		}
		d := ix.Find("CSIDriver", "", driver)
		if d == nil {
			if ok, _ := ix.CollectionComplete("CSIDriver"); !ok {
				note("csidriver_not_observed:" + driver)
			}
			continue
		}
		trs, _ := get(d.Properties, "spec", "tokenRequests").([]any)
		for _, tr := range trs {
			if str(mapOf(tr)["audience"]) == aud {
				return true, "csidriver_token_request:" + driver
			}
		}
	}
	return false, unresolved
}

// volumeDriver resolves the CSI driver of a volume ("" for none).
func volumeDriver(ix *facts.Index, pod *observation.Resource, vm map[string]any) (string, string) {
	switch {
	case vm["csi"] != nil:
		return str(get(vm, "csi", "driver")), ""
	case vm["persistentVolumeClaim"] != nil:
		return claimDriver(ix, pod.Ref.Namespace, str(get(vm, "persistentVolumeClaim", "claimName")))
	case get(vm, "ephemeral", "volumeClaimTemplate") != nil:
		return claimDriver(ix, pod.Ref.Namespace, pod.Ref.Name+"-"+str(vm["name"]))
	}
	for _, k := range inTreeMigratable {
		if vm[k] != nil {
			return "", "in_tree_volume_csi_translation_not_modeled:" + k
		}
	}
	return "", ""
}

func claimDriver(ix *facts.Index, ns, claim string) (string, string) {
	pvc := ix.Find("PersistentVolumeClaim", ns, claim)
	if pvc == nil {
		return "", "persistentvolumeclaim_not_observed:" + ns + "/" + claim
	}
	pvName := str(get(pvc.Properties, "spec", "volumeName"))
	if pvName == "" {
		return "", ""
	}
	pv := ix.Find("PersistentVolume", "", pvName)
	if pv == nil {
		return "", "persistentvolume_not_observed:" + pvName
	}
	if d := str(get(pv.Properties, "spec", "csi", "driver")); d != "" {
		return d, ""
	}
	for _, k := range inTreeMigratable {
		if get(pv.Properties, "spec", k) != nil {
			return "", "in_tree_volume_csi_translation_not_modeled:" + k
		}
	}
	return "", ""
}

func mapOf(v any) map[string]any { m, _ := v.(map[string]any); return m }
