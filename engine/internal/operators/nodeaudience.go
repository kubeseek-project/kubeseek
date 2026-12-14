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
	return withAdmissionPlugin(env, ctxOf(env), "NodeRestriction", false, func(ps pluginState) *evaluate.Result {
		return nodeTokenAudienceWith(env, args, req, ps)
	})
}

func nodeTokenAudienceWith(env Env, args map[string]any, req map[string]any, ps pluginState) *evaluate.Result {
	oc := ctxOf(env)
	aud, n := requestedAudience(req)
	pod := boundPod(oc, args)
	if pod == nil {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "token_request_pod_not_observed", nil)
	}
	active, inactiveReason, unknown := audienceRestrictionActive(oc, ps)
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
	if !sok {
		subj, sok = SubjectOf(args["actor"])
	}
	if !ok || !sok {
		return evaluate.Unresolved(evaluate.StatusInputInvalid, "audience_authorization_arguments_invalid", nil)
	}
	r := authorize(env, st, subj, Request{Verb: "request-serviceaccounts-token-audience", Resource: aud,
		Namespace: str(req["namespace"]), Name: str(req["name"])}, "token_audience")
	if r.Value == evaluate.False {
		out := evaluate.Decided(false, "audience_not_declared_by_pod_and_not_authorized",
			map[string]any{"audience": aud, "pod": pod.Ref.Wire()})
		out.Assumptions = append([]string(nil), r.Assumptions...)
		return out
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
func audienceRestrictionActive(oc *observation.Context, ps pluginState) (active bool, inactive map[string]any, unknown *evaluate.Result) {
	on, known, why := ps.on, ps.known, ps.why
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
	if spec == nil || isUnknownMarker(spec) || isUnknownMarker(spec["volumes"]) {
		return false, "pod_volumes_not_observed:" + pod.Ref.Namespace + "/" + pod.Ref.Name
	}
	vols, _ := spec["volumes"].([]any)
	unresolved := ""
	note := func(r string) {
		if unresolved == "" {
			unresolved = r
		}
	}
	for _, v := range vols {
		vm, _ := v.(map[string]any)
		if isUnknownMarker(vm) {
			note("pod_volumes_not_observed:" + pod.Ref.Namespace + "/" + pod.Ref.Name)
			continue
		}
		if proj, ok := vm["projected"].(map[string]any); ok {
			if isUnknownMarker(proj) || isUnknownMarker(proj["sources"]) {
				note("pod_projected_volume_not_observed:" + pod.Ref.Namespace + "/" + pod.Ref.Name)
				continue
			}
		}
		srcs, _ := get(vm, "projected", "sources").([]any)
		for _, s := range srcs {
			sm, _ := s.(map[string]any)
			if isUnknownMarker(sm) {
				note("pod_projected_volume_not_observed:" + pod.Ref.Namespace + "/" + pod.Ref.Name)
				continue
			}
			if t, ok := sm["serviceAccountToken"].(map[string]any); ok {
				if isUnknownMarker(t) {
					note("pod_projected_token_not_observed:" + pod.Ref.Namespace + "/" + pod.Ref.Name)
					continue
				}
				if str(t["audience"]) == aud {
					return true, "projected_service_account_token:" + str(vm["name"])
				}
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

// nodeRestrictionServiceAccountToken enforces the NodeRestriction admission
// rules on a node identity's serviceaccounts/token create request: the token
// must be bound to a Pod scheduled on that node (spec.boundObjectRef), and
// when ServiceAccountNodeAudienceRestriction is active the requested audience
// must be declared by that bound Pod (or explicitly granted via RBAC).
//
// When the proposal omits boundObjectRef (attacker-choosable TokenRequest
// body), any Pod on the node running as the target ServiceAccount may serve as
// the bound Pod: the request is admitted if any such Pod passes
// nodeTokenAudience, denied if Pods are completely observed and none passes,
// and unresolved otherwise.
func nodeRestrictionServiceAccountToken(env Env, oc *observation.Context, ix *facts.Index, node string, req, args map[string]any) *evaluate.Result {
	return withAdmissionPlugin(env, oc, "NodeRestriction", false, func(ps pluginState) *evaluate.Result {
		return nodeRestrictionServiceAccountTokenWith(env, oc, ix, node, req, args, ps)
	})
}

func nodeRestrictionServiceAccountTokenWith(env Env, oc *observation.Context, ix *facts.Index, node string, req, args map[string]any, ps pluginState) *evaluate.Result {
	d := map[string]any{"node": node}
	on, known, why := ps.on, ps.known, ps.why
	if known && !on {
		return evaluate.Decided(true, "node_restriction_disabled", d)
	}
	ns, saName := str(req["namespace"]), str(req["name"])
	if ns == "" || saName == "" {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "node_restriction_token_target_unresolved", d)
	}
	st, ok := stateOf(args, "state")
	if !ok {
		st = facts.Observed(oc)
	}
	// If the request explicitly names a bound Pod, check that Pod only.
	if bref, ok := get(req, "body", "spec", "boundObjectRef").(map[string]any); ok && len(bref) > 0 {
		if str(bref["kind"]) != "Pod" || str(bref["name"]) == "" {
			if !known {
				return evaluate.Unresolved(evaluate.StatusInputMissing, "node_restriction_not_observed:"+why, d)
			}
			return evaluate.Decided(false, "node_restriction_token_not_bound_to_pod", d)
		}
		pod := ix.Find("Pod", ns, str(bref["name"]))
		if pod == nil {
			if ok, cwhy := ix.CollectionComplete("Pod"); !ok {
				return evaluate.Unresolved(evaluate.StatusInputMissing, "node_restriction_pod_collection_incomplete:"+cwhy, d)
			}
			if !known {
				return evaluate.Unresolved(evaluate.StatusInputMissing, "node_restriction_not_observed:"+why, d)
			}
			return evaluate.Decided(false, "node_restriction_bound_pod_not_found", d)
		}
		spec := facts.PodSpec(pod)
		if spec == nil || isUnknownMarker(spec) || isUnknownMarker(spec["nodeName"]) {
			return evaluate.Unresolved(evaluate.StatusInputMissing, "node_restriction_bound_pod_spec_not_observed", d)
		}
		if str(spec["nodeName"]) != node {
			if !known {
				return evaluate.Unresolved(evaluate.StatusInputMissing, "node_restriction_not_observed:"+why, d)
			}
			return evaluate.Decided(false, "node_restriction_pod_bound_elsewhere", d)
		}
		if ps, hasSA := facts.PodServiceAccount(pod); !hasSA || ps != saName {
			if !known {
				return evaluate.Unresolved(evaluate.StatusInputMissing, "node_restriction_not_observed:"+why, d)
			}
			return evaluate.Decided(false, "node_restriction_bound_pod_serviceaccount_mismatch", d)
		}
		return nodeTokenAudienceWith(env, map[string]any{"before_state": st, "actor": args["actor"], "target": pod.Ref.Wire()}, req, ps)
	}

	// Attacker-choosable boundObjectRef: any Pod on node using ns/saName.
	var candidates []*observation.Resource
	podUnknown := false
	for _, p := range ix.InNamespace("Pod", ns) {
		spec := facts.PodSpec(p)
		if spec == nil || isUnknownMarker(spec) || isUnknownMarker(spec["nodeName"]) {
			podUnknown = true
			continue
		}
		if str(spec["nodeName"]) != node {
			continue
		}
		if ps, hasSA := facts.PodServiceAccount(p); hasSA && ps == saName {
			candidates = append(candidates, p)
		}
	}
	podsComplete, podsWhy := ix.CollectionComplete("Pod")
	if len(candidates) == 0 {
		if !podsComplete {
			return evaluate.Unresolved(evaluate.StatusInputMissing, "node_restriction_pod_collection_incomplete:"+podsWhy, d)
		}
		if podUnknown {
			return evaluate.Unresolved(evaluate.StatusInputMissing, "node_restriction_pod_spec_not_observed", d)
		}
		if !known {
			return evaluate.Unresolved(evaluate.StatusInputMissing, "node_restriction_not_observed:"+why, d)
		}
		return evaluate.Decided(false, "node_restriction_no_bound_pod_on_node", d)
	}
	var firstUnknown, firstFalse *evaluate.Result
	for _, p := range candidates {
		r := nodeTokenAudienceWith(env, map[string]any{"before_state": st, "actor": args["actor"], "target": p.Ref.Wire()}, req, ps)
		switch r.Value {
		case evaluate.True:
			return r
		case evaluate.Unknown:
			if firstUnknown == nil {
				firstUnknown = r
			}
		default:
			if firstFalse == nil {
				firstFalse = r
			}
		}
	}
	if firstUnknown != nil {
		return firstUnknown
	}
	if !podsComplete {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "node_restriction_pod_collection_incomplete:"+podsWhy, d)
	}
	if podUnknown {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "node_restriction_pod_spec_not_observed", d)
	}
	if firstFalse != nil {
		return firstFalse
	}
	return evaluate.Decided(false, "node_restriction_no_bound_pod_on_node", d)
}

func mapOf(v any) map[string]any { m, _ := v.(map[string]any); return m }
