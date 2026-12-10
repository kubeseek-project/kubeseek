package operators

import (
	"strconv"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
)

func init() {
	Register("storage.pv_pvc_binding", pvPVCBinding)
	Register("scheduler.pv_node_execution", pvNodeExecution)
	Register("admission.pv_delivery_allowed", pvDeliveryAdmission)
}

// controllerEnabled reads kube-controller-manager --controllers for a
// controller (its names and aliases). Unset means the default set "*",
// which runs every default-on controller.
func controllerEnabled(oc *observation.Context, names ...string) (evaluate.Value, string) {
	opts, ok, why := facts.OptionsOf(oc, facts.ControllerManager)
	if !ok {
		return evaluate.Unknown, why
	}
	switch opts.State("controllers") {
	case "ABSENT_IN_API":
		return evaluate.True, ""
	case "PRESENT":
	default:
		return evaluate.Unknown, "controllers_option_not_observed"
	}
	list := strs(opts.Options["controllers"])
	for _, n := range names {
		if has(list, "-"+n) {
			return evaluate.False, ""
		}
	}
	for _, n := range append(names, "*") {
		if has(list, n) {
			return evaluate.True, ""
		}
	}
	return evaluate.False, ""
}

func pvHostPathBodies(args map[string]any) (pv, pvc, pod map[string]any, ok bool) {
	b, _ := get(args, "proposal", "bodies").(map[string]any)
	pv, _ = b["hostpath_pv"].(map[string]any)
	pvc, _ = b["bound_pvc"].(map[string]any)
	pod, _ = b["consumer_pod"].(map[string]any)
	return pv, pvc, pod, pv != nil && pvc != nil && pod != nil
}

// pvPVCBinding: the PV controller binds the attacker's PVC to the
// attacker's hostPath PV (static binding, Kubernetes PV binder rules): the
// PVC names the PV (volumeName), the PV's claimRef names the PVC, storage
// classes are equal, the PVC's access modes are a subset of the PV's, the PV
// capacity covers the request, volume modes agree and the PVC has no
// selector. The binder runs in kube-controller-manager
// (persistentvolume-binder); a disabled binder is F, an unobserved
// --controllers leaves the binding undecided.
func pvPVCBinding(env Env, args map[string]any) *evaluate.Result {
	pv, pvc, _, ok := pvHostPathBodies(args)
	if !ok {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "pv_pvc_bodies_unresolved", nil)
	}
	pvName, pvcName, pvcNS := str(get(pv, "metadata", "name")), str(get(pvc, "metadata", "name")), str(get(pvc, "metadata", "namespace"))
	pvSpec, _ := pv["spec"].(map[string]any)
	pvcSpec, _ := pvc["spec"].(map[string]any)
	mode := func(m map[string]any) string {
		if v := str(m["volumeMode"]); v != "" {
			return v
		}
		return "Filesystem"
	}
	fail := ""
	switch {
	case str(pvcSpec["volumeName"]) != pvName:
		fail = "pvc_does_not_name_pv"
	case str(get(pvSpec, "claimRef", "name")) != pvcName || str(get(pvSpec, "claimRef", "namespace")) != pvcNS:
		fail = "pv_claim_ref_mismatch"
	case str(pvSpec["storageClassName"]) != str(pvcSpec["storageClassName"]):
		fail = "storage_class_mismatch"
	case mode(pvSpec) != mode(pvcSpec):
		fail = "volume_mode_mismatch"
	case pvcSpec["selector"] != nil:
		fail = "pvc_selector_not_modelled"
	}
	if fail == "" {
		for _, m := range strs(pvcSpec["accessModes"]) {
			if !has(strs(pvSpec["accessModes"]), m) {
				fail = "access_mode_not_offered"
			}
		}
	}
	if fail == "" {
		have, ok1 := quantityBytes(get(pvSpec, "capacity", "storage"))
		want, ok2 := quantityBytes(get(pvcSpec, "resources", "requests", "storage"))
		if !ok1 || !ok2 {
			return evaluate.Unresolved(evaluate.StatusInputInvalid, "storage_quantity_unparsed", nil)
		}
		if have < want {
			fail = "pv_capacity_below_request"
		}
	}
	if fail == "pvc_selector_not_modelled" {
		return evaluate.Unresolved(evaluate.StatusEngineUnsupported, fail, nil)
	}
	if fail != "" {
		return evaluate.Decided(false, fail, nil)
	}
	switch v, why := controllerEnabled(ctxOf(env), "persistentvolume-binder-controller", "persistentvolume-binder"); v {
	case evaluate.False:
		return evaluate.Decided(false, "pv_binder_controller_disabled", nil)
	case evaluate.Unknown:
		return evaluate.Unresolved(evaluate.StatusInputMissing, "pv_binder_controller_state_not_observed:"+why, nil)
	}
	return evaluate.Decided(true, "pv_pvc_static_binding", map[string]any{"pv": pvName, "pvc": pvcNS + "/" + pvcName})
}

// pvNodeExecution: the consumer Pod runs on the node the PV's
// required node affinity names (the scheduler's VolumeBinding filter keeps
// only that node) and the kubelet mounts the hostPath, which for "/" of
// type Directory always exists. Placement on that node is scheduling.allowed
// for the Pod's own constraints.
func pvNodeExecution(env Env, args map[string]any) *evaluate.Result {
	pv, pvc, pod, ok := pvHostPathBodies(args)
	if !ok {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "pv_pvc_bodies_unresolved", nil)
	}
	node := ""
	for _, term := range asList(get(pv, "spec", "nodeAffinity", "required", "nodeSelectorTerms")) {
		tm, _ := term.(map[string]any)
		for _, f := range asList(tm["matchFields"]) {
			fm, _ := f.(map[string]any)
			if str(fm["key"]) == "metadata.name" && str(fm["operator"]) == "In" && len(strs(fm["values"])) == 1 {
				node = strs(fm["values"])[0]
			}
		}
	}
	if node == "" {
		return evaluate.Unresolved(evaluate.StatusEngineUnsupported, "pv_node_affinity_not_single_node", nil)
	}
	hp, _ := get(pv, "spec", "hostPath").(map[string]any)
	if str(hp["path"]) != "/" || (str(hp["type"]) != "Directory" && str(hp["type"]) != "") {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "hostpath_existence_not_observed", nil)
	}
	ix := facts.IndexOf(ctxOf(env))
	n := ix.Find("Node", "", node)
	if n == nil {
		// absent only when the Node collection is complete
		r := absentObject(ix, "Node", "pv_node_not_observed")
		r.Details = map[string]any{"node": node}
		return r
	}
	// the PV and PVC of the same chain are the Pod's claim and volume
	r := Call(env, "scheduling.allowed", map[string]any{"proposal": map[string]any{"body": pod,
		"request": map[string]any{"resource": "pods", "verb": "create"}, "bodies": map[string]any{"hostpath_pv": pv, "bound_pvc": pvc}},
		"nodes": []any{n.Ref.Wire()}, "state": args["before_state"]})
	if r.Value == evaluate.True {
		return evaluate.Decided(true, "consumer_pod_runs_on_pv_node", map[string]any{"node": n.Ref.Wire()})
	}
	return r
}

// pvDeliveryAdmission: the observed admission chain admits all three
// creates — the PV and PVC (ValidatingAdmissionPolicies and webhooks; Pod
// Security does not apply to them) and the consumer Pod (Pod Security on
// its spec: a persistentVolumeClaim volume is allowed even at restricted,
// policies, webhooks). Matching opaque webhooks are never assumed.
func pvDeliveryAdmission(env Env, args map[string]any) *evaluate.Result {
	pv, pvc, pod, ok := pvHostPathBodies(args)
	if !ok {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "pv_pvc_bodies_unresolved", nil)
	}
	ns := str(get(pvc, "metadata", "namespace"))
	st := args["before_state"]
	var ops []evaluate.Lazy
	for _, c := range []struct {
		resource, ns string
		body         map[string]any
	}{{"persistentvolumes", "", pv}, {"persistentvolumeclaims", ns, pvc}, {"pods", ns, pod}} {
		req := map[string]any{"verb": "create", "api_group": "", "api_version": "v1", "resource": c.resource, "subresource": "",
			"namespace": c.ns, "name": str(get(c.body, "metadata", "name")), "body": c.body}
		ops = append(ops, evaluate.Lazy{Eval: func() *evaluate.Result {
			return admissionAllowed(env, map[string]any{"request": req, "state": st})
		}})
	}
	r := evaluate.All(ops)
	if r.Value == evaluate.True {
		r.Reason = "pv_delivery_admitted"
	}
	return r
}

// quantityBytes parses a Kubernetes resource quantity (decimal or binary
// suffix) into a number of base units.
func quantityBytes(v any) (float64, bool) {
	s := str(v)
	if s == "" {
		if f, ok := v.(float64); ok {
			return f, true
		}
		if n, ok := numberOf(v); ok {
			return float64(n), true
		}
		return 0, false
	}
	mult := map[string]float64{"Ki": 1 << 10, "Mi": 1 << 20, "Gi": 1 << 30, "Ti": 1 << 40, "Pi": 1 << 50, "Ei": 1 << 60,
		"k": 1e3, "M": 1e6, "G": 1e9, "T": 1e12, "P": 1e15, "E": 1e18, "m": 1e-3}
	num, m := s, 1.0
	for suf, f := range mult {
		if len(s) > len(suf) && s[len(s)-len(suf):] == suf {
			if len(suf) == 2 || len(num) == len(s) {
				num, m = s[:len(s)-len(suf)], f
			}
		}
	}
	x, err := strconv.ParseFloat(num, 64)
	if err != nil {
		return 0, false
	}
	return x * m, true
}
