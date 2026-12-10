package operators

import (
	"context"
	"net"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
	"github.com/kubeseek-project/kubeseek/engine/internal/native"
	"github.com/kubeseek-project/kubeseek/engine/internal/versions"
)

// Pod status IP redirection (KubeSeek-025). Four checks over
// one candidate (operator, source, Service, selected Pod, port, verb,
// receiver):
//
//	g01 rbac.request_chain_allowed     every Kubernetes API request of the
//	                                   chain is RBAC-authorized
//	g02 pod.status_ip_write_allowed    the API server accepts the status
//	                                   rewrite: native REST status validation
//	                                   AND admission, evaluated separately
//	g03 endpoints.pod_address_consumed the EndpointSlice controller publishes
//	                                   the rewritten address
//	g04 network.spoofed_backend_window a client reaches the receiver at the
//	                                   target port before the kubelet
//	                                   restores the status
//
// STATUS_IP_ROUTING (vulnerable model, KubeSeek-025/p002 only) is approved to
// bridge exactly three unobservable facts — REST acceptance of the status
// rewrite, controller consumption and the connection-before-restore window
// — and only when the API server version is supported and no API rejection
// is known. It never covers admission: admission evidence stands on its
// own and an uncollected Deny policy body stays undecided.

const statusIPAssumption = "STATUS_IP_ROUTING"

const podStatusOperation = "revision/mode/pod-status-api-validation"

// NativeEnv exposes the verified local evaluator registry.
type NativeEnv interface {
	Native() *native.Registry
}

func init() {
	Register("rbac.request_chain_allowed", rbacRequestChainAllowed)
	Register("pod.status_ip_write_allowed", podStatusIPWriteAllowed)
	Register("endpoints.pod_address_consumed", endpointsPodAddressConsumed)
	Register("network.spoofed_backend_window", spoofedBackendWindow)
}

// statusIPAssumed applies STATUS_IP_ROUTING for one bridged fact, or nil.
func statusIPAssumed(env Env, fact, reason string, details map[string]any) *evaluate.Result {
	if details == nil {
		details = map[string]any{}
	}
	details["assumption_scope"] = fact
	return assumed(env, statusIPAssumption, reason, details)
}

// --- g01 -----------------------------------------------------------------

// rbacRequestChainAllowed: each KUBERNETES_API request of the chain must be
// RBAC-authorized for its subject. Modelled interface requests (controller
// reconcile, client flow) are not API calls; their own checks judge them.
// A request the proposal lists as optional (optional_requests: verb,
// api_group, resource, name) is the means of another check, which decides
// whether it is sent (KubeSeek-039's cordon belongs to the placement).
func rbacRequestChainAllowed(env Env, args map[string]any) *evaluate.Result {
	reqs, _ := args["requests"].([]any)
	if len(reqs) == 0 {
		return evaluate.Unresolved(evaluate.StatusInputInvalid, "requests_argument_invalid", nil)
	}
	st, ok := stateOf(args, "before_state")
	if !ok {
		return evaluate.Unresolved(evaluate.StatusInputInvalid, "state_argument_invalid", nil)
	}
	optional := asList(get(args, "proposal", "optional_requests"))
	isOptional := func(rm map[string]any) bool {
		for _, o := range optional {
			om, _ := o.(map[string]any)
			if om != nil && str(om["verb"]) == str(rm["verb"]) && str(om["api_group"]) == str(rm["api_group"]) &&
				str(om["resource"]) == str(rm["resource"]) && str(om["name"]) == str(rm["name"]) && str(rm["subresource"]) == "" {
				return true
			}
		}
		return false
	}
	var ops []func() *evaluate.Result
	api := 0
	for i, r := range reqs {
		rm, ok := r.(map[string]any)
		if !ok {
			return evaluate.Unresolved(evaluate.StatusInputMissing, "request_unresolved", map[string]any{"index": int64(i)})
		}
		if t := str(rm["transport"]); t != "" && t != "KUBERNETES_API" {
			continue
		}
		if isOptional(rm) {
			continue
		}
		api++
		subj, ok := SubjectOf(rm["subject"])
		if !ok {
			return evaluate.Unresolved(evaluate.StatusInputInvalid, "subject_argument_invalid", nil)
		}
		req, ok := RequestOf(rm)
		if !ok {
			return evaluate.Unresolved(evaluate.StatusInputInvalid, "request_argument_invalid", nil)
		}
		ops = append(ops, func() *evaluate.Result { return authorize(env, st, subj, req, "chain_request") })
	}
	if api == 0 {
		return evaluate.Unresolved(evaluate.StatusInputInvalid, "chain_has_no_api_request", nil)
	}
	r := allOf(ops...)
	if r.Value == evaluate.True {
		r.Reason = "request_chain_rbac_granted"
	}
	return r
}

// --- g02 -----------------------------------------------------------------

// statusRewrite is the hypothetical status update of a candidate.
type statusRewrite struct {
	pod      *observation.Resource
	old, new map[string]any // full objects; nil when not fully observed
	missing  string         // why the objects are not usable
	address  string         // receiver address written into podIP/podIPs
	verb     string
}

func rewriteOf(oc *observation.Context, args map[string]any) (*statusRewrite, *evaluate.Result) {
	reqs, _ := args["requests"].([]any)
	if len(reqs) == 0 {
		return nil, evaluate.Unresolved(evaluate.StatusInputInvalid, "requests_argument_invalid", nil)
	}
	req, _ := reqs[0].(map[string]any)
	ix := facts.IndexOf(oc)
	pod := ix.Find("Pod", str(req["namespace"]), str(req["name"]))
	if pod == nil {
		return nil, evaluate.Unresolved(evaluate.StatusInputMissing, "selected_pod_not_observed", nil)
	}
	rw := &statusRewrite{pod: pod, verb: str(req["verb"])}
	recv, _ := get(args, "proposal", "targets", "controlled_receiver").(map[string]any)
	rw.address = str(recv["address"])
	obj := fullPodObject(pod)
	switch {
	case obj == nil:
		rw.missing = "pod_object_not_observed"
	case containsUnknown(obj):
		rw.missing = "pod_object_fields_not_collected"
	case rw.address == "" || net.ParseIP(rw.address) == nil:
		rw.missing = "receiver_address_not_observed"
	default:
		rw.old = obj
		rw.new = withPodIP(obj, rw.address)
	}
	return rw, nil
}

// fullPodObject is the observed API object of a Pod (supplement CEL input
// object), without server-managed field ownership records.
func fullPodObject(pod *observation.Resource) map[string]any {
	if pod.Supplement == nil {
		return nil
	}
	f, _ := pod.Supplement.Fields["scenarioCELInput"].(map[string]any)
	if str(f["state"]) != "PRESENT" {
		return nil
	}
	o, _ := get(f, "value", "object").(map[string]any)
	if o == nil {
		return nil
	}
	c := wire.Clone(o).(map[string]any)
	if md, ok := c["metadata"].(map[string]any); ok {
		delete(md, "managedFields")
	}
	return c
}

func withPodIP(obj map[string]any, ip string) map[string]any {
	c := wire.Clone(obj).(map[string]any)
	st, _ := c["status"].(map[string]any)
	if st == nil {
		st = map[string]any{}
		c["status"] = st
	}
	st["podIP"] = ip
	st["podIPs"] = []any{map[string]any{"ip": ip}}
	return c
}

func containsUnknown(v any) bool {
	switch x := v.(type) {
	case map[string]any:
		if isUnknownMarker(x) {
			return true
		}
		for _, e := range x {
			if containsUnknown(e) {
				return true
			}
		}
	case []any:
		for _, e := range x {
			if containsUnknown(e) {
				return true
			}
		}
	}
	return false
}

// podStatusIPWriteAllowed (g02) = status validation AND admission. Both
// sub-results are kept in the details.
func podStatusIPWriteAllowed(env Env, args map[string]any) *evaluate.Result {
	oc := ctxOf(env)
	rw, bad := rewriteOf(oc, args)
	if bad != nil {
		return bad
	}
	validation := statusValidation(env, oc, rw)
	admission := statusAdmission(env, oc, rw, args["actor"])
	d := map[string]any{"status_validation": summary(validation), "admission": summary(admission),
		"pod": rw.pod.Ref.Wire(), "address": rw.address}
	r := allOf(func() *evaluate.Result { return validation }, func() *evaluate.Result { return admission })
	out := &evaluate.Result{Value: r.Value, Status: r.Status, Reason: r.Reason, Details: d}
	if r.Value == evaluate.True {
		out.Reason = "status_ip_write_accepted"
	}
	out.Assumptions = r.Assumptions // only the deciding condition's assumptions
	return out
}

func summary(r *evaluate.Result) map[string]any {
	m := map[string]any{"value": r.Value.Letter(), "reason": r.Reason}
	if r.Details != nil {
		m["details"] = r.Details
	}
	if len(r.Assumptions) > 0 {
		as := make([]any, len(r.Assumptions))
		for i, a := range r.Assumptions {
			as[i] = a
		}
		m["assumptions"] = as
	}
	return m
}

// statusValidation: the registered native evaluator decides REST status
// validation for the exact old/new objects. A known rejection is F for the
// candidate. Otherwise, when the evaluator cannot be used, STATUS_IP_ROUTING
// may bridge acceptance — never over an unsupported version.
func statusValidation(env Env, oc *observation.Context, rw *statusRewrite) *evaluate.Result {
	cv := facts.VersionOf(oc, facts.APIServer, "")
	if cv.Observed {
		if ok, why := supportedVersion(cv); !ok {
			return evaluate.Unresolved(evaluate.StatusEngineUnsupported, "apiserver:"+why, nil)
		}
	}
	var reason string
	switch {
	case !cv.Observed:
		reason = cv.Reason
	case rw.missing != "":
		reason = rw.missing
	default:
		r, why := nativeStatusValidation(env, cv, rw)
		if r != nil {
			return r
		}
		reason = why
	}
	if r := statusIPAssumed(env, "accepted_by_api", "status_rewrite_acceptance_assumed",
		map[string]any{"native_unavailable": reason}); r != nil {
		return r
	}
	return evaluate.Unresolved(statusOfReason(reason), "status_validation_not_evaluated:"+reason, nil)
}

func statusOfReason(reason string) string {
	if strings.HasPrefix(reason, "native_evaluator_") {
		return evaluate.StatusEngineUnsupported
	}
	return evaluate.StatusInputMissing
}

func supportedVersion(cv facts.ComponentVersion) (bool, string) {
	return versions.Support(cv.Binary)
}

var nativeCache sync.Map // request digest -> *evaluate.Result

// nativeStatusValidation calls the pod-status-api-validation mode in the
// prepare-validate phase. It returns nil and a reason when no registered
// evaluator applies.
func nativeStatusValidation(env Env, cv facts.ComponentVersion, rw *statusRewrite) (*evaluate.Result, string) {
	ne, ok := env.(NativeEnv)
	if !ok || ne.Native() == nil {
		return nil, "native_evaluator_not_configured"
	}
	reg := ne.Native()
	v, err := native.ParseVersion(cv.Binary.String())
	if err != nil {
		return nil, "native_evaluator_version_unparsed"
	}
	sel, why := reg.Select(native.Query{Operation: podStatusOperation, Component: "apiserver", Version: v,
		OS: runtime.GOOS, Arch: runtime.GOARCH, Phase: "prepare-validate"})
	if sel == nil {
		return nil, why
	}
	profile := "kubernetes-v" + v.Line() + "-defaults"
	if len(sel.Capability.FeatureProfiles) > 0 && !has(sel.Capability.FeatureProfiles, profile) {
		return nil, "native_evaluator_feature_profile_unregistered:" + profile
	}
	request := map[string]any{"mode": sel.Capability.Mode, "kind": "Pod", "api_verb": "update",
		"api_namespace": rw.pod.Ref.Namespace, "api_name": rw.pod.Ref.Name, "api_feature_profile": profile,
		"api_object": rw.new, "api_phase": "prepare-validate", "api_old_object": rw.old}
	key := reg.SHA256 + "\x00" + sel.Helper.ID + "\x00" + wire.MustDigest(request)
	if c, ok := nativeCache.Load(key); ok {
		return c.(*evaluate.Result), ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	x, err := native.Call(ctx, sel.Helper, sel.Capability.Protocol, request)
	if err != nil {
		return evaluate.Unresolved(evaluate.StatusEngineUnsupported, "native_status_validation_failed", map[string]any{"error": err.Error()}), ""
	}
	a, err := native.CheckLegacyResponse(x, sel.Capability)
	if err != nil {
		return evaluate.Unresolved(evaluate.StatusEngineUnsupported, "native_status_validation_response_invalid", map[string]any{"error": err.Error()}), ""
	}
	d := map[string]any{"native": x.Evidence(), "native_reason": a.Reason, "sdk": a.SDK, "feature_profile": profile}
	var r *evaluate.Result
	switch {
	case !a.Supported:
		r = evaluate.Unresolved(evaluate.StatusEngineUnsupported, "native_status_validation_unsupported:"+a.Reason, d)
	case a.Phase != "prepare-validate" || str(a.Body["api_feature_profile"]) != profile ||
		(len(sel.Capability.NativeProfiles) > 0 && !has(sel.Capability.NativeProfiles, str(a.Body["selected_native_profile"]))):
		r = evaluate.Unresolved(evaluate.StatusEngineUnsupported, "native_status_validation_binding_mismatch", d)
	default:
		allowed, ok := a.Body["api_allowed"].(bool)
		switch {
		case !ok:
			r = evaluate.Unresolved(evaluate.StatusEngineUnsupported, "native_status_validation_result_missing", d)
		case allowed:
			r = evaluate.Decided(true, "native_status_validation_allowed", d)
		default:
			r = evaluate.Decided(false, "native_status_validation_rejected", d)
		}
	}
	nativeCache.Store(key, r)
	return r, ""
}

// statusAdmission evaluates the admission chain of the pods/status UPDATE.
// Pod Security Admission does not check status writes. A matching
// ValidatingAdmissionPolicy binding with a Deny action decides only from
// its collected CEL; a matching Deny policy whose CEL body is not collected
// stays undecided (admission_deny_policy_cel_not_collected) unless the
// path's model approves ASSUMED_ADMISSION_ALLOW. Matching webhooks are
// never assumed.
func statusAdmission(env Env, oc *observation.Context, rw *statusRewrite, actor any) *evaluate.Result {
	ix := facts.IndexOf(oc)
	req := map[string]any{"verb": "update", "api_group": "", "api_version": "v1", "resource": "pods", "subresource": "status",
		"namespace": rw.pod.Ref.Namespace, "name": rw.pod.Ref.Name}
	if actor != nil {
		req["subject"] = actor
	}
	// NodeRestriction lets a node identity update the status of the
	// Pods bound to its own node only
	if subj, ok := SubjectOf(actor); ok {
		if node, isNode := nodeNameOfSubject(subj); isNode {
			bound := str(get(facts.PodSpec(rw.pod), "nodeName"))
			switch {
			case bound == "":
				return evaluate.Unresolved(evaluate.StatusInputMissing, "pod_node_not_observed", nil)
			case bound != node:
				return evaluate.Decided(false, "node_restriction_pod_of_other_node", map[string]any{"node": node, "pod_node": bound})
			}
		}
	}
	if ok, why := ix.CollectionComplete("ValidatingAdmissionPolicyBinding"); !ok {
		return evaluate.Unresolved(evaluate.StatusInputMissing, why, nil)
	}
	var notCollected, notEvaluable []any
	var allowedBy []any
	for _, b := range ix.Kind("ValidatingAdmissionPolicyBinding") {
		if !bindingMayMatch(ix, b, req) {
			continue
		}
		bs := objectSpec(b, "scenarioCELInput", "scenarioPolicyWriteSource")
		if bs == nil {
			notCollected = append(notCollected, b.Ref.Wire())
			continue
		}
		// only an observed action list without Deny warns or audits only;
		// an uncollected list may hold Deny (as bindingWithoutDeny)
		if bindingWithoutDeny(b) {
			allowedBy = append(allowedBy, map[string]any{"binding": b.Ref.Wire(), "reason": "no_deny_action"})
			continue
		}
		p := ix.Find("ValidatingAdmissionPolicy", "", str(bs["policyName"]))
		if p == nil {
			notCollected = append(notCollected, b.Ref.Wire())
			continue
		}
		ps := publishedPolicySpec(p)
		if ps == nil || !celBodyCollected(ps) {
			notCollected = append(notCollected, map[string]any{"binding": b.Ref.Wire(), "policy": p.Ref.Wire()})
			continue
		}
		if rw.new == nil {
			notEvaluable = append(notEvaluable, map[string]any{"policy": p.Ref.Wire(), "reason": rw.missing})
			continue
		}
		switch v, d := evalUpdatePolicy(ix, b, bs, p, ps, req, rw); v {
		case evaluate.False:
			return evaluate.Decided(false, "vap_validation_denied", d)
		case evaluate.True:
			allowedBy = append(allowedBy, d)
		default:
			notEvaluable = append(notEvaluable, d)
		}
	}
	var hooks []any
	for _, k := range []string{"ValidatingWebhookConfiguration", "MutatingWebhookConfiguration"} {
		if ok, why := ix.CollectionComplete(k); !ok {
			return evaluate.Unresolved(evaluate.StatusInputMissing, why, nil)
		}
		for _, w := range ix.Kind(k) {
			ws, _ := w.Properties["webhooks"].([]any)
			for _, h := range ws {
				hm, _ := h.(map[string]any)
				rules, _ := hm["rules"].([]any)
				if rules == nil || rulesMatch(rules, req) {
					hooks = append(hooks, map[string]any{"configuration": w.Ref.Wire(), "webhook": str(hm["name"])})
				}
			}
		}
	}
	d := map[string]any{"policies_allowing": allowedBy, "basis": "OBSERVED_ADMISSION_CHAIN", "pod_security": "not_applicable_to_status"}
	if len(hooks) > 0 {
		d["webhooks"] = hooks
		return evaluate.Unresolved(evaluate.StatusInputMissing, "opaque_admission_webhook", d)
	}
	if len(notCollected) > 0 {
		d["deny_policies_without_cel"] = notCollected
		if r := admissionAllowAssumed(env, "deny_policy_cel_assumed_allow", d); r != nil {
			return r
		}
		return evaluate.Unresolved(evaluate.StatusInputMissing, "admission_deny_policy_cel_not_collected", d)
	}
	if len(notEvaluable) > 0 {
		d["deny_policies_not_evaluable"] = notEvaluable
		return evaluate.Unresolved(evaluate.StatusInputMissing, "admission_deny_policy_not_evaluable", d)
	}
	return evaluate.Decided(true, "status_update_admitted", d)
}

// celBodyCollected: every variable, match condition and validation
// expression of the policy is a collected string.
func celBodyCollected(ps map[string]any) bool {
	for _, k := range []string{"variables", "matchConditions", "validations"} {
		v, present := ps[k]
		if !present || v == nil {
			continue
		}
		l, ok := v.([]any)
		if !ok {
			return false
		}
		for _, e := range l {
			em, _ := e.(map[string]any)
			if _, ok := em["expression"].(string); !ok {
				return false
			}
		}
	}
	vals, _ := ps["validations"].([]any)
	return len(vals) > 0 || ps["validations"] == nil
}

// evalUpdatePolicy evaluates a binding's collected policy on the status
// update: F when it surely applies and a validation is false, T when it
// surely does not apply or every validation holds, U otherwise.
func evalUpdatePolicy(ix *facts.Index, b *observation.Resource, bs map[string]any, p *observation.Resource, ps map[string]any,
	req map[string]any, rw *statusRewrite) (evaluate.Value, map[string]any) {
	d := map[string]any{"binding": b.Ref.Wire(), "policy": p.Ref.Wire()}
	if bs["paramRef"] != nil || ps["paramKind"] != nil {
		d["reason"] = "policy_parameters_not_modeled"
		return evaluate.Unknown, d
	}
	ns := rw.pod.Ref.Namespace
	n := ix.Find("Namespace", "", ns)
	if n == nil {
		d["reason"] = "namespace_not_observed"
		return evaluate.Unknown, d
	}
	md, _ := rw.new["metadata"].(map[string]any)
	objLabels, _ := md["labels"].(map[string]any)
	for _, mrv := range []any{bs["matchResources"], ps["matchConstraints"]} {
		if mrv == nil {
			continue
		}
		mr, ok := mrv.(map[string]any)
		if !ok || isUnknownMarker(mr) {
			d["reason"] = "match_resources_not_collected"
			return evaluate.Unknown, d
		}
		if ex, _ := mr["excludeResourceRules"].([]any); len(ex) > 0 {
			d["reason"] = "exclude_rules_not_modeled"
			return evaluate.Unknown, d
		}
		if rules, _ := mr["resourceRules"].([]any); len(rules) > 0 && !rulesMatch(rules, req) {
			d["reason"] = "rules_do_not_match"
			return evaluate.True, d
		}
		if !selectorSurelyMatches(mr["namespaceSelector"], n.Labels) || !selectorSurelyMatches(mr["objectSelector"], objLabels) {
			d["reason"] = "selector_match_uncertain"
			return evaluate.Unknown, d
		}
	}
	creq := map[string]any{}
	for k, v := range req {
		creq[k] = v
	}
	creq["body"] = rw.new
	env := &celEnv{
		roots: map[string]any{"object": rw.new, "oldObject": rw.old,
			"request": celRequest(creq)}, // the same request attributes as every policy evaluation
		variables: map[string]*celNode{}, cache: map[string]any{}, active: map[string]bool{},
	}
	if vars, ok := ps["variables"].([]any); ok {
		for _, v := range vars {
			vm, _ := v.(map[string]any)
			if nd, err := celParse(str(vm["expression"])); err == nil {
				env.variables[str(vm["name"])] = nd
			} else {
				env.variables[str(vm["name"])] = nil
			}
		}
	}
	if mcs, ok := ps["matchConditions"].([]any); ok {
		for _, mc := range mcs {
			mm, _ := mc.(map[string]any)
			switch celEval(str(mm["expression"]), env) {
			case false:
				d["reason"] = "match_condition_false"
				return evaluate.True, d
			case true:
			default:
				d["reason"] = "match_condition_not_evaluable"
				return evaluate.Unknown, d
			}
		}
	}
	vals, _ := ps["validations"].([]any)
	for i, v := range vals {
		vm, _ := v.(map[string]any)
		switch celEval(str(vm["expression"]), env) {
		case false:
			d["validation_index"], d["expression"] = int64(i), str(vm["expression"])
			return evaluate.False, d
		case true:
		default:
			d["reason"], d["validation_index"] = "validation_not_evaluable", int64(i)
			return evaluate.Unknown, d
		}
	}
	d["reason"] = "validations_hold"
	return evaluate.True, d
}

// --- g03 -----------------------------------------------------------------

// endpointsPodAddressConsumed (g03): the EndpointSlice controller publishes
// the rewritten address of the selected Pod for the Service. Observed
// conditions: the controller runs (kube-controller-manager --controllers),
// the Service selects the Pod and is not ExternalName, the Pod is not
// terminating and is Ready (or the Service publishes not-ready addresses),
// and the address family is one the Service serves. Only the controller's
// enablement may be bridged by STATUS_IP_ROUTING (controller_consumes_address).
func endpointsPodAddressConsumed(env Env, args map[string]any) *evaluate.Result {
	oc := ctxOf(env)
	ix := facts.IndexOf(oc)
	svcRef, _ := get(args, "proposal", "targets", "bound_service").(map[string]any)
	podRef, _ := get(args, "proposal", "targets", "selected_pod").(map[string]any)
	recv, _ := get(args, "proposal", "targets", "controlled_receiver").(map[string]any)
	svc := ix.Find("Service", str(svcRef["namespace"]), str(svcRef["name"]))
	pod := ix.Find("Pod", str(podRef["namespace"]), str(podRef["name"]))
	if svc == nil || pod == nil {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "service_or_pod_not_observed", nil)
	}
	spec, _ := svc.Properties["spec"].(map[string]any)
	if str(spec["type"]) == "ExternalName" {
		return evaluate.Decided(false, "external_name_service_has_no_endpoints", nil)
	}
	if facts.PodTerminating(pod) {
		return evaluate.Decided(false, "terminating_pod_not_published", nil)
	}
	ops := []func() *evaluate.Result{
		func() *evaluate.Result { return podPublishable(pod, spec) },
		func() *evaluate.Result { return addressFamilyServed(spec, str(recv["address"])) },
		func() *evaluate.Result {
			on, why := endpointSliceControllerEnabled(oc)
			switch on {
			case evaluate.True:
				return evaluate.Decided(true, "endpointslice_controller_enabled", nil)
			case evaluate.False:
				return evaluate.Decided(false, "endpointslice_controller_disabled", nil)
			}
			if r := statusIPAssumed(env, "controller_consumes_address", "endpointslice_consumption_assumed", map[string]any{"unobserved": why}); r != nil {
				return r
			}
			return evaluate.Unresolved(evaluate.StatusInputMissing, "endpointslice_controller_not_observed:"+why, nil)
		}}
	r := allOf(ops...)
	if r.Value == evaluate.True {
		r.Reason = "endpointslice_publishes_address"
	}
	return r
}

func podPublishable(pod *observation.Resource, svcSpec map[string]any) *evaluate.Result {
	if svcSpec["publishNotReadyAddresses"] == true {
		return evaluate.Decided(true, "service_publishes_not_ready_addresses", nil)
	}
	st := facts.PodStatus(pod)
	conds, _ := st["conditions"].([]any)
	for _, c := range conds {
		cm, _ := c.(map[string]any)
		if str(cm["type"]) == "Ready" {
			switch str(cm["status"]) {
			case "True":
				return evaluate.Decided(true, "pod_ready", nil)
			case "False":
				return evaluate.Decided(false, "pod_not_ready", nil)
			}
		}
	}
	return evaluate.Unresolved(evaluate.StatusInputMissing, "pod_readiness_not_observed", nil)
}

func addressFamilyServed(svcSpec map[string]any, address string) *evaluate.Result {
	ip := net.ParseIP(address)
	if ip == nil {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "receiver_address_not_observed", nil)
	}
	fam := "IPv6"
	if ip.To4() != nil {
		fam = "IPv4"
	}
	fams := strs(svcSpec["ipFamilies"])
	if len(fams) == 0 {
		if cip := net.ParseIP(str(svcSpec["clusterIP"])); cip != nil {
			if cip.To4() != nil {
				fams = []string{"IPv4"}
			} else {
				fams = []string{"IPv6"}
			}
		}
	}
	if len(fams) == 0 {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "service_ip_families_not_observed", nil)
	}
	if has(fams, fam) {
		return evaluate.Decided(true, "address_family_served:"+fam, nil)
	}
	return evaluate.Decided(false, "address_family_not_served:"+fam, nil)
}

// endpointSliceControllerEnabled reads kube-controller-manager --controllers.
func endpointSliceControllerEnabled(oc *observation.Context) (evaluate.Value, string) {
	opts, ok, why := facts.OptionsOf(oc, facts.ControllerManager)
	if !ok {
		return evaluate.Unknown, why
	}
	switch opts.State("controllers") {
	case "ABSENT_IN_API":
		return evaluate.True, "" // default "*" runs the controller
	case "PRESENT":
	default:
		return evaluate.Unknown, "controllers_option_not_observed"
	}
	list := strs(opts.Options["controllers"])
	for _, n := range []string{"endpointslice-controller", "endpointslice"} {
		if has(list, "-"+n) {
			return evaluate.False, ""
		}
	}
	for _, n := range []string{"endpointslice-controller", "endpointslice", "*"} {
		if has(list, n) {
			return evaluate.True, ""
		}
	}
	return evaluate.False, ""
}

// --- g04 -----------------------------------------------------------------

// spoofedBackendWindow (g04): (a) some client Pod reaches the receiver at
// the Service target port under the observed network policy (kube-proxy
// rewrites the destination to the published address, so policy applies to
// the receiver), and (b) the connection happens before the kubelet
// restores the status. (b) is not observable; only STATUS_IP_ROUTING
// (connection_before_restore) bridges it.
func spoofedBackendWindow(env Env, args map[string]any) *evaluate.Result {
	oc := ctxOf(env)
	ix := facts.IndexOf(oc)
	recv, _ := get(args, "proposal", "targets", "controlled_receiver").(map[string]any)
	podRef, _ := get(args, "proposal", "targets", "selected_pod").(map[string]any)
	reach := func() *evaluate.Result {
		if str(recv["kind"]) != "AttackerWorkload" {
			return evaluate.Unresolved(evaluate.StatusInputMissing, "receiver_not_approved_for_path", map[string]any{"receiver": recv})
		}
		dst, ok := endOf(ix, map[string]any{"pod_ref": recv["pod_ref"]})
		if !ok {
			return evaluate.Unresolved(evaluate.StatusInputMissing, "receiver_pod_not_observed", nil)
		}
		port, ok := targetPortOf(ix, get(args, "proposal", "service_port"), podRef)
		if !ok {
			return evaluate.Unresolved(evaluate.StatusInputMissing, "target_port_unresolved", nil)
		}
		proto := str(get(args, "proposal", "protocol"))
		return clientsReach(env, oc, ix, dst, port, proto, str(podRef["name"]))
	}
	window := func() *evaluate.Result {
		if r := statusIPAssumed(env, "connection_before_restore", "connection_before_status_restore_assumed", nil); r != nil {
			return r
		}
		return evaluate.Unresolved(evaluate.StatusInputMissing, "status_restore_window_not_observable", nil)
	}
	r := allOf(reach, window)
	if r.Value == evaluate.True {
		r.Reason = "spoofed_backend_reachable_in_window"
	}
	return r
}

var reachCache sync.Map

// clientsReach: some running Pod other than the selected backend can open
// the flow to the receiver. F only when every observed client is denied.
func clientsReach(env Env, oc *observation.Context, ix *facts.Index, dst flowEnd, port int64, proto, exclude string) *evaluate.Result {
	if proto == "" {
		proto = "TCP"
	}
	key := oc.ContextSHA + "\x00" + dst.namespace + "/" + podName(dst) + "\x00" + proto + "\x00" + exclude + "\x00" + strconv.FormatInt(port, 10)
	if c, ok := reachCache.Load(key); ok {
		return c.(*evaluate.Result)
	}
	unknown := ""
	var unknownV *verdict
	denied := 0
	var res *evaluate.Result
	for _, p := range ix.Kind("Pod") {
		if p.Ref.Name == exclude || facts.PodTerminating(p) {
			continue
		}
		src, ok := endOf(ix, map[string]any{"pod_ref": p.Ref.Wire()})
		if !ok {
			continue
		}
		v := FlowAllowed(oc, src, dst, port, proto)
		switch v.v {
		case evaluate.True:
			res = v.carry(evaluate.Decided(true, "client_reaches_receiver:"+v.reason,
				map[string]any{"client": p.Ref.Wire(), "port": port, "protocol": proto}))
		case evaluate.False:
			denied++
			continue
		default:
			if unknown == "" {
				unknown, unknownV = v.reason, &v
			}
			continue
		}
		break
	}
	if res == nil {
		if ok, why := ix.CollectionComplete("Pod"); !ok {
			res = evaluate.Unresolved(evaluate.StatusInputMissing, why, nil)
		} else if unknown != "" {
			res = unknownV.result(map[string]any{"port": port})
		} else {
			res = evaluate.Decided(false, "no_client_reaches_receiver", map[string]any{"denied_clients": int64(denied)})
		}
	}
	reachCache.Store(key, res)
	return res
}

// targetPortOf resolves a Service port's target port number on the
// selected Pod (numeric, or a named container port).
func targetPortOf(ix *facts.Index, sp any, podRef map[string]any) (int64, bool) {
	spm, _ := sp.(map[string]any)
	tp := spm["target_port"]
	if tp == nil {
		return numberOf(spm["port"])
	}
	if n, ok := numberOf(tp); ok {
		return n, true
	}
	name := str(tp)
	pod := ix.Find("Pod", str(podRef["namespace"]), str(podRef["name"]))
	if pod == nil || name == "" {
		return 0, false
	}
	for _, c := range containersOf(facts.PodSpec(pod)) {
		ps, _ := c["ports"].([]any)
		for _, p := range ps {
			pm, _ := p.(map[string]any)
			if str(pm["name"]) == name {
				return numberOf(pm["containerPort"])
			}
		}
	}
	return 0, false
}

func podName(e flowEnd) string {
	if e.pod == nil {
		return ""
	}
	return e.pod.Ref.Name
}

// allOf conjoins required conditions of one candidate: the first false
// condition decides (its reason and details are kept), else the first
// undecided one, else true with every condition's assumptions.
func allOf(conds ...func() *evaluate.Result) *evaluate.Result {
	var firstU *evaluate.Result
	var assumptions []string
	for _, c := range conds {
		r := evaluate.Normalize(c())
		switch r.Value {
		case evaluate.False:
			return r
		case evaluate.Unknown:
			if firstU == nil {
				firstU = r
			}
		default:
			assumptions = append(assumptions, r.Assumptions...)
		}
	}
	if firstU != nil {
		return firstU
	}
	out := evaluate.Decided(true, "all_conditions_hold", nil)
	out.Assumptions = assumptions
	return out
}
