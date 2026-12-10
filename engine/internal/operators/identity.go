package operators

import (
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
	"net"
	"strings"
)

func init() {
	Register("identity.usable", identityUsable)
	Register("api.reachable", apiReachable)
}

// GateEnv exposes the scope gates of the path under evaluation and whether
// the active model may apply general semantic policies.
type GateEnv interface {
	ContextEnv
	ScopeGate(name string) bool
}

func gate(env Env, name string) bool {
	if g, ok := env.(GateEnv); ok {
		return g.ScopeGate(name)
	}
	return false
}

// identityUsable: the actor can authenticate as the subject.
func identityUsable(env Env, args map[string]any) *evaluate.Result {
	r := identityUsableOn(env, args)
	// the decision reads the actor and the subject only (the request and
	// evidence arguments are not used): a non-T or F result covers every
	// candidate with the same identities, not just this request
	r.DependsOn = []string{"actor", "subject"}
	return r
}

func identityUsableOn(env Env, args map[string]any) *evaluate.Result {
	actor, _ := args["actor"].(map[string]any)
	subject, _ := args["subject"].(map[string]any)
	if actor == nil || subject == nil {
		return evaluate.Unresolved(evaluate.StatusInputInvalid, "identity_argument_invalid", nil)
	}
	as, ok1 := SubjectOf(actor)
	ss, ok2 := SubjectOf(subject)
	if !ok1 || !ok2 {
		return evaluate.Unresolved(evaluate.StatusInputInvalid, "identity_argument_invalid", nil)
	}
	auth, _ := subject["authentication"].(map[string]any)
	if str(auth["mode"]) == "IMPERSONATION" && as.User == ss.User {
		// requests of an impersonated identity are sent with the
		// original identity's credential (the impersonation itself was
		// authorized by the step that took the identity on; the
		// impersonated user need not exist)
		orig, ok := auth["original_identity"].(map[string]any)
		if !ok {
			return evaluate.Unresolved(evaluate.StatusInputInvalid, "impersonation_original_identity_missing", nil)
		}
		r := identityUsable(env, map[string]any{"actor": orig, "subject": orig, "evidence": orig["authentication"],
			"request": args["request"], "state": args["state"]})
		if r.Value == evaluate.True {
			r = evaluate.Decided(true, "identity_usable_through_impersonation", map[string]any{"subject": ss.User})
		}
		return r
	}
	if inner, ok := auth["credential"].(map[string]any); ok {
		// authentication backed by a credential obtained earlier
		if ia, ok := inner["authentication"].(map[string]any); ok {
			auth = ia
		}
	}
	details := map[string]any{"subject": ss.User}
	obtained := auth["obtained"] == true // a credential captured earlier in this candidate
	if ss.User != as.User && !ss.Anonymous && !obtained {
		// the foothold holds only its own token
		return evaluate.Decided(false, "identity_not_held_by_actor", details)
	}
	if auth == nil {
		if ss.User == as.User {
			auth, _ = actor["authentication"].(map[string]any)
		}
	}
	if auth == nil {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "authentication_evidence_missing", details)
	}
	if ss.Anonymous && str(auth["state"]) == "" && (str(auth["mode"]) == "ANONYMOUS" || str(auth["kind"]) == "ANONYMOUS") {
		// an anonymous identity a step derived (mode ANONYMOUS, no state of
		// its own) is usable exactly when the API server accepts anonymous
		// requests
		oc := ctxOf(env)
		st, ev := facts.AnonymousState(&facts.Env{Ctx: oc, Index: facts.IndexOf(oc)})
		a := make(map[string]any, len(auth)+2)
		for k, v := range auth {
			a[k] = v
		}
		a["state"], a["evidence"] = st, ev
		auth = a
	}
	switch str(auth["state"]) {
	case "OBSERVED", "ENABLED", "STANDARD":
	case "DISABLED":
		return evaluate.Decided(false, "anonymous_authentication_disabled", details)
	default:
		return evaluate.Unresolved(evaluate.StatusInputMissing, "authentication_unresolved:"+str(auth["evidence"]), details)
	}
	if ss.SAName != "" && str(auth["kind"]) != "X509_CLIENT_CERTIFICATE" {
		// a ServiceAccount token authenticates only while the ServiceAccount
		// exists. Users authenticated by OIDC,
		// static or webhook tokens need no API object, and a client
		// certificate neither; a ServiceAccount created in the
		// hypothetical state has no uid yet.
		ref, _ := subject["resource_ref"].(map[string]any)
		if str(ref["uid"]) == "" && subject["hypothetical"] != true {
			if r := serviceAccountAbsent(env, args, ss.SANS, ss.SAName, "serviceaccount_not_observed"); r != nil {
				if r.Value == evaluate.Unknown && strings.HasPrefix(r.Reason, "serviceaccount_not_observed:collection_incomplete") {
					r = evaluate.Unresolved(evaluate.StatusInputMissing, "serviceaccount_collection_incomplete", nil)
				}
				r.Details = details
				return r
			}
		}
	}
	details["authentication"] = auth
	r := evaluate.Decided(true, "identity_usable", details)
	r.Enablers = tokenExposureEnablers(env, auth) // fix points: an automounted token
	return r
}

// apiReachable: the request can reach the API server from the
// source position.
func apiReachable(env Env, args map[string]any) *evaluate.Result {
	src, _ := args["source"].(map[string]any)
	if src == nil {
		return evaluate.Unresolved(evaluate.StatusInputInvalid, "source_argument_invalid", nil)
	}
	oc := ctxOf(env)
	switch str(src["kind"]) {
	case "EXTERNAL":
		// record the scope gate that actually holds for the path
		for _, g := range []string{"STANDARD_API_CONNECTIVITY", "API_NETWORK_SCOPE"} {
			if gate(env, g) {
				r := evaluate.Decided(true, "api_reachable_standard_connectivity", map[string]any{"basis": "SCOPE_GATE:" + g})
				r.Assumptions = []string{g}
				return r
			}
		}
		return evaluate.Unresolved(evaluate.StatusInputMissing, "external_api_exposure_not_observed", nil)
	case "POD_NETWORK":
		ix := facts.IndexOf(oc)
		srcEnd, ok := endOf(ix, src)
		if !ok {
			return evaluate.Unresolved(evaluate.StatusInputInvalid, "source_pod_not_observed", nil)
		}
		ip, port, ok := apiEndpoint(ix)
		if !ok {
			return evaluate.Unresolved(evaluate.StatusInputMissing, "apiserver_endpoint_not_observed", nil)
		}
		dst := flowEnd{external: false, nodeTarget: true, ip: ip}
		v := FlowAllowed(oc, srcEnd, dst, port, "TCP")
		return v.result(map[string]any{"endpoint": ip.String(), "port": port, "basis": "POLICY_AFTER_SERVICE_DNAT"})
	}
	return evaluate.Unresolved(evaluate.StatusInputInvalid, "source_kind_unsupported:"+str(src["kind"]), nil)
}

func podLabels(ix *facts.Index, ref map[string]any) map[string]any {
	if p := ix.Find("Pod", str(ref["namespace"]), str(ref["name"])); p != nil {
		return p.Labels
	}
	return nil
}

// restrictsEgress reports whether a NetworkPolicy selects the pod and
// declares the Egress policy type.
func restrictsEgress(props map[string]any, labels map[string]any) bool {
	spec, _ := props["spec"].(map[string]any)
	types := strs(spec["policyTypes"])
	if !has(types, "Egress") {
		return false
	}
	sel, _ := spec["podSelector"].(map[string]any)
	return SelectorMatches(sel, labels)
}

// SelectorMatches implements metav1.LabelSelector matching.
func SelectorMatches(sel map[string]any, labels map[string]any) bool {
	if sel == nil {
		return false
	}
	ml, _ := sel["matchLabels"].(map[string]any)
	for k, v := range ml {
		if labels[k] != v {
			return false
		}
	}
	exprs, _ := sel["matchExpressions"].([]any)
	for _, e := range exprs {
		em, _ := e.(map[string]any)
		key, op := str(em["key"]), str(em["operator"])
		vals := strs(em["values"])
		lv, present := labels[key]
		switch op {
		case "In":
			if !present || !has(vals, str(lv)) {
				return false
			}
		case "NotIn":
			if present && has(vals, str(lv)) {
				return false
			}
		case "Exists":
			if !present {
				return false
			}
		case "DoesNotExist":
			if present {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// apiEndpoint returns the API server endpoint (default/kubernetes).
func apiEndpoint(ix *facts.Index) (net.IP, int64, bool) {
	ep := ix.Find("Endpoints", "default", "kubernetes")
	if ep == nil {
		return nil, 0, false
	}
	subsets, _ := ep.Properties["subsets"].([]any)
	for _, s := range subsets {
		sm, _ := s.(map[string]any)
		addrs, _ := sm["addresses"].([]any)
		ports, _ := sm["ports"].([]any)
		if len(addrs) == 0 || len(ports) == 0 {
			continue
		}
		ip := net.ParseIP(str(addrs[0].(map[string]any)["ip"]))
		port, ok := numberOf(ports[0].(map[string]any)["port"])
		if ip != nil && ok {
			return ip, port, true
		}
	}
	return nil, 0, false
}
