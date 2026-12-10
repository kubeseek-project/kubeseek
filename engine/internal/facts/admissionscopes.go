package facts

func init() { Register("facts.admission_namespace_scopes", admissionNamespaceScopes) }

// admissionNamespaceScopes (KubeSeek-038): the namespace scope of each
// admission policy binding and webhook that leaves namespaces out — the
// namespaceSelector of a ValidatingAdmissionPolicyBinding's matchResources
// (the policy's matchConstraints selector when the binding sets none) and
// of each validating and mutating webhook. A scope that selects every
// namespace excludes none and is not listed.
func admissionNamespaceScopes(env *Env) Result {
	var rows []map[string]any
	complete, reason := true, ""
	need := func(kind string) {
		if ok, why := env.Index.CollectionComplete(kind); !ok {
			complete, reason = false, why
		}
	}
	add := func(ref map[string]any, sel any, extra map[string]any) {
		sm, ok := sel.(map[string]any)
		if !ok || selectsEverything(sm) {
			return
		}
		row := map[string]any{"kind": "AdmissionNamespaceScope", "resource_ref": ref, "namespace_selector": sm}
		for k, v := range extra {
			row[k] = v
		}
		rows = append(rows, row)
	}
	need("ValidatingAdmissionPolicyBinding")
	need("ValidatingAdmissionPolicy")
	for _, b := range env.Index.Kind("ValidatingAdmissionPolicyBinding") {
		spec, _ := get(b.Properties, "spec").(map[string]any)
		sel := get(spec, "matchResources", "namespaceSelector")
		policy := strOf(spec["policyName"])
		if sel == nil {
			if p := env.Index.Find("ValidatingAdmissionPolicy", "", policy); p != nil {
				sel = get(p.Properties, "spec", "matchConstraints", "namespaceSelector")
			}
		}
		add(Ref(b), sel, map[string]any{"policy_name": policy})
	}
	for _, kind := range []string{"ValidatingWebhookConfiguration", "MutatingWebhookConfiguration"} {
		need(kind)
		for _, c := range env.Index.Kind(kind) {
			hooks, _ := get(c.Properties, "webhooks").([]any)
			for _, h := range hooks {
				hm, _ := h.(map[string]any)
				add(Ref(c), hm["namespaceSelector"], map[string]any{"webhook": strOf(hm["name"])})
			}
		}
	}
	if !complete {
		return Incomplete("INPUT_MISSING", reason, rows...)
	}
	return Complete(rows...)
}

// selectsEverything: a nil or empty label selector selects every object.
func selectsEverything(sel map[string]any) bool {
	ml, _ := sel["matchLabels"].(map[string]any)
	ex, _ := sel["matchExpressions"].([]any)
	return len(ml) == 0 && len(ex) == 0
}

// withExceptionScopes (KubeSeek-038): a workload proposal that relies on an
// admission scope leaving its namespace out names that scope; one variant
// per scope that leaves a namespace out.
func withExceptionScopes(env *Env, res Result) Result {
	scopes := admissionNamespaceScopes(env)
	var rows []map[string]any
	for _, r := range res.Rows {
		for _, s := range scopes.Rows {
			p := map[string]any{}
			for k, v := range r {
				p[k] = v
			}
			p["exception_binding_ref"] = s["resource_ref"]
			rows = append(rows, p)
		}
	}
	if !res.Complete {
		return Incomplete(res.Status, res.Reason, rows...)
	}
	if !scopes.Complete {
		return Incomplete(scopes.Status, scopes.Reason, rows...)
	}
	return Complete(rows...)
}
