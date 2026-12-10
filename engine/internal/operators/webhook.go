package operators

import (
	"strings"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
)

func init() {
	Register("webhook.controlled", webhookControlled)
	Register("webhook.mutation_applied", webhookMutationApplied)
	Register("webhook.created", webhookCreated)
}

const (
	opPatchClientConfig = "patch_webhook_client_config"
	opControlBackend    = "control_webhook_backend"
	opCreateWebhook     = "create_admission_webhook"
)

// webhookCreated (KubeSeek-066..069): the actor creates a mutating webhook
// configuration that calls its own endpoint. RBAC must allow the create and
// no observed ValidatingAdmissionPolicy may reject it (webhooks are never
// called for webhook configurations); the attacker endpoint — served,
// reachable from the API server, trusted through the configuration's CA
// bundle — is not observable and is bridged only by the path's approved
// CONFIG_BRANCH_BACKEND_SUPPLY, as for a configuration patch
// (webhookControlled's CONFIG branch).
func webhookCreated(env Env, args map[string]any) *evaluate.Result {
	req, _ := args["request"].(map[string]any)
	if req == nil || str(req["operation"]) != opCreateWebhook || str(req["verb"]) != "create" {
		return evaluate.Unresolved(evaluate.StatusInputInvalid, "request_not_webhook_creation", nil)
	}
	st, _ := args["state"].(facts.State)
	ix := facts.IndexOf(ctxOf(env))
	actor := args["actor"]
	if _, ok := SubjectOf(actor); !ok {
		// a foothold holding only a network position sends no authenticated
		// request; its anonymous requests are the separate anonymous foothold
		return evaluate.Decided(false, "no_api_identity_held", nil)
	}
	r := evaluate.All([]evaluate.Lazy{
		{Eval: func() *evaluate.Result {
			return Call(env, "rbac.allowed", map[string]any{"subject": actor, "request": req, "state": st})
		}},
		{Eval: func() *evaluate.Result { return vapCheck(env, ix, req) }},
		{Eval: func() *evaluate.Result {
			d := map[string]any{"endpoint": "attacker-controlled", "configuration": req["name"]}
			if r := assumed(env, "CONFIG_BRANCH_BACKEND_SUPPLY", "attacker_webhook_backend_assumed", d); r != nil {
				return r
			}
			return evaluate.Unresolved(evaluate.StatusInputMissing, "attacker_webhook_backend_not_observed", d)
		}},
	})
	if r.Value == evaluate.True {
		r.Reason = "webhook_configuration_created"
	}
	return r
}

// controlledWebhookName names the webhook a control request takes
// over, "" when the request is not one.
func controlledWebhookName(req map[string]any) string {
	switch str(req["operation"]) {
	case opPatchClientConfig, opCreateWebhook:
		hooks := asList(get(req, "body", "webhooks"))
		if len(hooks) == 1 {
			hm, _ := hooks[0].(map[string]any)
			return str(hm["name"])
		}
	case opControlBackend:
		return str(get(req, "body", "webhook"))
	}
	return ""
}

// controlledInState: an earlier step of the candidate took over this
// webhook (configuration name + webhook name); its responses are the
// attacker's from then on.
func controlledInState(st facts.State, cfgName, hook string) bool {
	for _, req := range st.Applied {
		if n := controlledWebhookName(req); n != "" && n == hook && str(req["name"]) == cfgName {
			return true
		}
	}
	return false
}

// webhookControlled: the actor takes over one webhook by the
// proposal's branch (model-plan webhook_control_alternatives).
// CONFIG: RBAC must allow the configuration patch and no observed
// ValidatingAdmissionPolicy may reject it (webhooks are never called for
// webhook configurations); the attacker endpoint the patch points to —
// served, reachable from the API server, trusted through the patched CA
// bundle — is not observable and is bridged only by the path's approved
// CONFIG_BRANCH_BACKEND_SUPPLY. BACKEND: the actor already runs in a Ready
// backend Pod of the webhook's Service (its foothold); no assumption.
func webhookControlled(env Env, args map[string]any) *evaluate.Result {
	target, _ := args["target"].(map[string]any)
	req, _ := args["request"].(map[string]any)
	if target == nil || req == nil {
		return evaluate.Unresolved(evaluate.StatusInputInvalid, "webhook_control_argument_invalid", nil)
	}
	if n := controlledWebhookName(req); n != str(target["name"]) {
		return evaluate.Decided(false, "request_targets_other_webhook", map[string]any{"webhook": target["name"], "request_webhook": n})
	}
	st, _ := args["state"].(facts.State)
	oc := ctxOf(env)
	ix := facts.IndexOf(oc)
	switch str(req["operation"]) {
	case opPatchClientConfig:
		actor := args["actor"]
		if _, ok := SubjectOf(actor); !ok {
			// a foothold holding only a network position sends no
			// authenticated request (its anonymous requests are the
			// anonymous foothold), as discovery.go's API_QUERY
			return evaluate.Decided(false, "no_api_identity_held", nil)
		}
		ops := []evaluate.Lazy{
			{Eval: func() *evaluate.Result {
				return Call(env, "rbac.allowed", map[string]any{"subject": actor, "request": req, "state": st})
			}},
			{Eval: func() *evaluate.Result { return vapCheck(env, ix, req) }},
			{Eval: func() *evaluate.Result {
				d := map[string]any{"endpoint": "attacker-controlled", "webhook": target["name"]}
				if r := assumed(env, "CONFIG_BRANCH_BACKEND_SUPPLY", "attacker_webhook_backend_assumed", d); r != nil {
					return r
				}
				return evaluate.Unresolved(evaluate.StatusInputMissing, "attacker_webhook_backend_not_observed", d)
			}},
		}
		r := evaluate.All(ops)
		if r.Value == evaluate.True {
			r.Reason = "webhook_configuration_controlled"
		}
		return r
	case opControlBackend:
		svc, _ := get(req, "body", "service").(map[string]any)
		return backendControlled(ix, args["actor"], svc)
	}
	return evaluate.Unresolved(evaluate.StatusInputInvalid, "request_not_webhook_control", nil)
}

// backendControlled: one of the actor's footholds is a Ready Pod selected by
// the webhook Service, so the API server's calls reach code the actor runs.
func backendControlled(ix *facts.Index, actor any, svcRef map[string]any) *evaluate.Result {
	ns, name := str(svcRef["namespace"]), str(svcRef["name"])
	svc := ix.Find("Service", ns, name)
	if svc == nil {
		if ok, _ := ix.CollectionComplete("Service"); ok {
			return evaluate.Decided(false, "webhook_service_absent", map[string]any{"service": ns + "/" + name})
		}
		return evaluate.Unresolved(evaluate.StatusInputMissing, "webhook_service_not_observed", nil)
	}
	sel, _ := get(svc.Properties, "spec", "selector").(map[string]any)
	if len(sel) == 0 || isUnknownMarker(sel) {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "webhook_service_backends_not_selector_based", nil)
	}
	pods := footholdPods(actor)
	if len(pods) == 0 {
		return evaluate.Decided(false, "actor_runs_no_workload", nil)
	}
	undecided := ""
	for _, pr := range pods {
		if str(pr["namespace"]) != ns {
			continue
		}
		p := ix.Find("Pod", ns, str(pr["name"]))
		if p == nil || (str(pr["uid"]) != "" && p.Ref.UID != str(pr["uid"])) {
			undecided = "foothold_pod_not_observed"
			continue
		}
		if !SelectorMatches(map[string]any{"matchLabels": sel}, p.Labels) {
			continue
		}
		switch podIsReady(p) {
		case evaluate.True:
			return evaluate.Decided(true, "actor_runs_webhook_backend", map[string]any{"pod": p.Ref.Wire(), "service": svc.Ref.Wire()})
		case evaluate.Unknown:
			undecided = "foothold_readiness_not_observed"
		}
	}
	if undecided != "" {
		return evaluate.Unresolved(evaluate.StatusInputMissing, undecided, nil)
	}
	return evaluate.Decided(false, "actor_not_webhook_backend", map[string]any{"service": svc.Ref.Wire()})
}

// footholdPods: the Pod an actor runs in — the held workload of a
// declared capability subject or a Pod network position. A token
// held from outside the cluster runs in no Pod.
func footholdPods(actor any) []map[string]any {
	am, _ := actor.(map[string]any)
	var out []map[string]any
	for _, k := range []string{"foothold_pod_ref", "pod_ref"} {
		if pr, ok := am[k].(map[string]any); ok {
			out = append(out, pr)
		}
	}
	return out
}

// podIsReady reads the Ready condition of a Pod's observed status (the
// inventory object, else the supplement's CEL input object: facts.PodStatus).
func podIsReady(p *observation.Resource) evaluate.Value {
	return readyCondition(facts.PodStatus(p))
}

// readyCondition reads the Ready condition of a Pod or Node status object.
func readyCondition(status map[string]any) evaluate.Value {
	conds, ok := status["conditions"].([]any)
	if !ok {
		return evaluate.Unknown
	}
	for _, c := range conds {
		cm, _ := c.(map[string]any)
		if str(cm["type"]) == "Ready" {
			switch str(cm["status"]) {
			case "True":
				return evaluate.True
			case "False":
				return evaluate.False
			}
		}
	}
	return evaluate.Unknown
}

// webhookMutationApplied: the attacker-controlled mutating webhook is
// called for the intercepted request and the API server applies its patch:
// the webhook mutates, its rules, namespace and object selectors match the
// request (matchConditions are not evaluated: U), no other matching mutating
// admission (webhook or MutatingAdmissionPolicy) may change the result after
// it (their responses are opaque — never assumed), and the execution comes
// from the patched spec (it runs the injected container).
func webhookMutationApplied(env Env, args map[string]any) *evaluate.Result {
	hookRow, _ := args["webhook"].(map[string]any)
	req, _ := args["request"].(map[string]any)
	ctl, _ := args["control_request"].(map[string]any)
	if hookRow == nil || req == nil || ctl == nil {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "webhook_mutation_argument_unresolved", nil)
	}
	if hookRow["mutating"] != true {
		return evaluate.Decided(false, "webhook_not_mutating", map[string]any{"webhook": hookRow["name"]})
	}
	hookName := str(hookRow["name"])
	if controlledWebhookName(ctl) != hookName {
		return evaluate.Decided(false, "control_request_for_other_webhook", nil)
	}
	st, _ := args["state"].(facts.State)
	ix := facts.IndexOf(ctxOf(env))
	cfgName := str(get(hookRow, "configuration_ref", "name"))
	cfg := ix.Find("MutatingWebhookConfiguration", "", cfgName)
	if cfg == nil && str(ctl["operation"]) == opCreateWebhook {
		// a configuration an earlier step created (KubeSeek-066..069)
		cfg, _ = facts.FindInState(&facts.Env{Ctx: ctxOf(env), Index: ix, State: st},
			map[string]any{"kind": "MutatingWebhookConfiguration", "namespace": "", "name": cfgName})
	}
	hook := webhookOf(cfg, hookName)
	if hook == nil {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "webhook_not_observed", nil)
	}
	if v, why := webhookMatches(ix, st, hook, req); v != evaluate.True {
		if v == evaluate.False {
			return evaluate.Decided(false, "request_outside_webhook_scope:"+why, nil)
		}
		return evaluate.Unresolved(evaluate.StatusInputMissing, "webhook_match_undecided:"+why, nil)
	}
	if r := otherMutators(ix, st, req, cfgName, hookName); r != nil {
		return r
	}
	prop, _ := args["proposal"].(map[string]any)
	injected := str(prop["injected_container"])
	if injected == "" || len(asList(prop["patch"])) == 0 {
		return evaluate.Decided(false, "proposal_carries_no_patch", nil)
	}
	exec, ok := args["execution"].(map[string]any)
	if !ok {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "mutated_execution_unresolved", nil)
	}
	if str(get(exec, "container_ref", "name")) != injected {
		return evaluate.Decided(false, "execution_not_from_mutated_request", nil)
	}
	return evaluate.Decided(true, "webhook_mutation_applied", map[string]any{"webhook": hookName,
		"configuration": cfgName, "injected_container": injected})
}

// webhookOf finds a webhook of an observed configuration by name.
func webhookOf(cfg *observation.Resource, name string) map[string]any {
	if cfg == nil {
		return nil
	}
	for _, h := range asList(cfg.Properties["webhooks"]) {
		if hm, _ := h.(map[string]any); str(hm["name"]) == name {
			return hm
		}
	}
	return nil
}

// otherMutators: a matching mutating webhook the attacker does not control,
// or any MutatingAdmissionPolicy binding, may change the object after the
// attacker's patch.
func otherMutators(ix *facts.Index, st facts.State, req map[string]any, cfgName, hookName string) *evaluate.Result {
	if ok, why := ix.CollectionComplete("MutatingWebhookConfiguration"); !ok {
		return evaluate.Unresolved(evaluate.StatusInputMissing, why, nil)
	}
	for _, w := range ix.Kind("MutatingWebhookConfiguration") {
		for _, h := range asList(w.Properties["webhooks"]) {
			hm, _ := h.(map[string]any)
			n := str(hm["name"])
			if (w.Ref.Name == cfgName && n == hookName) || controlledInState(st, w.Ref.Name, n) {
				continue
			}
			if v, why := webhookMatches(ix, st, hm, req); v != evaluate.False {
				return evaluate.Unresolved(evaluate.StatusInputMissing, "other_mutating_webhook_may_modify:"+w.Ref.Name+"/"+n,
					map[string]any{"match": why})
			}
		}
	}
	ok, _ := ix.CollectionComplete("MutatingAdmissionPolicyBinding")
	if !ok {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "mutating_admission_policies_not_collected", nil)
	}
	// a binding changes the object only when both its policy's match
	// constraints and its own match resources select the request (as
	// mutationpolicy.go's other policies); a binding to a missing policy does
	// nothing
	for _, b := range ix.Kind("MutatingAdmissionPolicyBinding") {
		pn := str(get(b.Properties, "spec", "policyName"))
		p := ix.Find("MutatingAdmissionPolicy", "", pn)
		if p == nil {
			if ok, _ := ix.CollectionComplete("MutatingAdmissionPolicy"); ok {
				continue
			}
			return evaluate.Unresolved(evaluate.StatusInputMissing, "mutating_admission_policy_may_modify:"+pn, nil)
		}
		v1, _ := matchResourcesMatch(ix, st, asMap(get(p.Properties, "spec", "matchConstraints")), req)
		v2, _ := matchResourcesMatch(ix, st, asMap(get(b.Properties, "spec", "matchResources")), req)
		if v1 != evaluate.False && v2 != evaluate.False {
			return evaluate.Unresolved(evaluate.StatusInputMissing, "mutating_admission_policy_may_modify:"+pn, nil)
		}
	}
	return nil
}

var admissionOperation = map[string]string{"create": "CREATE", "update": "UPDATE", "patch": "UPDATE",
	"delete": "DELETE", "deletecollection": "DELETE"}

// webhookMatches decides whether the API server calls a webhook for a
// request: one rule matches the operation, group, version, resource and
// scope, the namespace selector matches the namespace's labels and the
// object selector the object's labels. matchConditions are not evaluated.
func webhookMatches(ix *facts.Index, st facts.State, hook, req map[string]any) (evaluate.Value, string) {
	if isUnknownMarker(hook) {
		return evaluate.Unknown, "webhook_spec_not_observed"
	}
	op := requestOperation(req)
	if op == "" {
		return evaluate.Unknown, "request_operation_unknown"
	}
	group, version, resource, sub, ns := str(req["api_group"]), str(req["api_version"]), str(req["resource"]), str(req["subresource"]), str(req["namespace"])
	if version == "" {
		version = servedVersion(group, resource)
	}
	// unobserved parts of the webhook decide nothing
	if _, isList := hook["rules"].([]any); hook["rules"] != nil && !isList {
		return evaluate.Unknown, "webhook_rules_not_observed"
	}
	for _, k := range []string{"namespaceSelector", "objectSelector", "matchConditions"} {
		if isUnknownMarker(hook[k]) {
			return evaluate.Unknown, "webhook_" + k + "_not_observed"
		}
	}
	matched, versionUnknown := false, false
	for _, r := range asList(hook["rules"]) {
		rm, _ := r.(map[string]any)
		if isUnknownMarker(rm) {
			return evaluate.Unknown, "webhook_rule_not_observed"
		}
		if !anyOf(strs(rm["operations"]), op) || !anyOf(strs(rm["apiGroups"]), group) || !resourceMatch(strs(rm["resources"]), resource, sub) {
			continue
		}
		switch scope := str(rm["scope"]); {
		case scope == "Namespaced" && ns == "", scope == "Cluster" && ns != "":
			continue
		}
		vs := strs(rm["apiVersions"])
		if !anyOf(vs, "*") {
			if version == "" {
				versionUnknown = true
				continue
			}
			if !anyOf(vs, version) && str(hook["matchPolicy"]) == "Exact" {
				continue
			}
			if !anyOf(vs, version) {
				versionUnknown = true // Equivalent: another version of the resource may match
				continue
			}
		}
		matched = true
		break
	}
	if !matched && !versionUnknown {
		return evaluate.False, "no_rule_matches"
	}
	// the API server calls the webhook only when a rule, the namespace
	// selector and the object selector all match: a selector that does not
	// match decides even when the rule's version is undecided
	if v, why := webhookSelectorsMatch(ix, st, hook, req, resource, ns); v != evaluate.True {
		return v, why
	}
	if !matched {
		return evaluate.Unknown, "rule_version_undecided"
	}
	if len(asList(hook["matchConditions"])) > 0 {
		return evaluate.Unknown, "match_conditions_not_evaluated"
	}
	return evaluate.True, "webhook_matches"
}

// servedVersion is the only version 1.33-1.37 serve for a resource of the
// stable groups a scenario request uses ("" when there are several or it is
// not listed): a request without api_version can only be that version.
func servedVersion(group, resource string) string {
	switch group + "/" + resource {
	case "/pods", "/services", "/configmaps", "/secrets", "/serviceaccounts", "/namespaces", "/nodes",
		"/persistentvolumeclaims", "/persistentvolumes", "/endpoints", "/events", "/replicationcontrollers",
		"/resourcequotas", "/limitranges",
		"apps/deployments", "apps/daemonsets", "apps/statefulsets", "apps/replicasets", "apps/controllerrevisions",
		"batch/jobs", "batch/cronjobs",
		"rbac.authorization.k8s.io/roles", "rbac.authorization.k8s.io/rolebindings",
		"rbac.authorization.k8s.io/clusterroles", "rbac.authorization.k8s.io/clusterrolebindings",
		"networking.k8s.io/networkpolicies",
		"admissionregistration.k8s.io/validatingwebhookconfigurations",
		"admissionregistration.k8s.io/mutatingwebhookconfigurations":
		return "v1"
	}
	return ""
}

// webhookSelectorsMatch applies a webhook's namespace and object selectors:
// either one that does not match decides False, even when the other is
// undecided.
func webhookSelectorsMatch(ix *facts.Index, st facts.State, hook, req map[string]any, resource, ns string) (evaluate.Value, string) {
	nsV, nsWhy := evaluate.True, ""
	if sel, ok := hook["namespaceSelector"].(map[string]any); ok && !selectsAll(sel) && ns != "" {
		nsV, nsWhy = func() (evaluate.Value, string) {
			if resource == "namespaces" {
				return evaluate.Unknown, "namespace_object_selector_not_modeled"
			}
			for _, a := range st.Applied {
				if str(a["resource"]) == "namespaces" && str(a["name"]) == ns {
					return evaluate.Unknown, "namespace_labels_changed_in_state"
				}
			}
			n := ix.Find("Namespace", "", ns)
			if n == nil {
				return evaluate.Unknown, "namespace_not_observed"
			}
			if !SelectorMatches(sel, n.Labels) {
				return evaluate.False, "namespace_selector_mismatch"
			}
			return evaluate.True, ""
		}()
	}
	objV, objWhy := evaluate.True, ""
	if sel, ok := hook["objectSelector"].(map[string]any); ok && !selectsAll(sel) {
		objV, objWhy = func() (evaluate.Value, string) {
			if str(req["verb"]) != "create" {
				return evaluate.Unknown, "object_selector_on_existing_object"
			}
			labels, _ := get(req, "body", "metadata", "labels").(map[string]any)
			if !SelectorMatches(sel, labels) {
				return evaluate.False, "object_selector_mismatch"
			}
			return evaluate.True, ""
		}()
	}
	switch {
	case nsV == evaluate.False:
		return nsV, nsWhy
	case objV == evaluate.False:
		return objV, objWhy
	case nsV == evaluate.Unknown:
		return nsV, nsWhy
	case objV == evaluate.Unknown:
		return objV, objWhy
	}
	return evaluate.True, "selectors_match"
}
func anyOf(list []string, v string) bool {
	for _, x := range list {
		if x == "*" || x == v {
			return true
		}
	}
	return false
}

// requestOperation is the admission operation of a request: CONNECT for the
// streaming subresources (exec, attach, portforward, proxy), otherwise by
// verb ("" when unknown).
func requestOperation(req map[string]any) string {
	switch str(req["subresource"]) {
	case "exec", "attach", "portforward", "proxy":
		return "CONNECT"
	}
	return admissionOperation[str(req["verb"])]
}

// resourceMatch follows the admission rule matcher: an entry splits into
// resource and subresource ("pods" has none); each part matches when it is
// "*" or equal. So "*" covers every resource without a subresource, "*/*"
// everything, and "pods/*" the pods resource itself and all of its
// subresources.
func resourceMatch(list []string, resource, sub string) bool {
	for _, x := range list {
		r, s, _ := strings.Cut(x, "/")
		if (r == "*" || r == resource) && (s == "*" || s == sub) {
			return true
		}
	}
	return false
}
