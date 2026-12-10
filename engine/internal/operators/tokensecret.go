package operators

import (
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
)

func init() {
	Register("serviceaccount.token_secret_controller", tokenSecretController)
	Register("credential.created_token_secret_access", createdTokenSecretAccess)
}

// tokenSecretController: the token controller of
// kube-controller-manager fills the attacker's Secret with a token of the
// ServiceAccount. The Secret must have type
// kubernetes.io/service-account-token, name the target ServiceAccount in
// its kubernetes.io/service-account.name annotation and live in its
// namespace. An observed conflict is F: the controller disabled in
// --controllers, or no --service-account-private-key-file (the controller
// does not start without a signing key). Whether the signing key matches a
// key the API server verifies is not observable: only the path's
// token_secret_controller scope gate (standard native controller
// behaviour) bridges it.
func tokenSecretController(env Env, args map[string]any) *evaluate.Result {
	secret, _ := get(args, "proposal", "bodies", "token_secret").(map[string]any)
	sa, _ := get(args, "proposal", "targets", "serviceaccount").(map[string]any)
	if secret == nil || sa == nil {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "token_secret_body_unresolved", nil)
	}
	switch {
	case str(secret["type"]) != "kubernetes.io/service-account-token":
		return evaluate.Decided(false, "secret_not_service_account_token_type", nil)
	case str(get(secret, "metadata", "annotations", "kubernetes.io/service-account.name")) != str(sa["name"]):
		return evaluate.Decided(false, "secret_names_other_serviceaccount", nil)
	case str(get(secret, "metadata", "namespace")) != str(sa["namespace"]):
		return evaluate.Decided(false, "secret_outside_serviceaccount_namespace", nil)
	}
	oc := ctxOf(env)
	if ix := facts.IndexOf(oc); ix.Find("ServiceAccount", str(sa["namespace"]), str(sa["name"])) == nil && sa["hypothetical"] != true {
		return absentObject(ix, "ServiceAccount", "serviceaccount_not_observed")
	}
	if v, _ := controllerEnabled(oc, "serviceaccount-token-controller", "serviceaccount-token"); v == evaluate.False {
		return evaluate.Decided(false, "token_controller_disabled", nil)
	}
	if opts, ok, _ := facts.OptionsOf(oc, facts.ControllerManager); ok && opts.State("service-account-private-key-file") == "ABSENT_IN_API" {
		return evaluate.Decided(false, "token_controller_without_signing_key", nil)
	}
	if gate(env, "token_secret_controller") {
		r := evaluate.Decided(true, "standard_token_controller_fills_secret", map[string]any{"basis": "SCOPE_GATE"})
		r.Assumptions = []string{"token_secret_controller"}
		return r
	}
	return evaluate.Unresolved(evaluate.StatusInputMissing, "token_controller_signing_profile_not_observed", nil)
}

// createdTokenSecretAccess: the operator receives the token the
// Secret holds — the Secret create is admitted (policies, webhooks), and
// the token is read back: secret_read by the get the chain sends (its RBAC
// is g01); pod_mount by a Pod that mounts the Secret, which admission must
// admit and some observed node must accept. A Secret create alone does not
// deliver the token value.
func createdTokenSecretAccess(env Env, args map[string]any) *evaluate.Result {
	b, _ := get(args, "proposal", "bodies").(map[string]any)
	secret, _ := b["token_secret"].(map[string]any)
	if secret == nil {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "token_secret_body_unresolved", nil)
	}
	st := args["before_state"]
	ns := str(get(secret, "metadata", "namespace"))
	create := func(resource string, body map[string]any) evaluate.Lazy {
		req := map[string]any{"verb": "create", "api_group": "", "api_version": "v1", "resource": resource, "subresource": "",
			"namespace": ns, "name": str(get(body, "metadata", "name")), "body": body}
		return evaluate.Lazy{Eval: func() *evaluate.Result { return admissionAllowed(env, map[string]any{"request": req, "state": st}) }}
	}
	ops := []evaluate.Lazy{create("secrets", secret)}
	reason := "token_secret_read_back"
	switch str(get(args, "proposal", "variant")) {
	case "secret_read":
	case "pod_mount":
		pod, _ := b["token_reader_pod"].(map[string]any)
		if pod == nil {
			return evaluate.Unresolved(evaluate.StatusInputMissing, "token_reader_pod_unresolved", nil)
		}
		ops = append(ops, create("pods", pod), evaluate.Lazy{Eval: func() *evaluate.Result { return readerPlaced(env, pod, st) }})
		reason = "token_secret_mounted_and_read"
	default:
		return evaluate.Unresolved(evaluate.StatusInputInvalid, "token_secret_variant_unknown", nil)
	}
	r := evaluate.All(ops)
	if r.Value == evaluate.True {
		r.Reason = reason
	}
	return r
}

// readerPlaced: some observed node accepts the reader Pod.
func readerPlaced(env Env, pod map[string]any, st any) *evaluate.Result {
	ix := facts.IndexOf(ctxOf(env))
	var ops []evaluate.Lazy
	for _, n := range ix.Kind("Node") {
		ref := n.Ref.Wire()
		ops = append(ops, evaluate.Lazy{Eval: func() *evaluate.Result {
			return Call(env, "scheduling.allowed", map[string]any{"proposal": map[string]any{"body": pod,
				"request": map[string]any{"resource": "pods", "verb": "create"}}, "nodes": []any{ref}, "state": st})
		}})
	}
	if len(ops) == 0 {
		if ok, why := ix.CollectionComplete("Node"); !ok {
			return evaluate.Unresolved(evaluate.StatusInputMissing, why, nil)
		}
		return evaluate.Decided(false, "no_node_observed", nil)
	}
	return evaluate.Any(ops)
}
