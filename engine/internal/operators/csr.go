package operators

import (
	"strings"

	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
)

func init() { Register("csr.issuance_allowed", csrIssuanceAllowed) }

// csrIssuanceAllowed: the actor obtains a client certificate for the
// chosen subject through a CSR for kubernetes.io/kube-apiserver-client.
//   - RBAC: create the CSR, update its approval subresource and approve
//     the signer (signers resource, name signerName or "<domain>/*"), as the
//     CertificateApproval admission plugin requires.
//   - Admission: CertificateSubjectRestriction (default on) rejects a
//     system:masters subject for this signer; policies and webhooks on the
//     create.
//   - Signing: kube-controller-manager's csrsigning controller signs with
//     --cluster-signing-cert-file or the signer-specific file; both observed
//     absent or the controller disabled is F; unobserved is bridged only by
//     the path's CSR_SIGNING_CONFIG.
//   - Trust: the API server authenticates client certificates against
//     --client-ca-file; observed absent is F, the same file as the signing
//     certificate is T, anything else is bridged only by CLIENT_CA_TRUST.
func csrIssuanceAllowed(env Env, args map[string]any) *evaluate.Result {
	req, _ := args["request"].(map[string]any)
	approval, _ := args["approval"].(map[string]any)
	subj, _ := args["subject"].(map[string]any)
	if req == nil || approval == nil || subj == nil {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "csr_requests_unresolved", nil)
	}
	signer := str(get(req, "body", "spec", "signerName"))
	if signer != facts.ClientSigner {
		return evaluate.Unresolved(evaluate.StatusEngineUnsupported, "csr_signer_not_modelled:"+signer, nil)
	}
	usages := strs(get(req, "body", "spec", "usages"))
	if !has(usages, "client auth") {
		return evaluate.Decided(false, "csr_without_client_auth_usage", nil)
	}
	actor, st := args["actor"], args["state"]
	oc := ctxOf(env)
	ix := facts.IndexOf(oc)
	fst, _ := st.(facts.State)
	rbac := func(r map[string]any) evaluate.Lazy {
		return evaluate.Lazy{Eval: func() *evaluate.Result {
			return Call(env, "rbac.allowed", map[string]any{"subject": actor, "request": r, "state": st})
		}}
	}
	approve := func(name string) evaluate.Lazy {
		return rbac(map[string]any{"verb": "approve", "api_group": "certificates.k8s.io", "resource": "signers", "subresource": "",
			"namespace": "", "name": name})
	}
	domain, _, _ := strings.Cut(signer, "/")
	// the signer writes status.certificate asynchronously after approval:
	// neither the create nor the approval response carries it, so the actor
	// must read the CSR back (get by name, or list/watch)
	csrName := str(req["name"])
	if csrName == "" {
		csrName = str(get(req, "body", "metadata", "name"))
	}
	read := func(verb, name string) evaluate.Lazy {
		return rbac(map[string]any{"verb": verb, "api_group": "certificates.k8s.io", "resource": "certificatesigningrequests",
			"subresource": "", "namespace": "", "name": name})
	}
	ops := []evaluate.Lazy{
		rbac(req), rbac(approval),
		{Eval: func() *evaluate.Result { return evaluate.Any([]evaluate.Lazy{approve(signer), approve(domain + "/*")}) }},
		{Eval: func() *evaluate.Result {
			r := evaluate.Any([]evaluate.Lazy{read("get", csrName), read("list", ""), read("watch", "")})
			if r.Value == evaluate.False {
				r.Reason = "issued_certificate_not_readable"
			}
			return r
		}},
		{Eval: func() *evaluate.Result {
			for _, g := range strs(subj["groups"]) {
				if g != "system:masters" {
					continue
				}
				r := withAdmissionPlugin(env, oc, "CertificateSubjectRestriction", true, func(ps pluginState) *evaluate.Result {
					switch {
					case !ps.known:
						return evaluate.Unresolved(evaluate.StatusInputMissing, "certificate_subject_restriction_not_observed:"+ps.why, nil)
					case ps.on:
						return evaluate.Decided(false, "system_masters_subject_restricted", nil)
					}
					return evaluate.Decided(true, "subject_not_restricted", nil)
				})
				if r.Value != evaluate.True {
					return r
				}
			}
			return evaluate.Decided(true, "subject_not_restricted", nil)
		}},
		{Eval: func() *evaluate.Result {
			if changed := admissionObjectChanged(fst); changed != "" {
				return evaluate.Unresolved(evaluate.StatusInputMissing, "admission_configuration_changed_in_state:"+changed, nil)
			}
			// admission runs for the create and for the approval subresource
			// update
			return evaluate.All([]evaluate.Lazy{{Eval: func() *evaluate.Result { return vapCheck(env, ix, req) }},
				{Eval: func() *evaluate.Result { return webhookCheck(ix, fst, req) }},
				{Eval: func() *evaluate.Result { return vapCheck(env, ix, approval) }},
				{Eval: func() *evaluate.Result { return webhookCheck(ix, fst, approval) }}})
		}},
		{Eval: func() *evaluate.Result { return csrSigning(env) }},
		{Eval: func() *evaluate.Result { return clientCATrust(env) }},
	}
	r := evaluate.All(ops)
	if r.Value == evaluate.True {
		r.Reason = "client_certificate_issuable"
	}
	return r
}

func signingCertFile(env Env) (string, evaluate.Value, string) {
	opts, ok, why := facts.OptionsOf(ctxOf(env), facts.ControllerManager)
	if !ok {
		return "", evaluate.Unknown, why
	}
	if v, _ := controllerEnabled(ctxOf(env), "certificatesigningrequest-signing-controller", "csrsigning"); v == evaluate.False {
		return "", evaluate.False, "csr_signing_controller_disabled"
	}
	unknown := false
	for _, k := range []string{"cluster-signing-kube-apiserver-client-cert-file", "cluster-signing-cert-file"} {
		switch opts.State(k) {
		case "PRESENT":
			return str(opts.Options[k]), evaluate.True, ""
		case "ABSENT_IN_API":
		default:
			unknown = true
		}
	}
	if unknown {
		return "", evaluate.Unknown, "cluster_signing_options_not_observed"
	}
	return "", evaluate.False, "client_signer_not_configured"
}

func csrSigning(env Env) *evaluate.Result {
	_, v, why := signingCertFile(env)
	switch v {
	case evaluate.True:
		return evaluate.Decided(true, "client_signer_configured", nil)
	case evaluate.False:
		return evaluate.Decided(false, why, nil)
	}
	if r := assumed(env, "CSR_SIGNING_CONFIG", "client_signer_assumed", map[string]any{"missing": why}); r != nil {
		return r
	}
	return evaluate.Unresolved(evaluate.StatusInputMissing, "client_signer_not_observed:"+why, nil)
}

func clientCATrust(env Env) *evaluate.Result {
	signFile, sv, _ := signingCertFile(env)
	opts, ok, why := facts.OptionsOf(ctxOf(env), facts.APIServer)
	if ok {
		switch opts.State("client-ca-file") {
		case "ABSENT_IN_API":
			return evaluate.Decided(false, "apiserver_client_certificate_auth_disabled", nil)
		case "PRESENT":
			if sv == evaluate.True && str(opts.Options["client-ca-file"]) == signFile {
				return evaluate.Decided(true, "client_ca_is_signing_ca", map[string]any{"file": signFile})
			}
			why = "client_ca_differs_from_signing_ca"
		default:
			why = "client_ca_file_not_observed"
		}
	}
	if r := assumed(env, "CLIENT_CA_TRUST", "client_ca_trust_assumed", map[string]any{"missing": why}); r != nil {
		return r
	}
	return evaluate.Unresolved(evaluate.StatusInputMissing, "client_ca_trust_not_observed:"+why, nil)
}
