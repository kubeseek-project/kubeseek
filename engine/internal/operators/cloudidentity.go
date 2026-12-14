package operators

import (
	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
)

func init() {
	Register("cloud.web_identity_token_provided", cloudWebIdentityTokenProvided)
	Register("cloud.web_identity_token_readable", cloudWebIdentityTokenReadable)
	Register("cloud.web_identity_token_valid", cloudWebIdentityTokenValid)
}

// cloudWebIdentityTokenProvided verifies that a projected cloud web identity
// token is mounted into the specific execution container.
func cloudWebIdentityTokenProvided(env Env, args map[string]any) *evaluate.Result {
	cred, _ := args["credential"].(map[string]any)
	exec, _ := args["execution"].(map[string]any)
	if cred == nil || exec == nil {
		return evaluate.Unresolved(evaluate.StatusInputInvalid, "cloud_token_or_execution_argument_invalid", nil)
	}
	loc, _ := cred["location"].(map[string]any)
	if !SameRefLoose(refOf(loc["execution_ref"]), refOf(exec)) && !SameRefLoose(refOf(loc["execution_ref"]), refOf(exec["pod_ref"])) {
		return evaluate.Decided(false, "cloud_token_not_in_execution", nil)
	}
	if cname := str(loc["container_name"]); cname != "" {
		if ec := str(get(exec, "container_ref", "name")); ec != "" && ec != cname {
			return evaluate.Decided(false, "cloud_token_not_mounted_in_container", map[string]any{"expected_container": ec, "mounted_container": cname})
		}
	}
	if r := undecidedState(cred, "cloud_token_provided"); r != nil {
		return r
	}
	return evaluate.Decided(true, "cloud_web_identity_token_provided", map[string]any{
		"path":           loc["path"],
		"audience":       cred["audience"],
		"cloud_provider": cred["cloud_provider"],
		"mechanism":      cred["mechanism"],
		"cloud_identity": cred["cloud_identity"],
	})
}

// cloudWebIdentityTokenReadable verifies that code in the execution can read
// the projected web identity token file (projected volume default mode 0644).
// An observed Pod may restrict the mode: see cloudTokenReadBlocked.
func cloudWebIdentityTokenReadable(env Env, args map[string]any) *evaluate.Result {
	cred, _ := args["credential"].(map[string]any)
	exec, _ := args["execution"].(map[string]any)
	if cred == nil || exec == nil {
		return evaluate.Unresolved(evaluate.StatusInputInvalid, "cloud_token_or_execution_argument_invalid", nil)
	}
	if r := undecidedState(cred, "cloud_token_readable"); r != nil {
		return r
	}
	d := map[string]any{
		"audience":       cred["audience"],
		"cloud_identity": cred["cloud_identity"],
	}
	if r := cloudTokenReadBlocked(env, cred, d); r != nil {
		return r
	}
	return evaluate.Decided(true, "cloud_web_identity_token_readable_default_mode", d)
}

// cloudTokenReadBlocked: for a token an observed Pod mounts, the file mode
// the Pod sets may keep the container's process from reading it
// (facts.ProjectedTokenReadable): undecided, never refuted. A Pod the path
// creates uses the default mode. nil when readable; the basis goes to d.
func cloudTokenReadBlocked(env Env, cred, d map[string]any) *evaluate.Result {
	auth, _ := cred["authentication"].(map[string]any)
	loc, _ := cred["location"].(map[string]any)
	pref := refOf(auth["source_pod_ref"])
	if pref == nil {
		pref = refOf(loc["execution_ref"])
	}
	if pref == nil || cred["hypothetical"] == true {
		return nil
	}
	pod := facts.IndexOf(ctxOf(env)).Find("Pod", str(pref["namespace"]), str(pref["name"]))
	if pod == nil {
		return nil
	}
	ok, why, md := facts.ProjectedTokenReadable(facts.PodSpec(pod), str(loc["container_name"]), str(cred["audience"]))
	for k, v := range md {
		d[k] = v
	}
	if !ok {
		return evaluate.Unresolved(evaluate.StatusInputMissing, why, d)
	}
	d["token_file_mode_basis"] = why
	return nil
}

// cloudWebIdentityTokenValid verifies that the obtained or issued web identity
// token belongs to an existing ServiceAccount carrying a cloud identity
// binding and matches the adapter's required audience. For EKS IRSA it
// also decides the role's IAM trust policy, so a TRUE verdict claims the
// role (claim limit IAM_PERMISSIONS_NOT_EVALUATED); a mechanism without a
// trust evaluation claims the token only (IAM_TRUST_POLICY_NOT_EVALUATED).
func cloudWebIdentityTokenValid(env Env, args map[string]any) *evaluate.Result {
	cred, _ := args["credential"].(map[string]any)
	if cred == nil {
		return evaluate.Unresolved(evaluate.StatusInputInvalid, "cloud_token_argument_invalid", nil)
	}
	if r := undecidedState(cred, "cloud_token_valid"); r != nil {
		return r
	}
	sref, _ := cred["subject_ref"].(map[string]any)
	if sref == nil || str(sref["kind"]) != "ServiceAccount" {
		return evaluate.Decided(false, "cloud_token_subject_not_serviceaccount", nil)
	}
	ns, name := str(sref["namespace"]), str(sref["name"])
	if ns == "" || name == "" {
		return evaluate.Decided(false, "cloud_token_subject_incomplete", nil)
	}
	oc := ctxOf(env)
	ix := facts.IndexOf(oc)
	sa := ix.Find("ServiceAccount", ns, name)
	if sa == nil {
		if st, ok := stateOf(args, "state"); ok && st.Hypothetical {
			var known bool
			sa, known = facts.FindInState(&facts.Env{Ctx: oc, Index: ix, State: st},
				map[string]any{"kind": "ServiceAccount", "namespace": ns, "name": name})
			if sa == nil && !known {
				return evaluate.Unresolved(evaluate.StatusInputMissing, "serviceaccount_not_observed:state_objects_incomplete", nil)
			}
		}
		if sa == nil {
			return absentObject(ix, "ServiceAccount", "serviceaccount_not_observed")
		}
	}
	if uid := str(sref["uid"]); uid != "" && sa.Ref.UID != "" && uid != sa.Ref.UID {
		return evaluate.Decided(false, "cloud_token_serviceaccount_uid_mismatch", nil)
	}
	bindings := facts.CloudIdentityBindingsOf(oc, sa)
	if len(bindings) == 0 {
		return evaluate.Decided(false, "serviceaccount_has_no_cloud_identity_binding", nil)
	}
	binding := bindings[0]
	if cid := str(cred["cloud_identity"]); cid != "" {
		found := false
		for _, b := range bindings {
			if b.Identity == cid {
				binding, found = b, true
				break
			}
		}
		if !found {
			return evaluate.Decided(false, "cloud_token_identity_mismatch", map[string]any{
				"expected": binding.Identity,
				"got":      cid,
			})
		}
	}
	aud := str(cred["audience"])
	if aud == "" {
		if auth, ok := cred["authentication"].(map[string]any); ok {
			aud = str(auth["audience"])
		}
	}
	if aud != binding.Audience && aud != binding.AttackAudience() {
		return evaluate.Decided(false, "cloud_token_audience_mismatch", map[string]any{
			"expected": binding.Audience,
			"got":      aud,
		})
	}
	// the token's own audience is what STS checks (an attacker-made token
	// may carry another the role's OIDC provider lists)
	binding.Audience = aud
	details := map[string]any{
		"cloud_provider": binding.Provider,
		"mechanism":      binding.Mechanism,
		"cloud_identity": binding.Identity,
		"audience":       binding.Audience,
		"claim_limit":    "IAM_TRUST_POLICY_NOT_EVALUATED",
		"verification":   "unverified_on_live_eks",
	}
	if binding.Mechanism == "eks_irsa" {
		verdict, tDetails := EvaluateIRSATrustPolicy(oc, ns, name, binding.Identity, aud)
		details["trust_policy"] = string(verdict)
		switch verdict {
		case TrustAllowed:
			details["claim_limit"] = "IAM_PERMISSIONS_NOT_EVALUATED"
			details["trust_policy_details"] = tDetails
			if !binding.TrustOnly {
				return evaluate.Decided(true, "cloud_web_identity_token_and_trust_policy_valid", details)
			}
			// the ServiceAccount does not name the role: only the trust
			// policy binds it, and narrowing the policy to the subjects
			// that name the role refutes this step
			details["binding"] = "trust_policy_only"
			r := evaluate.Decided(true, "cloud_iam_trust_policy_allows_unnamed_serviceaccount", details)
			r.Enablers = &evaluate.Enablers{List: []*evaluate.Enabler{iamTrustEnabler(oc, binding, tDetails)}}
			return r
		case TrustDenied:
			details["trust_policy_details"] = tDetails
			return evaluate.Decided(false, "cloud_iam_trust_policy_denied", details)
		case TrustUnknown:
			// Once the trust policy is read the step claims the role, as
			// TrustDenied refuting it shows; an undecided policy is unknown.
			details["trust_policy_details"] = tDetails
			return evaluate.Unresolved(evaluate.StatusInputMissing, "cloud_iam_trust_policy_unknown", details)
		}
	}
	return evaluate.Decided(true, "cloud_web_identity_token_valid", details)
}

// iamTrustEnabler is the fix point of a role reached only through its
// trust policy: the policy narrowed to the subjects of the ServiceAccounts
// that name the role (with the audience fixed) no longer allows the token.
// One key per role: the same narrowing cuts every ServiceAccount the
// policy binds without naming the role.
func iamTrustEnabler(oc *observation.Context, b facts.CloudIdentityBinding, trust map[string]any) *evaluate.Enabler {
	sub := str(trust["subject"])
	intended := facts.IRSARoleSubjects(oc, b.Identity)
	subjects := make([]any, len(intended))
	for i, s := range intended {
		subjects[i] = s
	}
	return &evaluate.Enabler{
		Kind:    "CLOUD_IAM_TRUST",
		Key:     "CLOUD_IAM_TRUST|" + b.Identity,
		Objects: []map[string]any{{"kind": "IAMRole", "name": b.Identity}},
		Detail: map[string]any{
			"oidc_provider_arn": str(trust["oidc_provider_arn"]),
			"audience":          b.Audience,
			"intended_subjects": subjects,
		},
		Request: "sts:AssumeRoleWithWebIdentity " + sub + " -> " + b.Identity,
		Fix:     "narrow_iam_trust_policy",
	}
}
