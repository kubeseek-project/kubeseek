package facts

import (
	"sort"
	"strings"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

const (
	// EKS IRSA ServiceAccount annotation (allow-listed in collector).
	eksIRSARoleARNAnnotation = "eks.amazonaws.com/role-arn"
	// Default STS audience for EKS IRSA web identity tokens (AWS documentation).
	eksIRSADefaultAudience  = "sts.amazonaws.com"
	eksIRSADefaultMountPath = "/var/run/secrets/eks.amazonaws.com/serviceaccount"
	cloudTokenVolumeName    = "kubeseek-cloud-web-identity"
)

func init() {
	Register("facts.cloud_identity_bindings", cloudIdentityBindings)
	Register("facts.cloud_web_identity_tokens", cloudWebIdentityTokens)
	Register("facts.issued_cloud_web_identity_tokens", issuedCloudWebIdentityTokens)
	generators["issue_cloud_web_identity_token"] = issueCloudWebIdentityToken
	generators["create_pod_with_cloud_sa"] = createWithCloudSA("create_pod_with_cloud_sa", []workloadKind{kindPod})
	generators["create_controller_with_cloud_sa"] = createWithCloudSA("create_controller_with_cloud_sa", controllerKinds)
}

// CloudIdentityBinding describes a provider-neutral cloud identity attached
// to a Kubernetes ServiceAccount. Provider-specific annotation or API rules
// live in CloudIdentityBindingOf so scenarios and operators stay provider-neutral.
type CloudIdentityBinding struct {
	Provider      string // aws, gce, azure
	Mechanism     string // eks_irsa, ...
	Identity      string // e.g. IAM role ARN
	Audience      string // OIDC web identity token audience
	MountPath     string // standard projected token mount directory
	AnnotationKey string // observed annotation key (when annotation-based)
	// AttackerAudience: the audience of a token the attacker makes
	// (TokenRequest, a projected volume in its own Pod), one the trust policy
	// accepts; empty means Audience. Tokens already mounted keep Audience.
	AttackerAudience string
	// TrustOnly: the ServiceAccount does not name the identity; only the
	// identity's trust policy lets the ServiceAccount's token assume it.
	TrustOnly bool
}

// AttackAudience is the audience of a token the attacker makes.
func (b CloudIdentityBinding) AttackAudience() string {
	if b.AttackerAudience != "" {
		return b.AttackerAudience
	}
	return b.Audience
}

// attacking: the binding as an attacker-made token carries it.
func (b CloudIdentityBinding) attacking() CloudIdentityBinding {
	b.Audience = b.AttackAudience()
	return b
}

// IRSAAudiences lists the audiences an attacker-made web identity token may
// carry for a role (the operators package sets it from the collected IAM
// OIDC provider).
var IRSAAudiences func(oc *observation.Context, roleARN string) []string

func irsaAudiencesOf(oc *observation.Context, roleARN string) []string {
	if IRSAAudiences == nil {
		return []string{eksIRSADefaultAudience}
	}
	return IRSAAudiences(oc, roleARN)
}

// IRSATrustAllowsAnyAudience: the first attacker audience with which the
// trust policy of roleARN lets ServiceAccount ns/name assume it.
func IRSATrustAllowsAnyAudience(oc *observation.Context, ns, name, roleARN string) (string, bool) {
	if IRSATrustAllows == nil {
		return "", false
	}
	for _, aud := range irsaAudiencesOf(oc, roleARN) {
		if IRSATrustAllows(oc, ns, name, roleARN, aud) {
			return aud, true
		}
	}
	return "", false
}

// IRSATrustAllows reports whether the decided IAM trust policy of a
// collected role lets the web identity token of ServiceAccount ns/name
// with the audience assume the role (false when denied or undecided). The
// operators package, which owns the IAM policy evaluation, sets it.
var IRSATrustAllows func(oc *observation.Context, ns, name, roleARN, audience string) bool

// CloudIdentityBindingsOf lists the cloud identities the web identity token
// of a ServiceAccount can assume: the one the ServiceAccount names first,
// then, for EKS IRSA, every collected IAM role whose trust policy allows
// the ServiceAccount although it does not name the role (TrustOnly, by
// ARN). STS reads only the trust policy's conditions, not the annotation,
// so a token of such a ServiceAccount assumes the role too. A role whose
// trust policy is undecided is left out.
func CloudIdentityBindingsOf(oc *observation.Context, sa *observation.Resource) []CloudIdentityBinding {
	if sa == nil {
		return nil
	}
	var out []CloudIdentityBinding
	named := ""
	if b, ok := CloudIdentityBindingOf(sa); ok {
		if b.Mechanism == "eks_irsa" {
			// the token the attacker makes may carry another audience the
			// role's OIDC provider lists and its trust policy accepts
			if aud, ok := IRSATrustAllowsAnyAudience(oc, sa.Ref.Namespace, sa.Ref.Name, b.Identity); ok {
				b.AttackerAudience = aud
			}
		}
		out = append(out, b)
		named = b.Identity
	}
	for _, b := range trustOnlyBindings(oc, sa.Ref.Namespace, sa.Ref.Name) {
		if b.Identity != named {
			out = append(out, b)
		}
	}
	return out
}

// trustOnlyBindings: the collected IAM roles whose trust policy allows the
// IRSA token of ServiceAccount ns/name (memoized per context).
func trustOnlyBindings(oc *observation.Context, ns, name string) []CloudIdentityBinding {
	if oc == nil || oc.AWSSupplement == nil || len(oc.AWSSupplement.IAMRoles) == 0 || IRSATrustAllows == nil {
		return nil
	}
	ix := IndexOf(oc)
	key := ns + "/" + name
	ix.cloudMu.Lock()
	if bs, ok := ix.trustOnly[key]; ok {
		ix.cloudMu.Unlock()
		return bs
	}
	ix.cloudMu.Unlock()
	roles := append([]observation.AWSIAMRole(nil), oc.AWSSupplement.IAMRoles...)
	sort.Slice(roles, func(i, j int) bool { return roles[i].ARN < roles[j].ARN })
	var bs []CloudIdentityBinding
	for _, r := range roles {
		if r.ARN == "" {
			continue
		}
		aud, ok := IRSATrustAllowsAnyAudience(oc, ns, name, r.ARN)
		if !ok {
			continue
		}
		bs = append(bs, CloudIdentityBinding{
			Provider:  "aws",
			Mechanism: "eks_irsa",
			Identity:  r.ARN,
			Audience:  aud,
			MountPath: eksIRSADefaultMountPath,
			TrustOnly: true,
		})
	}
	ix.cloudMu.Lock()
	if ix.trustOnly == nil {
		ix.trustOnly = map[string][]CloudIdentityBinding{}
	}
	ix.trustOnly[key] = bs
	ix.cloudMu.Unlock()
	return bs
}

// IRSARoleSubjects lists the subjects (system:serviceaccount:<ns>:<name>)
// of the observed ServiceAccounts that name the role in their IRSA
// annotation, sorted: the subjects its trust policy is meant to allow.
func IRSARoleSubjects(oc *observation.Context, roleARN string) []string {
	ix := IndexOf(oc)
	ix.cloudMu.Lock()
	defer ix.cloudMu.Unlock()
	if ix.roleAnnotators == nil {
		ix.roleAnnotators = map[string][]string{}
		for _, sa := range ix.Kind("ServiceAccount") {
			if b, ok := CloudIdentityBindingOf(sa); ok && b.Mechanism == "eks_irsa" {
				ix.roleAnnotators[b.Identity] = append(ix.roleAnnotators[b.Identity],
					"system:serviceaccount:"+sa.Ref.Namespace+":"+sa.Ref.Name)
			}
		}
		for _, subs := range ix.roleAnnotators {
			sort.Strings(subs)
		}
	}
	return append([]string{}, ix.roleAnnotators[roleARN]...)
}

// IRSARolesUnread is why the identities only a trust policy binds may be
// incomplete: an AWS supplement is attached, iam_roles is not COMPLETE, and
// the trust policy of a role some ServiceAccount names was not read. That
// role may allow other ServiceAccounts, or names not yet taken, so a result
// without them is not a decided absence. Without a supplement the trust-only
// identities are not looked for at all and nothing is reported. Roles no
// ServiceAccount names are never collected (no ListRoles), which is a
// documented limit and not reported either.
func IRSARolesUnread(oc *observation.Context) string {
	if oc == nil || oc.AWSSupplement == nil || IRSATrustAllows == nil ||
		oc.AWSSupplement.HasCompleteSection(observation.AWSSectionIAMRoles) {
		return ""
	}
	IRSARoleSubjects(oc, "") // fills the annotated roles
	ix := IndexOf(oc)
	ix.cloudMu.Lock()
	roles := make([]string, 0, len(ix.roleAnnotators))
	for r := range ix.roleAnnotators {
		roles = append(roles, r)
	}
	ix.cloudMu.Unlock()
	sort.Strings(roles)
	for _, r := range roles {
		if _, ok := oc.AWSSupplement.FindIAMRoleByARN(r); !ok {
			return "aws_iam_role_trust_policy_not_read"
		}
	}
	return ""
}

// CloudIdentityBindingOf extracts the cloud identity binding a
// ServiceAccount names, using the implemented provider adapters (currently
// the EKS IRSA annotation). CloudIdentityBindingsOf adds the identities
// only a trust policy binds.
func CloudIdentityBindingOf(sa *observation.Resource) (CloudIdentityBinding, bool) {
	if sa == nil {
		return CloudIdentityBinding{}, false
	}
	ann, _ := get(sa.Properties, "metadata", "annotations").(map[string]any)
	if arn := strings.TrimSpace(strOf(ann[eksIRSARoleARNAnnotation])); arn != "" {
		return CloudIdentityBinding{
			Provider:      "aws",
			Mechanism:     "eks_irsa",
			Identity:      arn,
			Audience:      eksIRSADefaultAudience,
			MountPath:     eksIRSADefaultMountPath,
			AnnotationKey: eksIRSARoleARNAnnotation,
		}, true
	}
	return CloudIdentityBinding{}, false
}

// markTrustOnly flags a row of an identity only a trust policy binds (the
// rows of named identities stay as they were).
func markTrustOnly(row map[string]any, b CloudIdentityBinding) map[string]any {
	if b.TrustOnly {
		row["trust_only"] = true
	}
	return row
}

// cloudIdentityBindings implements facts.cloud_identity_bindings: one row per
// ServiceAccount and cloud identity its web identity token can assume.
func cloudIdentityBindings(env *Env) Result {
	sas := append([]*observation.Resource(nil), env.Index.Kind("ServiceAccount")...)
	sort.Slice(sas, func(i, j int) bool {
		if sas[i].Ref.Namespace != sas[j].Ref.Namespace {
			return sas[i].Ref.Namespace < sas[j].Ref.Namespace
		}
		return sas[i].Ref.Name < sas[j].Ref.Name
	})
	var rows []map[string]any
	for _, sa := range sas {
		for _, b := range CloudIdentityBindingsOf(env.Ctx, sa) {
			ref := sa.Ref.Wire()
			rows = append(rows, markTrustOnly(map[string]any{
				"resource_ref":       ref,
				"serviceaccount_ref": ref,
				"namespace":          sa.Ref.Namespace,
				"name":               sa.Ref.Name,
				"cloud_provider":     b.Provider,
				"mechanism":          b.Mechanism,
				"cloud_identity":     b.Identity,
				"audience":           b.Audience,
				"mount_path":         b.MountPath,
				"annotation_key":     b.AnnotationKey,
			}, b))
		}
	}
	if ok, why := env.Index.CollectionComplete("ServiceAccount"); !ok {
		return Incomplete("INPUT_MISSING", why, rows...)
	}
	if why := IRSARolesUnread(env.Ctx); why != "" {
		return Incomplete("INPUT_MISSING", why, rows...)
	}
	return Complete(rows...)
}

// cloudWebIdentityTokens implements facts.cloud_web_identity_tokens: projected
// web identity tokens mounted into observed or hypothetical executions whose
// ServiceAccount has a cloud identity binding.
//
// An observed Pod only produces an OBSERVED row when the container mounts a
// projected serviceAccountToken volume whose audience matches the adapter's
// required audience (e.g. sts.amazonaws.com). If the Pod spec is missing or
// unknown, an UNRESOLVED row is emitted so the verdict stays UNKNOWN rather
// than false. Hypothetical attacker-created executions go through the exact
// same projected-volume inspection on their proposed Pod spec.
func cloudWebIdentityTokens(env *Env) Result {
	cid := env.Ctx.Snapshot.ClusterID
	complete, reason := true, ""
	for _, k := range []string{"Pod", "ServiceAccount"} {
		if ok, why := env.Index.CollectionComplete(k); !ok {
			complete, reason = false, why
		}
	}
	if why := IRSARolesUnread(env.Ctx); why != "" {
		complete, reason = false, why
	}
	pods := append([]*observation.Resource(nil), env.Index.Kind("Pod")...)
	sort.Slice(pods, func(i, j int) bool {
		if pods[i].Ref.Namespace != pods[j].Ref.Namespace {
			return pods[i].Ref.Namespace < pods[j].Ref.Namespace
		}
		return pods[i].Ref.Name < pods[j].Ref.Name
	})
	var rows []map[string]any
	for _, pod := range pods {
		spec := PodSpec(pod)
		if spec == nil || isUnknown(spec) {
			complete, reason = false, "pod_spec_not_observed:"+pod.Ref.Namespace+"/"+pod.Ref.Name
			continue
		}
		saName, ok := PodServiceAccount(pod)
		if !ok {
			continue
		}
		sa := env.Index.Find("ServiceAccount", pod.Ref.Namespace, saName)
		if sa == nil {
			continue
		}
		for _, binding := range CloudIdentityBindingsOf(env.Ctx, sa) {
			for _, c := range RunningContainerSpecs(spec) {
				cname := strOf(c["name"])
				runState := ContainerRunState(pod, cname)
				if runState == RunNotRunning {
					continue
				}
				paths, unresolved := containerWebIdentityTokenPaths(spec, c, binding.Audience)
				rowState := "OBSERVED"
				if runState != RunRunning {
					rowState = "UNRESOLVED"
				}
				for _, tokenPath := range paths {
					rows = append(rows, cloudWebIdentityTokenRow(cid, sa, binding, pod.Ref.Wire(), cname, tokenPath, "projected_web_identity_token_volume", rowState))
				}
				if len(paths) == 0 && unresolved {
					rows = append(rows, cloudWebIdentityTokenRow(cid, sa, binding, pod.Ref.Wire(), cname, binding.MountPath+"/token", "projected_web_identity_token_volume", "UNRESOLVED"))
				}
			}
		}
	}
	if env.State.Hypothetical {
		ec := executionCandidates(env)
		if !ec.Complete {
			complete, reason = false, ec.Reason
		}
		for _, ex := range ec.Rows {
			ns := strOf(ex["namespace"])
			saRefMap, _ := ex["serviceaccount_ref"].(map[string]any)
			saName := strOf(saRefMap["name"])
			spec, _ := ex["pod_spec"].(map[string]any)
			podRef, _ := ex["pod_ref"].(map[string]any)
			cname := strOf(get(ex, "container_ref", "name"))
			if ex["runtime_direct"] == true || ns == "" || saName == "" || spec == nil {
				continue
			}
			sa, known := findInState(env, map[string]any{"kind": "ServiceAccount", "namespace": ns, "name": saName})
			if sa == nil {
				if !known {
					complete, reason = false, "serviceaccount_collection_incomplete"
				}
				continue
			}
			for _, binding := range CloudIdentityBindingsOf(env.Ctx, sa) {
				// the execution is the attacker's: its Pod carries the
				// attacker's audience
				binding = binding.attacking()
				for _, c := range RunningContainerSpecs(spec) {
					if cname != "" && strOf(c["name"]) != cname {
						continue
					}
					paths, unresolved := containerWebIdentityTokenPaths(spec, c, binding.Audience)
					for _, tokenPath := range paths {
						rows = append(rows, cloudWebIdentityTokenRow(cid, sa, binding, podRef, strOf(c["name"]), tokenPath, "projected_web_identity_token_volume", "STANDARD"))
					}
					if len(paths) == 0 && unresolved {
						rows = append(rows, cloudWebIdentityTokenRow(cid, sa, binding, podRef, strOf(c["name"]), binding.MountPath+"/token", "projected_web_identity_token_volume", "UNRESOLVED"))
					}
				}
			}
		}
	}
	if !complete {
		return Incomplete("INPUT_MISSING", reason, rows...)
	}
	return Complete(rows...)
}

// containerWebIdentityTokenPaths returns the mounted file paths inside
// container c that carry a projected serviceAccountToken with the given
// audience. unresolved is true when volumes or volumeMounts are marked
// unknown so the caller does not treat uncollected mounts as absent. A token
// of another audience that the container mounts leaves it unresolved for
// IRSA: the ServiceAccount may set that audience (eks.amazonaws.com/audience,
// not collected) and the role's OIDC provider may accept it.
func containerWebIdentityTokenPaths(spec, container map[string]any, audience string) ([]string, bool) {
	return tokenPaths(spec, container, audience, true)
}

// containerPodIdentityTokenPaths: as containerWebIdentityTokenPaths for the
// fixed EKS Pod Identity audience; a token of another audience is never it.
func containerPodIdentityTokenPaths(spec, container map[string]any) ([]string, bool) {
	return tokenPaths(spec, container, eksPodIdentityAudience, false)
}

func tokenPaths(spec, container map[string]any, audience string, otherAudienceUnresolved bool) ([]string, bool) {
	if spec == nil || container == nil || audience == "" {
		return nil, false
	}
	if isUnknown(spec["volumes"]) || isUnknown(container["volumeMounts"]) {
		return nil, true
	}
	volTokenRel := map[string][]string{}
	otherAudience := map[string]bool{}
	unresolved := false
	for _, v := range asAnyList(spec["volumes"]) {
		vm, _ := v.(map[string]any)
		if isUnknown(vm) {
			unresolved = true
			continue
		}
		vname := strOf(vm["name"])
		if vname == "" {
			continue
		}
		if proj, ok := vm["projected"].(map[string]any); ok {
			if isUnknown(proj) || isUnknown(proj["sources"]) {
				unresolved = true
				continue
			}
		}
		for _, s := range asAnyList(get(vm, "projected", "sources")) {
			sm, _ := s.(map[string]any)
			if isUnknown(sm) {
				unresolved = true
				continue
			}
			sat, ok := sm["serviceAccountToken"].(map[string]any)
			if !ok {
				continue
			}
			if isUnknown(sat) {
				unresolved = true
				continue
			}
			if aud := strOf(sat["audience"]); aud != audience {
				if aud != "" && otherAudienceUnresolved {
					otherAudience[vname] = true
				}
				continue
			}
			rel := strOf(sat["path"])
			if rel == "" {
				rel = "token"
			}
			volTokenRel[vname] = append(volTokenRel[vname], rel)
		}
	}
	seen := map[string]bool{}
	var paths []string
	for _, m := range asAnyList(container["volumeMounts"]) {
		mm, _ := m.(map[string]any)
		if isUnknown(mm) {
			unresolved = true
			continue
		}
		if otherAudience[strOf(mm["name"])] {
			// only a token this container mounts can be the one it uses
			unresolved = true
		}
		rels := volTokenRel[strOf(mm["name"])]
		if len(rels) == 0 {
			continue
		}
		if strOf(mm["subPathExpr"]) != "" {
			// subPathExpr expands environment variables at runtime; whether
			// it exposes the token file cannot be decided statically.
			unresolved = true
			continue
		}
		mp := strings.TrimSuffix(strOf(mm["mountPath"]), "/")
		if mp == "" {
			continue
		}
		sub := strings.Trim(strOf(mm["subPath"]), "/")
		for _, rel := range rels {
			cleanRel := strings.TrimPrefix(rel, "/")
			p := mp + "/" + cleanRel
			if sub != "" {
				if sub != cleanRel && !strings.HasPrefix(cleanRel, sub+"/") {
					continue
				}
				p = mp
				if cleanRel != sub {
					p = mp + "/" + strings.TrimPrefix(strings.TrimPrefix(cleanRel, sub), "/")
				}
			}
			if !seen[p] {
				seen[p] = true
				paths = append(paths, p)
			}
		}
	}
	sort.Strings(paths)
	return paths, unresolved
}

func cloudWebIdentityTokenRow(cid string, sa *observation.Resource, b CloudIdentityBinding, podRef map[string]any, cname, path, evidence, state string) map[string]any {
	saWire := sa.Ref.Wire()
	auth := map[string]any{
		"kind":           "CLOUD_WEB_IDENTITY_TOKEN",
		"evidence":       evidence,
		"state":          state,
		"obtained":       true,
		"audience":       b.Audience,
		"cloud_provider": b.Provider,
		"mechanism":      b.Mechanism,
		"cloud_identity": b.Identity,
		"source_pod_ref": podRef,
	}
	loc := map[string]any{"execution_ref": podRef, "path": path}
	if cname != "" {
		loc["container_name"] = cname
	}
	name := sa.Ref.Name + "@" + strOf(podRef["name"])
	if cname != "" {
		name += "/" + cname
	}
	if b.TrustOnly {
		// one token, one row per role it assumes
		name += "~" + b.Identity
	}
	return markTrustOnly(map[string]any{
		"kind":           "CLOUD_WEB_IDENTITY_TOKEN",
		"subject_ref":    saWire,
		"cloud_provider": b.Provider,
		"mechanism":      b.Mechanism,
		"cloud_identity": b.Identity,
		"audience":       b.Audience,
		"annotation_key": b.AnnotationKey,
		"location":       loc,
		"authentication": auth,
		"resource_ref": map[string]any{
			"cluster_id": cid, "apiVersion": "kubeseek.io/v1", "kind": "CloudWebIdentityToken",
			"namespace": sa.Ref.Namespace, "name": name, "uid": "",
		},
	}, b)
}

// issueCloudWebIdentityToken generates a TokenRequest proposal for a
// cloud-bound ServiceAccount with the adapter's required audience (e.g.
// sts.amazonaws.com for EKS IRSA).
func issueCloudWebIdentityToken(env *Env, target map[string]any) Result {
	sa, known := findInState(env, map[string]any{
		"kind": "ServiceAccount", "namespace": strOf(target["namespace"]),
		"name": strOf(target["name"]), "uid": strOf(target["uid"]),
	})
	if sa == nil {
		if known {
			return Complete()
		}
		return Incomplete("INPUT_MISSING", "serviceaccount_collection_incomplete")
	}
	// one TokenRequest per ServiceAccount: its token serves every identity
	// of the ServiceAccount (issued_cloud_web_identity_tokens, one row each)
	bs := CloudIdentityBindingsOf(env.Ctx, sa)
	if len(bs) == 0 {
		if why := IRSARolesUnread(env.Ctx); why != "" {
			return Incomplete("INPUT_MISSING", why)
		}
		return Complete()
	}
	b := bs[0].attacking()
	return Complete(map[string]any{
		"action": "issue_cloud_web_identity_token", "target_ref": target,
		"verb": "create", "api_group": "", "api_version": "v1",
		"resource": "serviceaccounts", "subresource": "token",
		"namespace": sa.Ref.Namespace, "name": sa.Ref.Name,
		"options": map[string]any{}, "user_agent": "kubeseek-proposal",
		"cloud_provider": b.Provider, "mechanism": b.Mechanism,
		"cloud_identity": b.Identity, "audience": b.Audience,
		"body": map[string]any{
			"apiVersion": "authentication.k8s.io/v1",
			"kind":       "TokenRequest",
			"spec": map[string]any{
				"audiences":         []any{b.Audience},
				"expirationSeconds": int64(3600),
			},
		},
	})
}

// issuedCloudWebIdentityTokens implements facts.issued_cloud_web_identity_tokens:
// web identity tokens issued by a TokenRequest of the candidate state whose
// audiences include the target ServiceAccount's cloud identity audience.
func issuedCloudWebIdentityTokens(env *Env) Result {
	cid := env.Ctx.Snapshot.ClusterID
	complete, reason := env.Index.CollectionComplete("ServiceAccount")
	if why := IRSARolesUnread(env.Ctx); why != "" {
		complete, reason = false, why
	}
	var rows []map[string]any
	for _, k := range wire.SortedKeys(env.Requests) {
		req, ok := env.Requests[k].(map[string]any)
		if !ok || strOf(req["resource"]) != "serviceaccounts" || strOf(req["subresource"]) != "token" || strOf(req["verb"]) != "create" {
			continue
		}
		ns, name := strOf(req["namespace"]), strOf(req["name"])
		sa, known := findInState(env, map[string]any{"kind": "ServiceAccount", "namespace": ns, "name": name})
		if sa == nil {
			if !known {
				complete, reason = false, "serviceaccount_collection_incomplete"
			}
			continue
		}
		for _, b := range CloudIdentityBindingsOf(env.Ctx, sa) {
			b = b.attacking()
			if !requestHasAudience(req, b.Audience) {
				continue
			}
			rows = append(rows, issuedCloudTokenRow(cid, sa, b, req["fingerprint"]))
		}
	}
	if !complete {
		return Incomplete("INPUT_MISSING", reason, rows...)
	}
	return Complete(rows...)
}

func issuedCloudTokenRow(cid string, sa *observation.Resource, b CloudIdentityBinding, fingerprint any) map[string]any {
	ns, name := sa.Ref.Namespace, sa.Ref.Name
	refName := name + "@cloud-token-request"
	if b.TrustOnly {
		refName += "~" + b.Identity
	}
	saWire := sa.Ref.Wire()
	return markTrustOnly(map[string]any{
		"kind":                "CLOUD_WEB_IDENTITY_TOKEN",
		"subject_ref":         saWire,
		"cloud_provider":      b.Provider,
		"mechanism":           b.Mechanism,
		"cloud_identity":      b.Identity,
		"audience":            b.Audience,
		"annotation_key":      b.AnnotationKey,
		"request_fingerprint": fingerprint,
		"authentication": map[string]any{
			"kind":           "CLOUD_WEB_IDENTITY_TOKEN",
			"evidence":       "token_request",
			"state":          "STANDARD",
			"obtained":       true,
			"audience":       b.Audience,
			"cloud_provider": b.Provider,
			"mechanism":      b.Mechanism,
			"cloud_identity": b.Identity,
		},
		"resource_ref": map[string]any{
			"cluster_id": cid, "apiVersion": "kubeseek.io/v1", "kind": "CloudWebIdentityToken",
			"namespace": ns, "name": refName, "uid": "",
		},
	}, b)
}

func requestHasAudience(req map[string]any, want string) bool {
	auds, _ := get(req, "body", "spec", "audiences").([]any)
	for _, a := range auds {
		if strOf(a) == want {
			return true
		}
	}
	return false
}

// createWithCloudSA generates minimal PSS-restricted Pod or controller
// proposals targeting only ServiceAccounts in the namespace that carry a
// cloud identity binding, mounting an explicit projected serviceAccountToken
// volume with the adapter's required audience (independent of
// automountServiceAccountToken and admission mutating webhooks).
func createWithCloudSA(action string, kinds []workloadKind) proposalGenerator {
	return func(env *Env, target map[string]any) Result {
		ns := targetNamespace(target)
		if exists, known := namespaceExists(env, ns); !exists {
			if known {
				return Complete()
			}
			return Incomplete("INPUT_MISSING", "namespace_collection_incomplete")
		}
		sas := append([]*observation.Resource(nil), namespaceInState(env, "ServiceAccount", ns)...)
		sort.Slice(sas, func(i, j int) bool { return sas[i].Ref.Name < sas[j].Ref.Name })
		psc := AdmittedPodSecurity(env, ns)
		var rows []map[string]any
		for _, k := range kinds {
			for _, sa := range sas {
				// one workload per ServiceAccount: its token serves every
				// identity of the ServiceAccount (cloud_web_identity_tokens)
				bs := CloudIdentityBindingsOf(env.Ctx, sa)
				if len(bs) == 0 {
					continue
				}
				b := bs[0].attacking()
				name := workloadName(k.Kind, "kubeseek-"+strings.ToLower(k.Kind)+"-"+sa.Ref.Name)
				body := workloadBody(k, ns, name, sa.Ref.Name, psc)
				attachCloudTokenProjection(body, b)
				p := proposal(action, target, k, ns, name, sa.Ref.Wire(), body)
				p["cloud_provider"] = b.Provider
				p["mechanism"] = b.Mechanism
				p["cloud_identity"] = b.Identity
				p["audience"] = b.Audience
				rows = append(rows, p)
			}
		}
		if ok, why := env.Index.CollectionComplete("ServiceAccount"); !ok {
			return Incomplete("INPUT_MISSING", why, rows...)
		}
		if why := IRSARolesUnread(env.Ctx); why != "" {
			return Incomplete("INPUT_MISSING", why, rows...)
		}
		return Complete(rows...)
	}
}

func attachCloudTokenProjection(body map[string]any, b CloudIdentityBinding) {
	spec := templateSpecOf(body)
	if spec == nil {
		return
	}
	vol := map[string]any{
		"name": cloudTokenVolumeName,
		"projected": map[string]any{
			"sources": []any{
				map[string]any{
					"serviceAccountToken": map[string]any{
						"audience":          b.Audience,
						"expirationSeconds": int64(3600),
						"path":              "token",
					},
				},
			},
		},
	}
	// Replace the default Kubernetes API token volume/mount with only the
	// cloud web identity projected token volume so the proposal stays minimal
	// and does not trigger policies targeting kube-root-ca.crt or default tokens.
	spec["volumes"] = []any{vol}
	mount := map[string]any{
		"name":      cloudTokenVolumeName,
		"mountPath": b.MountPath,
		"readOnly":  true,
	}
	cs, _ := spec["containers"].([]any)
	for _, c := range cs {
		if cm, ok := c.(map[string]any); ok {
			cm["volumeMounts"] = []any{mount}
		}
	}
}
