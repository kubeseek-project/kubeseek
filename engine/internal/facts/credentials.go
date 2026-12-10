package facts

import (
	"sort"
	"strings"
	"sync"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
)

func asAnyList(v any) []any {
	l, _ := v.([]any)
	return l
}

func init() {
	Register("facts.credentials", credentials)
	Register("facts.issued_credential_candidates", issuedCredentials)
	generators["issue_sa_token"] = issueSAToken
}

// issueSAToken: a TokenRequest for the target ServiceAccount.
func issueSAToken(env *Env, target map[string]any) Result {
	sa, known := findInState(env, map[string]any{"kind": "ServiceAccount", "namespace": strOf(target["namespace"]),
		"name": strOf(target["name"]), "uid": strOf(target["uid"])})
	if sa == nil {
		if known {
			return Complete()
		}
		return Incomplete("INPUT_MISSING", "serviceaccount_collection_incomplete")
	}
	return Complete(map[string]any{"action": "issue_sa_token", "target_ref": target, "verb": "create",
		"api_group": "", "api_version": "v1", "resource": "serviceaccounts", "subresource": "token",
		"namespace": sa.Ref.Namespace, "name": sa.Ref.Name, "options": map[string]any{}, "user_agent": "kubeseek-proposal",
		"body": map[string]any{"apiVersion": "authentication.k8s.io/v1", "kind": "TokenRequest",
			"spec": map[string]any{"audiences": []any{}, "expirationSeconds": int64(3600)}}})
}

// issuedCredentials: the token a TokenRequest of the candidate
// state issues — a bound token of the requested ServiceAccount, bound to
// the request by its fingerprint.
func issuedCredentials(env *Env) Result {
	cid := env.Ctx.Snapshot.ClusterID
	var rows []map[string]any
	for _, v := range env.Requests {
		req, ok := v.(map[string]any)
		if !ok || strOf(req["resource"]) != "serviceaccounts" || strOf(req["subresource"]) != "token" || strOf(req["verb"]) != "create" {
			continue
		}
		ns, name := strOf(req["namespace"]), strOf(req["name"])
		sa, _ := findInState(env, map[string]any{"kind": "ServiceAccount", "namespace": ns, "name": name})
		if sa == nil {
			continue // a TokenRequest for a missing ServiceAccount fails
		}
		auth := map[string]any{"kind": "SERVICEACCOUNT_TOKEN", "evidence": "token_request", "state": "STANDARD", "obtained": true}
		id := ServiceAccountIdentity(cid, ns, name, sa, auth)
		id["kind"] = "SERVICEACCOUNT_TOKEN"
		id["subject_ref"] = id["resource_ref"]
		id["request_fingerprint"] = req["fingerprint"]
		id["resource_ref"] = map[string]any{"cluster_id": cid, "apiVersion": "kubeseek.io/v1", "kind": "ServiceAccountToken",
			"namespace": ns, "name": name + "@token-request", "uid": ""}
		rows = append(rows, id)
	}
	rows = append(rows, issuedClientCertificates(env)...)
	if ok, why := env.Index.CollectionComplete("ServiceAccount"); !ok {
		return Incomplete("INPUT_MISSING", why, rows...)
	}
	return Complete(rows...)
}

const tokenPath = "/var/run/secrets/kubernetes.io/serviceaccount/token"

// credentials implements facts.credentials: ServiceAccount tokens
// exposed to executions. Observed Pods count when the token mount is
// observed; executions of a hypothetical state (attacker-created pods)
// receive the token of their ServiceAccount unless automount is disabled
// for it. Rows have the shape of an identity, so a later step can use the
// obtained credential as its subject.
func credentials(env *Env) Result {
	obs := observedCredentials(env)
	rows := make([]map[string]any, len(obs.rows), len(obs.rows)+8)
	copy(rows, obs.rows)
	complete, reason := obs.complete, obs.reason
	cid := env.Ctx.Snapshot.ClusterID
	if env.State.Hypothetical {
		ec := executionCandidates(env)
		if !ec.Complete {
			complete, reason = false, ec.Reason
		}
		for _, ex := range ec.Rows {
			ns := strOf(ex["namespace"])
			saRef, _ := ex["serviceaccount_ref"].(map[string]any)
			sa := strOf(saRef["name"])
			spec, _ := ex["pod_spec"].(map[string]any)
			podRef, _ := ex["pod_ref"].(map[string]any)
			// a container started directly through the runtime socket never
			// passes the ServiceAccount admission plugin and gets no token;
			// a candidate without a namespace or ServiceAccount has no token
			// to carry either
			if ex["runtime_direct"] == true || ns == "" || sa == "" || spec == nil {
				continue
			}
			// a Secret volume of the spec (a template change that mounts an
			// existing Secret of the namespace): a legacy token Secret holds
			// its ServiceAccount's token (secretTokenHolders)
			srows, ok, why := specSecretTokenRows(env, cid, ns, spec, podRef)
			if !ok {
				complete, reason = false, why
			}
			rows = append(rows, srows...)
			if HasTokenProjection(spec) {
				rows = append(rows, credentialRow(env, cid, ns, sa, podRef, "projected_serviceaccount_token_volume", "STANDARD"))
				continue
			}
			// Pod-level automount overrides the ServiceAccount setting
			if b, ok := spec["automountServiceAccountToken"].(bool); ok {
				if !b {
					continue
				}
			} else if s := env.Index.Find("ServiceAccount", ns, sa); s != nil {
				if b, ok := get(s.Properties, "automountServiceAccountToken").(bool); ok && !b {
					continue
				}
			}
			rows = append(rows, credentialRow(env, cid, ns, sa, podRef, "serviceaccount_admission_token_projection", "STANDARD"))
		}
	}
	if !complete {
		return Incomplete("INPUT_MISSING", reason, rows...)
	}
	return Complete(rows...)
}

type credentialPart struct {
	rows     []map[string]any
	complete bool
	reason   string
}

// observedCredentialsCache holds, per observed index, the rows of
// facts.credentials that come from observed Pods: they read the index only
// (the token mounts and Secret volumes of observed Pods and the
// ServiceAccounts they name), so every state shares them; only the
// executions of a hypothetical state add rows. Rows are shared read-only, as
// an observed state's cached result already is.
var observedCredentialsCache sync.Map // *Index -> credentialPart

func observedCredentials(env *Env) credentialPart {
	if v, ok := observedCredentialsCache.Load(env.Index); ok {
		return v.(credentialPart)
	}
	var rows []map[string]any
	complete, reason := true, ""
	for _, k := range []string{"Pod", "ServiceAccount"} {
		if ok, why := env.Index.CollectionComplete(k); !ok {
			complete, reason = false, why
		}
	}
	cid := env.Ctx.Snapshot.ClusterID
	for _, pod := range env.Index.Kind("Pod") {
		exposed, evidence, known := TokenExposure(env.Index, pod)
		if known && !exposed {
			continue
		}
		state := "OBSERVED"
		if !known {
			state = "UNRESOLVED"
		}
		sa := ServiceAccountOf(pod)
		rows = append(rows, credentialRow(env, cid, pod.Ref.Namespace, sa, pod.Ref.Wire(), evidence, state))
	}
	for _, pod := range env.Index.Kind("Pod") {
		srows, ok, why := secretTokenRows(env, cid, pod)
		rows = append(rows, srows...)
		if !ok {
			complete, reason = false, why
		}
	}
	part := credentialPart{rows: rows, complete: complete, reason: reason}
	observedCredentialsCache.Store(env.Index, part)
	return part
}

const tokenVolumeName = "kubeseek-token"

// TokenVolume is the explicit projected ServiceAccount token volume of an
// attacker-chosen pod spec (same sources as the automounted volume).
func TokenVolume() map[string]any {
	return map[string]any{"name": tokenVolumeName, "projected": map[string]any{"sources": []any{
		map[string]any{"serviceAccountToken": map[string]any{"path": "token", "expirationSeconds": int64(3607)}},
		map[string]any{"configMap": map[string]any{"name": "kube-root-ca.crt", "items": []any{map[string]any{"key": "ca.crt", "path": "ca.crt"}}}},
		map[string]any{"downwardAPI": map[string]any{"items": []any{map[string]any{"path": "namespace",
			"fieldRef": map[string]any{"apiVersion": "v1", "fieldPath": "metadata.namespace"}}}}},
	}}}
}

// TokenMount mounts TokenVolume at the standard token directory.
func TokenMount() map[string]any {
	return map[string]any{"name": tokenVolumeName, "mountPath": "/var/run/secrets/kubernetes.io/serviceaccount", "readOnly": true}
}

// HasTokenProjection: the pod spec mounts an explicit projected
// ServiceAccount token volume into one of its containers.
func HasTokenProjection(spec map[string]any) bool {
	vols, _ := spec["volumes"].([]any)
	names := map[string]bool{}
	for _, v := range vols {
		vm, _ := v.(map[string]any)
		srcs, _ := get(vm, "projected", "sources").([]any)
		for _, s := range srcs {
			if sm, ok := s.(map[string]any); ok && sm["serviceAccountToken"] != nil {
				names[strOf(vm["name"])] = true
			}
		}
	}
	for _, k := range []string{"containers", "initContainers"} {
		cs, _ := spec[k].([]any)
		for _, c := range cs {
			mounts, _ := get(c.(map[string]any), "volumeMounts").([]any)
			for _, m := range mounts {
				if mm, ok := m.(map[string]any); ok && names[strOf(mm["name"])] {
					return true
				}
			}
		}
	}
	return false
}

// secretTokenRows: a Secret volume (or a projected secret source)
// carries a ServiceAccount token when the Secret has type
// kubernetes.io/service-account-token; the token controller fills it only
// for an existing ServiceAccount of the Secret's namespace, named by the
// kubernetes.io/service-account.name annotation. With type and annotation
// observed the row is that ServiceAccount's token; a type observed as
// anything else carries none; with the type (or the annotation) not
// collected every ServiceAccount of the namespace is a possible holder, each
// row UNRESOLVED so the token steps stay undecided while later steps still
// refute holders that cannot continue. ok=false when the Secret or the
// namespace's ServiceAccounts are not completely observed.
func secretTokenRows(env *Env, cid string, pod *observation.Resource) (rows []map[string]any, ok bool, why string) {
	return specSecretTokenRows(env, cid, pod.Ref.Namespace, PodSpec(pod), pod.Ref.Wire())
}

// specSecretTokenRows is secretTokenRows for a pod spec of namespace ns
// (an observed Pod, or the execution of a hypothetical state).
func specSecretTokenRows(env *Env, cid, ns string, spec map[string]any, podRef map[string]any) (rows []map[string]any, ok bool, why string) {
	if spec == nil || isUnknown(spec) {
		return nil, true, ""
	}
	secretOf := map[string]string{} // volume name -> secret name
	for _, v := range asAnyList(spec["volumes"]) {
		vm, _ := v.(map[string]any)
		if s := strOf(get(vm, "secret", "secretName")); s != "" {
			secretOf[strOf(vm["name"])] = s
		}
		for _, src := range asAnyList(get(vm, "projected", "sources")) {
			if s := strOf(get(src.(map[string]any), "secret", "name")); s != "" {
				secretOf[strOf(vm["name"])] = s // one row per volume is enough: any source may be the token
			}
		}
	}
	if len(secretOf) == 0 {
		return nil, true, ""
	}
	ok = true
	seen := map[string]bool{}
	for _, k := range []string{"containers", "initContainers"} {
		for _, c := range asAnyList(spec[k]) {
			cm, _ := c.(map[string]any)
			for _, m := range asAnyList(cm["volumeMounts"]) {
				mm, _ := m.(map[string]any)
				name, isSecret := secretOf[strOf(mm["name"])]
				if !isSecret || seen[name] {
					continue
				}
				seen[name] = true
				holders, state, why2 := secretTokenHolders(env, ns, name)
				if why2 != "" {
					ok, why = false, why2
				}
				for _, sa := range holders {
					r := credentialRow(env, cid, ns, sa, podRef, "secret_volume_serviceaccount_token", state)
					r["location"] = map[string]any{"execution_ref": podRef, "path": strings.TrimSuffix(strOf(mm["mountPath"]), "/") + "/token"}
					r["resource_ref"] = map[string]any{"cluster_id": cid, "apiVersion": "v1", "kind": "Secret", "namespace": ns, "name": name, "uid": ""}
					rows = append(rows, r)
				}
			}
		}
	}
	return rows, ok, why
}

// secretTokenHolders returns the ServiceAccounts whose token a Secret may
// hold and the row state (OBSERVED when type and annotation are observed,
// UNRESOLVED otherwise).
func secretTokenHolders(env *Env, ns, name string) ([]string, string, string) {
	sec := env.Index.Find("Secret", ns, name)
	if sec == nil {
		if ok, why := env.Index.CollectionComplete("Secret"); !ok {
			return nil, "", why
		}
		return nil, "", "" // the volume's Secret does not exist: no token
	}
	typ, typeKnown := get(sec.Properties, "type").(string)
	if typeKnown && typ != "kubernetes.io/service-account-token" {
		return nil, "", ""
	}
	// The legacy token cleaner marks a token Secret invalid
	// (kubernetes.io/legacy-token-invalid-since); the ServiceAccount token
	// authenticator rejects such tokens
	if _, invalid := sec.Labels["kubernetes.io/legacy-token-invalid-since"]; invalid {
		return nil, "", ""
	}
	if typeKnown {
		if sa, ok := get(sec.Properties, "metadata", "annotations", "kubernetes.io/service-account.name").(string); ok && sa != "" {
			if obj := env.Index.Find("ServiceAccount", ns, sa); obj != nil {
				// a token bound to an earlier ServiceAccount of that name (UID
				// mismatch) is rejected by the authenticator
				if uid, has := get(sec.Properties, "metadata", "annotations", "kubernetes.io/service-account.uid").(string); has && uid != "" && uid != obj.Ref.UID {
					return nil, "", ""
				}
				return []string{sa}, "OBSERVED", ""
			}
		}
	}
	if ok, why := env.Index.CollectionComplete("ServiceAccount"); !ok {
		return nil, "", why
	}
	var out []string
	for _, sa := range env.Index.InNamespace("ServiceAccount", ns) {
		out = append(out, sa.Ref.Name)
	}
	sort.Strings(out)
	return out, "UNRESOLVED", ""
}

func credentialRow(env *Env, cid, ns, sa string, podRef map[string]any, evidence, state string) map[string]any {
	saObj := env.Index.Find("ServiceAccount", ns, sa)
	auth := map[string]any{"kind": "SERVICEACCOUNT_TOKEN", "evidence": evidence, "state": state, "obtained": true,
		"source_pod_ref": podRef}
	id := ServiceAccountIdentity(cid, ns, sa, saObj, auth)
	id["kind"] = "SERVICEACCOUNT_TOKEN"
	id["subject_ref"] = id["resource_ref"]
	id["location"] = map[string]any{"execution_ref": podRef, "path": tokenPath}
	id["resource_ref"] = map[string]any{"cluster_id": cid, "apiVersion": "kubeseek.io/v1", "kind": "ServiceAccountToken",
		"namespace": ns, "name": sa + "@" + strOf(podRef["name"]), "uid": ""}
	return id
}
