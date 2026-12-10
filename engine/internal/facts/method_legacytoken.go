package facts

import (
	"sort"

	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

// LegacyTokenMount is where the token reader Pod (legacy_token pod_mount) mounts the
// created token Secret.
const LegacyTokenMount = "/var/run/secrets/kubeseek/legacy-token"

// legacyTokenRequests: obtain a ServiceAccount token through a
// legacy token Secret. For the operator and source of the binding, one
// candidate per observed ServiceAccount (target_ref):
//   - targets.token_secret: a Secret of type
//     kubernetes.io/service-account-token annotated with the ServiceAccount
//     name, in its namespace — the token controller fills data.token;
//   - variant secret_read: the operator reads the Secret back (get);
//   - variant pod_mount: a restricted-compatible Pod in the namespace
//     mounts the Secret (targets.token_reader_pod) and its container reads
//     the file (subjects.token_reader_execution).
//
// Objects are in proposal.bodies; RBAC, the controller and access are
// judged by the checks.
func legacyTokenRequests(env *Env) Result {
	variant := strOf(env.Hints["variant"])
	op, _ := env.Hints["operator_ref"].(map[string]any)
	src, _ := env.Hints["source_ref"].(map[string]any)
	if op == nil || src == nil || variant == "" {
		return Incomplete("INPUT_MISSING", "method_request_range_unbounded")
	}
	if variant != "secret_read" && variant != "pod_mount" {
		return Incomplete("ENGINE_UNSUPPORTED", "method_variant_not_implemented:legacy_token/"+variant)
	}
	cid := env.Ctx.Snapshot.ClusterID
	var rows []map[string]any
	for _, sa := range env.Index.Kind("ServiceAccount") {
		objs := LegacyTokenObjects(env, sa.Ref.Namespace, sa.Ref.Name)
		ref := func(k string) map[string]any {
			md, _ := objs[k]["metadata"].(map[string]any)
			return map[string]any{"cluster_id": cid, "apiVersion": "v1", "kind": objs[k]["kind"],
				"namespace": strOf(md["namespace"]), "name": strOf(md["name"]), "uid": ""}
		}
		chain := []any{map[string]any{"verb": "create", "resource": "secrets", "namespace": sa.Ref.Namespace, "name": ref("token_secret")["name"]}}
		targets := map[string]any{"token_secret": ref("token_secret"), "serviceaccount": sa.Ref.Wire()}
		subjects := map[string]any{"token_controller": map[string]any{"kind": "Controller", "name": "serviceaccount-token-controller",
			"component": ControllerManager}}
		bodies := map[string]any{"token_secret": objs["token_secret"]}
		if variant == "pod_mount" {
			pod := ref("token_reader_pod")
			targets["token_reader_pod"] = pod
			bodies["token_reader_pod"] = objs["token_reader_pod"]
			subjects["token_reader_execution"] = map[string]any{"kind": "Execution", "pod_ref": pod,
				"container_ref": map[string]any{"name": "attacker"}}
			chain = append(chain, map[string]any{"verb": "create", "resource": "pods", "namespace": sa.Ref.Namespace, "name": pod["name"]})
		} else {
			chain = append(chain, map[string]any{"verb": "get", "resource": "secrets", "namespace": sa.Ref.Namespace, "name": ref("token_secret")["name"]})
		}
		lineage := wire.MustDigest(map[string]any{"group": "legacy_token", "variant": variant, "operator": op, "source": src, "serviceaccount": sa.Ref.Wire()})
		rows = append(rows, map[string]any{"group_id": "legacy_token", "variant": variant, "operator_ref": op, "source_ref": src,
			"target_ref": sa.Ref.Wire(), "candidate_lineage": lineage,
			"candidate_ref": map[string]any{"cluster_id": cid, "kind": "MethodCandidate", "name": lineage, "group_id": "legacy_token",
				"variant": variant, "namespace": sa.Ref.Namespace, "serviceaccount": sa.Ref.Name},
			"request_chain_fingerprint": wire.MustDigest(chain),
			"subjects":                  subjects, "targets": targets, "bodies": bodies,
		})
	}
	sort.SliceStable(rows, func(i, j int) bool { return strOf(rows[i]["candidate_lineage"]) < strOf(rows[j]["candidate_lineage"]) })
	if ok, why := env.Index.CollectionComplete("ServiceAccount"); !ok {
		return Incomplete("INPUT_MISSING", why, rows...)
	}
	return Complete(rows...)
}

// LegacyTokenObjects renders the token Secret and the token reader Pod of a legacy_token
// candidate; deterministic in (namespace, ServiceAccount).
func LegacyTokenObjects(env *Env, ns, sa string) map[string]map[string]any {
	id := wire.MustDigest(map[string]any{"ns": ns, "sa": sa})[:10]
	secretName, podName := "kubeseek-token-"+id, "kubeseek-token-reader-"+id
	secret := map[string]any{"apiVersion": "v1", "kind": "Secret", "type": "kubernetes.io/service-account-token",
		"metadata": map[string]any{"name": secretName, "namespace": ns,
			"annotations": map[string]any{"kubernetes.io/service-account.name": sa}}}
	spec := podSpec("", AdmittedPodSecurity(env, ns))
	spec["volumes"] = append(spec["volumes"].([]any), map[string]any{"name": "legacy-token",
		"secret": map[string]any{"secretName": secretName}})
	ctr := spec["containers"].([]any)[0].(map[string]any)
	ctr["volumeMounts"] = append(ctr["volumeMounts"].([]any), map[string]any{"name": "legacy-token", "mountPath": LegacyTokenMount, "readOnly": true})
	pod := map[string]any{"apiVersion": "v1", "kind": "Pod",
		"metadata": map[string]any{"name": podName, "namespace": ns, "labels": map[string]any{"app": podName}}, "spec": spec}
	return map[string]map[string]any{"token_secret": secret, "token_reader_pod": pod}
}

// legacyTokenResult: the ServiceAccount token the chain obtains (an identity-shaped
// credential, like facts.credentials rows).
func legacyTokenResult(env *Env, parent map[string]any, fp, lineage string) map[string]any {
	ns, name := strOf(parent["namespace"]), strOf(parent["serviceaccount"])
	sa := env.Index.Find("ServiceAccount", ns, name)
	if sa == nil {
		return nil
	}
	cid := env.Ctx.Snapshot.ClusterID
	objs := LegacyTokenObjects(env, ns, name)
	secretName := strOf(get(objs["token_secret"], "metadata", "name"))
	auth := map[string]any{"kind": "SERVICEACCOUNT_TOKEN", "evidence": "legacy_token_secret", "state": "STANDARD", "obtained": true}
	id := ServiceAccountIdentity(cid, ns, name, sa, auth)
	id["kind"] = "SERVICEACCOUNT_TOKEN"
	id["subject_ref"] = id["resource_ref"]
	id["token_secret_ref"] = map[string]any{"cluster_id": cid, "apiVersion": "v1", "kind": "Secret", "namespace": ns, "name": secretName, "uid": ""}
	if strOf(parent["variant"]) == "pod_mount" {
		podName := strOf(get(objs["token_reader_pod"], "metadata", "name"))
		id["location"] = map[string]any{"execution_ref": map[string]any{"cluster_id": cid, "apiVersion": "v1", "kind": "Pod",
			"namespace": ns, "name": podName, "uid": ""}, "path": LegacyTokenMount + "/token"}
	}
	id["resource_ref"] = map[string]any{"cluster_id": cid, "apiVersion": "kubeseek.io/v1", "kind": "ServiceAccountToken",
		"namespace": ns, "name": name + "@" + secretName, "uid": ""}
	return map[string]any{"kind": "MethodHypotheticalResult", "parent_candidate_ref": parent,
		"request_chain_fingerprint": fp, "candidate_lineage": lineage, "credential": id,
		"effect_target": map[string]any{"kind": methodEffectKind(parent), "candidate_ref": parent}}
}
