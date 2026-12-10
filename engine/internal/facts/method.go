package facts

import (
	"strings"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

func init() {
	Register("facts.method_request_candidates", methodRequests)
	Register("facts.method_bound_targets", methodTargets)
	Register("facts.method_hypothetical_results", methodResults)
}

// methodRequests: request candidates of a method group, generated for
// the operator and source the binding names. Implemented groups:
//   - node_credentials (node-scoped credential access): for the node identity
//     system:node:<n>, one token_request per Pod bound to the node (its
//     ServiceAccount) and one referenced_secret per (Pod, Secret it
//     references).
func methodRequests(env *Env) Result {
	group := strOf(env.Hints["group_id"])
	switch group {
	case "node_credentials":
		return nodeCredentialRequests(env)
	case "status_ip":
		return statusIPRequests(env)
	case "pv_hostpath":
		return pvHostPathRequests(env)
	case "legacy_token":
		return legacyTokenRequests(env)
	case "mutating_policy":
		return mutatingPolicyRequests(env)
	case "container_image":
		return containerImageRequests(env)
	case "relocate":
		return relocateRequests(env)
	case "aggregated_api":
		return aggregatedAPIRequests(env)
	case "":
		return Incomplete("INPUT_MISSING", "method_group_unbounded")
	}
	return Incomplete("ENGINE_UNSUPPORTED", "method_group_not_implemented:"+group)
}

func nodeCredentialRequests(env *Env) Result {
	variant := strOf(env.Hints["variant"])
	op, _ := env.Hints["operator_ref"].(map[string]any)
	src, _ := env.Hints["source_ref"].(map[string]any)
	if op == nil || src == nil || variant == "" {
		return Incomplete("INPUT_MISSING", "method_request_range_unbounded")
	}
	name := strOf(op["name"])
	if strOf(op["kind"]) != "User" || !strings.HasPrefix(name, "system:node:") {
		return Complete() // only a node identity forms node-scoped requests
	}
	node := strings.TrimPrefix(name, "system:node:")
	cid := env.Ctx.Snapshot.ClusterID
	nodeIdentity := map[string]any{"kind": "User", "resource_ref": op, "username": name,
		"groups": []any{"system:nodes", "system:authenticated"}}
	var rows []map[string]any
	for _, pod := range env.Index.Kind("Pod") {
		spec := PodSpec(pod)
		if strOf(get(spec, "nodeName")) != node {
			continue
		}
		mk := func(targetKey string, target map[string]any, req map[string]any) map[string]any {
			lineage := wire.MustDigest(map[string]any{"group": "node_credentials", "variant": variant, "node": node,
				"pod": pod.Ref.Wire(), "target": target})
			return map[string]any{"group_id": "node_credentials", "variant": variant, "operator_ref": op, "source_ref": src,
				"target_ref": pod.Ref.Wire(), "candidate_lineage": lineage,
				"candidate_ref":             map[string]any{"cluster_id": cid, "kind": "MethodCandidate", "name": lineage},
				"request_chain_fingerprint": wire.MustDigest(req),
				"subjects":                  map[string]any{"node_identity": nodeIdentity},
				"targets":                   map[string]any{"pod": pod.Ref.Wire(), targetKey: target},
			}
		}
		switch variant {
		case "token_request":
			sa, hasSA := PodServiceAccount(pod)
			if !hasSA {
				continue // a mirror Pod has no ServiceAccount to request a token for
			}
			ref := map[string]any{"cluster_id": cid, "apiVersion": "v1", "kind": "ServiceAccount", "namespace": pod.Ref.Namespace, "name": sa, "uid": ""}
			if o := env.Index.Find("ServiceAccount", pod.Ref.Namespace, sa); o != nil {
				ref = o.Ref.Wire()
			}
			rows = append(rows, mk("pod_serviceaccount", ref, map[string]any{"verb": "create", "resource": "serviceaccounts",
				"subresource": "token", "namespace": pod.Ref.Namespace, "name": sa}))
		case "referenced_secret":
			refs := [][2]string{}
			for _, s := range PodSecretRefs(spec) {
				refs = append(refs, [2]string{pod.Ref.Namespace, s})
			}
			// The Node authorizer graph also links the Secrets of the
			// PersistentVolumes bound to the Pod's claims (VisitPVSecretNames),
			// which may live in other namespaces
			refs = append(refs, podPVSecretRefs(env, pod.Ref.Namespace, spec)...)
			seen := map[[2]string]bool{}
			for _, sr := range refs {
				if seen[sr] {
					continue
				}
				seen[sr] = true
				ns, s := sr[0], sr[1]
				ref := map[string]any{"cluster_id": cid, "apiVersion": "v1", "kind": "Secret", "namespace": ns, "name": s, "uid": ""}
				if o := env.Index.Find("Secret", ns, s); o != nil {
					ref = o.Ref.Wire()
				}
				rows = append(rows, mk("pod_referenced_secret", ref, map[string]any{"verb": "get", "resource": "secrets",
					"namespace": ns, "name": s}))
			}
		default:
			return Incomplete("ENGINE_UNSUPPORTED", "method_variant_not_implemented:node_credentials/"+variant)
		}
	}
	if ok, why := env.Index.CollectionComplete("Pod"); !ok {
		return Incomplete("INPUT_MISSING", why, rows...)
	}
	return Complete(rows...)
}

// PodSecretRefs lists the Secret names a pod spec references (volumes,
// projected sources, env, envFrom, image pull secrets).
func PodSecretRefs(spec map[string]any) []string {
	seen := map[string]bool{}
	var out []string
	add := func(n string) {
		if n != "" && !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	vols, _ := spec["volumes"].([]any)
	for _, v := range vols {
		vm, _ := v.(map[string]any)
		add(strOf(get(vm, "secret", "secretName")))
		srcs, _ := get(vm, "projected", "sources").([]any)
		for _, s := range srcs {
			sm, _ := s.(map[string]any)
			add(strOf(get(sm, "secret", "name")))
		}
		// inline volume secrets the Node authorizer graph also follows
		// (VisitPodSecretNames)
		add(strOf(get(vm, "csi", "nodePublishSecretRef", "name")))
		add(strOf(get(vm, "azureFile", "secretName")))
		for _, k := range []string{"cephfs", "rbd", "iscsi", "flexVolume", "scaleIO", "storageos", "cinder"} {
			add(strOf(get(vm, k, "secretRef", "name")))
		}
	}
	for _, k := range []string{"containers", "initContainers", "ephemeralContainers"} {
		cs, _ := spec[k].([]any)
		for _, c := range cs {
			cm, _ := c.(map[string]any)
			envs, _ := cm["env"].([]any)
			for _, e := range envs {
				em, _ := e.(map[string]any)
				add(strOf(get(em, "valueFrom", "secretKeyRef", "name")))
			}
			froms, _ := cm["envFrom"].([]any)
			for _, f := range froms {
				fm, _ := f.(map[string]any)
				add(strOf(get(fm, "secretRef", "name")))
			}
		}
	}
	ips, _ := spec["imagePullSecrets"].([]any)
	for _, s := range ips {
		sm, _ := s.(map[string]any)
		add(strOf(sm["name"]))
	}
	return out
}

// podPVSecretRefs: the (namespace, name) of the Secrets referenced by
// the PersistentVolumes bound to a Pod's claims, as the Node authorizer
// graph visits them (VisitPVSecretNames): every CSI secret reference and
// the secretRef of the in-tree sources; a reference without a namespace
// takes the claim's.
func podPVSecretRefs(env *Env, ns string, spec map[string]any) [][2]string {
	var out [][2]string
	for _, v := range asAnyList(spec["volumes"]) {
		vm, _ := v.(map[string]any)
		claim := strOf(get(vm, "persistentVolumeClaim", "claimName"))
		if claim == "" {
			continue
		}
		pvc := env.Index.Find("PersistentVolumeClaim", ns, claim)
		if pvc == nil {
			continue
		}
		pv := env.Index.Find("PersistentVolume", "", strOf(get(pvc.Properties, "spec", "volumeName")))
		if pv == nil {
			continue
		}
		ps, _ := get(pv.Properties, "spec").(map[string]any)
		add := func(ref map[string]any, nsKey string) {
			name := strOf(ref["name"])
			if name == "" {
				return
			}
			rns := strOf(ref[nsKey])
			if rns == "" {
				rns = ns
			}
			out = append(out, [2]string{rns, name})
		}
		if csi, ok := ps["csi"].(map[string]any); ok {
			for _, k := range []string{"nodePublishSecretRef", "nodeStageSecretRef", "controllerPublishSecretRef",
				"controllerExpandSecretRef", "nodeExpandSecretRef"} {
				if r, ok := csi[k].(map[string]any); ok {
					add(r, "namespace")
				}
			}
		}
		if af, ok := ps["azureFile"].(map[string]any); ok {
			add(map[string]any{"name": af["secretName"], "namespace": af["secretNamespace"]}, "namespace")
		}
		for _, k := range []string{"cephfs", "cinder", "flexVolume", "iscsi", "rbd", "scaleIO", "storageos"} {
			if r, ok := get(ps, k, "secretRef").(map[string]any); ok {
				add(r, "namespace")
			}
		}
	}
	return out
}

// methodTargets: the bound target of a request candidate (its Pod).
func methodTargets(env *Env) Result {
	ref, _ := env.Hints["resource_ref"].(map[string]any)
	lineage := strOf(env.Hints["candidate_lineage"])
	if ref == nil || lineage == "" {
		return Incomplete("INPUT_MISSING", "method_target_range_unbounded")
	}
	var obj *observation.Resource
	switch strOf(ref["kind"]) {
	case "Pod":
		obj = env.Index.Find("Pod", strOf(ref["namespace"]), strOf(ref["name"]))
	case "ServiceAccount": // legacy_token: the ServiceAccount whose token the Secret carries
		obj = env.Index.Find("ServiceAccount", strOf(ref["namespace"]), strOf(ref["name"]))
		if obj != nil && strOf(ref["uid"]) != "" && obj.Ref.UID != strOf(ref["uid"]) {
			obj = nil
		}
	case "ReplicaSet", "DaemonSet", "StatefulSet", "Job", "ReplicationController": // mutating_policy: the intercepted controller
		obj = env.Index.Find(strOf(ref["kind"]), strOf(ref["namespace"]), strOf(ref["name"]))
	case "APIService": // aggregated_api: the registration the operator changes
		obj = env.Index.Find("APIService", "", strOf(ref["name"]))
	case "Node": // pv_hostpath: the node whose host path the PV exposes
		if n := env.Index.Find("Node", "", strOf(ref["name"])); n != nil && (strOf(ref["uid"]) == "" || n.Ref.UID == strOf(ref["uid"])) {
			return Complete(map[string]any{"kind": "MethodBoundTarget", "resource_ref": n.Ref.Wire(), "candidate_lineage": lineage,
				"node_name": n.Ref.Name})
		}
	}
	if obj == nil {
		if ok, _ := env.Index.CollectionComplete(strOf(ref["kind"])); ok {
			return Complete()
		}
		return Incomplete("INPUT_MISSING", "method_target_not_observed")
	}
	return Complete(map[string]any{"kind": "MethodBoundTarget", "resource_ref": obj.Ref.Wire(), "candidate_lineage": lineage,
		"node_name": strOf(get(PodSpec(obj), "nodeName"))})
}

// methodResults: the hypothetical result of a candidate's request chain in
// the after state — the credential or object the chain returns.
func methodResults(env *Env) Result {
	parent, _ := env.Hints["parent_candidate_ref"].(map[string]any)
	fp := strOf(env.Hints["request_chain_fingerprint"])
	lineage := strOf(env.Hints["candidate_lineage"])
	if parent == nil || fp == "" || lineage == "" {
		return Incomplete("INPUT_MISSING", "method_result_range_unbounded")
	}
	if strOf(parent["group_id"]) == "legacy_token" {
		if r := legacyTokenResult(env, parent, fp, lineage); r != nil {
			return Complete(r)
		}
		return Incomplete("INPUT_MISSING", "legacy_token_serviceaccount_not_observed")
	}
	if strOf(parent["group_id"]) == "pv_hostpath" {
		if r := pvHostPathResult(env, parent, fp, lineage); r != nil {
			return Complete(r)
		}
		return Incomplete("INPUT_MISSING", "pv_hostpath_node_not_observed")
	}
	return Complete(map[string]any{"kind": "MethodHypotheticalResult", "parent_candidate_ref": parent,
		"request_chain_fingerprint": fp, "candidate_lineage": lineage,
		"effect_target": map[string]any{"kind": methodEffectKind(parent), "candidate_ref": parent}})
}

// methodEffectKind names the effect of a candidate's group (the candidate
// ref name is its lineage; the group is recorded in the lineage digest, so
// the effect kind is carried by the hint the binding passes).
func methodEffectKind(parent map[string]any) string {
	switch strOf(parent["group_id"]) {
	case "status_ip":
		return "TrafficRedirection"
	case "pv_hostpath":
		return "HostPathVolumeDelivery"
	case "legacy_token":
		return "ServiceAccountTokenIssuance"
	case "mutating_policy":
		return "NativeAdmissionMutation"
	case "container_image":
		return "ContainerImageReplacement"
	case "relocate":
		return "RelocatedPodCredentialAccess"
	case "aggregated_api":
		return "AggregatedAPIControl"
	}
	return "NodeScopedCredentialAccess"
}
