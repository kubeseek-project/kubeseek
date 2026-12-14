package operators

import (
	"strings"

	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
)

func init() {
	Register("identity.node_subject_usable", nodeSubjectUsable)
	Register("authorization.node_mode", nodeAuthorizerMode)
	Register("node.pod_reference_scope", nodePodReferenceScope)
	Register("authorization.node_token_or_secret_request", nodeTokenOrSecretRequest)
}

// nodeOf returns the node name of a node identity (system:node:<name> in
// the system:nodes group), or "".
func nodeOf(v any) string {
	m, _ := v.(map[string]any)
	if m == nil {
		return ""
	}
	user := str(m["username"])
	if user == "" {
		user = str(get(m, "resource_ref", "name"))
	}
	if !strings.HasPrefix(user, "system:node:") {
		return ""
	}
	if gs, ok := m["groups"].([]any); ok {
		for _, g := range gs {
			if str(g) == "system:nodes" {
				return strings.TrimPrefix(user, "system:node:")
			}
		}
		return ""
	}
	return strings.TrimPrefix(user, "system:node:")
}

// nodeSubjectUsable: the operator is a node identity whose name
// binds to an observed Node and whose credential is held.
func nodeSubjectUsable(env Env, args map[string]any) *evaluate.Result {
	node := nodeOf(args["operator"])
	if node == "" {
		return evaluate.Decided(false, "operator_not_node_identity", nil)
	}
	ix := facts.IndexOf(ctxOf(env))
	if ix.Find("Node", "", node) == nil {
		return absentObject(ix, "Node", "node_not_observed:"+node)
	}
	op, _ := args["operator"].(map[string]any)
	auth, _ := op["authentication"].(map[string]any)
	if str(auth["kind"]) == facts.NodeCloudRoleAuth {
		return nodeCloudRoleUsable(env, node, auth)
	}
	if auth["obtained"] != true {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "node_credential_not_held", nil)
	}
	return evaluate.Decided(true, "node_identity_bound_to_observed_node", map[string]any{"node": node, "evidence": auth["evidence"]})
}

// nodeAuthorizerMode: the API server runs the Node authorizer. The
// observed --authorization-mode decides; otherwise an EKS cluster in an
// approved assumption model runs it under EKS_AUTHORIZER_CHAIN_DEFAULT (AWS
// documents Node authorization for all worker nodes), and elsewhere only
// the approved NODE_AUTHORIZER model bridges it.
func nodeAuthorizerMode(env Env, args map[string]any) *evaluate.Result {
	if modes, ok := apiserverAuthorizationModes(env); ok {
		for _, m := range modes {
			if m == "Node" {
				return evaluate.Decided(true, "node_authorizer_enabled", nil)
			}
		}
		return evaluate.Decided(false, "node_authorizer_not_enabled", nil)
	}
	if oc := ctxOf(env); modelActive(env) && isEKSCluster(oc) {
		r := evaluate.Decided(true, "eks_node_authorizer_default", map[string]any{"assumption_basis": "provider_documented_default"})
		r.Assumptions = []string{EKSAuthorizerChainDefault}
		return r
	}
	if r := assumed(env, "NODE_AUTHORIZER", "node_authorizer_assumed", nil); r != nil {
		return r
	}
	return evaluate.Unresolved(evaluate.StatusInputMissing, "authorization_mode_not_observed", nil)
}

// apiserverAuthorizationModes reads a resolved --authorization-mode.
func apiserverAuthorizationModes(env Env) ([]string, bool) { return authorizationModes(ctxOf(env)) }

// nodePodReferenceScope: the request's object is referenced by a Pod bound
// to the operator's node (the Node authorizer's graph edge).
func nodePodReferenceScope(env Env, args map[string]any) *evaluate.Result {
	node := nodeOf(args["operator"])
	if node == "" {
		return evaluate.Decided(false, "operator_not_node_identity", nil)
	}
	prop, _ := args["proposal"].(map[string]any)
	targets, _ := prop["targets"].(map[string]any)
	podRef, _ := targets["pod"].(map[string]any)
	ix := facts.IndexOf(ctxOf(env))
	pod := ix.Find("Pod", str(podRef["namespace"]), str(podRef["name"]))
	if pod == nil {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "pod_not_observed", nil)
	}
	spec := facts.PodSpec(pod)
	if str(spec["nodeName"]) != node {
		return evaluate.Decided(false, "pod_not_bound_to_node", nil)
	}
	if sa, ok := targets["pod_serviceaccount"].(map[string]any); ok {
		if name, ok := facts.PodServiceAccount(pod); ok && str(sa["name"]) == name && str(sa["namespace"]) == pod.Ref.Namespace {
			return evaluate.Decided(true, "serviceaccount_of_pod_on_node", nil)
		}
		return evaluate.Decided(false, "serviceaccount_not_used_by_pod", nil)
	}
	if sec, ok := targets["pod_referenced_secret"].(map[string]any); ok {
		for _, n := range facts.PodSecretRefs(spec) {
			if n == str(sec["name"]) && str(sec["namespace"]) == pod.Ref.Namespace {
				return evaluate.Decided(true, "secret_referenced_by_pod_on_node", nil)
			}
		}
		// the graph also links the Pod's claims to their volumes and the
		// volumes' secrets, which may live in another namespace
		switch pvSecretReferenceOf(ix, pod.Ref.Namespace, pod.Ref.Name, spec, str(sec["namespace"]), str(sec["name"])) {
		case evaluate.True:
			return evaluate.Decided(true, "secret_referenced_by_pod_volume_on_node", nil)
		case evaluate.Unknown:
			return evaluate.Unresolved(evaluate.StatusInputMissing, "pod_volume_secrets_not_observed", nil)
		}
		return evaluate.Decided(false, "secret_not_referenced_by_pod", nil)
	}
	return evaluate.Unresolved(evaluate.StatusInputInvalid, "proposal_target_unsupported", nil)
}

// pvSecretReference follows the Pod's PersistentVolumeClaims to their bound
// PersistentVolumes and the Secrets those reference (CSI publish/stage/
// expand secrets and in-tree secretRefs, with their own namespaces). Unknown
// when a claim or volume is not observed.
func pvSecretReference(ix *facts.Index, ns string, spec map[string]any, secNS, secName string) evaluate.Value {
	return pvSecretReferenceOf(ix, ns, "", spec, secNS, secName)
}

// pvSecretReferenceOf is pvSecretReference for a named Pod: its generic
// ephemeral volumes' claims (<pod>-<volume>) are followed too.
func pvSecretReferenceOf(ix *facts.Index, ns, pod string, spec map[string]any, secNS, secName string) evaluate.Value {
	unknown := false
	for _, v := range asList(spec["volumes"]) {
		vm, _ := v.(map[string]any)
		claim := str(get(vm, "persistentVolumeClaim", "claimName"))
		if claim == "" && vm["ephemeral"] != nil && pod != "" {
			claim = pod + "-" + str(vm["name"])
		}
		if claim == "" {
			continue
		}
		pvc := ix.Find("PersistentVolumeClaim", ns, claim)
		if pvc == nil {
			unknown = true
			continue
		}
		pvName := str(get(pvc.Properties, "spec", "volumeName"))
		if pvName == "" {
			continue // not bound: no volume, no secret edge
		}
		pv := ix.Find("PersistentVolume", "", pvName)
		if pv == nil {
			unknown = true
			continue
		}
		ps, _ := pv.Properties["spec"].(map[string]any)
		ref := func(r any, defaultNS string) bool {
			rm, _ := r.(map[string]any)
			n, rns := str(rm["name"]), str(rm["namespace"])
			if rns == "" {
				rns = defaultNS
			}
			return n != "" && n == secName && rns == secNS
		}
		for _, k := range []string{"nodePublishSecretRef", "nodeStageSecretRef", "controllerPublishSecretRef",
			"controllerExpandSecretRef", "nodeExpandSecretRef"} {
			if ref(get(ps, "csi", k), "") {
				return evaluate.True
			}
		}
		for _, k := range []string{"cephfs", "rbd", "iscsi", "flexVolume", "scaleIO", "storageos", "cinder"} {
			if ref(get(ps, k, "secretRef"), ns) {
				return evaluate.True
			}
		}
		if af, _ := ps["azureFile"].(map[string]any); af != nil {
			afNS := str(af["secretNamespace"])
			if afNS == "" {
				afNS = ns
			}
			if str(af["secretName"]) == secName && afNS == secNS {
				return evaluate.True
			}
		}
	}
	if unknown {
		return evaluate.Unknown
	}
	return evaluate.False
}

// nodeTokenOrSecretRequest: the Node authorizer permits the first request
// of the chain — a TokenRequest for the ServiceAccount of a Pod on the node,
// or a get of a Secret such a Pod references (standard node authorizer
// rules; the graph edge itself is node.pod_reference_scope).
func nodeTokenOrSecretRequest(env Env, args map[string]any) *evaluate.Result {
	reqs, _ := args["requests"].([]any)
	if len(reqs) == 0 {
		return evaluate.Unresolved(evaluate.StatusInputInvalid, "requests_argument_invalid", nil)
	}
	req, ok := reqs[0].(map[string]any)
	if !ok {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "request_unresolved", nil)
	}
	if nodeOf(req["subject"]) == "" {
		return evaluate.Decided(false, "request_subject_not_node", nil)
	}
	switch {
	case str(req["resource"]) == "serviceaccounts" && str(req["subresource"]) == "token" && str(req["verb"]) == "create":
		return nodeTokenAudience(env, args, req)
	case str(req["resource"]) == "secrets" && str(req["subresource"]) == "" && str(req["verb"]) == "get":
		return evaluate.Decided(true, "node_authorizer_allows_referenced_secret_get", nil)
	}
	return evaluate.Decided(false, "request_outside_node_authorizer_rules", nil)
}
