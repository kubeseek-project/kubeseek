package facts

import "sort"

func init() { Register("context.permission_queries", permissionQueries) }

// permissionQueries (KubeSeek-012): the API requests that show an
// identity role names it can change. Each row is the request itself
// (`requests.selected: $bindings.target`).
//   - A list of the RoleBindings of one namespace (one row per namespace of
//     the state) or of the ClusterRoleBindings: the roles the bindings
//     reference, whoever asks.
//   - A SelfSubjectRulesReview of one namespace (a create of the
//     cluster-scoped selfsubjectrulesreviews; the namespace is in the body):
//     the requester's own rules there, whose resourceNames name the roles a
//     rule on roles or clusterroles is restricted to (selfrules.go).
func permissionQueries(env *Env) Result {
	cid := env.Ctx.Snapshot.ClusterID
	mk := func(resource, ns string) map[string]any {
		name := resource
		if ns != "" {
			name += "/" + ns
		}
		return map[string]any{"kind": "PermissionQuery", "method": "API_QUERY", "operation": "list_rbac_bindings",
			"verb": "list", "api_group": "rbac.authorization.k8s.io", "api_version": "v1", "resource": resource,
			"subresource": "", "namespace": ns, "name": "",
			"resource_ref": map[string]any{"cluster_id": cid, "apiVersion": "kubeseek.io/v1", "kind": "PermissionQuery", "namespace": "", "name": name, "uid": ""}}
	}
	review := func(ns string) map[string]any {
		return map[string]any{"kind": "PermissionQuery", "method": "API_QUERY", "operation": "self_subject_rules_review",
			"verb": "create", "api_group": "authorization.k8s.io", "api_version": "v1", "resource": "selfsubjectrulesreviews",
			"subresource": "", "namespace": "", "name": "", "review_namespace": ns,
			"body":         map[string]any{"apiVersion": "authorization.k8s.io/v1", "kind": "SelfSubjectRulesReview", "spec": map[string]any{"namespace": ns}},
			"resource_ref": map[string]any{"cluster_id": cid, "apiVersion": "kubeseek.io/v1", "kind": "PermissionQuery", "namespace": "", "name": "selfsubjectrulesreviews/" + ns, "uid": ""}}
	}
	nss, complete := kindInState(env, "Namespace")
	names := make([]string, 0, len(nss))
	for _, n := range nss {
		names = append(names, n.Ref.Name)
	}
	sort.Strings(names)
	rows := []map[string]any{mk("clusterrolebindings", "")}
	for _, n := range names {
		rows = append(rows, mk("rolebindings", n))
	}
	for _, n := range names {
		rows = append(rows, review(n))
	}
	if !complete {
		_, why := env.Index.CollectionComplete("Namespace")
		if why == "" {
			why = "hypothetical_namespaces_incomplete"
		}
		return Incomplete("INPUT_MISSING", why, rows...)
	}
	return Complete(rows...)
}

// boundRoleRefs is what a binding list request shows: the roles its
// bindings reference (a RoleBinding's Role is in its namespace; a
// ClusterRole is cluster-wide), as references to the roles of the state.
func boundRoleRefs(env *Env, req map[string]any) ([]any, bool, string) {
	kind, ns := "ClusterRoleBinding", ""
	if strOf(req["resource"]) == "rolebindings" {
		kind, ns = "RoleBinding", strOf(req["namespace"])
	}
	bindings, complete := kindInState(env, kind)
	reason := ""
	if !complete {
		_, reason = env.Index.CollectionComplete(kind)
		if reason == "" {
			reason = "hypothetical_bindings_incomplete"
		}
	}
	cid := env.Ctx.Snapshot.ClusterID
	seen := map[string]bool{}
	refs := []any{}
	for _, b := range bindings {
		if kind == "RoleBinding" && b.Ref.Namespace != ns {
			continue
		}
		rr, _ := get(b.Properties, "roleRef").(map[string]any)
		rk, rn := strOf(rr["kind"]), strOf(rr["name"])
		rns := ""
		if rk == "Role" {
			rns = b.Ref.Namespace
		}
		key := rk + "/" + rns + "/" + rn
		if rn == "" || seen[key] {
			continue
		}
		seen[key] = true
		ref := map[string]any{"cluster_id": cid, "apiVersion": "rbac.authorization.k8s.io/v1", "kind": rk, "namespace": rns, "name": rn, "uid": ""}
		if r, _ := findInState(env, ref); r != nil {
			ref = Ref(r)
		}
		refs = append(refs, ref)
	}
	return refs, complete, reason
}
