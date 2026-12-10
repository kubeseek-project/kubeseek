package facts

import (
	"sort"

	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

func init() {
	Register("context.kubernetes_api_endpoints", func(env *Env) Result { return Complete(APIEndpoint(env)) })
	Register("context.controlled_identities", controlledIdentities)
	Register("context.target_node_sets", targetNodeSets)
	Register("context.controlled_receivers", controlledReceivers)
	Register("facts.rbac_roles", rbacRoles)
	overlays["facts.rbac_roles"] = rbacRolesOverlay
	overlays["facts.rbac_memberships"] = rbacMembershipsOverlay
	Register("facts.rbac_memberships", rbacMemberships)
}

// APIEndpoint is the single cluster API server row.
func APIEndpoint(env *Env) map[string]any {
	cid := env.Ctx.Snapshot.ClusterID
	row := map[string]any{
		"id":           "apiserver",
		"cluster_id":   cid,
		"resource_ref": map[string]any{"cluster_id": cid, "apiVersion": "kubeseek.io/v1", "kind": "APIServer", "namespace": "", "name": "apiserver", "uid": ""},
	}
	if v, ok := APIServerVersion(env); ok {
		row["version"] = v
	}
	return row
}

// APIServerVersion returns the observed API server version (gitVersion).
func APIServerVersion(env *Env) (string, bool) {
	sup := env.Ctx.Supplement
	if sup == nil {
		return "", false
	}
	kv, _ := get(sup.Doc, "api_metadata", "kubernetes_version").(map[string]any)
	if kv["state"] != "PRESENT" {
		return "", false
	}
	v := strOf(get(kv, "value", "gitVersion"))
	return v, v != ""
}

// controlledIdentities are the identities the attacker holds: the
// operator identities of all footholds, each with the position it is used
// from (authentication.request_origin, the foothold's source — the
// convention of identities obtained on a path; KubeSeek-005 reads it as the
// next step's source, and without it no state of the path merges). An
// identity held from several positions is one row per position.
func controlledIdentities(env *Env) Result {
	// the identities an attacker controls: the held footholds, and a
	// ServiceAccount entering without a held carrier — the latter
	// only in the lineage that starts as that ServiceAccount (the engine
	// keeps such a row only for that entry; for example role-editor in
	// KubeSeek-004)
	feet, complete, reason := Footholds(env)
	feet = append(feet, CarrierlessServiceAccounts(env, feet)...)
	seen := map[string]bool{}
	var rows []map[string]any
	for _, f := range feet {
		if f.Operator == nil {
			continue
		}
		d := wire.MustDigest(map[string]any{"ref": f.Operator["resource_ref"], "origin": f.Source})
		if seen[d] {
			continue
		}
		seen[d] = true
		row := map[string]any{}
		for k, v := range f.Operator {
			row[k] = v
		}
		auth := map[string]any{}
		if a, ok := f.Operator["authentication"].(map[string]any); ok {
			for k, v := range a {
				auth[k] = v
			}
		}
		auth["request_origin"] = f.Source
		row["authentication"] = auth
		rows = append(rows, row)
	}
	if !complete {
		return Incomplete("INPUT_MISSING", reason, rows...)
	}
	return Complete(rows...)
}

// rbacRoles implements facts.rbac_roles for the env's state (a
// hypothetical state's role changes are applied, so a binding over the
// state after a role change sees the changed rules).
func rbacRoles(env *Env) Result {
	ix := env.Index
	var rows []map[string]any
	complete, reason := true, ""
	for _, kind := range []string{"Role", "ClusterRole"} {
		if ok, why := ix.CollectionComplete(kind); !ok {
			complete, reason = false, why
		}
	}
	roles, ok := rolesInState(env)
	if !ok {
		complete, reason = false, "hypothetical_rbac_change_unresolved"
	}
	// observed roles in inventory order, then the roles the state created
	var keys []string
	seen := map[string]bool{}
	for _, kind := range []string{"Role", "ClusterRole"} {
		for _, r := range ix.Kind(kind) {
			k := roleKey(kind, r.Ref.Namespace, r.Ref.Name)
			if _, live := roles[k]; live && !seen[k] {
				seen[k] = true
				keys = append(keys, k)
			}
		}
	}
	var created []string
	for k := range roles {
		if !seen[k] {
			created = append(created, k)
		}
	}
	sort.Strings(created)
	keys = append(keys, created...)
	for _, k := range keys {
		rows = append(rows, roleRow(roles[k]))
	}
	if !complete {
		return Incomplete("INPUT_MISSING", reason, rows...)
	}
	return Complete(rows...)
}

func roleRow(r *stateRole) map[string]any {
	res := "roles"
	if r.Kind == "ClusterRole" {
		res = "clusterroles"
	}
	rules := r.Rules
	if rules == nil {
		rules = []any{}
	}
	row := map[string]any{"resource_ref": r.Ref, "resource": res, "rules": rules, "labels": r.Labels}
	if r.Aggregation != nil {
		row["aggregation_rule"] = r.Aggregation
	}
	if r.Hypothetical {
		row["hypothetical"] = true
	}
	return row
}

// roleRowKey is the role key of a facts.rbac_roles row.
func roleRowKey(row map[string]any) string {
	ref, _ := row["resource_ref"].(map[string]any)
	return roleKey(strOf(ref["kind"]), strOf(ref["namespace"]), strOf(ref["name"]))
}

// rbacRolesOverlay is facts.rbac_roles over a hypothetical state as
// a change to the observed rows: the roles the state changed replace or
// remove their observed rows, the roles it created follow in key order.
func rbacRolesOverlay(env *Env) Overlay {
	ix := env.Index
	ov := Overlay{Key: roleRowKey, Changed: map[string]map[string]any{}, Complete: true}
	for _, kind := range []string{"Role", "ClusterRole"} {
		if ok, why := ix.CollectionComplete(kind); !ok {
			ov.Complete, ov.Reason = false, why
		}
	}
	changed, ok := roleChanges(env)
	if !ok {
		ov.Complete, ov.Reason = false, "hypothetical_rbac_change_unresolved"
	}
	if !ov.Complete {
		ov.Status = "INPUT_MISSING"
	}
	var created []string
	for k, ch := range changed {
		switch {
		case ch.observed && ch.role == nil:
			ov.Changed[k] = nil
		case ch.observed:
			ov.Changed[k] = roleRow(ch.role)
		case ch.role != nil:
			created = append(created, k)
		}
	}
	sort.Strings(created)
	for _, k := range created {
		ov.Created = append(ov.Created, roleRow(changed[k].role))
	}
	return ov
}

// rbacMemberships implements facts.rbac_memberships: one row per
// (binding, subject) with the referenced role and the binding scope.
func rbacMemberships(env *Env) Result {
	ix := env.Index
	cid := env.Ctx.Snapshot.ClusterID
	var rows []map[string]any
	complete, reason := membershipsComplete(ix)
	for _, kind := range []string{"RoleBinding", "ClusterRoleBinding"} {
		for _, b := range ix.Kind(kind) {
			roleRef, _ := get(b.Properties, "roleRef").(map[string]any)
			rk, rn := strOf(roleRef["kind"]), strOf(roleRef["name"])
			roleNS := ""
			if rk == "Role" {
				roleNS = b.Ref.Namespace
			}
			role := ix.Find(rk, roleNS, rn)
			roleRow := map[string]any{"resource_ref": map[string]any{"cluster_id": cid, "apiVersion": "rbac.authorization.k8s.io/v1", "kind": rk, "namespace": roleNS, "name": rn, "uid": ""}}
			if role != nil {
				rules, _ := get(role.Properties, "rules").([]any)
				if rules == nil {
					rules = []any{}
				}
				roleRow = map[string]any{"resource_ref": Ref(role), "rules": rules, "resource": map[bool]string{true: "roles", false: "clusterroles"}[rk == "Role"]}
			}
			scope := map[string]any{"kind": "CLUSTER"}
			if kind == "RoleBinding" {
				scope = map[string]any{"kind": "NAMESPACE", "namespace": b.Ref.Namespace}
			}
			subjects, _ := get(b.Properties, "subjects").([]any)
			for _, s := range subjects {
				sm, _ := s.(map[string]any)
				subj := SubjectRow(cid, sm, b.Ref.Namespace)
				rows = append(rows, map[string]any{
					"binding": map[string]any{"resource_ref": Ref(b), "role_ref": roleRef},
					"role":    roleRow, "subject": subj, "scope": scope,
				})
			}
		}
	}
	if !complete {
		return Incomplete("INPUT_MISSING", reason, rows...)
	}
	return Complete(rows...)
}

func membershipsComplete(ix *Index) (bool, string) {
	complete, reason := true, ""
	for _, kind := range []string{"RoleBinding", "ClusterRoleBinding", "Role", "ClusterRole"} {
		if ok, why := ix.CollectionComplete(kind); !ok {
			complete, reason = false, why
		}
	}
	return complete, reason
}

// rbacMembershipsOverlay: rbacMemberships reads the observed
// bindings only, not the state, so its rows over a hypothetical state are
// the observed rows unchanged (an empty overlay) — shared instead of built
// anew for every state and kept alive by every sibling candidate, which on
// large inputs would hold most of the live heap.
func rbacMembershipsOverlay(env *Env) Overlay {
	var ov Overlay
	ov.Complete, ov.Reason = membershipsComplete(env.Index)
	if !ov.Complete {
		ov.Status = "INPUT_MISSING"
	}
	return ov
}

// SubjectRow renders an RBAC subject as an identity reference. A
// ServiceAccount subject without namespace inherits the binding namespace.
func SubjectRow(cid string, s map[string]any, bindingNS string) map[string]any {
	kind, name := strOf(s["kind"]), strOf(s["name"])
	ns := strOf(s["namespace"])
	if kind == "ServiceAccount" && ns == "" {
		ns = bindingNS
	}
	api := "rbac.authorization.k8s.io/v1"
	if kind == "ServiceAccount" {
		api = "v1"
	} else {
		ns = ""
	}
	return map[string]any{"kind": kind, "resource_ref": map[string]any{"cluster_id": cid, "apiVersion": api, "kind": kind, "namespace": ns, "name": name, "uid": ""}}
}

// targetNodeSets: the node sets an attacker can target — every single
// observed node and the set of all nodes.
func targetNodeSets(env *Env) Result {
	nodes := env.Index.Kind("Node")
	var all []any
	var rows []map[string]any
	for _, n := range nodes {
		all = append(all, n.Ref.Wire())
		rows = append(rows, map[string]any{"kind": "NodeSet", "resource_refs": []any{n.Ref.Wire()}, "size": 1,
			"resource_ref": map[string]any{"kind": "NodeSet", "name": "node:" + n.Ref.Name}})
	}
	if len(nodes) > 1 {
		rows = append(rows, map[string]any{"kind": "NodeSet", "resource_refs": all, "size": len(all),
			"resource_ref": map[string]any{"kind": "NodeSet", "name": "all-nodes"}})
	}
	if ok, why := env.Index.CollectionComplete("Node"); !ok {
		return Incomplete("INPUT_MISSING", why, rows...)
	}
	return Complete(rows...)
}

// controlledReceivers: the attacker-controlled external receiver.
// Its existence and control are an approved assumption of the
// configuration models (final possibility contract); network reachability
// is still evaluated by network.allowed. Without a model it is unknown.
func controlledReceivers(env *Env) Result {
	if env.Model == "none" || env.Model == "" {
		return Incomplete("INPUT_MISSING", "external_receiver_not_observed")
	}
	return Complete(map[string]any{
		"kind": "ExternalReceiver",
		"resource_ref": map[string]any{"cluster_id": env.Ctx.Snapshot.ClusterID, "apiVersion": "kubeseek.io/v1",
			"kind": "ExternalReceiver", "namespace": "", "name": "attacker-receiver", "uid": ""},
		"assumption": "ATTACKER_CONTROLLED_EXTERNAL_RECEIVER", "port": int64(443), "protocol": "TCP",
		"attacker_defined": true,
	})
}
