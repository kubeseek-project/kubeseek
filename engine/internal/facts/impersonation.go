package facts

import (
	"sort"
	"strings"
)

func init() {
	Register("context.impersonation_requests", impersonationRequests)
	generators["impersonate_api_subject"] = impersonateSubject
}

// impersonatorUser is the user name an impersonation that needs a user
// header only to carry a group header uses when no observed user is named.
const impersonatorUser = "kubeseek-impersonator"

// autoGroups are added by the authenticator or the impersonation filter,
// never impersonated explicitly.
func autoGroup(g string) bool {
	return g == "system:authenticated" || g == "system:unauthenticated" || g == "system:serviceaccounts" ||
		strings.HasPrefix(g, "system:serviceaccounts:")
}

// impersonationTargets lists the identities of the state an impersonation
// can take on: every ServiceAccount, every User and Group an RBAC binding
// names, and system:masters (the privileged group no binding names).
func impersonationTargets(env *Env) (sas []*stateRef, users, groups []string, complete bool) {
	complete = true
	objs, done := kindInState(env, "ServiceAccount")
	if !done {
		complete = false
	}
	for _, o := range objs {
		sas = append(sas, &stateRef{ref: Ref(o), ns: o.Ref.Namespace, name: o.Ref.Name})
	}
	us, gs := map[string]bool{}, map[string]bool{"system:masters": true}
	for _, kind := range []string{"RoleBinding", "ClusterRoleBinding"} {
		bs, done := kindInState(env, kind)
		if !done {
			complete = false
		}
		for _, b := range bs {
			subjects, _ := get(b.Properties, "subjects").([]any)
			for _, s := range subjects {
				sm, _ := s.(map[string]any)
				switch strOf(sm["kind"]) {
				case "User":
					if n := strOf(sm["name"]); n != "" && !strings.HasPrefix(n, "system:serviceaccount:") {
						us[n] = true
					}
				case "Group":
					if n := strOf(sm["name"]); n != "" && !autoGroup(n) {
						gs[n] = true
					}
				}
			}
		}
	}
	for u := range us {
		users = append(users, u)
	}
	for g := range gs {
		groups = append(groups, g)
	}
	sort.Strings(users)
	sort.Strings(groups)
	return sas, users, groups, complete
}

type stateRef struct {
	ref      map[string]any
	ns, name string
}

// impersonationRequests (KubeSeek-006): one row per identity to take on.
func impersonationRequests(env *Env) Result {
	cid := env.Ctx.Snapshot.ClusterID
	sas, users, groups, complete := impersonationTargets(env)
	var rows []map[string]any
	for _, s := range sas {
		rows = append(rows, map[string]any{"kind": "ImpersonationTarget", "resource_ref": s.ref,
			"username": "system:serviceaccount:" + s.ns + ":" + s.name})
	}
	for _, u := range users {
		rows = append(rows, map[string]any{"kind": "ImpersonationTarget", "username": u,
			"resource_ref": map[string]any{"cluster_id": cid, "apiVersion": "rbac.authorization.k8s.io/v1", "kind": "User", "namespace": "", "name": u, "uid": ""}})
	}
	for _, g := range groups {
		rows = append(rows, map[string]any{"kind": "ImpersonationTarget", "group": g,
			"resource_ref": map[string]any{"cluster_id": cid, "apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Group", "namespace": "", "name": g, "uid": ""}})
	}
	if !complete {
		return Incomplete("INPUT_MISSING", "impersonation_targets_incomplete", rows...)
	}
	return Complete(rows...)
}

// impersonateSubject: the impersonation headers for a target. A user or
// ServiceAccount is impersonated alone (the filter adds the ServiceAccount
// groups and system:authenticated); a group needs a user header too — each
// user a binding names, or a generated name.
func impersonateSubject(env *Env, target map[string]any) Result {
	cid := env.Ctx.Snapshot.ClusterID
	userRef := func(u string) map[string]any {
		return map[string]any{"cluster_id": cid, "apiVersion": "rbac.authorization.k8s.io/v1", "kind": "User", "namespace": "", "name": u, "uid": ""}
	}
	mk := func(subject map[string]any, groups []any) map[string]any {
		return map[string]any{"action": "impersonate_api_subject", "target_ref": target, "subject": subject,
			"groups": groups, "extra": map[string]any{}, "uid": ""}
	}
	switch strOf(target["kind"]) {
	case "ServiceAccount":
		ns, name := strOf(target["namespace"]), strOf(target["name"])
		return Complete(mk(map[string]any{"kind": "ServiceAccount", "resource_ref": target,
			"username": "system:serviceaccount:" + ns + ":" + name}, []any{}))
	case "User":
		u := strOf(target["name"])
		return Complete(mk(map[string]any{"kind": "User", "resource_ref": userRef(u), "username": u}, []any{}))
	case "Group":
		g := strOf(target["name"])
		_, users, _, complete := impersonationTargets(env)
		var rows []map[string]any
		for _, u := range append(users, impersonatorUser) {
			rows = append(rows, mk(map[string]any{"kind": "User", "resource_ref": userRef(u), "username": u}, []any{g}))
		}
		if !complete {
			return Incomplete("INPUT_MISSING", "impersonation_targets_incomplete", rows...)
		}
		return Complete(rows...)
	}
	return Complete()
}
