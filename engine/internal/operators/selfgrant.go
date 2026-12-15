package operators

import (
	"sort"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
)

// Self grants (identity-chain-design.md 6): a ServiceAccount that may
// create a RoleBinding or ClusterRoleBinding and bind a role to itself
// becomes a new identity, itself plus the role in the binding's scope.
//
// Only a new binding is considered. Kubernetes lets the
// creator name a role it may bind (the bind verb on the role, checked in
// the binding's namespace) or one whose rules it already holds in that
// scope; the latter gives nothing new, so only bound roles are listed.
// The list is reduced as follows:
//
//  1. a role with every verb on every resource bound cluster-wide is the
//     cluster admin: the ServiceAccount's other grants are dropped;
//  2. such a role bound in a namespace makes it that namespace's admin:
//     the other grants in that namespace are dropped;
//  3. a grant whose rules another grant covers (in the same namespace or
//     cluster-wide) is dropped;
//  4. a grant whose rules the ServiceAccount already holds in its scope is
//     dropped.

const rbacGroup = "rbac.authorization.k8s.io"

// SelfGrant is one role a ServiceAccount may bind to itself.
type SelfGrant struct {
	SANamespace, SAName string
	// Namespace is the binding's namespace ("" for a ClusterRoleBinding)
	Namespace          string
	RoleKind, RoleName string
	// Admin: a cluster-wide binding of a role with every verb on every
	// resource; NamespaceAdmin: such a role bound in Namespace
	Admin, NamespaceAdmin bool
	rules                 []any
}

// SelfGrants lists the reduced self grants of every observed
// ServiceAccount, by ServiceAccount then scope then role. ok is false when
// the RBAC view cannot decide them (not collected completely, unresolved
// aggregation): the list is then empty.
func SelfGrants(oc *observation.Context) (out []SelfGrant, ok bool) {
	v := ViewOf(oc, facts.Observed(oc))
	if !v.Complete || len(v.Unresolved) > 0 || v.aggregationUnresolved() {
		return nil, false
	}
	ix := facts.IndexOf(oc)
	var namespaces []string
	for _, n := range ix.Kind("Namespace") {
		namespaces = append(namespaces, n.Ref.Name)
	}
	sort.Strings(namespaces)
	var clusterRoles []*rbacObject
	roles := map[string][]*rbacObject{} // namespace -> Roles
	v.each(func(_ string, o *rbacObject) {
		switch o.Kind {
		case "ClusterRole":
			clusterRoles = append(clusterRoles, o)
		case "Role":
			roles[o.Namespace] = append(roles[o.Namespace], o)
		}
	})
	byName := func(list []*rbacObject) {
		sort.Slice(list, func(i, j int) bool { return list[i].Name < list[j].Name })
	}
	byName(clusterRoles)
	for _, l := range roles {
		byName(l)
	}
	sas := append([]*observation.Resource(nil), ix.Kind("ServiceAccount")...)
	sort.Slice(sas, func(i, j int) bool {
		if sas[i].Ref.Namespace != sas[j].Ref.Namespace {
			return sas[i].Ref.Namespace < sas[j].Ref.Namespace
		}
		return sas[i].Ref.Name < sas[j].Ref.Name
	})
	for _, sa := range sas {
		s := saSubject(sa.Ref.Namespace, sa.Ref.Name)
		rb := v.AllowsAnywhere(s, "create", rbacGroup, "rolebindings", "")
		crb := v.AllowsAnywhere(s, "create", rbacGroup, "clusterrolebindings", "")
		bind := v.AllowsAnywhere(s, "bind", rbacGroup, "clusterroles", "") || v.AllowsAnywhere(s, "bind", rbacGroup, "roles", "")
		if !(rb || crb) || !bind {
			continue
		}
		var grants []SelfGrant
		add := func(ns string, role *rbacObject) {
			res := "clusterroles"
			if role.Kind == "Role" {
				res = "roles"
			}
			if v.Authorize(s, Request{Verb: "bind", APIGroup: rbacGroup, Resource: res, Namespace: ns, Name: role.Name}) == nil {
				return
			}
			rules, _ := role.Doc["rules"].([]any)
			if len(rules) == 0 {
				return
			}
			g := SelfGrant{SANamespace: sa.Ref.Namespace, SAName: sa.Ref.Name, Namespace: ns, RoleKind: role.Kind, RoleName: role.Name, rules: rules}
			if allRules(rules) {
				g.Admin, g.NamespaceAdmin = ns == "", ns != ""
			}
			grants = append(grants, g)
		}
		if crb && v.Authorize(s, Request{Verb: "create", APIGroup: rbacGroup, Resource: "clusterrolebindings"}) != nil {
			for _, r := range clusterRoles {
				add("", r)
			}
		}
		if rb {
			for _, ns := range namespaces {
				if v.Authorize(s, Request{Verb: "create", APIGroup: rbacGroup, Resource: "rolebindings", Namespace: ns}) == nil {
					continue
				}
				for _, r := range clusterRoles {
					add(ns, r)
				}
				for _, r := range roles[ns] {
					add(ns, r)
				}
			}
		}
		out = append(out, reduceGrants(v, s, grants)...)
	}
	return out, true
}

// allRules: some rule allows every verb on every resource of every group.
func allRules(rules []any) bool {
	for _, r := range rules {
		rm, _ := r.(map[string]any)
		if has(strs(rm["verbs"]), "*") && has(strs(rm["apiGroups"]), "*") && has(strs(rm["resources"]), "*") {
			return true
		}
	}
	return false
}

// reduceGrants applies the reduction rules to one ServiceAccount's grants
// (in their order).
func reduceGrants(v *RBACView, s Subject, grants []SelfGrant) []SelfGrant {
	// rule 4: nothing new
	var fresh []SelfGrant
	for _, g := range grants {
		if !rulesHeldIn(v, s, g.rules, g.Namespace) {
			fresh = append(fresh, g)
		}
	}
	// rule 1: the cluster admin
	for _, g := range fresh {
		if g.Admin {
			return []SelfGrant{g}
		}
	}
	// rule 2: one namespace admin per namespace, nothing else there
	nsAdmin := map[string]bool{}
	var kept []SelfGrant
	for _, g := range fresh {
		if g.NamespaceAdmin && !nsAdmin[g.Namespace] {
			nsAdmin[g.Namespace] = true
			kept = append(kept, g)
		}
	}
	for _, g := range fresh {
		if !nsAdmin[g.Namespace] {
			kept = append(kept, g)
		}
	}
	// rule 3: a grant another one covers (in the same namespace, or
	// cluster-wide); of two that cover each other the cluster-wide one,
	// else the first, stays
	var out []SelfGrant
	for i, g := range kept {
		covered := false
		for j, h := range kept {
			if i == j || (h.Namespace != g.Namespace && h.Namespace != "") || !rulesCover(h.rules, g.rules, g.Namespace) {
				continue
			}
			mutual := rulesCover(g.rules, h.rules, g.Namespace)
			if !mutual || (h.Namespace == "" && g.Namespace != "") || (h.Namespace == g.Namespace && j < i) {
				covered = true
				break
			}
		}
		if !covered {
			out = append(out, g)
		}
	}
	return out
}

// rulesCover: every request of want's rules (in ns) is allowed by a rule
// of have.
func rulesCover(have, want []any, ns string) bool {
	for _, w := range want {
		wm, _ := w.(map[string]any)
		for _, req := range expandRule(wm, ns) {
			ok := false
			for _, h := range have {
				hm, _ := h.(map[string]any)
				if ruleAllows(hm, req) && (!isWildcard(wm) || grantIsWildcard(hm, wm)) {
					ok = true
					break
				}
			}
			if !ok {
				return false
			}
		}
	}
	return true
}

// rulesHeldIn: the subject already holds every request of the rules in ns
// (as the escalation check of a binding decides).
func rulesHeldIn(v *RBACView, s Subject, rules []any, ns string) bool {
	for _, r := range rules {
		rm, _ := r.(map[string]any)
		for _, req := range expandRule(rm, ns) {
			g := v.Authorize(s, req)
			if g == nil {
				g = v.heldNonResource(s, req, ns)
			}
			if g == nil || (isWildcard(rm) && !grantIsWildcard(g.Rule, rm)) {
				return false
			}
		}
	}
	return true
}

// Binding is the binding object of the grant: its kind, name and the
// properties a collected binding carries (roleRef, subjects).
func (g SelfGrant) Binding(name string) (kind string, props map[string]any) {
	kind = "RoleBinding"
	if g.Namespace == "" {
		kind = "ClusterRoleBinding"
	}
	props = map[string]any{
		"roleRef":  map[string]any{"apiGroup": rbacGroup, "kind": g.RoleKind, "name": g.RoleName},
		"subjects": []any{map[string]any{"kind": "ServiceAccount", "namespace": g.SANamespace, "name": g.SAName}},
	}
	return kind, props
}

// Request is the API request that creates the grant's binding.
func (g SelfGrant) Request(name string) map[string]any {
	kind, props := g.Binding(name)
	res := "rolebindings"
	meta := map[string]any{"name": name}
	if kind == "RoleBinding" {
		meta["namespace"] = g.Namespace
	} else {
		res = "clusterrolebindings"
	}
	body := map[string]any{"apiVersion": rbacGroup + "/v1", "kind": kind, "metadata": meta}
	for k, x := range props {
		body[k] = x
	}
	return map[string]any{"verb": "create", "api_group": rbacGroup, "api_version": "v1", "resource": res,
		"namespace": g.Namespace, "name": name, "body": body}
}

// Actor is the user name the grant's ServiceAccount calls the API as.
func (g SelfGrant) Actor() string {
	return "system:serviceaccount:" + g.SANamespace + ":" + g.SAName
}

// Rules are the bound role's rules.
func (g SelfGrant) Rules() []any { return g.rules }
