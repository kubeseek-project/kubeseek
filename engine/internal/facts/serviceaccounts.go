package facts

import (
	"sort"
	"strconv"
	"strings"

	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

func init() {
	generators["create_serviceaccount"] = createServiceAccount
	Register("facts.serviceaccount_candidates", serviceAccountCandidates)
}

// createServiceAccount (KubeSeek-011): create a new ServiceAccount in the target
// namespace, under a name no ServiceAccount of the state has (a create of
// an existing name conflicts).
//
// The creator chooses the name, and a name matters only where a policy
// names it: a binding whose ServiceAccount subject does not exist yet
// grants its role to whoever creates that ServiceAccount, and a rule with
// resourceNames on serviceaccounts (or serviceaccounts/token) allows the
// request for those names only. Every other free name is equivalent, so the
// proposals are one generic free name and each free name the RBAC objects
// of the state reference in the namespace (for example, KubeSeek-011: the
// RoleBinding report-runtime binds the absent ServiceAccount report-client,
// and the creator may request tokens for report-client only).
func createServiceAccount(env *Env, target map[string]any) Result {
	ns, known := findInState(env, target)
	if ns == nil {
		if known {
			return Complete()
		}
		return Incomplete("INPUT_MISSING", "namespace_collection_incomplete")
	}
	taken := map[string]bool{}
	for _, sa := range namespaceInState(env, "ServiceAccount", ns.Ref.Name) {
		taken[sa.Ref.Name] = true
	}
	name := "kubeseek-sa"
	for i := 2; taken[name]; i++ {
		name = "kubeseek-sa-" + strconv.Itoa(i)
	}
	names := []string{name}
	for _, n := range referencedServiceAccountNames(env, ns.Ref.Name) {
		if !taken[n] && n != name {
			names = append(names, n)
		}
	}
	rows := make([]map[string]any, 0, len(names))
	for _, n := range names {
		rows = append(rows, map[string]any{"action": "create_serviceaccount", "target_ref": target, "verb": "create",
			"api_group": "", "api_version": "v1", "resource": "serviceaccounts", "name": n,
			"body": map[string]any{"apiVersion": "v1", "kind": "ServiceAccount",
				"metadata": map[string]any{"name": n, "namespace": ns.Ref.Name}}})
	}
	return Complete(rows...)
}

// referencedServiceAccountNames lists, sorted, the ServiceAccount names of
// namespace ns that the RBAC objects of the state name: ServiceAccount
// subjects of RoleBindings in ns and of ClusterRoleBindings, and
// resourceNames of rules on serviceaccounts or their subresources (Roles of
// ns and ClusterRoles, which a RoleBinding of ns may bind).
func referencedServiceAccountNames(env *Env, ns string) []string {
	seen := map[string]bool{}
	for _, kind := range []string{"RoleBinding", "ClusterRoleBinding"} {
		objs, _ := kindInState(env, kind)
		for _, b := range objs {
			if kind == "RoleBinding" && b.Ref.Namespace != ns {
				continue
			}
			subs, _ := b.Properties["subjects"].([]any)
			for _, s := range subs {
				m, _ := s.(map[string]any)
				if strOf(m["kind"]) != "ServiceAccount" || strOf(m["name"]) == "" {
					continue
				}
				sns := strOf(m["namespace"])
				if sns == "" && kind == "RoleBinding" {
					sns = b.Ref.Namespace
				}
				if sns == ns {
					seen[strOf(m["name"])] = true
				}
			}
		}
	}
	for _, kind := range []string{"Role", "ClusterRole"} {
		objs, _ := kindInState(env, kind)
		for _, r := range objs {
			if kind == "Role" && r.Ref.Namespace != ns {
				continue
			}
			rules, _ := r.Properties["rules"].([]any)
			for _, x := range rules {
				rule, _ := x.(map[string]any)
				if !rulesServiceAccounts(rule) {
					continue
				}
				names, _ := rule["resourceNames"].([]any)
				for _, n := range names {
					if s := strOf(n); s != "" {
						seen[s] = true
					}
				}
			}
		}
	}
	out := make([]string, 0, len(seen))
	for n := range seen {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// rulesServiceAccounts: the rule covers core serviceaccounts or one of
// their subresources.
func rulesServiceAccounts(rule map[string]any) bool {
	core := false
	groups, _ := rule["apiGroups"].([]any)
	for _, g := range groups {
		if s := strOf(g); s == "" || s == "*" {
			core = true
		}
	}
	if !core {
		return false
	}
	res, _ := rule["resources"].([]any)
	for _, r := range res {
		s := strOf(r)
		if s == "*" || s == "serviceaccounts" || strings.HasPrefix(s, "serviceaccounts/") || s == "*/token" {
			return true
		}
	}
	return false
}

// serviceAccountCandidates: the ServiceAccount a create request of the
// candidate made, as it exists in the state after it (bound by the
// request's fingerprint).
func serviceAccountCandidates(env *Env) Result {
	cid := env.Ctx.Snapshot.ClusterID
	var rows []map[string]any
	complete := true
	var referenced map[string]map[string]bool
	for _, k := range wire.SortedKeys(env.Requests) {
		req, ok := env.Requests[k].(map[string]any)
		if !ok || strOf(req["resource"]) != "serviceaccounts" || strOf(req["subresource"]) != "" || strOf(req["verb"]) != "create" {
			continue
		}
		if hasUnresolved(req) {
			complete = false
			continue
		}
		ns, name := strOf(req["namespace"]), strOf(req["name"])
		if name == "" {
			name = strOf(get(req, "body", "metadata", "name"))
		}
		ref := map[string]any{"cluster_id": cid, "apiVersion": "v1", "kind": "ServiceAccount", "namespace": ns, "name": name, "uid": ""}
		sa, known := findInState(env, ref)
		if sa == nil {
			if !known {
				complete = false
			}
			continue
		}
		row := map[string]any{"kind": "ServiceAccount", "resource_ref": Ref(sa), "request_fingerprint": req["fingerprint"],
			"attacker_defined": true, "hypothetical": true}
		if referenced[ns] == nil {
			if referenced == nil {
				referenced = map[string]map[string]bool{}
			}
			referenced[ns] = map[string]bool{}
			for _, n := range referencedServiceAccountNames(env, ns) {
				referenced[ns][n] = true
			}
		}
		if referenced[ns][name] {
			// a name the RBAC objects name is not a fresh name: lineages
			// that created different such names do not evaluate alike
			// (the state merge key renames only fresh names)
			row["name_referenced"] = true
		}
		rows = append(rows, row)
	}
	if !complete {
		return Incomplete("INPUT_MISSING", "serviceaccount_request_unresolved", rows...)
	}
	return Complete(rows...)
}
