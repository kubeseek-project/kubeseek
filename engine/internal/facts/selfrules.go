package facts

// SelfSubjectRulesReview knowledge (KubeSeek-012). Every authenticated
// user may create a SelfSubjectRulesReview (ClusterRole system:basic-user).
// The API server answers with the requester's own rules in the namespace
// the review names (RBAC RulesFor: the ClusterRoleBindings and the
// RoleBindings of that namespace), each rule with its resourceNames. A rule
// on roles or clusterroles restricted to named objects thus tells the
// requester those role names; a rule without names tells none. The answer
// depends on who sends the review, so the source reads the sender.

// SenderHint is the hint under which the engine passes the identity that
// sends a step's requests (the step's `operator` input) to a source that
// depends on it. Being a hint, it is part of the engine's row cache key.
const SenderHint = "$sender"

// senderDependent lists the sources whose rows depend on the requester.
var senderDependent = map[string]bool{"facts.discovery_candidates": true}

// SenderDependent reports whether a source reads the sender hint.
func SenderDependent(name string) bool { return senderDependent[name] }

// SelfRules returns the rules RBAC grants the identity in a namespace in
// the env's state (the operators package installs it: the authorizer lives
// there). complete is false when the RBAC view is incomplete.
var SelfRules func(env *Env, identity any, namespace string) (rules []map[string]any, complete bool, reason string)

// selfReviewRoleRefs is what a SelfSubjectRulesReview tells the sender: the
// Roles (of the reviewed namespace) and ClusterRoles named in resourceNames
// of its rules on roles, clusterroles or any resource of the RBAC group.
func selfReviewRoleRefs(env *Env, req map[string]any) ([]any, bool, string) {
	sender, ok := env.Hints[SenderHint]
	if !ok || SelfRules == nil {
		return nil, false, "discovery_sender_unresolved"
	}
	if hasUnresolved(sender) {
		return nil, false, "discovery_sender_unresolved"
	}
	ns := strOf(req["review_namespace"])
	rules, complete, reason := SelfRules(env, sender, ns)
	if rules == nil {
		return nil, false, reason // not an identity the API server knows
	}
	cid := env.Ctx.Snapshot.ClusterID
	seen := map[string]bool{}
	refs := []any{}
	add := func(kind, rns, name string, onlyIfObserved bool) {
		key := kind + "/" + rns + "/" + name
		if name == "" || seen[key] {
			return
		}
		ref := map[string]any{"cluster_id": cid, "apiVersion": "rbac.authorization.k8s.io/v1", "kind": kind, "namespace": rns, "name": name, "uid": ""}
		r, _ := findInState(env, ref)
		if r == nil && onlyIfObserved {
			return
		}
		seen[key] = true
		if r != nil {
			ref = Ref(r)
		}
		refs = append(refs, ref)
	}
	for _, rule := range rules {
		names := strList(rule["resourceNames"])
		if len(names) == 0 || !(hasStr(rule["apiGroups"], "rbac.authorization.k8s.io") || hasStr(rule["apiGroups"], "*")) {
			continue
		}
		resources := strList(rule["resources"])
		for _, n := range names {
			for _, res := range resources {
				switch res {
				case "roles":
					add("Role", ns, n, false)
				case "clusterroles":
					add("ClusterRole", "", n, false)
				case "*":
					// a name under every RBAC resource: a role of that name
					// only if one exists
					add("Role", ns, n, true)
					add("ClusterRole", "", n, true)
				}
			}
		}
	}
	return refs, complete, reason
}

func strList(v any) []string {
	list, _ := v.([]any)
	out := make([]string, 0, len(list))
	for _, x := range list {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func hasStr(v any, want string) bool {
	for _, s := range strList(v) {
		if s == want {
			return true
		}
	}
	return false
}
