package facts

import (
	"sort"

	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

func init() { generators["modify_bound_role"] = modifyBoundRole }

// stateRole is a Role or ClusterRole as a state holds it.
type stateRole struct {
	Ref          map[string]any
	Kind         string
	Rules        []any
	Labels       map[string]any
	Aggregation  any
	Hypothetical bool
}

func roleKey(kind, ns, name string) string {
	if kind == "ClusterRole" {
		ns = ""
	}
	return kind + "/" + ns + "/" + name
}

// roleChange is the role a state holds under a key it changed (nil: the
// state deleted it) and whether the key names an observed role.
type roleChange struct {
	role     *stateRole
	observed bool
}

// observedRole returns the observed role under a key's kind, namespace and
// name (the last one in inventory order, as the full role map keeps it).
func observedRole(env *Env, kind, ns, name string) *stateRole {
	if kind == "ClusterRole" {
		ns = ""
	}
	var found *stateRole
	for _, r := range env.Index.InNamespace(kind, ns) {
		if r.Ref.Name == name {
			rules, _ := get(r.Properties, "rules").([]any)
			found = &stateRole{Ref: Ref(r), Kind: kind, Rules: rules, Labels: r.Labels, Aggregation: get(r.Properties, "aggregationRule")}
		}
	}
	return found
}

// roleChanges replays the role requests the env's state
// applied, in order, on top of the observed roles (create and update
// replace, a merge patch merges, delete removes) and returns only the keys
// they changed: a state's roles are the observed ones with these changes,
// so a state costs the size of its change, not of the cluster. ok is false
// when a change could not be applied (an unresolved request, a patch of an
// absent role): the roles are then not known. The rules of an aggregated
// ClusterRole are the observed ones (the controller's union).
func roleChanges(env *Env) (map[string]roleChange, bool) {
	cid := env.Ctx.Snapshot.ClusterID
	changed := map[string]roleChange{}
	ok := true
	for _, req := range env.State.Applied {
		res := strOf(req["resource"])
		if res != "roles" && res != "clusterroles" {
			continue
		}
		if g := strOf(req["api_group"]); g != "rbac.authorization.k8s.io" {
			continue
		}
		if hasUnresolved(req) {
			ok = false
			continue
		}
		kind := map[string]string{"roles": "Role", "clusterroles": "ClusterRole"}[res]
		body, _ := req["body"].(map[string]any)
		ns, name := strOf(req["namespace"]), strOf(req["name"])
		if name == "" {
			name = strOf(get(body, "metadata", "name"))
		}
		if ns == "" {
			ns = strOf(get(body, "metadata", "namespace"))
		}
		key := roleKey(kind, ns, name)
		ch, touched := changed[key]
		if !touched {
			ch.role = observedRole(env, kind, ns, name)
			ch.observed = ch.role != nil
		}
		cur := ch.role
		switch strOf(req["verb"]) {
		case "create", "update":
			if body == nil || name == "" {
				ok = false
				continue
			}
			rules, _ := body["rules"].([]any)
			labels, _ := get(body, "metadata", "labels").(map[string]any)
			if kind == "ClusterRole" {
				ns = ""
			}
			ch.role = &stateRole{Kind: kind, Rules: rules, Labels: labels, Aggregation: body["aggregationRule"], Hypothetical: true,
				Ref: map[string]any{"cluster_id": cid, "apiVersion": "rbac.authorization.k8s.io/v1", "kind": kind, "namespace": ns, "name": name, "uid": ""}}
		case "patch":
			if cur == nil || body == nil {
				ok = false
				continue
			}
			next := *cur
			next.Hypothetical = true
			if r, has := body["rules"]; has {
				next.Rules, _ = r.([]any)
			}
			if a, has := body["aggregationRule"]; has {
				next.Aggregation = a
			}
			if l, has := get(body, "metadata", "labels").(map[string]any); has {
				merged := map[string]any{}
				for k, v := range cur.Labels {
					merged[k] = v
				}
				for k, v := range l {
					if v == nil {
						delete(merged, k)
					} else {
						merged[k] = v
					}
				}
				next.Labels = merged
			}
			ch.role = &next
		case "delete":
			ch.role = nil
		default:
			continue
		}
		changed[key] = ch
	}
	return changed, ok
}

// rolesInState returns the Roles and ClusterRoles of the env's state:
// the observed ones with the state's role changes (roleChanges).
func rolesInState(env *Env) (map[string]*stateRole, bool) {
	ix := env.Index
	out := map[string]*stateRole{}
	for _, kind := range []string{"Role", "ClusterRole"} {
		for _, r := range ix.Kind(kind) {
			rules, _ := get(r.Properties, "rules").([]any)
			out[roleKey(kind, r.Ref.Namespace, r.Ref.Name)] = &stateRole{Ref: Ref(r), Kind: kind, Rules: rules,
				Labels: r.Labels, Aggregation: get(r.Properties, "aggregationRule")}
		}
	}
	if !env.State.Hypothetical {
		return out, true
	}
	changed, ok := roleChanges(env)
	for k, ch := range changed {
		if ch.role == nil {
			delete(out, k)
		} else {
			out[k] = ch.role
		}
	}
	return out, ok
}

// roleInState returns one role of the env's state (nil when the state does
// not hold it); ok as for rolesInState.
func roleInState(env *Env, kind, ns, name string) (*stateRole, bool) {
	key := roleKey(kind, ns, name)
	if !env.State.Hypothetical {
		return observedRole(env, kind, ns, name), true
	}
	changed, ok := roleChanges(env)
	if ch, touched := changed[key]; touched {
		return ch.role, ok
	}
	return observedRole(env, kind, ns, name), ok
}

// modifyBoundRole (KubeSeek-004·011·012): add to the target role the
// rule the action's goal request needs — the narrowest one, for exactly
// that request (its resource name when it has one), which is the easiest to
// hold under the escalation check — as a merge patch of the rules and as an
// update of the whole role.
//
// The aggregation controller rewrites the rules of a ClusterRole that has
// an aggregationRule, so only a change that also removes the aggregationRule
// lasts. The API server lets an actor without escalate change a ClusterRole
// whose old or new object has non-empty clusterRoleSelectors only with full
// authority (every verb on every resource and non-resource URL); the
// proposal then grants exactly that, so the escalation check (holding the
// proposed rules) is that requirement. With escalate any rules pass, and full
// authority reaches the goal as the narrow rule does.
func modifyBoundRole(env *Env, target map[string]any) Result {
	goal, _ := env.Hints["$inputs.goal_request"].(map[string]any)
	if env.Hints["$inputs.goal_request"] == ShapeOnly {
		goal = map[string]any{} // the requests only: the rule is a stand-in
	}
	if goal == nil {
		return Incomplete("INPUT_MISSING", "goal_request_unresolved")
	}
	kind := strOf(target["kind"])
	if kind != "Role" && kind != "ClusterRole" {
		return Complete()
	}
	r, ok := roleInState(env, kind, strOf(target["namespace"]), strOf(target["name"]))
	if r == nil {
		if done, _ := env.Index.CollectionComplete(kind); done && ok {
			return Complete()
		}
		return Incomplete("INPUT_MISSING", "role_not_known_in_state")
	}
	aggregated := r.Aggregation != nil
	selectors := 0
	if am, ok := r.Aggregation.(map[string]any); ok {
		selectors = len(asAnyList(am["clusterRoleSelectors"]))
	}
	resource := strOf(goal["resource"])
	if sub := strOf(goal["subresource"]); sub != "" {
		resource += "/" + sub
	}
	rule := map[string]any{"apiGroups": []any{strOf(goal["api_group"])}, "resources": []any{resource}, "verbs": []any{strOf(goal["verb"])}}
	if n := strOf(goal["name"]); n != "" {
		rule["resourceNames"] = []any{n}
	}
	rules := []any{rule}
	if r.Rules != nil {
		rules = append(wire.Clone(r.Rules).([]any), rule)
	}
	if aggregated && selectors > 0 {
		rules = []any{
			map[string]any{"apiGroups": []any{"*"}, "resources": []any{"*"}, "verbs": []any{"*"}},
			map[string]any{"nonResourceURLs": []any{"*"}, "verbs": []any{"*"}},
		}
	}
	res := map[string]string{"Role": "roles", "ClusterRole": "clusterroles"}[kind]
	md := map[string]any{"name": strOf(r.Ref["name"])}
	if kind == "Role" {
		md["namespace"] = strOf(r.Ref["namespace"])
	}
	if len(r.Labels) > 0 {
		labels := map[string]any{}
		keys := make([]string, 0, len(r.Labels))
		for k := range r.Labels {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			labels[k] = r.Labels[k]
		}
		md["labels"] = labels
	}
	mk := func(verb string, body map[string]any) map[string]any {
		return map[string]any{"action": "modify_bound_role", "target_ref": target, "verb": verb, "resource": res,
			"api_group": "rbac.authorization.k8s.io", "api_version": "v1", "body": body, "added_rule": rule}
	}
	patch := map[string]any{"rules": rules}
	if aggregated {
		patch["aggregationRule"] = nil // the update body leaves it out
	}
	rows := []map[string]any{
		mk("patch", patch),
		mk("update", map[string]any{"apiVersion": "rbac.authorization.k8s.io/v1", "kind": kind, "metadata": md, "rules": rules}),
	}
	if !ok {
		return Incomplete("INPUT_MISSING", "hypothetical_rbac_change_unresolved", rows...)
	}
	return Complete(rows...)
}
