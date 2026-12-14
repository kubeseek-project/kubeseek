package facts

import (
	"sort"
	"strings"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
)

func init() { Register("context.goal_requests", goalRequests) }

// goalEffects maps the scenario ids the definitions filter goal requests by
// to the final effect (the definition's goal.effect_key): KubeSeek-001 asks for
// ADMIN_API_OPERATION, KubeSeek-004·005·011·012 for a Secret read,
// KubeSeek-006 for exec into a target Pod, KubeSeek-007 for an Event delete,
// KubeSeek-033 for a workload's service denial, KubeSeek-075 (aws-auth
// mapped to system:masters) for ADMIN_API_OPERATION.
var goalEffects = map[string]string{
	"KubeSeek-001": "ADMIN_API_OPERATION", "KubeSeek-075": "ADMIN_API_OPERATION",
	"KubeSeek-004": "SECRET_READ", "KubeSeek-005": "SECRET_READ", "KubeSeek-011": "SECRET_READ", "KubeSeek-012": "SECRET_READ",
	"KubeSeek-006": "TARGET_POD_EXEC",
	"KubeSeek-007": "EVENT_DELETE",
	"KubeSeek-033": "SERVICE_DENIAL",
}

// goalRequests: the requests that make a scenario's final effect.
// The step that changes RBAC (or impersonates) is checked against them
// (rbac.binding_effect, rbac.allowed); the follow-up step then acts on its
// own target. A row is a request on one observed object, so a grant
// restricted by resourceNames counts for that object; the domain is as
// complete as the object collection. The administrative goal is the
// wildcard request (every verb on every resource, cluster-wide), which only
// a wildcard rule grants.
//
// A definition that filters by a scenario id the table does not name but
// also by a capability_class the table knows gets that effect's rows under
// its own id, so the source does not depend on how scenarios are numbered.
func goalRequests(env *Env) Result {
	ids := make([]string, 0, len(goalEffects))
	if id, ok := env.Hints["scenario_id"].(string); ok {
		if _, known := goalEffects[id]; !known {
			class, _ := env.Hints["capability_class"].(string)
			if !knownGoalEffect(class) {
				return Incomplete("INPUT_MISSING", "goal_scenario_unknown:"+id)
			}
			res := goalRows(env, class)
			for _, r := range res.Rows {
				r["scenario_id"], r["capability_class"] = id, class
			}
			return res
		}
		ids = append(ids, id)
	} else {
		for id := range goalEffects {
			ids = append(ids, id)
		}
		sort.Strings(ids)
	}
	var rows []map[string]any
	complete, status, reason := true, "", ""
	for _, id := range ids {
		effect := goalEffects[id]
		res := goalRows(env, effect)
		if !res.Complete {
			complete, status, reason = false, res.Status, res.Reason
		}
		for _, r := range res.Rows {
			r["scenario_id"], r["capability_class"] = id, effect
			rows = append(rows, r)
		}
	}
	if !complete {
		return Incomplete(status, reason, rows...)
	}
	return Complete(rows...)
}

// knownGoalEffect reports whether some table entry asks for the effect.
func knownGoalEffect(effect string) bool {
	for _, e := range goalEffects {
		if e == effect {
			return true
		}
	}
	return false
}

// namedInRules lists the object names RBAC rules of the observed roles name
// in resourceNames for a resource (a rule on "*" names them for every
// resource).
func namedInRules(ix *Index, resource string) map[string]bool {
	out := map[string]bool{}
	for _, kind := range []string{"Role", "ClusterRole"} {
		for _, r := range ix.Kind(kind) {
			rules, _ := get(r.Properties, "rules").([]any)
			for _, rule := range rules {
				rm, _ := rule.(map[string]any)
				names, _ := rm["resourceNames"].([]any)
				if len(names) == 0 {
					continue
				}
				hit := false
				for _, res := range asAnyList(rm["resources"]) {
					base, _, _ := strings.Cut(strOf(res), "/")
					if base == "*" || base == resource {
						hit = true
					}
				}
				if !hit {
					continue
				}
				for _, n := range names {
					out[strOf(n)] = true
				}
			}
		}
	}
	return out
}

// goalClasses groups objects RBAC cannot tell apart: in one namespace, the
// objects of a resource no rule names in resourceNames are authorized
// alike for every subject (the goal requests feed RBAC checks only), so
// one of them stands for all; a named object is its own class. Role
// changes on a path add only rules for a goal's own object.
func goalClasses(objs []*observation.Resource, named map[string]bool) [][]*observation.Resource {
	sorted := append([]*observation.Resource(nil), objs...)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].Ref.Namespace != sorted[j].Ref.Namespace {
			return sorted[i].Ref.Namespace < sorted[j].Ref.Namespace
		}
		return sorted[i].Ref.Name < sorted[j].Ref.Name
	})
	byNS := map[string]int{}
	var classes [][]*observation.Resource
	for _, o := range sorted {
		if named[o.Ref.Name] {
			classes = append(classes, []*observation.Resource{o})
			continue
		}
		key := o.Ref.Namespace + "/" + o.Ref.Kind
		if i, ok := byNS[key]; ok {
			classes[i] = append(classes[i], o)
			continue
		}
		byNS[key] = len(classes)
		classes = append(classes, []*observation.Resource{o})
	}
	return classes
}

func goalRows(env *Env, effect string) Result {
	ix := env.Index
	req := func(verb, group, version, resource, sub, ns, name string, target map[string]any) map[string]any {
		return map[string]any{"verb": verb, "api_group": group, "api_version": version, "resource": resource,
			"subresource": sub, "namespace": ns, "name": name, "target": target}
	}
	byKind := func(kind, resource string, classed bool, mk func(r map[string]any, ns, name string) []map[string]any) Result {
		var objs []*observation.Resource
		for _, o := range ix.Kind(kind) {
			if kind == "Pod" && PodTerminating(o) {
				continue
			}
			objs = append(objs, o)
		}
		var rows []map[string]any
		if classed {
			for _, cl := range goalClasses(objs, namedInRules(ix, resource)) {
				for _, r := range mk(Ref(cl[0]), cl[0].Ref.Namespace, cl[0].Ref.Name) {
					r["equivalent_objects"] = len(cl)
					rows = append(rows, r)
				}
			}
		} else {
			for _, o := range objs {
				rows = append(rows, mk(Ref(o), o.Ref.Namespace, o.Ref.Name)...)
			}
		}
		if ok, why := ix.CollectionComplete(kind); !ok {
			return Incomplete("INPUT_MISSING", why, rows...)
		}
		return Complete(rows...)
	}
	switch effect {
	case "ADMIN_API_OPERATION":
		return Complete(req("*", "*", "*", "*", "", "", "", nil))
	case "SECRET_READ":
		return byKind("Secret", "secrets", true, func(r map[string]any, ns, name string) []map[string]any {
			return []map[string]any{req("get", "", "v1", "secrets", "", ns, name, r)}
		})
	case "TARGET_POD_EXEC":
		// per Pod: the goal also feeds admission of the exec request
		return byKind("Pod", "pods", false, func(r map[string]any, ns, name string) []map[string]any {
			return []map[string]any{req("create", "", "v1", "pods", "exec", ns, name, r)}
		})
	case "EVENT_DELETE":
		// an Event is served by the core and the events.k8s.io API; RBAC
		// names the two resources separately
		return byKind("Event", "events", true, func(r map[string]any, ns, name string) []map[string]any {
			return []map[string]any{req("delete", "", "v1", "events", "", ns, name, r),
				req("delete", "events.k8s.io", "v1", "events", "", ns, name, r)}
		})
	case "SERVICE_DENIAL":
		// the requests that take a workload's replicas away
		// (availability proposals): scale to zero or delete, per class of
		// workloads RBAC cannot tell apart
		var rows []map[string]any
		complete, status, reason := true, "", ""
		for _, kind := range []string{"Deployment", "StatefulSet"} {
			k := controllerKindsByName[kind]
			res := byKind(kind, k.Resource, true, func(r map[string]any, ns, name string) []map[string]any {
				return []map[string]any{req("patch", k.Group, k.Version, k.Resource, "scale", ns, name, r),
					req("update", k.Group, k.Version, k.Resource, "scale", ns, name, r),
					req("delete", k.Group, k.Version, k.Resource, "", ns, name, r)}
			})
			if !res.Complete {
				complete, status, reason = false, res.Status, res.Reason
			}
			rows = append(rows, res.Rows...)
		}
		if !complete {
			return Incomplete(status, reason, rows...)
		}
		return Complete(rows...)
	}
	return Incomplete("INPUT_MISSING", "goal_effect_unknown:"+effect)
}
