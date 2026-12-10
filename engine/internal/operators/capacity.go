package operators

import (
	"sort"

	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
)

func init() { RegisterMissingAware("resource.capacity_allows", resourceCapacityAllows) }

// resourceCapacityAllows: the attacker's executions can take a
// meaningful share of the resources the target workload set needs. Only a
// node both run on can be contended:
//
//   - F when the executions (a completely enumerated set) and the target's
//     running members (all resolved) share no node of the target node set;
//   - otherwise "meaningful" is the explicit resource-consumption criteria
//     of the run context (goal business_threshold EXPLICIT_CONTEXT_REQUIRED).
//     The product defines no such criteria, so a shared node stays U with
//     the shared nodes as evidence. Usage increase alone never proves it.
func resourceCapacityAllows(env Env, args map[string]any) *evaluate.Result {
	tgt, ok := args["target"].(map[string]any)
	if m, isMissing := args["target"].(Missing); isMissing {
		return evaluate.Unresolved(statusOr(m.Status), m.Reason, map[string]any{"argument": m.Ref})
	}
	if !ok || tgt == nil {
		return evaluate.Unresolved(evaluate.StatusInputInvalid, "target_argument_invalid", nil)
	}
	execs, complete, why := executionNodes(args["executions"])
	if why != "" {
		return evaluate.Unresolved(evaluate.StatusInputMissing, why, nil)
	}
	if set, isSet := args["nodes"].(map[string]any); isSet {
		allowed := keySet(asList(set["resource_refs"]))
		if len(allowed) > 0 {
			for k, keys := range execs {
				if !anyKey(allowed, keys) {
					delete(execs, k)
				}
			}
		}
	}
	victims := keySet(asList(tgt["node_refs"]))
	unresolved, _ := numberOf(tgt["members_unresolved"])
	var shared []string
	for k, keys := range execs {
		if anyKey(victims, keys) {
			shared = append(shared, k)
		}
	}
	sort.Strings(shared)
	if len(shared) == 0 {
		if complete && unresolved == 0 {
			return evaluate.Decided(false, "no_shared_node_with_workload_set", nil)
		}
		return evaluate.Unresolved(evaluate.StatusInputMissing, "shared_nodes_not_fully_observed", nil)
	}
	d := map[string]any{"shared_nodes": strsAny(shared)}
	switch c := args["criteria"].(type) {
	case Missing, nil:
		return evaluate.Unresolved(evaluate.StatusInputMissing, "resource_consumption_criteria_not_provided", d)
	default:
		_ = c
		return evaluate.Unresolved(evaluate.StatusEngineUnsupported, "resource_consumption_criteria_form_undefined", d)
	}
}

// executionNodes decodes the executions argument: a result set
// (`select: ALL`), a single execution, or a list. It returns the node keys,
// whether the set was completely enumerated, and a reason when unresolved.
func executionNodes(v any) (map[string][]string, bool, string) {
	out := map[string][]string{}
	var list []any
	complete := true
	switch x := v.(type) {
	case Missing:
		return nil, false, x.Reason
	case map[string]any:
		if x["kind"] == "ResultSet" {
			list = asList(x["members"])
			complete, _ = x["complete"].(bool)
		} else {
			list = []any{x}
		}
	case []any:
		list = x
	default:
		return nil, false, "executions_argument_invalid"
	}
	for _, e := range list {
		em, _ := e.(map[string]any)
		keys := nodeKeys(em["node_ref"])
		if len(keys) == 0 {
			return nil, false, "execution_node_unresolved"
		}
		out[keys[0]] = keys
	}
	return out, complete, ""
}

// nodeKeys are the identities of a node reference (UID first, then name):
// two references denote the same node when any identity agrees.
func nodeKeys(v any) []string {
	m, _ := v.(map[string]any)
	var out []string
	if u := str(m["uid"]); u != "" {
		out = append(out, "uid:"+u)
	}
	if n := str(m["name"]); n != "" {
		out = append(out, "name:"+n)
	}
	return out
}

func keySet(refs []any) map[string]bool {
	s := map[string]bool{}
	for _, r := range refs {
		for _, k := range nodeKeys(r) {
			s[k] = true
		}
	}
	return s
}

func anyKey(set map[string]bool, keys []string) bool {
	for _, k := range keys {
		if set[k] {
			return true
		}
	}
	return false
}
