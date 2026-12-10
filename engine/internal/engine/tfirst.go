package engine

import (
	"strings"

	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
	"github.com/kubeseek-project/kubeseek/engine/internal/operators"
)

// staticTImpossible finds a step whose requirement can never be T
// on any lineage: a mandatory check (reached from the requirement through
// ALL only) that reads an EACH binding whose source has no producer. Such a
// binding is always the unresolved marker of an unvisited domain, and the
// check's operation is UNKNOWN whenever an argument is unresolved. The
// reason names the step, the check and the source.
func (e *pathEval) staticTImpossible() (bool, string) {
	actions, _ := e.def.Doc["actions"].(map[string]any)
	defBindings, _ := e.def.Doc["bindings"].(map[string]any)
	steps, _ := e.path.Doc["steps"].([]any)
	for _, s := range steps {
		step, _ := s.(map[string]any)
		doc, _ := actions[str(step["use"])].(map[string]any)
		with, _ := step["with"].(map[string]any)
		bindings, _ := doc["bindings"].(map[string]any)
		reqs, _ := doc["requests"].(map[string]any)
		checks, _ := doc["checks"].(map[string]any)
		// the source behind a reference, when it has no producer
		var unproduced func(v any, depth int) string
		unproduced = func(v any, depth int) string {
			switch x := v.(type) {
			case string:
				if !strings.HasPrefix(x, "$") {
					return ""
				}
				parts := strings.Split(strings.TrimPrefix(x, "$"), ".")
				if len(parts) < 2 {
					return ""
				}
				switch parts[0] {
				case "bindings":
					if b, ok := bindings[parts[1]].(map[string]any); ok && b["select"] != "ALL" {
						if from := str(b["from"]); from != "" && !facts.HasProducer(from) {
							return from
						}
					}
				case "inputs":
					if in, ok := with[parts[1]].(string); ok && strings.HasPrefix(in, "$bindings.") {
						name := strings.Split(strings.TrimPrefix(in, "$bindings."), ".")[0]
						if b, ok := defBindings[name].(map[string]any); ok && b["select"] != "ALL" {
							if from := str(b["from"]); from != "" && !facts.HasProducer(from) {
								return from
							}
						}
					}
				case "requests":
					if depth == 0 {
						return unproduced(reqs[parts[1]], 1)
					}
				}
			case map[string]any:
				for _, k := range sortedKeys(x) {
					if src := unproduced(x[k], depth); src != "" {
						return src
					}
				}
			case []any:
				for _, y := range x {
					if src := unproduced(y, depth); src != "" {
						return src
					}
				}
			}
			return ""
		}
		var found string
		var walk func(expr any, name string)
		walk = func(expr any, name string) {
			m, ok := expr.(map[string]any)
			if !ok || found != "" {
				return
			}
			switch {
			case m["all"] != nil:
				list, _ := m["all"].([]any)
				for _, x := range list {
					walk(x, name)
				}
			case m["result"] != nil:
				n := str(m["result"])
				walk(checks[n], n)
			case m["check"] != nil:
				op := str(m["check"])
				if operators.MissingDecides(op) {
					if src := unproduced(m["with"], 0); src != "" {
						found = str(step["id"]) + "/" + name + "(" + op + "):" + src
						return
					}
				}
				w, _ := m["with"].(map[string]any)
				if why := e.rowNeverTrue(op, w, bindings, with, defBindings); why != "" {
					found = str(step["id"]) + "/" + name + "(" + op + "):" + why
				}
			}
		}
		walk(doc["requires"], "")
		if found != "" {
			return true, found
		}
	}
	return false, ""
}

// rowNeverTrue finds a check that no row can make true under
// this model: its operation is true only through one row argument and the
// approved core assumptions (operators.RowTestOf), and the argument is an
// EACH binding of a source whose rows are the same in every state
// (facts.StateFree). Every row such a binding takes on any lineage is then a
// row of the observed source: a where filter only narrows them, and an
// incomplete or empty domain adds only the unresolved marker or the empty
// domain, neither of which is true. When no observed row passes the row test,
// the check is never true. The reason names the source.
func (e *pathEval) rowNeverTrue(op string, w, actionBindings, with, defBindings map[string]any) string {
	rt, ok := operators.RowTestOf(op)
	if !ok {
		return ""
	}
	decl := rowBindingDecl(str(w[rt.Arg]), actionBindings, with, defBindings)
	if decl == nil || decl["select"] == "ALL" {
		return ""
	}
	from := str(decl["from"])
	if !facts.StateFree(from) {
		return ""
	}
	for _, row := range e.produce(e.currentState(), nil, from, map[string]any{}).Rows {
		if rt.Possible(row, e.CoreDefault) {
			return ""
		}
	}
	return "no_row_can_be_true:" + from
}

// rowBindingDecl returns the declaration of the binding a check argument is
// bound to as a whole row: $bindings.<name> of the action, or
// $inputs.<name> that the step binds to $bindings.<name> of the definition.
func rowBindingDecl(ref string, actionBindings, with, defBindings map[string]any) map[string]any {
	parts := strings.Split(strings.TrimPrefix(ref, "$"), ".")
	if !strings.HasPrefix(ref, "$") || len(parts) != 2 {
		return nil
	}
	switch parts[0] {
	case "bindings":
		d, _ := actionBindings[parts[1]].(map[string]any)
		return d
	case "inputs":
		in, _ := with[parts[1]].(string)
		p := strings.Split(strings.TrimPrefix(in, "$"), ".")
		if !strings.HasPrefix(in, "$bindings.") || len(p) != 2 {
			return nil
		}
		d, _ := defBindings[p[1]].(map[string]any)
		return d
	}
	return nil
}
