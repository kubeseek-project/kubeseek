package engine

import "github.com/kubeseek-project/kubeseek/engine/internal/evaluate"

// pathRequirement is what a lineage of the path must satisfy: the path's
// `requires` and, when the path declares one, its `new_access_claim`
// (KubeSeek-001·004·005·011·012). The claim says the path gives the identity an
// access it does not hold now: the goal request is not allowed in the current
// state and is allowed in the state the path produced. An identity that holds
// the access already gains nothing from the chain, so such a lineage is not a
// path to the goal (F); when the current authorization cannot be decided the
// claim is UNKNOWN (`unknown_before: UNKNOWN`, Kleene conjunction).
func (e *pathEval) pathRequirement() any {
	req := e.path.Doc["requires"]
	claim, ok := e.path.Doc["new_access_claim"].(map[string]any)
	if !ok {
		return req
	}
	var all []any
	if req != nil {
		all = append(all, req)
	}
	return map[string]any{"all": append(all, newAccessExpr(claim))}
}

// newAccessExpr is the claim's expression. unknown_before names the value
// when the authorization before the chain is undecided; UNKNOWN (the only
// value the definitions use, and the default) is what Kleene conjunction
// gives. Any other value is not supported and leaves the claim undecided.
func newAccessExpr(claim map[string]any) any {
	if ub, ok := claim["unknown_before"]; ok && ub != "UNKNOWN" {
		return map[string]any{"new_access_claim_unknown_before": ub} // expression_form_unsupported
	}
	expr := make(map[string]any, len(claim))
	for k, v := range claim {
		if k != "unknown_before" {
			expr[k] = v
		}
	}
	// the claim names path-level values ($states.current, the definition's
	// $bindings, $sNN outputs and requests): it is resolved in the path scope
	return map[string]any{pathScopeKey: expr}
}

// pathScopeKey marks an expression resolved in the path scope (the claim);
// it is not a key of the definition language.
const pathScopeKey = "$path_scope"

// pathScoped evaluates an expression with every reference resolved at path
// level, keeping the negation depth and the check results.
func (s *actionScope) pathScoped(expr any) *evaluate.Result {
	ps := &actionScope{c: s.c, checks: s.checks, pathLevel: true, negations: s.negations}
	return ps.evalExpr(expr)
}
