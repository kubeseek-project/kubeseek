package evaluate

// Lazy is an operand evaluated on demand so ALL/ANY can short-circuit.
type Lazy struct {
	Eval func() *Result
	// Expression identifies the operand for not_evaluated records.
	Expression any
}

// Of wraps an already computed result.
func Of(r *Result) Lazy { return Lazy{Eval: func() *Result { return r }} }

// All reduces operands with three-valued conjunction. Evaluation stops at
// the first false operand; skipped operands are recorded.
//
// complete: all operands evaluated and true (or empty) -> true
// decisive: a false operand -> false
// incomplete: no false, at least one unresolved -> UNKNOWN
func All(ops []Lazy) *Result {
	return reduce(ops, true)
}

// Any reduces operands with three-valued disjunction. Evaluation stops at
// the first true operand.
func Any(ops []Lazy) *Result {
	return reduce(ops, false)
}

// AllUntilNotTrue is ALL for a search that only looks for true results: it
// also stops at the first unresolved operand. Its value is true exactly when
// ALL's is; otherwise it may report UNKNOWN where ALL would be false (an
// operand after the stop could be false), so it must not be negated.
func AllUntilNotTrue(ops []Lazy) *Result {
	return reduceStop(ops, true, true)
}

func reduce(ops []Lazy, isAll bool) *Result {
	return reduceStop(ops, isAll, false)
}

func reduceStop(ops []Lazy, isAll, stopOnUnknown bool) *Result {
	stop := False // the decisive value
	if !isAll {
		stop = True
	}
	var kids []*Result
	var skipped []any
	decided := false
	for i, op := range ops {
		if decided {
			rec := map[string]any{"execution_status": "NOT_EVALUATED", "operand_index": i}
			if isAll {
				rec["reason"] = "DECISIVE_ALL"
			} else {
				rec["reason"] = "DECISIVE_ANY"
			}
			if op.Expression != nil {
				if d, err := digestOf(op.Expression); err == nil {
					rec["expression_sha256"] = d
				}
			}
			skipped = append(skipped, rec)
			continue
		}
		r := Normalize(op.Eval())
		kids = append(kids, r)
		if r.Value == stop || (stopOnUnknown && r.Value == Unknown) {
			decided = true
		}
	}
	return Combine(kids, isAll, skipped)
}

// Combine aggregates already evaluated children.
func Combine(kids []*Result, isAll bool, skipped []any) *Result {
	prefix := "_any"
	if isAll {
		prefix = "_all"
	}
	stop, pass := True, False
	if isAll {
		stop, pass = False, True
	}
	out := &Result{Operands: kids, NotEvaluated: skipped, Details: map[string]any{}, Evidence: []any{}}
	var unresolved *Result
	sawStop := false
	for _, k := range kids {
		switch k.Value {
		case stop:
			sawStop = true
		case Unknown:
			unresolved = pickUnresolved(unresolved, k)
		}
		out.Assumptions = mergeAssumptions(out.Assumptions, k.Assumptions)
	}
	switch {
	case sawStop:
		out.Value, out.Status, out.Reason = stop, StatusEvaluated, "decisive"+prefix
		// a decisive result only depends on the decisive children
		out.Assumptions = nil
		for _, k := range kids {
			if k.Value == stop {
				out.Assumptions = mergeAssumptions(out.Assumptions, k.Assumptions)
				break
			}
		}
	case unresolved != nil:
		out.Value, out.Status, out.Reason = Unknown, unresolved.Status, "incomplete"+prefix
		if out.Status == "" || out.Status == StatusEvaluated {
			out.Status = StatusEngineUnsupported
		}
	default:
		out.Value, out.Status, out.Reason = pass, StatusEvaluated, "complete"+prefix
	}
	return out
}

// pickUnresolved keeps the first valid unresolved reason, except that a
// valid ENGINE_UNSUPPORTED takes priority.
func pickUnresolved(cur, cand *Result) *Result {
	if cur == nil {
		return cand
	}
	if cur.Status != StatusEngineUnsupported && cand.Status == StatusEngineUnsupported {
		return cand
	}
	return cur
}

func mergeAssumptions(a, b []string) []string {
	if len(b) == 0 {
		return a
	}
	seen := map[string]bool{}
	for _, x := range a {
		seen[x] = true
	}
	for _, x := range b {
		if !seen[x] {
			a = append(a, x)
			seen[x] = true
		}
	}
	return a
}
