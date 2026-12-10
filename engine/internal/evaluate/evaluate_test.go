package evaluate

import "testing"

func field(v Value) *Result {
	d := map[string]any{"field": "configured", "operator": "eq"}
	if v == Unknown {
		return Unresolved(StatusInputMissing, "field_missing:configured", nil)
	}
	return Decided(v == True, "field_compare_eq", d)
}

func entry() *Result { return Decided(true, "entry_inputs_available", nil) }

func chain(g *Graph, v Value) (cand, model, path, def *Result) {
	expr := map[string]any{"input_available": []any{}}
	cand = MarkCandidate(All([]Lazy{Of(field(v)), {Eval: entry, Expression: expr}}))
	model = Any([]Lazy{Of(cand)})
	path = Any([]Lazy{Of(model)})
	def = Any([]Lazy{Of(path)})
	return
}

// The node ids below are the published ids of these result chains, so the
// id scheme stays compatible with existing reports.
func TestSampleNodeIDs(t *testing.T) {
	full := NewGraph(true)
	c, m, p, d := chain(full, True)
	for want, r := range map[string]*Result{
		"27952ce336c5377d8ea5501f49c7b116e6e0724fecc50779e2df384b07a63d97": c,
		"adf1fef2c96793d0c442e7edf0c803ddf6c895a93c84f7f8b60ce0a9f0745abf": m,
		"1b0c46ea0723c6f609eba5b29706e447f3b8a3beb00dfcc51890e99f26372e5f": p,
		"18ec93fbfdd8eddbda6e57b21318ad3e5730c46e26da78372587762d6ed765c3": d,
	} {
		if got := full.Intern(r); got != want {
			t.Errorf("full %s: got %s want %s", r.Reason, got, want)
		}
	}
	c, m, _, _ = chain(full, False)
	if got := full.Intern(c); got != "31014b788191c242ebae757e0076ad682aae90b016d802556c6181d4973d3ae2" {
		t.Errorf("decisive_all candidate id %s", got)
	}
	if got := full.Intern(m); got != "fc90ba0341c90e23c8855c8a44ae56e37633accb6c63156ee119c63bf5de9788" {
		t.Errorf("complete_any model id %s", got)
	}
	c, _, _, _ = chain(full, Unknown)
	if got := full.Intern(c); got != "b1f395cdd03bf3c7240ae93cae0569df485267676547e1c18f87963b0b929bb1" {
		t.Errorf("incomplete_all candidate id %s", got)
	}
	if err := ValidateGraph(full.Wire()); err != nil {
		t.Fatal(err)
	}

	findings := NewGraph(false)
	_, m, _, _ = chain(findings, True)
	if got := findings.Intern(m); got != "7f7007541f58e8bf4ee3fc9bf3d37121bca58a0e28987e0a1c4f0bb5482e81dc" {
		t.Errorf("findings model id %s", got)
	}
}

func TestReducers(t *testing.T) {
	T, F := Decided(true, "t", nil), Decided(false, "f", nil)
	U := Unresolved(StatusInputMissing, "u", nil)
	E := Unresolved(StatusEngineUnsupported, "e", nil)
	cases := []struct {
		name   string
		r      *Result
		v      Value
		reason string
	}{
		{"all empty", All(nil), True, "complete_all"},
		{"any empty", Any(nil), False, "complete_any"},
		{"all T U", All([]Lazy{Of(T), Of(U)}), Unknown, "incomplete_all"},
		{"all U F", All([]Lazy{Of(U), Of(F)}), False, "decisive_all"},
		{"any U T", Any([]Lazy{Of(U), Of(T)}), True, "decisive_any"},
		{"any F U", Any([]Lazy{Of(F), Of(U)}), Unknown, "incomplete_any"},
	}
	for _, c := range cases {
		if c.r.Value != c.v || c.r.Reason != c.reason {
			t.Errorf("%s: got %v %s", c.name, c.r.Value, c.r.Reason)
		}
	}
	if r := All([]Lazy{Of(U), Of(E)}); r.Status != StatusEngineUnsupported {
		t.Errorf("ENGINE_UNSUPPORTED must take priority, got %s", r.Status)
	}
	if r := All([]Lazy{Of(U), Of(Unresolved(StatusResourceLimit, "x", nil))}); r.Status != StatusInputMissing {
		t.Errorf("first unresolved reason must be kept, got %s", r.Status)
	}
	// abnormal boolean normalizes to UNKNOWN
	bad := &Result{Value: True, Status: StatusInputMissing, Reason: "x"}
	if r := All([]Lazy{Of(bad)}); r.Value != Unknown {
		t.Error("boolean with INPUT_MISSING must be unresolved")
	}
	// UNKNOWN with EVALUATED is not decisive
	odd := &Result{Value: Unknown, Status: StatusEvaluated}
	if r := Normalize(odd); r.Status == StatusEvaluated {
		t.Error("UNKNOWN/EVALUATED must be normalized")
	}
	// short circuit records skipped operand
	called := false
	r := All([]Lazy{Of(F), {Eval: func() *Result { called = true; return T }}})
	if called || len(r.NotEvaluated) != 1 {
		t.Error("ALL must stop at the first false operand")
	}
}

func TestGraphRejectsTampering(t *testing.T) {
	g := NewGraph(true)
	_, _, _, d := chain(g, True)
	g.Intern(d)
	doc := g.Wire()
	nodes := doc["nodes"].(map[string]any)
	for id, n := range nodes {
		body := n.(map[string]any)
		if body["reason"] == "field_compare_eq" {
			body["value"] = false
			_ = id
			break
		}
	}
	if err := ValidateGraph(doc); err == nil {
		t.Fatal("tampered node accepted")
	}
}
