package engine

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/engine/internal/catalog"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
)

const sample = "../../../validation/sample"

func setup(t *testing.T, cases map[string]string) (*observation.Context, *catalog.Catalog, *catalog.Selection) {
	t.Helper()
	if _, err := os.Stat(sample); err != nil {
		t.Skip("validation/sample not available")
	}
	oc, err := observation.LoadContext(filepath.Join(sample, "snapshot.json"), "")
	if err != nil {
		t.Fatal(err)
	}
	base, _ := os.ReadFile(filepath.Join(sample, "cases", "CUSTOM-900.yaml"))
	dir := t.TempDir()
	var keys []string
	for id, object := range cases {
		body := strings.ReplaceAll(string(base), "CUSTOM-900", id)
		body = strings.Replace(body, "        object:\n          configured: true\n", object, 1)
		if err := os.WriteFile(filepath.Join(dir, id+".yaml"), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		keys = append(keys, `{"definition_ref":"user:`+id+`:user","path_id":"p001"}`)
	}
	cat, err := catalog.Load([]string{dir})
	if err != nil || len(cat.Diagnostics) > 0 {
		t.Fatalf("catalog: %v %+v", err, cat.Diagnostics)
	}
	sp := filepath.Join(dir, "sel.json")
	_ = os.WriteFile(sp, []byte(`{"mode":"KEYS","keys":[`+strings.Join(keys, ",")+`]}`), 0o600)
	sel, err := cat.ResolveSelection(sp)
	if err != nil {
		t.Fatal(err)
	}
	return oc, cat, sel
}

const (
	objTrue    = "        object:\n          configured: true\n"
	objFalse   = "        object:\n          configured: false\n"
	objMissing = "        object: {}\n"
	objMarker  = "        object:\n          configured:\n            $kubeseek_unknown: true\n"
)

func run(t *testing.T, oc *observation.Context, cat *catalog.Catalog, sel *catalog.Selection, models []ModelProfile, budget int) *Run {
	r, err := Execute(context.Background(), oc, cat, sel, Options{Models: models, MaxCandidates: budget, Started: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func byID(r *Run) map[string]*PathRun {
	out := map[string]*PathRun{}
	for _, d := range r.Definitions {
		for _, p := range d.Paths {
			out[d.Selected.Definition.ID] = p
		}
	}
	return out
}

// A U path names the step, check and leaf reason of its U
// lineages; T and F paths name none.
func TestUCauses(t *testing.T) {
	oc, cat, sel := setup(t, map[string]string{"CUSTOM-910": objTrue, "CUSTOM-911": objFalse, "CUSTOM-912": objMissing})
	r := byID(run(t, oc, cat, sel, []ModelProfile{{ID: "none", Kind: "NONE"}}, 4))
	u := r["CUSTOM-912"].Models[0].UCauses
	if len(u) == 0 {
		t.Fatal("a U path must record its U causes")
	}
	for k, n := range u {
		parts := strings.SplitN(k, "|", 3)
		if len(parts) != 3 || parts[0] == "" || parts[1] == "-" || !strings.Contains(parts[2], ":") || n == 0 {
			t.Fatalf("cause %q (%d) must name step, check and status:reason", k, n)
		}
	}
	for _, id := range []string{"CUSTOM-910", "CUSTOM-911"} {
		if len(r[id].Models[0].UCauses) != 0 {
			t.Fatalf("%s: no U lineage, got %v", id, r[id].Models[0].UCauses)
		}
	}
	// the U lineage's start and goal are recorded
	combos := r["CUSTOM-912"].Models[0].UCombos
	if len(combos) == 0 || combos[0].Basis != "FINISHED_LINEAGE" || combos[0].Status == "" || combos[0].Reason == "" {
		t.Fatalf("U combinations: %+v", combos)
	}
	for _, id := range []string{"CUSTOM-910", "CUSTOM-911"} {
		if len(r[id].Models[0].UCombos) != 0 {
			t.Fatalf("%s: no U lineage, got combinations %+v", id, r[id].Models[0].UCombos)
		}
	}
}

// Limits a run met while the input decided its U are not U
// causes; when a limit made the model U they stay causes.
func TestSplitLimitCauses(t *testing.T) {
	limit := "s02|-|" + evaluate.StatusResourceLimit + ":state_expansion_budget_exhausted"
	input := "s01|identity.usable|INPUT_MISSING:authentication_unresolved"
	mk := func(r *evaluate.Result) *ModelRun {
		return &ModelRun{Result: r, UCauses: map[string]uint64{limit: 3, input: 2}}
	}
	byInput := mk(evaluate.Unresolved(evaluate.StatusInputMissing, "incomplete_any", nil))
	splitLimitCauses(byInput)
	if byInput.UCauses[limit] != 0 || byInput.ULimits[limit] != 3 || byInput.UCauses[input] != 2 {
		t.Fatalf("input-decided U: causes %v limits %v", byInput.UCauses, byInput.ULimits)
	}
	byLimit := mk(evaluate.Unresolved(evaluate.StatusResourceLimit, "candidate_budget_exhausted", nil))
	splitLimitCauses(byLimit)
	if byLimit.UCauses[limit] != 3 || len(byLimit.ULimits) != 0 {
		t.Fatalf("limit-decided U: causes %v limits %v", byLimit.UCauses, byLimit.ULimits)
	}
}

// A U lineage merged into another state is kept as a member
// with its own choices and continues on the representative's results; the
// members of a merged state are rebased; at most maxUMembers are kept.
func TestMergeKeepsUMembers(t *testing.T) {
	u := evaluate.Unresolved(evaluate.StatusInputMissing, "x", nil)
	node := func(name string, v evaluate.Value) *gnode {
		r := evaluate.Decided(true, "t", nil)
		if v == evaluate.Unknown {
			r = u
		}
		return &gnode{c: &candidateRun{choices: map[string]any{"entry": name}}, results: []*evaluate.Result{r}, val: v, nU: 1}
	}
	a, b := node("a", evaluate.Unknown), node("b", evaluate.Unknown)
	merge(a, b)
	if len(a.uMembers) != 1 || a.uMembers[0].entry != "b" || a.uMembers[0].reason != "x" || a.uMembers[0].status != evaluate.StatusInputMissing {
		t.Fatalf("members after merge: %+v", a.uMembers)
	}
	// a T state absorbs the U one: the U lineage and its member are members
	tnode := node("t", evaluate.True)
	merge(tnode, a)
	names := map[any]bool{}
	for _, m := range tnode.uMembers {
		names[m.entry] = true
	}
	if !names["a"] || !names["b"] || len(tnode.uMembers) != 2 {
		t.Fatalf("members of the T state: %+v", tnode.uMembers)
	}
	for i := 0; i < 20; i++ {
		merge(tnode, node("x"+strconv.Itoa(i), evaluate.Unknown))
	}
	if len(tnode.uMembers) != maxUMembers {
		t.Fatalf("cap: %d members", len(tnode.uMembers))
	}
}

func TestThreeValues(t *testing.T) {
	oc, cat, sel := setup(t, map[string]string{"CUSTOM-910": objTrue, "CUSTOM-911": objFalse, "CUSTOM-912": objMissing, "CUSTOM-913": objMarker})
	r := byID(run(t, oc, cat, sel, []ModelProfile{{ID: "none", Kind: "NONE"}}, 4))
	want := map[string]evaluate.Value{"CUSTOM-910": evaluate.True, "CUSTOM-911": evaluate.False, "CUSTOM-912": evaluate.Unknown, "CUSTOM-913": evaluate.Unknown}
	for id, v := range want {
		if got := r[id].Result.Value; got != v {
			t.Errorf("%s: got %s want %s", id, got.Letter(), v.Letter())
		}
	}
	if r["CUSTOM-912"].EnumerationComplete || !r["CUSTOM-911"].EnumerationComplete {
		t.Error("unresolved candidates must leave enumeration incomplete; decided ones complete")
	}
	if r["CUSTOM-913"].Result.Status != evaluate.StatusInputMissing {
		t.Error("$kubeseek_unknown parent must not count as observed")
	}
}

func TestModelIsolationAndAttempts(t *testing.T) {
	oc, cat, sel := setup(t, map[string]string{"CUSTOM-920": objTrue})
	models := []ModelProfile{{ID: "general-v1", Kind: "GENERAL"}, {ID: "vulnerable-v1", Kind: "VULNERABLE"}}
	p := byID(run(t, oc, cat, sel, models, 1))["CUSTOM-920"]
	if len(p.Models) != 2 || p.Attempts != 2 {
		t.Fatalf("path attempts must be the sum of model attempts, got %d", p.Attempts)
	}
	a, b := p.Models[0].Candidates[0], p.Models[1].Candidates[0]
	if a.LineageID == b.LineageID || a.Model.ID == b.Model.ID {
		t.Error("candidate state leaked across models")
	}
	if a.RelationshipID != b.RelationshipID {
		t.Error("the same semantic relationship must keep one relationship id across models")
	}
}

func TestBudgetNeverProvesFalse(t *testing.T) {
	oc, cat, sel := setup(t, map[string]string{"CUSTOM-930": objFalse})
	// budget 1 is enough for the single candidate: complete F
	p := byID(run(t, oc, cat, sel, []ModelProfile{{ID: "none", Kind: "NONE"}}, 1))["CUSTOM-930"]
	if p.Result.Value != evaluate.False || !p.EnumerationComplete {
		t.Fatalf("single candidate within budget must be F, got %s", p.Result.Value.Letter())
	}
	// an exhausted queue with unvisited candidates must stay UNKNOWN
	pe := &pathEval{ctx: context.Background(), oc: oc, def: cat.ByRef["user:CUSTOM-930:user"], model: ModelProfile{ID: "none"}, opt: Options{MaxCandidates: 1}}
	pe.path, _ = pe.def.Path("p001")
	mr := pe.evaluateQueue([]map[string]any{{}, {"s01.x": "second"}})
	if mr.Result.Value != evaluate.Unknown || !mr.BudgetExhausted || mr.Attempts != 1 {
		t.Fatalf("budget exhaustion must give UNKNOWN, got %s attempts=%d", mr.Result.Value.Letter(), mr.Attempts)
	}
}

func TestCancellation(t *testing.T) {
	oc, cat, sel := setup(t, map[string]string{"CUSTOM-940": objTrue})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Execute(ctx, oc, cat, sel, Options{Models: []ModelProfile{{ID: "none"}}, Started: time.Now()}); err == nil {
		t.Fatal("canceled run must fail instead of producing a final report")
	}
}

func TestGoalWithUnselectedPath(t *testing.T) {
	paths := map[string]*PathRun{}
	r := goalExpr(map[string]any{"any": []any{map[string]any{"path_result": "p002"}}}, paths)
	if r.Value != evaluate.Unknown {
		t.Fatal("an unselected path must not be treated as false")
	}
}
