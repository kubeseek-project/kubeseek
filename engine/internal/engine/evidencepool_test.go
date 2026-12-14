package engine

import (
	"context"
	"testing"

	"github.com/kubeseek-project/kubeseek/engine/internal/catalog"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
)

// A run borrows at most an equal part of the pool per model left
// and at most EvidenceBorrowMax; settling returns the unused share and
// takes out what was retained beyond it, never below zero.
func TestEvidencePool(t *testing.T) {
	opt := Options{EvidenceBudget: 100, EvidenceBorrowMax: 1000}
	p := &evidencePool{}
	if p.borrow(opt, 2) != 0 {
		t.Fatal("an empty pool lends nothing")
	}
	p.settle(opt, &ModelRun{retainedBytes: 30}) // 70 unused
	p.settle(opt, &ModelRun{retainedBytes: 0})  // 100 unused
	if p.avail != 170 {
		t.Fatalf("pool %d, want 170", p.avail)
	}
	if b := p.borrow(opt, 2); b != 85 {
		t.Fatalf("two models left share the pool: %d", b)
	}
	if b := p.borrow(Options{EvidenceBudget: 100, EvidenceBorrowMax: 50}, 1); b != 50 {
		t.Fatalf("bounded by EvidenceBorrowMax: %d", b)
	}
	if p.borrow(Options{EvidenceBudget: 100}, 1) != 0 || p.borrow(Options{EvidenceBorrowMax: 50}, 1) != 0 {
		t.Fatal("no carryover without a borrow bound or a base budget")
	}
	p.settle(opt, &ModelRun{retainedBytes: 185}) // borrowed 85
	if p.avail != 85 {
		t.Fatalf("pool %d, want 85", p.avail)
	}
	p.settle(opt, &ModelRun{retainedBytes: 10_000}) // forced retention past the pool
	if p.avail != 0 {
		t.Fatalf("pool %d, want 0", p.avail)
	}
}

// In a full report, traces that are not true (U, F) may fill the base
// share; a witness kept for its connection takes the room of the latest of
// them while they hold more than half of it. Their results lose their
// operands, the total stays within the base share, and after giving way
// they are kept again only under half of it.
func TestDiagnosticTracesGiveWayToWitnesses(t *testing.T) {
	e := &pathEval{opt: Options{RetainAll: true, EvidenceBudget: 100}}
	mr := &ModelRun{}
	results := []*evaluate.Result{}
	keep := func(val evaluate.Value, n int64) {
		mr.Candidates = append(mr.Candidates, &Candidate{Index: len(mr.Candidates)})
		results = append(results, &evaluate.Result{Value: val, Operands: []*evaluate.Result{{}}})
		mr.retained(val, n, len(mr.Candidates) > 1, len(mr.Candidates)-1, len(results)-1)
	}
	for e.retainTrace(mr, evaluate.Unknown) {
		keep(evaluate.Unknown, 10)
	}
	if mr.retainedBytes != 100 || e.reclaimable(mr) != 50 {
		t.Fatalf("U traces took %d, reclaimable %d; want the base share and half of it", mr.retainedBytes, e.reclaimable(mr))
	}
	if mr.witnessWithinBudget(e.witnessBudget()) || !e.witnessFits(mr) {
		t.Fatal("a witness does not fit in the room U traces give way")
	}
	drop := func(at int) { results[at] = results[at].WithoutOperands() }
	for i := 0; i < 6 && e.witnessFits(mr); i++ {
		e.giveWay(mr, 10, drop)
		keep(evaluate.True, 10)
	}
	if mr.retainedBytes != 100 || mr.diagBytes != 50 || mr.Dropped != 5 || len(mr.Candidates) != 10 {
		t.Fatalf("total %d diag %d dropped %d kept %d; want 100, 50, 5, 10", mr.retainedBytes, mr.diagBytes, mr.Dropped, len(mr.Candidates))
	}
	if e.witnessFits(mr) {
		t.Fatal("a witness past the room fits")
	}
	for i, r := range results[:5] {
		if (len(r.Operands) == 0) != (i >= 5) {
			t.Fatalf("result %d operands %d", i, len(r.Operands))
		}
	}
	for i := 5; i < 10; i++ {
		if len(results[i].Operands) != 0 {
			t.Fatalf("dropped trace %d keeps its operands", i)
		}
	}
	if e.retainTrace(mr, evaluate.False) {
		t.Fatal("an F trace past half kept after giving way")
	}
	// the first trace is kept whatever the budget: it never gives way
	one := &ModelRun{}
	one.Candidates = []*Candidate{{}}
	one.retained(evaluate.Unknown, 500, false, 0, -1)
	if e.reclaimable(one) != 0 || e.giveWay(one, 10, nil) || len(one.Candidates) != 1 {
		t.Fatal("the first trace gave way")
	}
	findings := &pathEval{opt: Options{EvidenceBudget: 100}}
	if findings.retainTrace(&ModelRun{}, evaluate.Unknown) || findings.reclaimable(mr) != 0 {
		t.Fatal("a findings report keeps or reclaims traces for full reports")
	}
	if diagBudget(0) != 0 || diagBudget(1) != 1 || diagBudget(7) != 3 {
		t.Fatal("diagBudget")
	}
}

// Witnesses beyond the base share are retained from the borrowed part;
// without it only the first witness is.
func TestEvidenceBorrowRetainsWitnesses(t *testing.T) {
	oc := restrictedCluster(t)
	cat, err := catalog.Load(nil)
	if err != nil {
		t.Fatal(err)
	}
	def := cat.ByRef["builtin:KubeSeek-045"]
	decl, _ := def.Path("p001")
	plan, err := LoadModelPlan()
	if err != nil {
		t.Fatal(err)
	}
	models, _ := ResolveModels("AUTO", plan)
	run := func(borrowed int64) (retained, dropped int) {
		pe := &pathEval{ctx: context.Background(), oc: oc, def: def, path: decl, model: models[1],
			opt: Options{ModelPlan: plan, MaxCandidates: 256, EvidenceBudget: 1, EvidenceBorrowMax: 1 << 30}, borrowed: borrowed}
		mr := pe.evaluate()
		if mr.Result.Value != evaluate.True {
			t.Fatalf("vulnerable KubeSeek-045/p001 is T, got %s", mr.Result.Value.Letter())
		}
		for _, c := range mr.Candidates {
			if c.Witness() {
				retained++
			}
		}
		return retained, mr.DroppedWitnesses
	}
	r0, d0 := run(0)
	r1, d1 := run(1 << 30)
	if r0 != 1 || d0 == 0 {
		t.Fatalf("base share only: %d retained, %d dropped; want the first witness only", r0, d0)
	}
	if d1 != 0 || r1 != r0+d0 {
		t.Fatalf("with a borrowed part: %d retained, %d dropped; want all %d", r1, d1, r0+d0)
	}
}
