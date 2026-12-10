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
