package engine

import "github.com/kubeseek-project/kubeseek/engine/internal/evaluate"

// Evidence carryover.
//
// Each path and model has the base retention budget (EvidenceBudget, the
// report's evidence share divided over the selected paths and models).
// Most runs retain little, so what a finished run leaves of its base share
// goes to a pool. A later run may retain witnesses beyond its base share
// from that pool, at most EvidenceBorrowMax and at most an equal part of
// the pool for each model the path has yet to run (a reused model's report
// rows cost as much again). Non-witness traces (full reports) stay within
// the base share. The total never exceeds the sum of the base shares.
//
// Traces that are not true (U, F) kept first give way to witnesses: a
// witness reported for its connection may take the room of the latest of
// them, as long as they keep half the base share. A run without witnesses
// keeps them as before.

type evidencePool struct {
	avail int64
}

// borrow is what a run may retain beyond its base share; modelsLeft
// counts this model and the path's later ones.
func (p *evidencePool) borrow(opt Options, modelsLeft int) int64 {
	if p == nil || opt.EvidenceBudget <= 0 || opt.EvidenceBorrowMax <= 0 || modelsLeft <= 0 || p.avail <= 0 {
		return 0
	}
	b := p.avail / int64(modelsLeft)
	if b > opt.EvidenceBorrowMax {
		b = opt.EvidenceBorrowMax
	}
	return b
}

// settle books a finished run: the unused part of its base share goes to
// the pool, a retention beyond it comes out of the pool.
func (p *evidencePool) settle(opt Options, mr *ModelRun) {
	if p == nil || opt.EvidenceBudget <= 0 {
		return
	}
	p.avail += opt.EvidenceBudget - mr.retainedBytes
	if p.avail < 0 {
		// the first observed candidate and the first witness are kept
		// whatever the budget: they never take more than the pool had
		p.avail = 0
	}
}

// witnessBudget is the retention budget for witnesses of this run (0:
// unlimited).
func (e *pathEval) witnessBudget() int64 {
	if e.opt.EvidenceBudget <= 0 {
		return 0
	}
	return e.opt.EvidenceBudget + e.borrowed
}

// withinBudget reports whether a run that retained used bytes may retain
// one more trace under budget (0: unlimited).
func withinBudget(used, budget int64) bool {
	return budget <= 0 || used < budget
}

// retainTrace reports whether a full report keeps a trace while the run's
// retention is under the base share. Once traces that are not true gave way
// to a witness, they are kept again only under half the base share.
func (e *pathEval) retainTrace(mr *ModelRun, val evaluate.Value) bool {
	if !e.opt.RetainAll || !withinBudget(mr.retainedBytes, e.opt.EvidenceBudget) {
		return false
	}
	return val == evaluate.True || !mr.diagGaveWay || withinBudget(mr.diagBytes, diagBudget(e.opt.EvidenceBudget))
}

// diagBudget is the part of a base share that traces that are not true
// keep when witnesses need room (0: unlimited).
func diagBudget(base int64) int64 {
	if base <= 0 {
		return 0
	}
	if base < 2 {
		return 1
	}
	return base / 2
}

// diagTrace is a kept trace that is not true and may give way to a witness.
type diagTrace struct {
	pos  int   // in ModelRun.Candidates
	at   int   // its result in the run's results, -1: none
	size int64 // retained bytes
}

// reclaimable is what kept traces that are not true would give way to a
// witness: their bytes past half the base share (full reports).
func (e *pathEval) reclaimable(mr *ModelRun) int64 {
	if !e.opt.RetainAll || e.opt.EvidenceBudget <= 0 {
		return 0
	}
	r := mr.diagBytes - diagBudget(e.opt.EvidenceBudget)
	if r > mr.diagMovable {
		r = mr.diagMovable
	}
	if r < 0 {
		return 0
	}
	return r
}

// witnessFits is witnessWithinBudget counting the room traces that are not
// true would give way.
func (e *pathEval) witnessFits(mr *ModelRun) bool {
	return mr.witnessWithinBudgetAt(mr.retainedBytes-e.reclaimable(mr), e.witnessBudget())
}

// retained books the bytes of a kept trace; a trace that is not true and
// was not kept whatever the budget (the first) may give way later.
func (mr *ModelRun) retained(val evaluate.Value, n int64, movable bool, pos, at int) {
	mr.retainedBytes += n
	if val == evaluate.True {
		return
	}
	mr.diagBytes += n
	if movable {
		mr.diagKept = append(mr.diagKept, diagTrace{pos: pos, at: at, size: n})
		mr.diagMovable += n
	}
}

// giveWay makes room for a witness of size n kept for its connection: the
// latest traces that are not true are dropped while the run would be over
// its base share and they hold more than half of it. drop forgets a dropped
// trace's result operands (at >= 0). It returns whether a trace was dropped.
func (e *pathEval) giveWay(mr *ModelRun, n int64, drop func(at int)) bool {
	need := mr.retainedBytes + n - e.opt.EvidenceBudget
	gave := false
	for need > 0 && len(mr.diagKept) > 0 && e.reclaimable(mr) > 0 {
		t := mr.diagKept[len(mr.diagKept)-1]
		mr.diagKept = mr.diagKept[:len(mr.diagKept)-1]
		mr.Candidates = append(mr.Candidates[:t.pos], mr.Candidates[t.pos+1:]...)
		mr.retainedBytes -= t.size
		mr.diagBytes -= t.size
		mr.diagMovable -= t.size
		mr.Dropped++
		if t.at >= 0 && drop != nil {
			drop(t.at)
		}
		need -= t.size
		gave = true
	}
	if gave {
		mr.diagGaveWay = true
	}
	return gave
}
