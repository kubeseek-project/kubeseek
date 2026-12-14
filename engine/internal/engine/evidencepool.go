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
//
// Witnesses are kept in priority order (fix points design 5.5): first the
// first witness of a fix group no retained witness shows yet (its fix
// points get an example), then a witness of a connection not shown yet,
// then the rest (full reports). A witness that does not fit may displace
// kept witnesses of a lower priority, the latest first; a fix group's
// example is never displaced. The total stays within the same budget.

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
	return e.witnessFitsAt(mr, tierRest)
}

// Witness priorities (lower first).
const (
	tierFix  = 1 // the first witness of a fix group without an example
	tierConn = 2 // a witness of a connection not shown yet
	tierRest = 3 // any other witness (full reports)
)

// witnessTier is the priority of a true witness: newFix when its fix group
// has no retained example, newConn when it shows a connection not shown.
func witnessTier(newFix, newConn bool) int {
	switch {
	case newFix:
		return tierFix
	case newConn:
		return tierConn
	}
	return tierRest
}

// keptWitness is a retained witness that is not a fix group's example.
type keptWitness struct {
	index  int      // candidate index
	at     int      // its result in the run's results, -1: none
	size   int64    // retained bytes
	tier   int      // tierConn or tierRest
	ids    []string // the connections it shows
	opaque bool     // it has no verifiable connection (or an unverifiable one)
	rel    int32    // its relation set, -1: none
}

// displaceable is the room kept witnesses of a lower priority than tier
// would give way.
func (mr *ModelRun) displaceable(tier int) int64 {
	var n int64
	for _, k := range mr.kept {
		if k.tier > tier {
			n += k.size
		}
	}
	return n
}

// witnessFitsAt is witnessFits for a witness of the given priority, counting
// the room the kept witnesses below it would give way.
func (e *pathEval) witnessFitsAt(mr *ModelRun, tier int) bool {
	return mr.witnessWithinBudgetAt(mr.retainedBytes-e.reclaimable(mr)-mr.displaceable(tier), e.witnessBudget())
}

// keep records a retained witness that a witness of a higher priority may
// displace (a fix group's example is not recorded).
func (mr *ModelRun) keep(idx, at int, size int64, tier int, wc witnessConn, rel int32) {
	if tier == tierFix {
		return
	}
	mr.kept = append(mr.kept, keptWitness{index: idx, at: at, size: size, tier: tier, ids: wc.ids,
		opaque: len(wc.ids) == 0 || wc.unverifiable > 0, rel: rel})
}

// displace makes room for a witness of the given priority: while the run is
// not within its witness budget, the latest kept witness of the lowest
// priority below it is dropped (its trace, its result's operands through
// drop, the connections and relation examples it showed). It returns
// whether a witness was dropped.
func (e *pathEval) displace(mr *ModelRun, tier int, drop func(at int)) bool {
	gave := false
	for {
		if mr.witnessWithinBudgetAt(mr.retainedBytes, e.witnessBudget()) {
			return gave
		}
		pick := -1
		for i := len(mr.kept) - 1; i >= 0; i-- {
			k := mr.kept[i]
			if k.tier > tier && (pick < 0 || k.tier > mr.kept[pick].tier) {
				pick = i
			}
		}
		if pick < 0 {
			return gave
		}
		k := mr.kept[pick]
		mr.kept = append(mr.kept[:pick], mr.kept[pick+1:]...)
		mr.dropKept(k, drop)
		gave = true
	}
}

// dropKept forgets a kept witness: the report no longer retains it.
func (mr *ModelRun) dropKept(k keptWitness, drop func(at int)) {
	pos := -1
	for i := len(mr.Candidates) - 1; i >= 0; i-- {
		if mr.Candidates[i].Index == k.index {
			pos = i
			break
		}
	}
	if pos >= 0 {
		mr.Candidates = append(mr.Candidates[:pos], mr.Candidates[pos+1:]...)
		for i := range mr.diagKept {
			if mr.diagKept[i].pos > pos {
				mr.diagKept[i].pos--
			}
		}
	}
	mr.retainedBytes -= k.size
	mr.Dropped++
	if mr.unshowWitness(k.ids) || k.opaque {
		mr.DroppedWitnesses++ // a connection the report no longer shows
	} else {
		mr.DuplicateWitnesses++
	}
	if mr.rel != nil && k.rel >= 0 {
		for _, r := range mr.rel.sets[k.rel] {
			if rel := mr.rel.list[r]; rel.example == k.index {
				rel.example = -1
			}
		}
	}
	if k.at >= 0 && drop != nil {
		drop(k.at)
	}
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
