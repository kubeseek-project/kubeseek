package engine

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
// unlimited); diagBudget the one for other traces.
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
