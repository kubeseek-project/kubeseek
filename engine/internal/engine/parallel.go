package engine

import (
	"context"
	"errors"
	"fmt"
	"runtime/debug"
	"sort"
	"sync"
	"time"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/engine/internal/catalog"
)

// Parallel definition evaluation.
//
// Up to Options.Workers definitions are evaluated at a time, ahead of the
// report: a job is one definition, the unit whose prefix sharing (share) and
// model reuse are self-contained. Results are settled in selection
// order: a job's progress events are delivered then (with the time each
// event happened), and the evidence pool is booked in the order a
// sequential run books it. What a sequential run takes from the runs before
// it is checked instead:
//
//   - the witness budget a run may borrow from the pool. A job borrows the
//     most the pool can lend (EvidenceBorrowMax); each run notes the budgets
//     under which its retention decisions come out the same
//     (sameUnderBudget). A job with a run whose decisions would differ under
//     what the sequential order lends is evaluated again when it is settled,
//     with the pool's exact lending, as the earliest job (later jobs go on).
//     A job taken once every earlier job is settled borrows with the exact
//     lending from the start. A job still running when every earlier job is
//     settled is promoted (jobBudget): the runs it finished are checked
//     against the exact lending then, and its later runs borrow exactly, so a
//     long job taken a moment before the jobs ahead of it were settled is not
//     evaluated twice. A run found to differ ends the job at its next path
//     start; it is evaluated again as above.
//   - the memory guard. Memory belongs to the process, not to a
//     job. When the guard trips, the earliest running job (in selection
//     order) goes on and the later ones stop (ErrMemoryPressure); they are
//     evaluated again later, as jobs. With the earliest job running alone,
//     the finished later jobs, whose results are held until it is settled,
//     drop them first (they are evaluated again later) and no job is admitted
//     until the earliest is settled; only a trip with no such results left
//     stops the earliest (ErrMemoryLimit): it is evaluated
//     again alone, where the guard acts per path as in a sequential run.
//     Likewise a path start over the limit (a sequential run skips such a
//     path): a later job stops to be evaluated again later; the earliest
//     waits for the stopped jobs to end, checks again, lets the finished
//     later jobs drop their results, and stops to be evaluated alone if
//     memory is still over the limit.
//
// A job evaluated alone runs with no other job running, the sequential way
// (per-path memory guard, the pool as booked so far). So the report is the
// sequential run's report whatever the number of workers. A new job is
// admitted while the Go-held memory is under half the guard limit (or when
// no job runs), and not while stopped jobs are still ending.

// parallelOverHook, when set (tests), stands for the memory guard's
// path-start check of the job with the given selection index.
var parallelOverHook func(idx int) bool

// parallelTripHook, when set (tests), is handed the parallel run's memory
// guard trip handler.
var parallelTripHook func(trip func())

// parallelHeldHook, when set (tests), stands for the held memory a new job
// is admitted by.
var parallelHeldHook func() uint64

// parallelAgainHook, when set (tests), is told each job evaluated again for
// its witness budget.
var parallelAgainHook func(idx int)

// parallelPromoteHook, when set (tests), is told each job with an
// evaluation the coordinator reached, after promoting it (called with the
// coordinator's lock held).
var parallelPromoteHook func(idx int)

type parJob struct {
	idx    int
	sd     *catalog.SelectedDefinition
	dr     *DefinitionRun
	err    error
	events []map[string]any
	ops    []poolOp
	// bud: how the job's latest evaluation borrows (set with mu held)
	bud  *jobBudget
	done chan struct{}
}

// errJobBudget ends a promoted job with a run whose retention would differ
// under the exact lending (it is evaluated again for its budget).
var errJobBudget = errors.New("parallel_job_budget_differs")

// jobBudget is how one evaluation of a parallel job borrows from the
// evidence pool: speculatively (the most the pool can lend) until it
// is promoted to the pool's exact lending, once every earlier job is
// settled. A run borrowed speculatively and settled after the promotion is
// checked against the exact lending; doomed: a run's retention would differ.
type jobBudget struct {
	mu       sync.Mutex
	exact    *evidencePool
	runExact bool // the run being evaluated borrowed from exact
	doomed   bool
	ops      []poolOp
}

// fitsLending reports whether a run's retention decisions come out the same
// under what the pool lends it.
func fitsLending(opt Options, p *evidencePool, op poolOp) bool {
	return !op.evaluated || opt.EvidenceBudget <= 0 || op.mr.sameUnderBudget(opt.EvidenceBudget+p.borrow(opt, op.left))
}

func (b *jobBudget) borrow(opt Options, left int) int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.runExact = b.exact != nil
	if b.exact != nil {
		return b.exact.borrow(opt, left)
	}
	return speculativeBorrow(opt, left)
}

func (b *jobBudget) settle(opt Options, mr *ModelRun, evaluated bool, left int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	op := poolOp{mr: mr, evaluated: evaluated, left: left}
	b.ops = append(b.ops, op)
	if b.exact == nil {
		return
	}
	if evaluated && !b.runExact && !fitsLending(opt, b.exact, op) {
		b.exact, b.doomed = nil, true
		return
	}
	b.exact.settle(opt, mr)
}

// promote switches a speculative evaluation to the exact lending of a pool
// with avail as booked up to the job, checking the runs it finished.
func (b *jobBudget) promote(opt Options, avail int64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.exact != nil || b.doomed {
		return
	}
	p := &evidencePool{avail: avail}
	for _, op := range b.ops {
		if !fitsLending(opt, p, op) {
			b.doomed = true
			return
		}
		p.settle(opt, op.mr)
	}
	b.exact = p
}

func (b *jobBudget) isDoomed() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.doomed
}

// poolOp is one model run as the sequential order books it: evaluated runs
// borrow (with left models of the path still to run), every run settles.
type poolOp struct {
	mr        *ModelRun
	evaluated bool
	left      int
}

// speculativeBorrow is the most pool.borrow can lend a run.
func speculativeBorrow(opt Options, left int) int64 {
	if opt.EvidenceBudget <= 0 || opt.EvidenceBorrowMax <= 0 || left <= 0 {
		return 0
	}
	return opt.EvidenceBorrowMax
}

type activeJob struct {
	cancel  context.CancelCauseFunc
	stopped bool
	// pressed: stopped to make room (counted in stopping until it ends)
	pressed bool
}

func executeParallel(ctx context.Context, oc *observation.Context, selected []*catalog.SelectedDefinition, opt Options, run *Run,
	guard *memGuard, pool *evidencePool, stamp func(map[string]any) map[string]any, deliver func(map[string]any)) (*Run, error) {
	jobs := make([]*parJob, len(selected))
	for i, sd := range selected {
		jobs[i] = &parJob{idx: i, sd: sd, done: make(chan struct{})}
	}
	// admission: under half the guard limit (a guard limit of 1 byte admits a
	// job only when none runs)
	admitBytes, limited := uint64(0), opt.MemoryGuard > 0
	if limited {
		admitBytes = uint64(opt.MemoryGuard) / 2
	}
	jctx, stopAll := context.WithCancel(ctx)
	var (
		mu       sync.Mutex
		next     int
		retry    []*parJob // stopped to make room: evaluated again, earliest first
		running  int
		paused   bool
		stopping int // stopped jobs not ended yet
		active   = map[int]*activeJob{}
		requeued int
		// settled: the jobs the coordinator has settled (selection order);
		// coordBusy: it evaluates a job again (for its budget or alone)
		settled   int
		coordBusy bool
		// releasing: dropped results are being returned to the OS (no trip
		// acts and no job is admitted meanwhile); droppedGuard: results the
		// memory guard dropped so that the earliest job goes on
		releasing    bool
		droppedGuard int
		// exclusive: the earliest job for which finished later jobs dropped
		// their results; no job is admitted until it is settled (as when a
		// job is evaluated alone)
		exclusive = -1
		wg        sync.WaitGroup
	)
	// doneBefore reports whether every job before idx not settled yet is
	// done (mu held)
	doneBefore := func(idx int) bool {
		for _, k := range jobs[settled:idx] {
			select {
			case <-k.done:
			default:
				return false
			}
		}
		return true
	}
	defer func() {
		guard.setOnTrip(nil)
		stopAll()
		wg.Wait()
	}()
	earliest := func() int {
		e := -1
		for i := range active {
			if e < 0 || i < e {
				e = i
			}
		}
		return e
	}
	// dropAfter drops the results of the finished jobs after idx (mu held):
	// they are held until the jobs before them are settled, and are
	// evaluated again later. It returns how many it dropped.
	dropAfter := func(idx int) int {
		n := 0
		for _, k := range jobs[idx+1:] {
			select {
			case <-k.done:
			default:
				continue // running, pending or in the retry list
			}
			if k.err != nil {
				continue // holds no results (or fails the run when settled)
			}
			k.dr, k.events, k.ops, k.done = nil, nil, nil, make(chan struct{})
			retry = append(retry, k)
			n++
		}
		sort.Slice(retry, func(x, y int) bool { return retry[x].idx < retry[y].idx })
		return n
	}
	// makeRoom stops the running jobs after the earliest (mu held); with the
	// earliest alone, it stops that one when alone is true
	makeRoom := func(alone bool) {
		e := earliest()
		for i, a := range active {
			if a.stopped {
				continue
			}
			if i != e {
				a.stopped, a.pressed = true, true
				stopping++
				a.cancel(ErrMemoryPressure)
			} else if alone && len(active) == 1 {
				a.stopped = true
				a.cancel(ErrMemoryLimit)
			}
		}
	}
	onTrip := func() {
		mu.Lock()
		defer mu.Unlock()
		if stopping > 0 || releasing {
			return // the stopped jobs' memory is not released yet
		}
		if e := earliest(); len(active) == 1 && !active[e].stopped {
			// the earliest job runs alone: the finished later jobs give way
			// first (their results are dropped and evaluated again later);
			// it stops only when they hold none
			if n := dropAfter(e); n > 0 {
				droppedGuard += n
				exclusive = e
				releasing = true
				go func() {
					debug.FreeOSMemory()
					mu.Lock()
					releasing = false
					mu.Unlock()
				}()
				return
			}
		}
		makeRoom(true)
	}
	guard.setOnTrip(onTrip)
	if parallelTripHook != nil {
		parallelTripHook(onTrip)
	}
	startCheck := func(idx int) func() error {
		over := guard.over
		if parallelOverHook != nil {
			over = func() bool { return parallelOverHook(idx) }
		}
		return func() error {
			if !over() {
				return nil
			}
			mu.Lock()
			if earliest() != idx {
				mu.Unlock()
				return errJobPressure
			}
			makeRoom(false)
			self := active[idx]
			for stopping > 0 && !self.stopped {
				mu.Unlock()
				time.Sleep(20 * time.Millisecond)
				mu.Lock()
			}
			if self.stopped {
				// stopped itself meanwhile (a job evaluated alone before it)
				pressed := self.pressed
				mu.Unlock()
				if pressed {
					return errJobPressure
				}
				return errJobLimited
			}
			mu.Unlock()
			if !over() {
				return nil
			}
			// the finished later jobs give way before this job stops
			mu.Lock()
			n := dropAfter(idx)
			droppedGuard += n
			if n > 0 {
				exclusive = idx
			}
			mu.Unlock()
			if n == 0 || over() {
				return errJobLimited
			}
			return nil
		}
	}
	// execJob evaluates a job as a parallel job, borrowing as b says: with
	// the speculative witness budget until it is promoted, or with the pool's
	// exact lending from the start (a job taken or evaluated again for its
	// budget with every earlier job settled)
	execJob := func(j *parJob, b *jobBudget) {
		c, cancel := context.WithCancelCause(jctx)
		mu.Lock()
		a := &activeJob{cancel: cancel}
		active[j.idx] = a
		mu.Unlock()
		j.events, j.ops = nil, nil
		check := startCheck(j.idx)
		env := defEnv{
			emit:         func(ev map[string]any) { j.events = append(j.events, stamp(ev)) },
			borrow:       func(left int) int64 { return b.borrow(opt, left) },
			settle:       func(mr *ModelRun, evaluated bool, left int) { b.settle(opt, mr, evaluated, left) },
			abortOnLimit: true,
			startCheck: func() error {
				if err := check(); err != nil {
					return err
				}
				if b.isDoomed() {
					return errJobBudget // evaluated again for its budget
				}
				return nil
			},
		}
		j.dr, j.err = runDefinition(c, oc, j.sd, opt, env)
		b.mu.Lock()
		j.ops = b.ops
		b.mu.Unlock()
		cancel(nil)
		release := false
		mu.Lock()
		delete(active, j.idx)
		if a.pressed {
			// the last stopped job to end returns the memory to the OS
			// before the guard may judge the earliest job alone
			if release = stopping == 1; !release {
				stopping--
			}
		}
		// running is counted down by the caller, in the same step that marks
		// the job done or queues it again
		mu.Unlock()
		if release {
			debug.FreeOSMemory()
			mu.Lock()
			stopping--
			mu.Unlock()
		}
	}
	runJob := func(j *parJob, b *jobBudget) {
		execJob(j, b)
		mu.Lock()
		running--
		if j.err == errJobPressure {
			j.dr, j.events, j.ops = nil, nil, nil
			retry = append(retry, j)
			sort.Slice(retry, func(x, y int) bool { return retry[x].idx < retry[y].idx })
			requeued++
		} else {
			close(j.done)
		}
		mu.Unlock()
	}
	worker := func() {
		defer wg.Done()
		for {
			mu.Lock()
			if jctx.Err() != nil { // the coordinator has settled every job (or failed)
				mu.Unlock()
				return
			}
			pending := len(retry) > 0 || next < len(jobs)
			held := guard.held
			if parallelHeldHook != nil {
				held = parallelHeldHook
			}
			if !pending || paused || stopping > 0 || releasing || exclusive >= settled || (running > 0 && limited && held() >= admitBytes) {
				mu.Unlock()
				time.Sleep(20 * time.Millisecond)
				continue
			}
			fromRetry := len(retry) > 0 && (next >= len(jobs) || retry[0].idx < next)
			var j *parJob
			if fromRetry {
				j = retry[0]
			} else {
				j = jobs[next]
			}
			if j.idx > settled && !coordBusy && doneBefore(j.idx) {
				// every earlier job is done and the coordinator is only
				// booking them: wait for it, so this job borrows exactly
				mu.Unlock()
				time.Sleep(time.Millisecond)
				continue
			}
			if fromRetry {
				retry = retry[1:]
			} else {
				next++
			}
			// a job taken once every earlier job is settled knows the pool
			// as the sequential order books it: it borrows exactly what that
			// lends (booking it cannot fail, so it is not evaluated again for
			// its budget). The coordinator does not touch the pool until
			// this job is done. A job taken earlier is promoted when the
			// coordinator reaches it (bud is set with mu held, so either
			// this sees it settled or the coordinator sees bud).
			b := &jobBudget{}
			if j.idx == settled && pool != nil {
				b.exact = &evidencePool{avail: pool.avail}
			}
			j.bud = b
			running++
			mu.Unlock()
			runJob(j, b)
		}
	}
	workers := opt.Workers
	if workers > len(jobs) {
		workers = len(jobs)
	}
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go worker()
	}
	emit := func(ev map[string]any) { deliver(stamp(ev)) }
	// alone evaluates a job again the sequential way. Every later job gives
	// way first: the running ones stop and the finished ones drop their
	// results (both are evaluated again later), so the memory the guard
	// judges is what a sequential run holds at this definition.
	dropped := 0
	alone := func(j *parJob) (*DefinitionRun, error) {
		mu.Lock()
		paused = true
		for _, a := range active {
			if !a.stopped {
				a.stopped, a.pressed = true, true
				stopping++
				a.cancel(ErrMemoryPressure)
			}
		}
		for running > 0 || stopping > 0 {
			mu.Unlock()
			time.Sleep(20 * time.Millisecond)
			mu.Lock()
		}
		n := dropAfter(j.idx)
		dropped += n
		held := n > 0
		mu.Unlock()
		if held {
			debug.FreeOSMemory()
		}
		defer func() {
			mu.Lock()
			paused = false
			mu.Unlock()
		}()
		return runDefinition(ctx, oc, j.sd, opt, sequentialEnv(opt, guard, pool, emit))
	}
	againBudget, againMemory := 0, 0
	// book replays a job's runs on the pool in the sequential order; false
	// (the pool left as it was) when a run's retention would differ under
	// what the pool lends it
	book := func(j *parJob) bool {
		saved := pool.avail
		for _, op := range j.ops {
			if !fitsLending(opt, pool, op) {
				pool.avail = saved
				return false
			}
			pool.settle(opt, op.mr)
		}
		return true
	}
	for _, j := range jobs {
		// every earlier job is settled: a speculative evaluation of this job
		// goes on with the exact lending (one not started yet is taken
		// with it; a finished one is booked below either way)
		mu.Lock()
		if b := j.bud; b != nil && pool != nil {
			b.promote(opt, pool.avail)
			if parallelPromoteHook != nil {
				parallelPromoteHook(j.idx)
			}
		}
		mu.Unlock()
		select {
		case <-j.done:
		case <-ctx.Done():
			return nil, fmt.Errorf("%w: %v", ErrCanceled, ctx.Err())
		}
		if j.err == errJobBudget || (j.err == nil && !book(j)) {
			// evaluated again with the pool's exact lending, as the earliest
			// job while later jobs go on
			againBudget++
			if parallelAgainHook != nil {
				parallelAgainHook(j.idx)
			}
			mu.Lock()
			running++
			coordBusy = true
			mu.Unlock()
			b := &jobBudget{exact: &evidencePool{avail: pool.avail}}
			mu.Lock()
			j.bud = b
			mu.Unlock()
			execJob(j, b)
			mu.Lock()
			running--
			coordBusy = false
			mu.Unlock()
			if j.err == nil && !book(j) {
				j.err = errJobLimited // cannot happen: evaluate it alone
			}
		}
		switch {
		case j.err == errJobLimited || j.err == errJobPressure:
			againMemory++
			j.dr, j.events, j.ops = nil, nil, nil
			mu.Lock()
			coordBusy = true
			mu.Unlock()
			dr, err := alone(j)
			mu.Lock()
			coordBusy = false
			mu.Unlock()
			if err != nil {
				return nil, err
			}
			opt.examples.admit(dr)
			run.Definitions = append(run.Definitions, dr)
		case j.err != nil:
			return nil, j.err
		default:
			for _, ev := range j.events {
				deliver(ev)
			}
			opt.examples.admit(j.dr)
			run.Definitions = append(run.Definitions, j.dr)
			j.dr, j.events, j.ops = nil, nil, nil
		}
		mu.Lock()
		settled = j.idx + 1
		mu.Unlock()
	}
	mu.Lock()
	rq, dg := requeued, droppedGuard
	mu.Unlock()
	emit(map[string]any{"phase": "parallel_evaluation", "workers": workers, "requeued_for_memory_pressure": rq,
		"evaluated_again_for_evidence_budget": againBudget, "evaluated_again_for_memory_guard": againMemory,
		"results_dropped_for_alone_evaluation": dropped, "results_dropped_for_memory_guard": dg})
	return run, nil
}
