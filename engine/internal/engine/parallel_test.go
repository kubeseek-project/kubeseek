package engine

import (
	"context"
	"fmt"
	"runtime"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/engine/internal/catalog"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
)

// runSignature lists what the report shows of a run: every definition,
// path and model value with its counts, and the retained candidates.
func runSignature(r *Run) []string {
	res := func(x *evaluate.Result) string {
		if x == nil {
			return "-"
		}
		return fmt.Sprintf("%s/%s/%s/%d/%s", x.Value.Letter(), x.Status, x.Reason, len(x.Operands), strings.Join(x.Assumptions, ","))
	}
	var out []string
	for _, d := range r.Definitions {
		out = append(out, d.Selected.Definition.Ref+" "+res(d.Result)+" "+d.VerdictScope)
		for _, p := range d.Paths {
			out = append(out, fmt.Sprintf("  %s %s attempts=%d", p.Decl.ID, res(p.Result), p.Attempts))
			if p.Relations != nil {
				for _, rel := range p.Relations.Items {
					path := "-"
					if rel.Path != nil {
						path = fmt.Sprintf("%s %+v", rel.Path.Model, rel.Path.Steps)
					}
					out = append(out, fmt.Sprintf("    rel %s -> %s example=%+v path=%s omitted=%v",
						rel.Source.Label, endLabel(rel.Target), rel.Example, path, rel.PathOmitted))
				}
			}
			for _, m := range p.Models {
				out = append(out, fmt.Sprintf("    %s %s attempts=%d dropped=%d/%d/%d retained=%d covered=%d states=%d reused=%s limited=%v causes=%v",
					m.Profile.ID, res(m.Result), m.Attempts, m.Dropped, m.DroppedWitnesses, m.DuplicateWitnesses, m.retainedBytes,
					m.Covered, m.States, m.ReusedFrom, m.MemoryLimited, m.UCauses))
				for _, c := range m.Candidates {
					out = append(out, "      "+c.LineageID+" "+res(c.Result))
				}
			}
		}
	}
	return out
}

// laterJobsSettledWait is how long a hook of the first job waits for the
// later jobs to finish before the test fails.
const laterJobsSettledWait = 3 * time.Minute

// waitLaterJobsIdle is called from a hook of the first job (inside its
// definition evaluation) in a parallel run with the given number of workers.
// It returns once the first job is the only definition being evaluated and
// every other worker sleeps in its loop with nothing to take: then every
// later job has finished and holds its result, whatever the machine's speed.
// A worker sleeps only when it found no job to take (nothing blocks admission
// before the hook acts), and no job is queued again meanwhile, so the state
// lasts until the hook acts. The state is read from the goroutine stacks, so
// no engine code is needed to observe it.
func waitLaterJobsIdle(t *testing.T, workers int) bool {
	deadline := time.Now().Add(laterJobsSettledWait)
	buf := make([]byte, 1<<20)
	var last string
	for {
		var n int
		for {
			n = runtime.Stack(buf, true)
			if n < len(buf) {
				break
			}
			buf = make([]byte, 2*len(buf))
		}
		evaluating, idle := 0, 0
		for _, g := range strings.Split(string(buf[:n]), "\n\n") {
			if !strings.Contains(g, "engine.executeParallel") {
				continue
			}
			if strings.Contains(g, "engine.runDefinition(") {
				evaluating++
				continue
			}
			if lines := strings.SplitN(g, "\n", 3); len(lines) > 1 && strings.HasPrefix(lines[1], "time.Sleep(") {
				idle++
			}
		}
		if evaluating == 1 && idle == workers-1 {
			return true
		}
		last = fmt.Sprintf("%d definitions being evaluated, %d of %d other workers idle", evaluating, idle, workers-1)
		if time.Now().After(deadline) {
			t.Errorf("the later jobs did not finish within %v: %s", laterJobsSettledWait, last)
			return false
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func diffSignatures(t *testing.T, name string, a, b []string) {
	t.Helper()
	if len(a) != len(b) {
		t.Errorf("%s: %d lines, want %d", name, len(b), len(a))
	}
	for i := 0; i < len(a) && i < len(b); i++ {
		if a[i] != b[i] {
			t.Errorf("%s: line %d\n got %s\nwant %s", name, i, b[i], a[i])
			return
		}
	}
}

// Parallel definition evaluation: the run (values, counts, retained
// traces, progress order) is the sequential run's whatever the number of
// workers. A tiny evidence budget makes the jobs' speculative witness
// budget wrong for some runs (they must be evaluated again), and a memory
// guard of one byte stops every job (each is evaluated again alone, where
// the guard skips every path as in a sequential run).
func TestParallelMatchesSequential(t *testing.T) {
	if testing.Short() {
		t.Skip("all default paths on three clusters, several worker counts")
	}
	clusters := map[string]func() *observation.Context{
		"privileged": func() *observation.Context { return privilegedCluster(t, nil) },
		"cleanup":    func() *observation.Context { return cleanupCluster(t, true) },
		"role edit": func() *observation.Context {
			return roleEditCluster(t, rbacRule("rbac.authorization.k8s.io", "rolebindings", "list"),
				rbacRule("rbac.authorization.k8s.io", "roles", "patch", "update", "escalate"), rbacRule("", "secrets", "get"))
		},
	}
	cat, err := catalog.Load(nil)
	if err != nil {
		t.Fatal(err)
	}
	sel, err := cat.ResolveSelection("")
	if err != nil {
		t.Fatal(err)
	}
	plan, err := LoadModelPlan()
	if err != nil {
		t.Fatal(err)
	}
	models, _ := ResolveModels("AUTO", plan)
	settings := map[string]Options{
		"findings":    {EvidenceBudget: 1 << 20, EvidenceBorrowMax: 2 << 20},
		"tiny budget": {EvidenceBudget: 1, EvidenceBorrowMax: 1 << 30},
		"full":        {RetainAll: true, EvidenceBudget: 4 << 10, EvidenceBorrowMax: 1 << 20},
		"guard":       {MemoryGuard: 1, EvidenceBudget: 1 << 20, EvidenceBorrowMax: 2 << 20},
	}
	again := map[string]int{}
	for cn, mk := range clusters {
		oc := mk()
		for sn, base := range settings {
			run := func(workers int) ([]string, []string, map[string]any) {
				opt := base
				opt.Models, opt.MaxCandidates, opt.Started, opt.ModelPlan, opt.Workers = models, 256, time.Now(), plan, workers
				var events []string
				var summary map[string]any
				opt.Progress = func(ev map[string]any) {
					if ev["phase"] == "parallel_evaluation" {
						summary = ev
						return
					}
					events = append(events, fmt.Sprintf("%v %v %v %v %v %v", ev["phase"], ev["definition_ref"], ev["path_id"], ev["model_id"],
						ev["completed_paths"], ev["reused_from"]))
				}
				r, err := Execute(context.Background(), oc, cat, sel, opt)
				if err != nil {
					t.Fatal(err)
				}
				return runSignature(r), events, summary
			}
			seq, seqEv, _ := run(1)
			for _, w := range []int{2, 4} {
				par, parEv, sum := run(w)
				name := fmt.Sprintf("%s/%s/workers=%d", cn, sn, w)
				diffSignatures(t, name, seq, par)
				diffSignatures(t, name+" progress", seqEv, parEv)
				if sum == nil {
					t.Fatalf("%s: no parallel_evaluation event", name)
				}
				again["budget"] += sum["evaluated_again_for_evidence_budget"].(int)
				again["memory"] += sum["evaluated_again_for_memory_guard"].(int)
			}
		}
	}
	t.Logf("jobs evaluated again: %v", again)
	if again["budget"] == 0 || again["memory"] == 0 {
		t.Errorf("the cases must evaluate jobs again for both reasons: %v", again)
	}
}

// A job evaluated alone for the memory guard runs with what a sequential
// run holds: later jobs that finished meanwhile drop their results and are
// evaluated again, so the run is still the sequential run.
func TestAloneDropsLaterResults(t *testing.T) {
	if testing.Short() {
		t.Skip("all default paths, twice")
	}
	oc := privilegedCluster(t, nil)
	cat, err := catalog.Load(nil)
	if err != nil {
		t.Fatal(err)
	}
	sel, err := cat.ResolveSelection("")
	if err != nil {
		t.Fatal(err)
	}
	plan, err := LoadModelPlan()
	if err != nil {
		t.Fatal(err)
	}
	models, _ := ResolveModels("AUTO", plan)
	run := func(workers int) ([]string, map[string]any) {
		opt := Options{Models: models, MaxCandidates: 256, Started: time.Now(), ModelPlan: plan, Workers: workers,
			EvidenceBudget: 1 << 20, EvidenceBorrowMax: 2 << 20}
		var summary map[string]any
		opt.Progress = func(ev map[string]any) {
			if ev["phase"] == "parallel_evaluation" {
				summary = ev
			}
		}
		r, err := Execute(context.Background(), oc, cat, sel, opt)
		if err != nil {
			t.Fatal(err)
		}
		return runSignature(r), summary
	}
	seq, _ := run(1)
	// the first job's first path start finds the memory over the limit
	// (also after the later jobs stop and after the finished ones drop their
	// results) once every later job has finished
	var mu sync.Mutex
	calls := 0
	parallelOverHook = func(idx int) bool {
		if idx != 0 {
			return false
		}
		mu.Lock()
		defer mu.Unlock()
		calls++
		if calls == 1 {
			waitLaterJobsIdle(t, 4)
		}
		return calls <= 3
	}
	defer func() { parallelOverHook = nil }()
	par, sum := run(4)
	diffSignatures(t, "alone", seq, par)
	if sum == nil || sum["evaluated_again_for_memory_guard"].(int) == 0 ||
		sum["results_dropped_for_alone_evaluation"].(int)+sum["results_dropped_for_memory_guard"].(int) == 0 {
		t.Errorf("the first job must be evaluated alone after later jobs finished and dropped their results: %v", sum)
	}
}

// With the earliest job running alone, a memory guard trip first drops the
// results the finished later jobs hold (otherwise a long earliest job can be
// stopped while later jobs hold theirs); the earliest goes on and is not
// evaluated again, and the run is the sequential run. Likewise its path
// start over the limit.
func TestFinishedLaterJobsGiveWay(t *testing.T) {
	if testing.Short() {
		t.Skip("all default paths, several times")
	}
	oc := privilegedCluster(t, nil)
	cat, err := catalog.Load(nil)
	if err != nil {
		t.Fatal(err)
	}
	sel, err := cat.ResolveSelection("")
	if err != nil {
		t.Fatal(err)
	}
	plan, err := LoadModelPlan()
	if err != nil {
		t.Fatal(err)
	}
	models, _ := ResolveModels("AUTO", plan)
	first := sel.Selected(cat)[0].Definition.Ref
	var mu sync.Mutex
	settled0 := false
	run := func(workers int) ([]string, map[string]any) {
		opt := Options{Models: models, MaxCandidates: 256, Started: time.Now(), ModelPlan: plan, Workers: workers,
			EvidenceBudget: 1 << 20, EvidenceBorrowMax: 2 << 20}
		var summary map[string]any
		opt.Progress = func(ev map[string]any) {
			if ev["phase"] == "parallel_evaluation" {
				summary = ev
			}
			if ev["phase"] == "path_completed" && ev["definition_ref"] == first {
				mu.Lock()
				settled0 = true
				mu.Unlock()
			}
		}
		r, err := Execute(context.Background(), oc, cat, sel, opt)
		if err != nil {
			t.Fatal(err)
		}
		return runSignature(r), summary
	}
	seq, _ := run(1)
	defer func() { parallelOverHook, parallelTripHook = nil, nil }()
	for _, how := range []string{"trip", "path start"} {
		var trip func()
		calls, admitted := 0, 0
		protected := false
		settled0 = false
		parallelTripHook = func(f func()) { trip = f }
		// the first job's first path start waits for the later jobs to
		// finish; then the memory is over the limit until they drop results
		parallelOverHook = func(idx int) bool {
			mu.Lock()
			defer mu.Unlock()
			if idx != 0 {
				if protected && !settled0 {
					admitted++ // a later job started while the first one is protected
				}
				return false
			}
			calls++
			if calls > 1 {
				if calls == 3 {
					// after the drop at the path start: the first job goes on
					// for a while, the dropped jobs wait (the sleep only gives
					// a wrongly admitted job time to show; it decides nothing)
					protected = true
					mu.Unlock()
					time.Sleep(500 * time.Millisecond)
					mu.Lock()
				}
				return calls == 2
			}
			mu.Unlock()
			waitLaterJobsIdle(t, 4)
			mu.Lock()
			if how == "path start" {
				return true
			}
			mu.Unlock()
			trip() // the later jobs have finished: the first job runs alone
			mu.Lock()
			protected = true
			mu.Unlock()
			time.Sleep(500 * time.Millisecond)
			mu.Lock()
			return false
		}
		par, sum := run(4)
		diffSignatures(t, how, seq, par)
		if sum == nil || sum["evaluated_again_for_memory_guard"].(int) != 0 || sum["results_dropped_for_memory_guard"].(int) == 0 {
			t.Errorf("%s: the finished later jobs must drop their results and the first job go on: %v", how, sum)
		}
		if admitted != 0 {
			t.Errorf("%s: %d later path starts while the first job was protected (no job is admitted until it is settled)", how, admitted)
		}
	}
}

// A job taken once every earlier job is settled borrows the pool's exact
// lending from the start, so it is never evaluated again for its budget.
// Under a budget a speculative borrow gets wrong, the definitions evaluated
// again in a run of the default selection are each put first in a selection
// (its first job is taken with nothing before it): none is evaluated again,
// and each run is the sequential run.
func TestSettledJobBorrowsExactly(t *testing.T) {
	if testing.Short() {
		t.Skip("default paths, several times")
	}
	oc := roleEditCluster(t, rbacRule("rbac.authorization.k8s.io", "rolebindings", "list"),
		rbacRule("rbac.authorization.k8s.io", "roles", "patch", "update", "escalate"), rbacRule("", "secrets", "get"))
	cat, err := catalog.Load(nil)
	if err != nil {
		t.Fatal(err)
	}
	all, err := cat.ResolveSelection("")
	if err != nil {
		t.Fatal(err)
	}
	plan, err := LoadModelPlan()
	if err != nil {
		t.Fatal(err)
	}
	models, _ := ResolveModels("AUTO", plan)
	var mu sync.Mutex
	again := map[int]int{}
	parallelAgainHook = func(idx int) {
		mu.Lock()
		again[idx]++
		mu.Unlock()
	}
	defer func() { parallelAgainHook = nil }()
	run := func(sel *catalog.Selection, workers int) []string {
		opt := Options{Models: models, MaxCandidates: 256, Started: time.Now(), ModelPlan: plan, Workers: workers,
			EvidenceBudget: 1, EvidenceBorrowMax: 1 << 30}
		r, err := Execute(context.Background(), oc, cat, sel, opt)
		if err != nil {
			t.Fatal(err)
		}
		return runSignature(r)
	}
	run(all, 2)
	defs := all.Selected(cat)
	var firsts []int
	for idx := range again {
		if idx > 0 {
			firsts = append(firsts, idx)
		}
	}
	sort.Ints(firsts)
	if len(firsts) == 0 {
		t.Fatal("no later job was evaluated again: the budget does not exercise speculative borrowing")
	}
	for _, idx := range firsts {
		from := map[string]bool{}
		for _, sd := range defs[idx:] {
			from[sd.Definition.Ref] = true
		}
		sel := &catalog.Selection{Mode: all.Mode, Doc: all.Doc}
		for _, k := range all.Keys {
			if from[k.DefinitionRef] {
				sel.Keys = append(sel.Keys, k)
			}
		}
		name := defs[idx].Definition.ID + " first"
		seq := run(sel, 1)
		mu.Lock()
		again = map[int]int{}
		mu.Unlock()
		diffSignatures(t, name, seq, run(sel, 2))
		if again[0] != 0 {
			t.Errorf("%s: the first job was evaluated again for its budget", name)
		}
	}
}

// A job about to be taken while every earlier job is done waits for the
// coordinator to settle them and borrows exactly. With memory admitting one
// job at a time, each job is taken after the one before it is done, so no
// job is evaluated again for its budget.
func TestOneAtATimeBorrowsExactly(t *testing.T) {
	if testing.Short() {
		t.Skip("default paths, twice")
	}
	oc := roleEditCluster(t, rbacRule("rbac.authorization.k8s.io", "rolebindings", "list"),
		rbacRule("rbac.authorization.k8s.io", "roles", "patch", "update", "escalate"), rbacRule("", "secrets", "get"))
	cat, err := catalog.Load(nil)
	if err != nil {
		t.Fatal(err)
	}
	sel, err := cat.ResolveSelection("")
	if err != nil {
		t.Fatal(err)
	}
	plan, err := LoadModelPlan()
	if err != nil {
		t.Fatal(err)
	}
	models, _ := ResolveModels("AUTO", plan)
	var mu sync.Mutex
	again := 0
	run := func(workers int) []string {
		opt := Options{Models: models, MaxCandidates: 256, Started: time.Now(), ModelPlan: plan, Workers: workers,
			EvidenceBudget: 1, EvidenceBorrowMax: 1 << 30, MemoryGuard: 1 << 62}
		r, err := Execute(context.Background(), oc, cat, sel, opt)
		if err != nil {
			t.Fatal(err)
		}
		return runSignature(r)
	}
	seq := run(1)
	parallelAgainHook = func(int) {
		mu.Lock()
		again++
		mu.Unlock()
	}
	parallelHeldHook = func() uint64 { return 1 << 62 } // over the admission bound while a job runs
	defer func() { parallelAgainHook, parallelHeldHook = nil, nil }()
	diffSignatures(t, "one at a time", seq, run(4))
	if again != 0 {
		t.Errorf("%d jobs were evaluated again for their budget", again)
	}
}

// A job taken speculatively and still running when every earlier job is
// settled is promoted to the exact lending, so a long job taken a moment
// before the jobs ahead of it are settled is not evaluated twice. For each job a speculative borrow gets wrong (evaluated again in a
// run of the default selection), the selection up to it runs with the job
// taken while the one before it still runs (speculative), waiting at a path
// start until the coordinator reaches it: promoted before its first run, it
// is not evaluated again; promoted at a later path start, a run that would
// differ ends it there (evaluated again once). Either way
// the run is the sequential run.
func TestPromotedJobBorrowsExactly(t *testing.T) {
	if testing.Short() {
		t.Skip("default paths, several times")
	}
	clusters := map[string]func() *observation.Context{
		"privileged": func() *observation.Context { return privilegedCluster(t, nil) },
		"cleanup":    func() *observation.Context { return cleanupCluster(t, true) },
		"role edit": func() *observation.Context {
			return roleEditCluster(t, rbacRule("rbac.authorization.k8s.io", "rolebindings", "list"),
				rbacRule("rbac.authorization.k8s.io", "roles", "patch", "update", "escalate"), rbacRule("", "secrets", "get"))
		},
	}
	cat, err := catalog.Load(nil)
	if err != nil {
		t.Fatal(err)
	}
	all, err := cat.ResolveSelection("")
	if err != nil {
		t.Fatal(err)
	}
	plan, err := LoadModelPlan()
	if err != nil {
		t.Fatal(err)
	}
	models, _ := ResolveModels("AUTO", plan)
	defs := all.Selected(cat)
	var mu sync.Mutex
	again := map[int]int{}
	parallelAgainHook = func(idx int) {
		mu.Lock()
		again[idx]++
		mu.Unlock()
	}
	defer func() { parallelAgainHook, parallelOverHook, parallelPromoteHook = nil, nil, nil }()
	// the selection up to defs[last]
	upTo := func(last int) *catalog.Selection {
		in := map[string]bool{}
		for _, sd := range defs[:last+1] {
			in[sd.Definition.Ref] = true
		}
		sel := &catalog.Selection{Mode: all.Mode, Doc: all.Doc}
		for _, k := range all.Keys {
			if in[k.DefinitionRef] {
				sel.Keys = append(sel.Keys, k)
			}
		}
		return sel
	}
	promotedFirst, doomed := 0, 0
	for cn, mk := range clusters {
		oc := mk()
		run := func(sel *catalog.Selection, workers int) []string {
			opt := Options{Models: models, MaxCandidates: 256, Started: time.Now(), ModelPlan: plan, Workers: workers,
				EvidenceBudget: 1, EvidenceBorrowMax: 1 << 30}
			r, err := Execute(context.Background(), oc, cat, sel, opt)
			if err != nil {
				t.Fatal(err)
			}
			return runSignature(r)
		}
		parallelOverHook, parallelPromoteHook = nil, nil
		mu.Lock()
		again = map[int]int{}
		mu.Unlock()
		run(all, 2)
		var lasts []int
		mu.Lock()
		for idx := range again {
			if idx > 0 {
				lasts = append(lasts, idx)
			}
		}
		mu.Unlock()
		sort.Ints(lasts)
		for _, last := range lasts {
			sel := upTo(last)
			seq := run(sel, 1)
			for wait := 1; wait <= len(defs[last].PathIDs); wait++ { // the path start that waits
				started, promoted := make(chan struct{}), make(chan struct{})
				var once sync.Once
				calls := 0
				parallelOverHook = func(idx int) bool {
					switch idx {
					case last - 1:
						<-started // the last job is taken while the one before it runs
					case last:
						mu.Lock()
						calls++
						c := calls
						mu.Unlock()
						if c == 1 {
							once.Do(func() { close(started) })
						}
						if c == wait {
							select {
							case <-promoted:
							case <-time.After(10 * time.Second):
							}
						}
					}
					return false
				}
				parallelPromoteHook = func(idx int) {
					if idx == last {
						close(promoted)
					}
				}
				mu.Lock()
				again = map[int]int{}
				mu.Unlock()
				name := fmt.Sprintf("%s/%s promoted at path start %d", cn, defs[last].Definition.ID, wait)
				diffSignatures(t, name, seq, run(sel, 2))
				mu.Lock()
				n := again[last]
				mu.Unlock()
				switch {
				case n > 1:
					t.Errorf("%s: evaluated again %d times", name, n)
				case wait == 1 && n != 0:
					t.Errorf("%s: evaluated again for its budget", name)
				case wait == 1:
					promotedFirst++
				case n == 1:
					doomed++
				}
				t.Logf("%s: evaluated again %d", name, n)
			}
		}
	}
	t.Logf("promoted before the first run %d, ended by a run that differs %d", promotedFirst, doomed)
	if promotedFirst == 0 {
		t.Error("the cases must promote a job before its first run")
	}
}

// A promoted evaluation books the pool as the sequential order does: runs
// finished before the promotion are checked then, a run borrowed
// speculatively and settled after it is checked at its settling, and the
// runs after it borrow exactly. A run that would differ dooms the evaluation.
func TestJobBudgetPromotion(t *testing.T) {
	opt := Options{EvidenceBudget: 100, EvidenceBorrowMax: 1000}
	// retained 300 (two witnesses, the second at 150): same under budgets
	// above 150
	wide := func() *ModelRun {
		mr := &ModelRun{}
		mr.retainedBytes = 150
		mr.witnessWithinBudget(1100)
		mr.retainedBytes = 300
		return mr
	}
	narrow := &ModelRun{retainedBytes: 50} // decided nothing under the budget
	// sequential: pool 120, narrow (+50 -> 170), wide borrows 170/1 = 170
	// (budget 270 > 150: the same)
	b := &jobBudget{}
	if got := b.borrow(opt, 2); got != 1000 {
		t.Fatalf("speculative borrow %d", got)
	}
	b.settle(opt, narrow, true, 2)
	b.borrow(opt, 1) // wide borrows speculatively; promoted while it runs
	b.promote(opt, 120)
	if b.doomed || b.exact == nil || b.exact.avail != 170 {
		t.Fatalf("promotion after narrow: %+v", b)
	}
	b.settle(opt, wide(), true, 1)
	if b.doomed || b.exact.avail != 0 {
		t.Fatalf("wide fits the exact lending (170): %+v %+v", b, b.exact)
	}
	if got := b.borrow(opt, 1); got != 0 {
		t.Fatalf("exact borrow after the pool is used: %d", got)
	}
	// the same with a pool of 0: wide borrows 50 (budget 150, not above
	// 150): it would differ
	b = &jobBudget{}
	b.borrow(opt, 2)
	b.settle(opt, narrow, true, 2)
	b.borrow(opt, 1)
	b.promote(opt, 0)
	b.settle(opt, wide(), true, 1)
	if !b.isDoomed() || b.exact != nil {
		t.Fatalf("a speculative run settled after the promotion that differs dooms it: %+v", b)
	}
	// finished before the promotion
	b = &jobBudget{}
	b.borrow(opt, 1)
	b.settle(opt, wide(), true, 1)
	b.promote(opt, 0)
	if !b.isDoomed() {
		t.Fatal("a finished run that differs dooms the promotion")
	}
	// a reused run (not evaluated) is booked, not checked
	b = &jobBudget{}
	b.settle(opt, wide(), false, 1)
	b.promote(opt, 0)
	if b.isDoomed() || b.exact.avail != 0 {
		t.Fatalf("a reused run is booked: %+v", b)
	}
}

// The budgets a run notes are those under which its retention decisions
// come out the same.
func TestSameUnderBudget(t *testing.T) {
	mr := &ModelRun{}
	mr.retainedBytes = 100
	if !mr.witnessWithinBudget(1000) { // retained at 100: any budget above 100
		t.Fatal("within budget")
	}
	mr.retainedBytes = 600
	if mr.witnessWithinBudget(500) { // refused at 600: any budget up to 600
		t.Fatal("over budget")
	}
	for b, want := range map[int64]bool{100: false, 101: true, 600: true, 601: false, 0: false} {
		if got := mr.sameUnderBudget(b); got != want {
			t.Errorf("budget %d: %v, want %v", b, got, want)
		}
	}
	if !(&ModelRun{}).sameUnderBudget(1) {
		t.Error("a run that checked no budget decides the same under any")
	}
}
