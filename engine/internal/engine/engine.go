// Package engine plans and evaluates selected scenario paths per model and
// candidate, and aggregates path, model and definition results.
package engine

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
	"github.com/kubeseek-project/kubeseek/engine/internal/catalog"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
	"github.com/kubeseek-project/kubeseek/engine/internal/native"
)

// Options configure one run.
type Options struct {
	Models         []ModelProfile
	MaxCandidates  int
	EvaluationMode string
	ExecutionKind  string
	SearchPolicy   string // DISTINCT_RELATIONS
	ModelPlan      *ModelPlan
	// Native is the verified local evaluator registry (--native-registry).
	Native *native.Registry
	// RetainAll keeps non-witness candidate traces (full reports) up to
	// EvidenceBudget bytes per path and model.
	RetainAll      bool
	EvidenceBudget int64
	// EvidenceBorrowMax bounds what a run may retain of witnesses beyond
	// EvidenceBudget from the shares earlier runs left unused (evidence
	// carryover); 0 turns the carryover off.
	EvidenceBorrowMax int64
	// NoRBACClassWidening turns off the namespace- and name-independent
	// RBAC refutation classes; the default is on. Every candidate is
	// still evaluated either way: the classes only decide which F
	// candidates count as attempts.
	NoRBACClassWidening bool
	// Search selects the candidate search: SearchGraph (default, the
	// stepwise state graph) or SearchEnumerate (whole-assignment
	// enumeration, kept for differential verification).
	Search string
	// NoPrefixSharing turns off step-prefix sharing between paths.
	NoPrefixSharing bool
	// NoEarlyAbandon computes the last step of a shared prefix to the end
	// before its work bound is checked (the group abandons the same
	// prefixes either way; kept for comparison).
	NoEarlyAbandon bool
	// NoObjectAbstraction turns off the attacker-object abstraction
	// (attacker-created objects keyed up to fresh names and workload kind).
	NoObjectAbstraction bool
	// NoTFirst turns off the T-only search first (then stop at the first
	// U lineage when T is impossible).
	NoTFirst bool
	// NoModelReuse turns off model reuse (a path's run under one model
	// reused for the next model when it read nothing that differs between
	// them).
	NoModelReuse bool
	// The reductions that rest on a value not being read by a decision can be
	// turned off one by one to compare verdicts:
	// NoFieldReads turns off field reads (a dotted DependsOn narrows to the
	// reads of one request field), NoShapeOnly shape-only proposals
	// (proposals asked for their request shape leave body-only inputs
	// unresolved), NoRowSharing row sharing (hint-free sources and
	// hypothetical-state overlays) and NoQueryGate the start gate on
	// permission query shapes.
	NoFieldReads, NoShapeOnly, NoRowSharing, NoQueryGate bool
	// MemoryGuard is the Go-held memory (bytes) past which the path being
	// evaluated is stopped as RESOURCE_LIMIT (memory guard); 0 turns it off.
	MemoryGuard int64
	// Workers evaluates up to this many definitions at a time (parallel.go);
	// 0 or 1 evaluates them in order. The report is the same either way.
	Workers  int
	Progress func(event map[string]any)
	Started  time.Time
	// examples bounds the relations' example paths the run keeps
	// (examplepath.go), set by Execute
	examples *exampleRoom
}

// Candidate is one evaluated choice assignment.
type Candidate struct {
	Index          int
	Choices        map[string]any
	Result         *evaluate.Result
	Calcs          []Calc
	Steps          []StepTrace
	LineageID      string
	RelationshipID string
	Model          ModelProfile
	// Lineages is the number of choice lineages this candidate represents
	// (lineages merged into one state, counted per start class for a
	// witness); 1 under enumeration.
	Lineages uint64
}

// Witness reports whether the candidate is a complete positive.
func (c *Candidate) Witness() bool { return c.Result.Value == evaluate.True }

// ModelRun is the result of one path under one model.
type ModelRun struct {
	Profile             ModelProfile
	Attempts            int
	EnumerationComplete bool
	StoppedOnWitness    bool
	Result              *evaluate.Result
	Candidates          []*Candidate
	UnresolvedCount     int
	BudgetExhausted     bool
	Canceled            bool
	// Dropped counts evaluated candidates whose trace was not retained.
	Dropped          int
	DroppedWitnesses int
	// Covered counts queued candidates refuted by an equivalent candidate
	// without being evaluated (refutation cover).
	Covered int
	// WitnessLineages counts the true lineages (merged counts under the
	// graph search; the witness candidates under enumeration). States counts
	// the distinct merged states the graph search expanded; SharedSteps the
	// steps whose reached states were reused from another path (prefix
	// sharing).
	WitnessLineages uint64
	States          int
	SharedSteps     int
	// USaturated counts U-prefix states not expanded once a lineage had
	// finished U (U saturation: they cannot change the path value).
	USaturated int
	// Budget as exploration order: DeferredRounds counts the
	// batches of deferred assignments expanded after the rest of the search,
	// DeferredExpanded the assignments they took, DeferredLeft those left
	// unsearched because the path value was decided first (or the search
	// stopped).
	DeferredRounds   int
	DeferredExpanded int
	DeferredLeft     int
	// Phase names how the T-first search decided (T_WITNESS, T_IMPOSSIBLE,
	// T_SEARCH_UNFINISHED_FULL); TOnlyAttempts are the T-only search's.
	Phase         string
	TOnlyAttempts int
	// TImpossibleBy names the step, check and unproduced source that make
	// T impossible on every lineage (T_IMPOSSIBLE_STATIC).
	TImpossibleBy string
	// ReusedFrom names the model whose run this is, relabeled (model reuse).
	ReusedFrom string
	// MemoryLimited: the memory guard stopped (or did not start) this run;
	// Canceled is then true as well.
	MemoryLimited bool
	// Connections counts the witnesses of each semantic connection
	// (every witness with a trace, retained or not); DuplicateWitnesses are
	// witnesses not retained because retained ones show all their
	// connections; UnverifiableWitnesses counts projections that cannot be
	// rebuilt. shown: the connections the retained witnesses show.
	Connections           map[string]int
	DuplicateWitnesses    int
	UnverifiableWitnesses int
	// UntracedWitnesses: true lineages merged past maxWitnessReps, kept
	// without a trace (their connections are unknown); part of
	// DroppedWitnesses
	UntracedWitnesses int
	// FixGroups (fix points, fixpoints.go): every witness with a trace by
	// the settings it rests on (signature: the sorted enabler keys)
	FixGroups map[string]*FixGroup
	// rel (relations.go): the (start, target) relations of every true
	// witness and untraced lineage
	rel *relRun
	// chain (identitychain.go): the state edges of the same witnesses and lineages
	chain *chainRun
	// UCauses: finished U lineages (and search limits) by the
	// step, check and leaf reason that first made the lineage U
	// ("<step>|<check>|<status>:<reason>").
	UCauses map[string]uint64
	// ULimits: search limits met by a run whose U the input decided (a
	// lineage finished U on the input); they did not make the model U and
	// are kept apart from UCauses
	ULimits map[string]uint64
	// UCombos: the start and goal of U lineages the search
	// merged into a representative or left unexpanded once the path was U,
	// in recording order, at most maxUCombos; UCombosOmitted counts the
	// lineages past the cap
	UCombos        []*UCombo
	UCombosOmitted uint64
	uComboIdx      map[string]int
	shown          map[string]int // connection ID -> retained witnesses showing it
	witnesses      int
	retainedBytes  int64
	// kept: retained witnesses that are not a fix group's example, which a
	// witness of a higher priority may displace (evidencepool.go)
	kept []keptWitness
	// diagBytes: of retainedBytes, traces that are not true; diagKept the
	// ones that may give way to a witness (diagMovable bytes), diagGaveWay
	// whether some did (evidencepool.go)
	diagBytes, diagMovable int64
	diagKept               []diagTrace
	diagGaveWay            bool
	// budgetAbove/budgetAtMost: the witness budgets under which every
	// retention decision of this run comes out the same (parallel runs,
	// parallel.go): budget > budgetAbove and budget <= budgetAtMost (0: no
	// decision was refused by the budget)
	budgetAbove, budgetAtMost    int64
	budgetChecked, budgetRefused bool
}

// witnessWithinBudget is withinBudget for a new-connection witness, noting
// the budgets that would decide the same.
func (mr *ModelRun) witnessWithinBudget(budget int64) bool {
	return mr.witnessWithinBudgetAt(mr.retainedBytes, budget)
}

// witnessWithinBudgetAt is witnessWithinBudget for a run that retained used
// bytes.
func (mr *ModelRun) witnessWithinBudgetAt(used, budget int64) bool {
	ok := withinBudget(used, budget)
	if budget <= 0 {
		return ok
	}
	switch {
	case ok && (!mr.budgetChecked || used > mr.budgetAbove):
		mr.budgetAbove = used
	case !ok && (!mr.budgetRefused || used < mr.budgetAtMost):
		mr.budgetAtMost, mr.budgetRefused = used, true
	}
	if ok {
		mr.budgetChecked = true
	}
	return ok
}

// sameUnderBudget reports whether the run decides every retention the same
// under the witness budget b (a positive budget; 0 is unlimited).
func (mr *ModelRun) sameUnderBudget(b int64) bool {
	if b <= 0 {
		return !mr.budgetRefused
	}
	if mr.budgetChecked && b <= mr.budgetAbove {
		return false
	}
	return !mr.budgetRefused || b <= mr.budgetAtMost
}

// UCombo is one start and goal of U lineages: the source and
// target of the lineage's semantic connection projection (nil when the
// lineage did not bind them), how far it got and why it stayed U.
type UCombo struct {
	Source, Target any
	Status, Reason string
	// Basis: FINISHED_LINEAGE (a finished U lineage), MERGED_LINEAGE (a U
	// lineage merged into another state's representative, valued on the
	// representative's continuation), NOT_EXPANDED (a U-prefix state not
	// searched further once the path value was U)
	Basis    string
	Steps    int // steps evaluated
	Lineages uint64
}

// PathRun is the result of one selected path.
type PathRun struct {
	Decl                catalog.PathDecl
	Models              []*ModelRun
	Result              *evaluate.Result
	Attempts            int
	EnumerationComplete bool
	StoppedOnWitness    bool
	// Fixes is the path's fix plan (fixpoints.go), made when the path ends;
	// nil without witnesses
	Fixes *FixPlan
	// Relations is the path's (start, target) relations (relations.go),
	// made with Fixes; nil without witnesses
	Relations *RelationPlan
	// Chain is the path's state edges and start states (identitychain.go), made
	// with Fixes; nil without witnesses
	Chain *ChainPlan
}

// DefinitionRun is the result of one selected definition.
type DefinitionRun struct {
	Selected     *catalog.SelectedDefinition
	Paths        []*PathRun
	Result       *evaluate.Result
	VerdictScope string
}

// Run is the outcome of a whole run.
type Run struct {
	Context     *observation.Context
	Definitions []*DefinitionRun
	TotalPaths  int
	// Virtual: the self grants of the identity chains (identityvirtual.go);
	// VirtualUnresolved: some could not be decided
	Virtual           []*VirtualIdentity
	VirtualUnresolved bool
}

// ErrCanceled is returned when the context ends before completion.
var ErrCanceled = errors.New("run_canceled")

// Execute evaluates every selected path in selection order.
func Execute(ctx context.Context, oc *observation.Context, cat *catalog.Catalog, sel *catalog.Selection, opt Options) (*Run, error) {
	if opt.MaxCandidates <= 0 {
		opt.MaxCandidates = 256
	}
	if opt.SearchPolicy == "" {
		opt.SearchPolicy = "DISTINCT_RELATIONS"
	}
	run := &Run{Context: oc, TotalPaths: len(sel.Keys)}
	completed := 0
	// stamp records when an event happened; deliver hands it to the
	// progress log, counting the completed paths in selection order
	stamp := func(ev map[string]any) map[string]any {
		ev["elapsed_seconds"] = wire.Float(time.Since(opt.Started).Seconds())
		return ev
	}
	deliver := func(ev map[string]any) {
		if ev["phase"] == "path_completed" {
			completed++
		}
		if opt.Progress != nil {
			ev["completed_paths"] = completed
			ev["total_paths"] = run.TotalPaths
			opt.Progress(ev)
		}
	}
	emit := func(ev map[string]any) { deliver(stamp(ev)) }
	emit(map[string]any{"phase": "run_started"})
	guard := startMemGuard(opt.MemoryGuard)
	defer guard.close()
	pool := &evidencePool{} // base shares finished runs left unused
	opt.examples = &exampleRoom{}
	selected := sel.Selected(cat)
	if opt.Workers > 1 && len(selected) > 1 {
		if _, err := executeParallel(ctx, oc, selected, opt, run, guard, pool, stamp, deliver); err != nil {
			return nil, err
		}
	} else {
		for _, sd := range selected {
			dr, err := runDefinition(ctx, oc, sd, opt, sequentialEnv(opt, guard, pool, emit))
			if err != nil {
				return nil, err
			}
			opt.examples.admit(dr)
			run.Definitions = append(run.Definitions, dr)
		}
	}
	if err := evaluateVirtual(ctx, run, selected, opt); err != nil {
		return nil, err
	}
	return run, nil
}

// defEnv is how one definition's evaluation reaches the run: its progress
// events, the evidence pool and the memory guard.
type defEnv struct {
	emit   func(ev map[string]any)
	borrow func(modelsLeft int) int64
	settle func(mr *ModelRun, evaluated bool, modelsLeft int)
	// guard: the per-path memory guard of a sequential run (nil in a
	// parallel job, whose context the guard cancels as a whole)
	guard *memGuard
	// abortOnLimit: a parallel job ends when the guard stops it (jobStop);
	// startCheck, before each path, ends it where a sequential run could
	// skip the path because memory is over the limit (parallel.go)
	abortOnLimit bool
	startCheck   func() error
}

func sequentialEnv(opt Options, guard *memGuard, pool *evidencePool, emit func(map[string]any)) defEnv {
	return defEnv{emit: emit, guard: guard,
		borrow: func(left int) int64 { return pool.borrow(opt, left) },
		settle: func(mr *ModelRun, _ bool, _ int) { pool.settle(opt, mr) }}
}

// errJobLimited ends a parallel job the memory guard stopped as the
// earliest running job (it is evaluated again alone); errJobPressure one
// stopped to make room for an earlier job (it is evaluated again later).
var (
	errJobLimited  = errors.New("parallel_job_memory_limited")
	errJobPressure = errors.New("parallel_job_memory_pressure")
)

// runDefinition evaluates the selected paths of one definition in order.
func runDefinition(ctx context.Context, oc *observation.Context, sd *catalog.SelectedDefinition, opt Options, env defEnv) (*DefinitionRun, error) {
	dr := &DefinitionRun{Selected: sd}
	share := newShareCache()
	guard := env.guard
	order := boundModels(opt.Models, opt)
	negated := hasNegation(sd.Definition.Doc)
	for _, pid := range sd.PathIDs {
		if err := ctx.Err(); err != nil {
			if stop := jobStop(ctx); env.abortOnLimit && stop != nil {
				return nil, stop
			}
			return nil, fmt.Errorf("%w: %v", ErrCanceled, err)
		}
		if env.startCheck != nil {
			if err := env.startCheck(); err != nil {
				return nil, err
			}
		}
		decl, _ := sd.Definition.Path(pid)
		env.emit(map[string]any{"phase": "path_started", "definition_ref": sd.Definition.Ref, "path_id": pid})
		pr := &PathRun{Decl: decl, EnumerationComplete: true}
		var modelResults []*evaluate.Result
		var prev *pathEval
		var prevRun *ModelRun
		// the path runs under its own context, which the memory
		// guard cancels (the run's context still ends the whole run)
		pctx, cancel := context.WithCancelCause(ctx)
		skip := guard.over()
		guard.watch(cancel)
		runs := make([]*ModelRun, len(opt.Models))
		for pos, mi := range order {
			m := opt.Models[mi]
			ev := map[string]any{"phase": "model_started", "definition_ref": sd.Definition.Ref, "path_id": pid, "model_id": m.ID}
			var mr *ModelRun
			evaluated := false
			switch {
			case skip:
				ev["memory_limited"] = true
				env.emit(ev)
				mr = memoryLimitedRun(m)
			case prev != nil && prev.reusableFor(m, prevRun):
				ev["reused_from"] = prev.model.ID
				env.emit(ev)
				mr = prev.relabel(prevRun, m)
			default:
				env.emit(ev)
				pe := &pathEval{ctx: pctx, oc: oc, def: sd.Definition, path: decl, model: m, opt: opt, share: share, selected: sd.PathIDs,
					borrowed: env.borrow(len(opt.Models) - pos)}
				pe.tImpossibleBy = generalBound(prev, prevRun, m, negated)
				mr = pe.evaluate()
				prev, prevRun = pe, mr
				evaluated = true
			}
			env.settle(mr, evaluated, len(opt.Models)-pos)
			runs[mi] = mr
		}
		for _, mr := range runs {
			pr.Models = append(pr.Models, mr)
			pr.Attempts += mr.Attempts
			pr.EnumerationComplete = pr.EnumerationComplete && mr.EnumerationComplete
			pr.StoppedOnWitness = pr.StoppedOnWitness || mr.StoppedOnWitness
			modelResults = append(modelResults, mr.Result)
		}
		guard.watch(nil)
		limited := skip || memoryLimited(pctx)
		stop := jobStop(pctx)
		cancel(nil)
		if env.abortOnLimit && stop != nil {
			return nil, stop
		}
		pr.Result = evaluate.Combine(modelResults, false, nil)
		finishFixes(pr)
		if oc != nil {
			markTargetInfra(pr.Relations, oc.Snapshot)
		}
		share.release(pid)
		if limited {
			// the stopped path's shared prefixes are unfinished: the
			// definition's later paths compute their own; its states
			// go back to the OS before the next path
			share = newShareCache()
			guard.release()
		}
		dr.Paths = append(dr.Paths, pr)
		env.emit(map[string]any{"phase": "path_completed", "definition_ref": sd.Definition.Ref, "path_id": pid, "$path": pr})
	}
	dr.Result, dr.VerdictScope = definitionResult(dr)
	return dr, nil
}

// definitionResult evaluates the authored goal, or the ANY of the selected
// paths when the definition has no goal expression. Unselected paths are
// never treated as false.
func definitionResult(dr *DefinitionRun) (*evaluate.Result, string) {
	byID := map[string]*PathRun{}
	for _, p := range dr.Paths {
		byID[p.Decl.ID] = p
	}
	goal, _ := dr.Selected.Definition.Doc["goal"].(map[string]any)
	pot, _ := goal["potential"].(map[string]any)
	if expr, ok := pot["expression"]; ok && expr != nil {
		return goalExpr(expr, byID), "AUTHORED_GOAL"
	}
	var kids []*evaluate.Result
	for _, p := range dr.Paths {
		kids = append(kids, p.Result)
	}
	return evaluate.Combine(kids, false, nil), "SELECTED_PATHS"
}

func goalExpr(expr any, paths map[string]*PathRun) *evaluate.Result {
	m, ok := expr.(map[string]any)
	if !ok {
		return evaluate.Unresolved(evaluate.StatusInputInvalid, "goal_expression_invalid", nil)
	}
	sub := func(v any) []evaluate.Lazy {
		list, _ := v.([]any)
		var out []evaluate.Lazy
		for _, e := range list {
			e := e
			out = append(out, evaluate.Lazy{Eval: func() *evaluate.Result { return goalExpr(e, paths) }, Expression: e})
		}
		return out
	}
	switch {
	case m["path_result"] != nil:
		id, _ := m["path_result"].(string)
		if p, ok := paths[id]; ok {
			return p.Result
		}
		return evaluate.Unresolved(evaluate.StatusInputMissing, "path_not_selected:"+id, nil)
	case m["any"] != nil:
		return evaluate.Any(sub(m["any"]))
	case m["all"] != nil:
		return evaluate.All(sub(m["all"]))
	case m["not"] != nil:
		return negate(goalExpr(m["not"], paths))
	}
	return evaluate.Unresolved(evaluate.StatusEngineUnsupported, "goal_expression_form_unsupported", nil)
}

// Search strategies.
const (
	SearchGraph     = "graph"
	SearchEnumerate = "enumerate"
)

func (e *pathEval) evaluate() *ModelRun {
	if e.opt.Search == SearchEnumerate {
		mr := e.evaluateQueue([]map[string]any{{}})
		for _, c := range mr.Candidates {
			c.Lineages = 1
			if c.Witness() {
				mr.WitnessLineages++
			}
		}
		mr.WitnessLineages += uint64(mr.DroppedWitnesses + mr.DuplicateWitnesses)
		return mr
	}
	return e.evaluateGraph()
}

// evaluateQueue evaluates candidates from an initial queue of choice sets.
func (e *pathEval) evaluateQueue(initial []map[string]any) *ModelRun {
	queue := make([]pendingChoice, len(initial))
	for i, m := range initial {
		queue[i] = pendingChoice{base: m}
	}
	mr := &ModelRun{Profile: e.model, EnumerationComplete: true}
	var results []*evaluate.Result
	var covers coverSet
	refutedKeys := map[string]bool{}
	dequeued := 0
	idx := 0
	for len(queue) > 0 {
		if mr.Attempts >= e.opt.MaxCandidates {
			mr.BudgetExhausted = true
			mr.EnumerationComplete = false
			break
		}
		if e.ctx.Err() != nil {
			mr.Canceled = true
			mr.EnumerationComplete = false
			break
		}
		choices := queue[0].choices()
		queue[0] = pendingChoice{}
		queue = queue[1:]
		if covers.covered(choices, e.digestOf) {
			// an evaluated candidate already refuted every assignment
			// that agrees with it on the reads of its refuting check; this
			// one and every candidate it would spawn are F
			mr.Covered++
			results = append(results, evaluate.Decided(false, "refuted_by_equivalent_candidate", nil))
			continue
		}
		if dequeued >= 32*e.opt.MaxCandidates {
			// equivalent candidates are not attempts, but the work stays bounded
			mr.BudgetExhausted = true
			mr.EnumerationComplete = false
			break
		}
		dequeued++
		mr.Attempts++ // counted right after the candidate is taken from the queue
		// choices is a copy of its own (pendingChoice.choices)
		c := &candidateRun{e: e, choices: choices, stepOut: map[string]map[string]any{}}
		res := e.evalCandidate(c)
		if res.Value == evaluate.False {
			covers.add(c, res)
			// value equivalence: refuted by the same check with the
			// same decided-on arguments as an earlier candidate — the same
			// refutation class, not a new attempt
			if d := decidingCheck(res, c.checkReads); d != nil {
				if key, ok := c.checkKeys[d]; ok {
					if refutedKeys[key] {
						mr.Attempts--
						mr.Covered++
					} else {
						refutedKeys[key] = true
					}
				}
			}
		}
		// sibling assignments discovered while binding this candidate
		queue = append(queue, c.siblings...)
		choices = c.choices
		if res.Value == evaluate.Unknown {
			mr.UnresolvedCount++
			mr.EnumerationComplete = false
		}
		// evidence retention: witnesses and the first observed candidate keep
		// their full trace; in full mode further candidates are kept while
		// the per-path-model evidence budget lasts. The others contribute
		// only their value/status/reason to the aggregate.
		firstWitness := res.Value == evaluate.True && mr.witnesses == 0
		newConn := false
		var wc witnessConn
		var fg *FixGroup
		rs := int32(-1)
		var path func() *ExamplePath
		if res.Value == evaluate.True {
			mr.witnesses++
			wch, _ := toWire(choices).(map[string]any)
			wc = e.connectionsOf(wch, c.steps) // the witness's semantic connections
			newConn = mr.noteWitness(wc)
			rs = e.noteRelations(mr, wch, wc, choices["entry"])
			fg = e.noteFixIn(mr, wch, []*evaluate.Result{res}, rs)
			path = e.examplePathOf(wch)
		}
		newFix := res.Value == evaluate.True && fg.Example < 0
		tier := witnessTier(newFix, newConn)
		retain := idx == 0 || firstWitness ||
			(res.Value == evaluate.True && (newFix || newConn) && e.witnessFitsAt(mr, tier)) ||
			e.retainTrace(mr, res.Value)
		if retain && res.Value == evaluate.True {
			mr.retainedWitness(wc)
			mr.retainedRelations(rs, idx, path)
			if fg.Example < 0 {
				fg.Example = idx
				tier = tierFix
			}
		}
		mr.notePaths(rs, path)
		if !retain {
			mr.Dropped++
			if res.Value == evaluate.True {
				if newConn {
					mr.DroppedWitnesses++
				} else {
					mr.DuplicateWitnesses++
				}
			}
			results = append(results, res.WithoutOperands())
			idx++
			continue
		}
		c.steps = finalizeSteps(c.steps)
		size := retainedSize(choices, c)
		if res.Value == evaluate.True {
			dropOps := func(at int) { results[at] = results[at].WithoutOperands() }
			if newConn || firstWitness || newFix {
				e.giveWay(mr, size, dropOps)
			}
			e.displace(mr, tier, dropOps)
			mr.keep(idx, len(results), size, tier, wc, rs)
		}
		mr.retained(res.Value, size, idx > 0, len(mr.Candidates), len(results))
		cand := &Candidate{
			Index: idx, Choices: toWire(choices).(map[string]any), Result: res, Calcs: finalizeCalcs(c.calcs), Steps: c.steps, Model: e.model,
			LineageID: wire.MustDigest(map[string]any{
				"definition_ref": e.def.Ref, "path_id": e.path.ID, "model_id": e.model.ID,
				"choices": toWire(choices), "index": idx, "context_sha256": e.oc.ContextSHA,
			}),
		}
		if res.Value == evaluate.True {
			cand.RelationshipID = wire.MustDigest(map[string]any{
				"definition_ref": e.def.Ref, "path_id": e.path.ID, "choices": toWire(choices),
			})
		}
		mr.Candidates = append(mr.Candidates, cand)
		results = append(results, res)
		idx++
	}

	r := evaluate.Combine(results, false, nil)
	if !mr.EnumerationComplete && r.Value == evaluate.False {
		// an unfinished candidate domain can never prove FALSE
		reason := "candidate_budget_exhausted"
		if mr.Canceled {
			reason = limitReason(e.ctx)
		}
		r = evaluate.Combine(append(results, evaluate.Unresolved(evaluate.StatusResourceLimit, reason, nil)), false, nil)
	}
	mr.MemoryLimited = mr.Canceled && memoryLimited(e.ctx)
	mr.Result = r
	return mr
}

// evalCandidate evaluates steps in order, then the path requirements.
func (e *pathEval) evalCandidate(c *candidateRun) *evaluate.Result {
	if r := c.startRefutation(); r != nil {
		return evaluate.MarkCandidate(evaluate.All([]evaluate.Lazy{evaluate.Of(r)}))
	}
	steps, _ := e.path.Doc["steps"].([]any)
	var ops []evaluate.Lazy
	for _, s := range steps {
		step, _ := s.(map[string]any)
		ops = append(ops, evaluate.Lazy{Eval: func() *evaluate.Result { return c.runStep(step) }, Expression: step})
	}
	req := e.pathRequirement()
	ops = append(ops, evaluate.Lazy{Eval: func() *evaluate.Result {
		s := &actionScope{c: c, checks: map[string]*evaluate.Result{}}
		return s.evalExpr(req)
	}, Expression: req})
	return evaluate.MarkCandidate(evaluate.All(ops))
}

// retainedSize measures what a retained candidate adds to the report: the
// canonical bytes of its choices and resolved step inputs, plus a fixed
// cost per calculation and step reference.
func retainedSize(choices map[string]any, c *candidateRun) int64 {
	n := int64(len(wire.MustCanonical(toWire(choices))))
	for _, s := range c.steps {
		n += int64(len(wire.MustCanonical(s.ResolvedInputs))) + 400
	}
	return n + int64(400*len(c.calcs)) + 600
}
