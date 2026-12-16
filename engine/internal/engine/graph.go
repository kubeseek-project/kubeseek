package engine

import (
	"fmt"
	"os"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/kubeseek-project/kubeseek/contracts/wire"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
	"github.com/kubeseek-project/kubeseek/engine/internal/operators"
)

// Stepwise state graph search.
//
// A candidate of the enumeration is one assignment of every choice of a
// path; the number of candidates is the product of the choice domains of
// all steps. The graph search evaluates the steps in order instead. After
// each step every partial candidate (lineage) is reduced to the values the
// rest of the evaluation can read: the outputs and requests later steps,
// the path requirement and the declared links reference, the entry inputs
// and path bindings they reference, and the hypothetical state (its id).
// Lineages that agree on all of them are one state: the rest of the
// evaluation is a function of exactly those values, so it is evaluated
// once for the state.
//
// The value of a path is ANY over lineages of ALL over their steps and the
// path requirement. Kleene conjunction distributes over disjunction, so a
// state keeps the best prefix value of the lineages merged into it
// (T > U > F); a lineage that is F is finished and never merged. Parts of
// the path requirement are decided inside each lineage as soon as their
// references exist (conjuncts of the top-level ALL, each declared link) and
// folded into that lineage's prefix before it is merged: a requirement is
// never satisfied by mixing two lineages.
//
// A state whose key cannot be formed — an unresolved value among the
// referenced values — is never merged.
//
// T/F/U come from the states; the reported candidates are one
// representative lineage per state and start class, and the number of
// lineages each stands for is counted exactly through the merges.

type refRoot int

const (
	rootConst refRoot = iota
	rootEntry
	rootBinding
	rootStep
	rootStepInput
)

type liveRef struct {
	raw   string
	root  refRoot
	name  string
	parts []string
}

type gconj struct {
	expr    any
	refs    []liveRef
	maxStep int
}

type glink struct {
	decl  map[string]any
	refs  []liveRef
	ready int // the boundary after which both ends exist
}

type gplan struct {
	steps    []map[string]any
	pos      map[string]int
	after    [][]liveRef // after[i]: the static references of steps i+1..n
	conj     []gconj
	linkConj int // the declared_links conjunct, -1 when none
	links    []glink
	bindRefs map[string][]liveRef
	shared   []sharedItem // a shared prefix's links and path-independent conjuncts
	abstract bool         // the attacker-object abstraction holds for the path
}

func (e *pathEval) parseRef(raw string, pos map[string]int) liveRef {
	parts := strings.Split(strings.TrimPrefix(raw, "$"), ".")
	r := liveRef{raw: raw}
	switch {
	case parts[0] == "entry":
		r.root, r.parts = rootEntry, parts[1:]
	case parts[0] == "bindings" && len(parts) >= 2:
		r.root, r.name, r.parts = rootBinding, parts[1], parts[2:]
	case pos[parts[0]] > 0:
		r.root, r.name, r.parts = rootStep, parts[0], parts[1:]
	}
	return r
}

// collectRefs gathers $references. pathOnly keeps only the roots an action
// body resolves at path level (entry inputs and step outputs).
func (e *pathEval) collectRefs(v any, pos map[string]int, pathOnly bool, out map[string]liveRef) {
	switch x := v.(type) {
	case string:
		if !strings.HasPrefix(x, "$") {
			return
		}
		if x == "$entry_requirements" {
			reqs, _ := e.path.Doc["entry_requirements"].([]any)
			for _, r := range reqs {
				e.collectRefs(r, pos, pathOnly, out)
			}
			return
		}
		r := e.parseRef(x, pos)
		if r.root == rootConst || (pathOnly && r.root == rootBinding) {
			return
		}
		out[x] = r
	case map[string]any:
		for _, k := range sortedKeys(x) {
			e.collectRefs(x[k], pos, pathOnly, out)
		}
	case []any:
		for _, y := range x {
			e.collectRefs(y, pos, pathOnly, out)
		}
	}
}

func refList(m map[string]liveRef) []liveRef {
	out := make([]liveRef, 0, len(m))
	for _, k := range sortedKeys(m) {
		out = append(out, m[k])
	}
	return out
}

func (e *pathEval) graphPlan() *gplan {
	p := &gplan{pos: map[string]int{}, linkConj: -1, bindRefs: map[string][]liveRef{}}
	raw, _ := e.path.Doc["steps"].([]any)
	for i, s := range raw {
		step, _ := s.(map[string]any)
		p.steps = append(p.steps, step)
		p.pos[str(step["id"])] = i + 1
	}
	actions, _ := e.def.Doc["actions"].(map[string]any)
	withRefs := make([]map[string]liveRef, len(p.steps)+1)
	for i, step := range p.steps {
		m := map[string]liveRef{}
		e.collectRefs(step["with"], p.pos, false, m)
		// an action body resolves entry inputs and step outputs at path level
		e.collectRefs(actions[str(step["use"])], p.pos, true, m)
		withRefs[i+1] = m
	}
	p.after = make([][]liveRef, len(p.steps)+1)
	acc := map[string]liveRef{}
	for i := len(p.steps); i >= 0; i-- {
		p.after[i] = refList(acc)
		if i >= 1 {
			for k, r := range withRefs[i] {
				acc[k] = r
			}
		}
	}
	// the conjuncts of the requirement: nested ALLs are flattened (Kleene
	// conjunction is associative and commutative in its value)
	var conj []any
	var flatten func(v any)
	flatten = func(v any) {
		if m, ok := v.(map[string]any); ok && len(m) == 1 {
			if list, ok := m["all"].([]any); ok {
				for _, x := range list {
					flatten(x)
				}
				return
			}
		}
		conj = append(conj, v)
	}
	flatten(e.pathRequirement())
	// the declared-links conjunct first: its links are settled one by one
	// inside each lineage (settle), so another conjunct that reads the same
	// links (a condition requiring declared_links: $links, KubeSeek-049 c03)
	// needs only the links still unsettled in the key — a settled link's
	// result is in the key already (keeping every link's
	// references until the end would keep lineages that differ only in
	// earlier steps apart)
	covered := map[string]bool{}
	for ci, c := range conj {
		if m, ok := c.(map[string]any); ok && len(m) == 1 && m["declared_links"] != nil {
			v := m["declared_links"]
			if s, ok := v.(string); ok && s == "$links" {
				v = e.path.Doc["links"]
			}
			if list, ok := v.([]any); ok {
				p.linkConj = ci
				for _, l := range list {
					lm, _ := l.(map[string]any)
					p.links = append(p.links, e.planLink(lm, p.pos))
					covered[linkKey(lm)] = true
				}
				break
			}
		}
	}
	e.linkCover = covered
	defer func() { e.linkCover = nil }()
	for ci, c := range conj {
		if ci == p.linkConj {
			p.conj = append(p.conj, gconj{expr: c})
			continue
		}
		refs := map[string]liveRef{}
		atEnd := e.conjRefs(c, p.pos, refs, map[string]bool{})
		gc := gconj{expr: c, refs: refList(refs)}
		for _, r := range gc.refs {
			if (r.root == rootStep || r.root == rootStepInput) && p.pos[r.name] > gc.maxStep {
				gc.maxStep = p.pos[r.name]
			}
		}
		if atEnd {
			gc.maxStep = len(p.steps)
		}
		p.conj = append(p.conj, gc)
	}
	p.abstract = e.objectAbstractionValid(p.steps)
	decls, _ := e.def.Doc["bindings"].(map[string]any)
	for name, d := range decls {
		refs := map[string]liveRef{}
		e.collectRefs(d, p.pos, false, refs)
		p.bindRefs[name] = refList(refs)
	}
	return p
}

// conjRefs collects what a requirement conjunct reads, following the
// definition conditions it names. It reports true when the conjunct reads
// declared links (or anything whose step is not visible in a reference):
// it is then decided after the last step only.
func (e *pathEval) conjRefs(v any, pos map[string]int, out map[string]liveRef, seen map[string]bool) bool {
	atEnd := false
	addLinks := func(list any) {
		if s, ok := list.(string); ok && s == "$links" {
			list = e.path.Doc["links"]
		}
		l, _ := list.([]any)
		for _, x := range l {
			lm, _ := x.(map[string]any)
			if e.linkCover[linkKey(lm)] {
				continue // a link of the path's own declared links (settled in the lineage)
			}
			for _, r := range e.planLink(lm, pos).refs {
				out[r.raw] = r
			}
		}
	}
	switch x := v.(type) {
	case string:
		if x == "$links" {
			addLinks(x)
			return true
		}
		e.collectRefs(x, pos, false, out)
	case map[string]any:
		if _, ok := x["by_action"]; ok && len(x) == 1 {
			// a path-level requirement has no action: by_action is T
			// whatever it names (condition_not_applicable_to_action)
			return false
		}
		for _, k := range sortedKeys(x) {
			switch k {
			case "declared_links":
				addLinks(x[k])
				atEnd = true
			case "condition":
				id, _ := x[k].(string)
				if seen[id] {
					continue
				}
				seen[id] = true
				conds, _ := e.def.Doc["conditions"].([]any)
				for _, c := range conds {
					cm, _ := c.(map[string]any)
					if cm["id"] == id {
						// a condition over a set's members evaluates the links
						// in each member's context (KubeSeek-053 c05,
						// per_member_context), not the lineage's settled ones
						cover := e.linkCover
						if cm["set_scope"] != nil {
							e.linkCover = nil
						}
						atEnd = e.conjRefs(cm["requires"], pos, out, seen) || atEnd
						atEnd = e.conjRefs(cm["potential_requires"], pos, out, seen) || atEnd
						e.linkCover = cover
					}
				}
			default:
				atEnd = e.conjRefs(x[k], pos, out, seen) || atEnd
			}
		}
	case []any:
		for _, y := range x {
			atEnd = e.conjRefs(y, pos, out, seen) || atEnd
		}
	}
	return atEnd
}

func (e *pathEval) planLink(lm map[string]any, pos map[string]int) glink {
	l := glink{decl: lm}
	from, _ := lm["from"].(string)
	fr := e.parseRef(from, pos)
	if fr.root != rootConst {
		l.refs = append(l.refs, fr)
		if fr.root == rootStep {
			l.ready = pos[fr.name]
		}
	}
	to, _ := lm["to"].(string)
	parts := strings.SplitN(to, ".", 3)
	if len(parts) == 3 && pos[parts[0]] > 0 {
		tr := liveRef{raw: to, name: parts[0]}
		if parts[1] == "inputs" {
			tr.root, tr.parts = rootStepInput, []string{parts[2]}
		} else {
			tr.root, tr.parts = rootStep, []string{parts[1], parts[2]}
		}
		l.refs = append(l.refs, tr)
		if pos[parts[0]] > l.ready {
			l.ready = pos[parts[0]]
		}
	} else {
		// an invalid target is decided (INPUT_INVALID) at the end
		l.ready = len(pos)
	}
	return l
}

// ---- states -------------------------------------------------------------

// gtrace is a materialized lineage (the trace of a reported candidate).
type gtrace struct {
	class   string
	choices map[string]any
	calcs   []Calc
	steps   []StepTrace
	results []*evaluate.Result
}

// witnessRep is a group of true lineages merged into a state whose
// representative is another lineage. node is the merged group as
// it was (never changed afterwards); at* mark where the representative
// was. From there on every merged lineage is evaluated as the
// representative (same key, same evaluation), so its trace is node's trace
// followed by the representative's trace after the mark.
type witnessRep struct {
	node      *gnode
	atChoices map[string]any
	atCalcs   int
	atSteps   int
	atResults int
}

// maxWitnessReps bounds the true lineages a state keeps a trace for; the
// others are counted (tDropped) and reported as not retained.
const maxWitnessReps = 1024

type gnode struct {
	c       *candidateRun
	results []*evaluate.Result // the representative lineage's results
	val     evaluate.Value
	nT, nU  uint64
	class   string            // start class of the representative
	tClass  map[string]uint64 // true lineages per start class
	// reps: the other true lineages of a true state (shared with children,
	// copied before a change); nRep counts the lineages they hold and
	// tDropped the true lineages kept without a trace: nT = 1 + nRep +
	// tDropped
	reps     []witnessRep
	nRep     int
	tDropped uint64
	uExtra   []*evaluate.Result          // prefix results of merged U lineages (other statuses)
	uMembers []uMember                   // U lineages merged into this state (shared, copied before a change)
	pending  []bool                      // conjuncts of the path requirement not yet decided
	links    []*evaluate.Result          // decided declared links
	memo     map[string]*evaluate.Result // shared prefix: decided items by key
	dead     bool
	// uCause: the step, check and leaf reason that first made the
	// representative lineage U (U cause diagnostics)
	uCause string
	// seeds: the starts and targets of the tDropped lineages (relations.go;
	// shared, changed in place only by seedsOwner)
	seeds      *seedSet
	seedsOwner *gnode
}

func rank(v evaluate.Value) int {
	switch v {
	case evaluate.True:
		return 2
	case evaluate.Unknown:
		return 1
	}
	return 0
}

func and(a, b evaluate.Value) evaluate.Value {
	if rank(a) < rank(b) {
		return a
	}
	return b
}

func sat(a, b uint64) uint64 {
	if a+b < a {
		return ^uint64(0)
	}
	return a + b
}

func appendCopy[T any](s []T, x ...T) []T {
	out := make([]T, 0, len(s)+len(x))
	return append(append(out, s...), x...)
}

// apply folds a decided result into the node's prefix.
func (n *gnode) apply(r *evaluate.Result) {
	if r == nil {
		return
	}
	prev := n.val
	n.results = appendCopy(n.results, r) // merged lineages take it from here (witnessRep)
	n.val = and(n.val, r.Value)
	if r.Value != evaluate.True {
		// the merged lineages share this future: their prefixes get it too
		for i, u := range n.uExtra {
			n.uExtra[i] = evaluate.Combine([]*evaluate.Result{u, r}, true, nil)
		}
	}
	switch n.val {
	case evaluate.False:
		n.dead = true
	case evaluate.Unknown:
		if prev == evaluate.True {
			n.nU, n.nT = sat(n.nU, n.nT), 0
			n.tClass, n.reps, n.nRep, n.tDropped = nil, nil, 0, 0
			n.seeds, n.seedsOwner = nil, nil
		}
	}
}

func (n *gnode) prefix() *evaluate.Result { return evaluate.Combine(n.results, true, nil) }

// progress is the number of leading true results of a lineage.
func progress(results []*evaluate.Result) int {
	n := 0
	for _, r := range results {
		if r.Value != evaluate.True {
			break
		}
		n++
	}
	return n
}

// child extends the node with one evaluated assignment of the next step.
func (n *gnode) child(run *candidateRun, r *evaluate.Result) *gnode {
	c := &gnode{c: run, results: n.results, val: n.val, nT: n.nT, nU: n.nU, class: n.class,
		uExtra: append([]*evaluate.Result(nil), n.uExtra...), uMembers: n.uMembers, pending: append([]bool(nil), n.pending...),
		links: append([]*evaluate.Result(nil), n.links...), memo: n.memo, uCause: n.uCause}
	if c.class == "" {
		if e, ok := run.choices["entry"]; ok {
			c.class = startClassOf(e)
		}
	}
	if n.val == evaluate.True {
		c.tClass = map[string]uint64{}
		for k, v := range n.tClass {
			c.tClass[k] = v
		}
		// the merged lineages follow the representative: same key, same
		// evaluation (their traces are rebuilt from it at the leaf)
		c.reps, c.nRep, c.tDropped = n.reps, n.nRep, n.tDropped
		// the seeds are shared: neither changes them in place any more
		c.seeds = n.seeds
		n.seedsOwner = nil
	}
	if n.class == "" && c.class != "" && c.tClass != nil {
		if cnt, ok := c.tClass[""]; ok {
			delete(c.tClass, "")
			c.tClass[c.class] = sat(c.tClass[c.class], cnt)
		}
	}
	c.apply(r)
	return c
}

func (n *gnode) trace() *gtrace {
	return &gtrace{class: n.class, choices: n.c.choices, calcs: n.c.calcs, steps: n.c.steps, results: n.results}
}

// witnessTraces returns the traces of the true lineages n holds: its
// representative, then each merged group in merge order.
func (n *gnode) witnessTraces() []*gtrace {
	var out []*gtrace
	var walk func(x *gnode, tail *gtrace)
	walk = func(x *gnode, tail *gtrace) {
		out = append(out, joinTrace(x.trace(), tail))
		for _, r := range x.reps {
			// what x's representative did after r merged, then the tail
			after := &gtrace{choices: map[string]any{}, calcs: x.c.calcs[r.atCalcs:], steps: x.c.steps[r.atSteps:],
				results: x.results[r.atResults:]}
			for k, v := range x.c.choices {
				if _, had := r.atChoices[k]; !had {
					after.choices[k] = v
				}
			}
			walk(r.node, joinTrace(after, tail))
		}
	}
	walk(n, nil)
	return out
}

// joinTrace is head followed by tail (tail adds only choices head lacks).
func joinTrace(head, tail *gtrace) *gtrace {
	if tail == nil {
		return head
	}
	ch := make(map[string]any, len(head.choices)+len(tail.choices))
	for k, v := range tail.choices {
		ch[k] = v
	}
	for k, v := range head.choices {
		ch[k] = v
	}
	return &gtrace{class: head.class, choices: ch, calcs: appendCopy(head.calcs, tail.calcs...),
		steps: appendCopy(head.steps, tail.steps...), results: appendCopy(head.results, tail.results...)}
}

func addUExtra(list []*evaluate.Result, r *evaluate.Result) []*evaluate.Result {
	for _, u := range list {
		if u.Status == r.Status {
			return list
		}
	}
	if len(list) >= 8 {
		return list
	}
	return append(list, r)
}

// uMember is a U lineage merged into a state. It keeps only
// its start (the entry choice, a shared row) and the leaf status and
// reason that made it U: the goal is bound on the representative's
// continuation, which is the member's too (equal keys), and holding the
// member's choices or result tree would keep whole lineages alive (on test
// cluster B: GC pressure near the memory limit).
type uMember struct {
	entry          any
	status, reason string
	lineages       uint64
}

// maxUMembers bounds the merged U lineages a state keeps by name.
const maxUMembers = 8

// absorbU records the U lineage x (and the U lineages merged into it) as
// members of a, whose representative continues for them.
func (a *gnode) absorbU(x *gnode, xPrefix *evaluate.Result) {
	if len(a.uMembers) >= maxUMembers {
		return
	}
	if x.val == evaluate.False {
		return // x and what merged into it end F
	}
	add := make([]uMember, 0, 1+len(x.uMembers))
	if x.val == evaluate.Unknown && xPrefix != nil {
		leaf := deepestLeaf(xPrefix)
		add = append(add, uMember{entry: x.c.choices["entry"], status: leaf.Status, reason: leaf.Reason, lineages: sat(x.nU, x.nT)})
	}
	add = append(add, x.uMembers...)
	room := maxUMembers - len(a.uMembers)
	if len(add) > room {
		add = add[:room]
	}
	if len(add) > 0 {
		a.uMembers = appendCopy(a.uMembers, add...)
	}
}

// merge folds b into a: both have the same key.
func merge(a, b *gnode) {
	nT, nU := sat(a.nT, b.nT), sat(a.nU, b.nU)
	// among U lineages the one that got furthest represents the state
	further := a.val == evaluate.Unknown && b.val == evaluate.Unknown && progress(b.results) > progress(a.results)
	if rank(b.val) > rank(a.val) || further {
		// b's lineage becomes the representative
		demoted := a.prefix()
		extra := a.uExtra
		aVal := a.val
		old := *a
		*a = *b
		if aVal == evaluate.Unknown {
			a.uExtra = addUExtra(a.uExtra, demoted)
			for _, u := range extra {
				a.uExtra = addUExtra(a.uExtra, u)
			}
		}
		a.absorbU(&old, demoted)
	} else if rank(b.val) == rank(a.val) && a.val == evaluate.True {
		for k, v := range b.tClass {
			a.tClass[k] = sat(a.tClass[k], v)
		}
		// every true lineage keeps its own trace (each may be a
		// different connection), up to maxWitnessReps per state
		if a.nRep+1+b.nRep <= maxWitnessReps {
			a.reps = append(append([]witnessRep(nil), a.reps...), witnessRep{node: b, atChoices: a.c.choices,
				atCalcs: len(a.c.calcs), atSteps: len(a.c.steps), atResults: len(a.results)})
			a.nRep += 1 + b.nRep
			a.tDropped = sat(a.tDropped, b.tDropped)
			carrySeeds(a, b)
		} else {
			a.tDropped = sat(a.tDropped, b.nT)
			// b's lineages keep no trace: their starts and targets are kept
			carrySeeds(a, b)
			seedLineages(a, b)
		}
		a.absorbU(b, nil) // the U lineages merged into b
	} else {
		var bp *evaluate.Result
		if b.val == evaluate.Unknown {
			bp = b.prefix()
			a.uExtra = addUExtra(a.uExtra, bp)
		}
		for _, u := range b.uExtra {
			a.uExtra = addUExtra(a.uExtra, u)
		}
		a.absorbU(b, bp)
	}
	a.nT, a.nU = nT, nU
}

// startClassOf names the kind of start of an entry row: for each entry
// input its kind and the kind, evidence and state of its authentication.
func startClassOf(v any) string {
	m, ok := v.(map[string]any)
	if !ok {
		return "entry:" + reflect.TypeOf(v).String()
	}
	var b strings.Builder
	for _, k := range sortedKeys(m) {
		x, _ := m[k].(map[string]any)
		auth, _ := x["authentication"].(map[string]any)
		b.WriteString(k + "=" + str(x["kind"]) + "/" + str(auth["kind"]) + "/" + str(auth["evidence"]) + "/" + str(auth["state"]) + ";")
	}
	return b.String()
}

// fork copies a lineage for the evaluation of one more step.
func (c *candidateRun) fork() *candidateRun { return c.forkOn(cloneChoices(c.choices)) }

// forkOn is fork with the given choices (owned by the new run).
func (c *candidateRun) forkOn(choices map[string]any) *candidateRun {
	n := &candidateRun{e: c.e, choices: choices, tOnly: c.tOnly}
	n.calcs = c.calcs[:len(c.calcs):len(c.calcs)]
	n.steps = c.steps[:len(c.steps):len(c.steps)]
	n.stepOut = make(map[string]map[string]any, len(c.stepOut)+1)
	for k, v := range c.stepOut {
		n.stepOut[k] = v
	}
	if c.stepIn != nil {
		n.stepIn = make(map[string]map[string]any, len(c.stepIn)+1)
		for k, v := range c.stepIn {
			n.stepIn[k] = v
		}
	}
	if c.inputReads != nil {
		n.inputReads = make(map[string]map[string]string, len(c.inputReads)+4)
		for k, v := range c.inputReads {
			n.inputReads[k] = v
		}
		n.stepReads = make(map[string]map[string]string, len(c.stepReads)+1)
		for k, v := range c.stepReads {
			n.stepReads[k] = v
		}
	}
	return n
}

// ---- search ---------------------------------------------------------------

type graphRun struct {
	e          *pathEval
	p          *gplan
	mr         *ModelRun
	results    []*evaluate.Result
	covers     coverSet
	refuted    map[string]bool
	idx        int
	unique     int
	stopped    bool
	noSettle   bool // a shared prefix decides no requirement part
	uSeen      bool // a lineage finished U (U saturation)
	tOnly      bool // T-only search
	stopOnU    bool // stop at the first finished U lineage
	uDecided   bool // a finished U lineage decided the path (stopOnU)
	resultSeen map[string]bool
	keyCache   map[uintptr]keyEntry
	// comboInputs: projected U lineage inputs and the UCombos they touched
	// (this search only)
	comboInputs map[string][]int
	// deferred: assignments past a state's budget, expanded later while the
	// path is undecided; seen: the states each boundary reached (recorded
	// from the first deferral on); round: 0, then one per deferred batch
	deferred []deferral
	seen     map[int]map[string]evaluate.Value
	round    int
	// shareBound: the work bound of a shared prefix (nil otherwise)
	shareBound *shareBound
	// multi-probe U search (probeCap): probe nesting, assignments
	// evaluated inside probes, and per boundary the states of every
	// completed frontier with the prefix signatures they carried
	probeDepth, probeEvals int
	probeSeen              map[int]map[string]map[string]bool
}

type keyEntry struct {
	ref any
	d   string
	ok  bool
}

type frontier struct {
	nodes []*gnode
	index map[string]int
}

func (f *frontier) add(key string, n *gnode) {
	if i, ok := f.index[key]; ok {
		merge(f.nodes[i], n)
		return
	}
	f.index[key] = len(f.nodes)
	f.nodes = append(f.nodes, n)
}

// Search modes.
const (
	searchFull    = iota // every lineage to the end
	searchTOnly          // only lineages that can still be T; stop at the first T
	searchStopOnU        // T is impossible: stop at the first finished U lineage
)

// evaluateGraph decides the path value: a T-only search either
// finds a witness (T) or proves that no lineage can be T; then a search
// that stops at the first lineage finishing U decides U against F. When the
// T-only search cannot finish within its budget, the full search decides.
func (e *pathEval) evaluateGraph() *ModelRun {
	if e.opt.NoTFirst {
		return e.searchGraph(searchFull)
	}
	if imp, why := e.staticTImpossible(); imp {
		r := e.searchGraph(searchStopOnU)
		r.Phase, r.TImpossibleBy = "T_IMPOSSIBLE_STATIC", why
		return r
	}
	if e.tImpossibleBy != "" {
		r := e.searchGraph(searchStopOnU)
		r.Phase, r.TImpossibleBy = "T_IMPOSSIBLE_BY_MODEL", e.tImpossibleBy
		return r
	}
	t := e.searchGraph(searchTOnly)
	if t.Result.Value == evaluate.True {
		// the T-only search ran on after the first witness: its
		// witnesses are every true lineage within the budget
		t.Phase = "T_WITNESS"
		return t
	}
	var next *ModelRun
	if t.BudgetExhausted || t.Canceled {
		next = e.searchGraph(searchFull)
		next.Phase = "T_SEARCH_UNFINISHED_FULL"
	} else {
		next = e.searchGraph(searchStopOnU)
		next.Phase = "T_IMPOSSIBLE"
	}
	next.Attempts += t.Attempts
	next.Covered += t.Covered
	next.States += t.States
	next.DeferredRounds += t.DeferredRounds
	next.DeferredExpanded += t.DeferredExpanded
	next.TOnlyAttempts = t.Attempts
	return next
}

func (e *pathEval) searchGraph(mode int) *ModelRun {
	g := &graphRun{e: e, p: e.graphPlan(), mr: &ModelRun{Profile: e.model, EnumerationComplete: true}, refuted: map[string]bool{},
		tOnly: mode == searchTOnly, stopOnU: mode == searchStopOnU}
	root := &gnode{c: &candidateRun{e: e, choices: map[string]any{}, stepOut: map[string]map[string]any{}, tOnly: g.tOnly},
		val: evaluate.True, nT: 1, tClass: map[string]uint64{"": 1}, pending: make([]bool, len(g.p.conj)),
		links: make([]*evaluate.Result, len(g.p.links))}
	for i := range root.pending {
		root.pending[i] = true
	}
	start := 1
	var nodes []*gnode
	adopted := false
	for k := e.sharedDepth(); k >= 1 && !adopted; k-- {
		if len(e.group(k)) < 2 {
			continue
		}
		sf := e.sharedFrontier(k)
		if e.reads == nil {
			e.reads = &modelReads{}
		}
		e.reads.merge(sf.reads) // model reuse: computed or not, the prefix decided how this path runs
		if !sf.abandoned {
			nodes = g.adopt(k, sf)
			start, adopted = k+1, true
		}
	}
	if !adopted {
		nodes = g.expand(0, []*gnode{root})
	}
	g.run(start, nodes)
	g.runDeferred()
	return g.result()
}

// run continues the search from the frontier before step from: steps
// from..n, then what is left of the requirement.
func (g *graphRun) run(from int, nodes []*gnode) {
	i := from
	for ; i <= len(g.p.steps) && !g.stopped && len(nodes) > 0; i++ {
		// a probe that decides U leaves the rest of the frontier to expand,
		// which records it without searching it
		nodes = g.probe(i, g.saturate(i, nodes))
		nodes = g.expand(i, g.saturate(i, nodes))
	}
	if g.uDecided {
		// the states the boundary reached before U was decided
		for _, n := range nodes {
			g.noteUnexpanded(i, n)
		}
	}
	if !g.stopped {
		// the requirement left after the last step is cheap: every state
		// is finished, so its representative trace is kept
		g.finish(nodes)
	}
}

// U saturation: once a lineage of the path has finished U, a
// lineage whose prefix is U can only finish U or F and cannot change the
// path value (ANY), so such states are not expanded further. Lineages
// whose prefix is T are always explored to the end.
func (g *graphRun) saturate(i int, nodes []*gnode) []*gnode {
	if !g.uSeen || g.noSettle {
		return nodes
	}
	kept := nodes[:0:0]
	for _, n := range nodes {
		if n.val == evaluate.Unknown {
			g.mr.USaturated++
			g.noteUnexpanded(i, n)
			continue
		}
		kept = append(kept, n)
	}
	return kept
}

// droppedNonT notes a lineage the T-only search drops: an undecided one
// might still be a witness, so the witness enumeration is not complete.
func (g *graphRun) droppedNonT(v evaluate.Value) {
	if v == evaluate.Unknown {
		g.mr.UnresolvedCount++
		g.mr.EnumerationComplete = false
	}
}

// limitU notes a lineage left U by a search budget (RESOURCE_LIMIT). It
// saturates the search like a finished U lineage, except in the stopOnU
// search: there U against F is decided only by a lineage that finishes U on
// the input, and a limit says nothing about the states it did not reach,
// so the other U-prefix states are still searched for one.
func (g *graphRun) limitU() {
	if !g.stopOnU {
		g.uSeen = true
	}
}

// probe evaluates one U-prefix state to the end before the rest of the
// frontier, so a finished U lineage (and saturation) is found early.
func (g *graphRun) probe(i int, nodes []*gnode) []*gnode {
	if g.uSeen || g.noSettle || len(nodes) < 2 {
		return nodes
	}
	if g.multiProbe() {
		return g.probeMany(i, nodes)
	}
	for j, n := range nodes {
		if n.val != evaluate.Unknown && !g.stopOnU {
			continue
		}
		rest := append(append([]*gnode(nil), nodes[:j]...), nodes[j+1:]...)
		g.run(i, []*gnode{n})
		return rest
	}
	return nodes
}

// Multi-probe U search (with probe sharing; on by default).
//
// In the U-against-F search (T is impossible) the path is U as soon as one
// lineage finishes U on the input, whatever the order of the search. The
// probe above pushes one state to the end before the rest of the frontier;
// this keeps probing further states of the frontier, depth-first, while no
// lineage has finished U and the probes have evaluated fewer than probeCap
// assignments (past it the rest of the frontier is searched breadth-first
// without further probes, so the cap bounds work, not soundness).
//
// Probe sharing: a probed subtree is not merged with the rest of the
// frontier, so an equal state reached by another probe or by the
// breadth-first expansion of the rest would be searched again. Each
// completed frontier is remembered per boundary (state key -> the prefix
// signatures its lineages carried: the representative's and every merged
// U lineage's, uExtra). A later lineage with an equal key is not searched
// again only when every prefix signature it carries is already there: the
// future of an equal key is the same, and what a finished lineage
// contributes to the path result - Combine(prefix ++ future) - depends on
// the prefix only through its value, status and assumptions, so it adds no
// result the remembered state does not already produce. A lineage carrying
// a new signature is searched as usual (a merge would have kept it in
// uExtra). The remembered state's future is searched before any equal state
// is met again (the frontier is recorded when complete and run() searches
// it before returning); a search cut by a limit stops the whole search
// (g.stop: EnumerationComplete false, F becomes U RESOURCE_LIMIT in
// result()) or defers assignments to later rounds, which run while the
// path is undecided.
// probeCap bounds the assignments one graph run (path, model, search mode)
// evaluates inside probes. Probing without sharing slows F paths down (a
// probed subtree is searched again by the breadth-first rest): the two go
// together.
//
// At 65536 few runs reach the cap, and the paths that do need about as
// much work with no bound. A smaller cap cuts probes that are still
// finding U lineages and costs time; no bound saves nothing measurable and
// leaves the probe work unbounded.
const probeCap = 65536

func (g *graphRun) multiProbe() bool { return g.stopOnU }

func (g *graphRun) probeMany(i int, nodes []*gnode) []*gnode {
	for j, n := range nodes {
		if j > 0 && (g.stopped || g.uSeen || g.probeEvals >= probeCap || j == len(nodes)-1) {
			return nodes[j:]
		}
		g.probeDepth++
		g.run(i, []*gnode{n})
		g.probeDepth--
	}
	return nil
}

// prefixSig is what a lineage prefix contributes to a finished lineage's
// result: value, status and assumptions (Combine keeps the first unresolved
// status, ENGINE_UNSUPPORTED first, and the union of the assumptions).
func prefixSig(r *evaluate.Result) string {
	as := append([]string(nil), r.Assumptions...)
	sort.Strings(as)
	return r.Value.Letter() + "|" + r.Status + "|" + strings.Join(as, ",")
}

// nodeSigs lists the prefix signatures a state carries.
func nodeSigs(n *gnode) []string {
	out := []string{prefixSig(n.prefix())}
	for _, u := range n.uExtra {
		out = append(out, prefixSig(u))
	}
	return out
}

// probeCovered: an equal state was remembered at boundary i with every
// prefix signature n carries.
func probeCovered(seen map[string]map[string]bool, key string, n *gnode) bool {
	sigs, ok := seen[key]
	if !ok {
		return false
	}
	for _, s := range nodeSigs(n) {
		if !sigs[s] {
			return false
		}
	}
	return true
}

// probeRemember records the states of a completed frontier.
func probeRemember(seen map[string]map[string]bool, f *frontier) {
	for k, ix := range f.index {
		sigs := seen[k]
		if sigs == nil {
			sigs = map[string]bool{}
			seen[k] = sigs
		}
		for _, s := range nodeSigs(f.nodes[ix]) {
			sigs[s] = true
		}
	}
}

func (g *graphRun) stop() {
	g.stopped = true
	g.mr.EnumerationComplete = false
}

// expand evaluates boundary i: the start gate (i == 0) or step i, for every
// state of the frontier and every assignment the step discovers.
func (g *graphRun) expand(i int, nodes []*gnode) []*gnode {
	next := &frontier{index: map[string]int{}}
	g.keyCache = nil // the keyed values are this boundary's
	attempts := 0
	var later []deferral
	for ni, n := range nodes {
		if g.stopped {
			if g.uDecided && i > 0 {
				// U is decided: the states left at this boundary are not
				// searched
				for _, rest := range nodes[ni:] {
					g.noteUnexpanded(i, rest)
				}
			}
			break
		}
		var rest []pendingChoice
		attempts, rest = g.expandState(i, n, []pendingChoice{{base: n.c.choices}}, next)
		if len(rest) > 0 {
			later = append(later, deferral{i: i, n: n, queue: rest})
		}
	}
	g.postpone(i, later, next)
	g.mr.States += len(next.nodes)
	if g.multiProbe() && !g.noSettle && !g.stopped {
		if g.probeSeen == nil {
			g.probeSeen = map[int]map[string]map[string]bool{}
		}
		if g.probeSeen[i] == nil {
			g.probeSeen[i] = map[string]map[string]bool{}
		}
		probeRemember(g.probeSeen[i], next)
	}
	if graphDebug {
		g.debugFrontier(i, next.nodes, attempts)
	}
	return next.nodes
}

// Budget as exploration order.
//
// The per-state budget orders the search: expanding one state
// by one step reaches at most max-candidates distinct states and evaluates
// at most 32 times as many assignments per bucket before the rest of the
// search goes on. The assignments past it are not dropped: they are kept as
// a deferral and expanded once the rest of the search is done, and only
// while the path value is still undecided (no witness; in the U-against-F
// search no lineage finished U). A deferred state gets a fresh budget per
// round, and what is past it is deferred again. A search limit
// (RESOURCE_LIMIT) is then met only when the run's time limit or the memory
// guard stops the search, or the boundary's state guard is passed.
type deferral struct {
	i     int
	n     *gnode
	queue []pendingChoice
}

// expandState expands state n by boundary i from the given assignments; it
// returns the assignments past the state's budget (in queue order).
func (g *graphRun) expandState(i int, n *gnode, queue []pendingChoice, next *frontier) (int, []pendingChoice) {
	attempts := 0
	budget := g.e.opt.MaxCandidates
	// the budget is per state and per value of the entry inputs and path
	// bindings the step binds for the first time: those values are part of
	// the state (their number grows with the cluster, the branching of one
	// state must not)
	children := map[string]map[string]bool{}
	work := map[string]int{}
	spent := map[string]bool{}
	var rest []pendingChoice
	bucketOf := func(ch map[string]any) string {
		var b strings.Builder
		for _, k := range sortedKeys(ch) {
			if k != "entry" && !strings.HasPrefix(k, "path.") {
				continue
			}
			if _, had := n.c.choices[k]; !had {
				b.WriteString(k + "=" + g.e.digestOf(ch[k]) + ";")
			}
		}
		return b.String()
	}
	seen := g.seen[i]
	if g.round == 0 {
		seen = nil // the first round merges states as before
	}
	for len(queue) > 0 {
		if g.e.ctx.Err() != nil {
			g.mr.Canceled = true
			g.stop()
			break
		}
		pc := queue[0]
		ch := pc.choices()
		queue[0] = pendingChoice{}
		queue = queue[1:]
		if i > 0 && g.covers.covered(ch, g.e.digestOf) {
			g.mr.Covered++
			g.addResult(evaluate.Decided(false, "refuted_by_equivalent_candidate", nil))
			continue
		}
		bucket := bucketOf(ch)
		if spent[bucket] {
			rest = append(rest, pc)
			continue
		}
		if i > 0 && (len(children[bucket]) >= budget || work[bucket] >= 32*budget) {
			spent[bucket] = true
			if graphDebug {
				fmt.Fprintf(os.Stderr, "budget %s/%s %s boundary %d round %d: children %d work %d bucket %q\n", g.e.def.ID, g.e.path.ID, g.e.model.ID, i,
					g.round, len(children[bucket]), work[bucket], truncate(bucket, 200))
			}
			// the rest of this state's expansion is deferred, not dropped
			rest = append(rest, pc)
			continue
		}
		if g.probeDepth > 0 {
			g.probeEvals++
		}
		run := n.c.forkOn(ch) // ch is this run's own copy
		var r *evaluate.Result
		if i == 0 {
			r = run.startRefutation()
		} else {
			work[bucket]++
			r = run.runStep(g.p.steps[i-1])
		}
		queue = append(queue, run.siblings...)
		run.siblings = nil
		counted := i > 0
		if g.tOnly && i > 0 && r != nil && r.Value == evaluate.Unknown {
			g.covers.addNonT(run, r) // T-only search: not a witness on these reads
			if graphDebug {
				d := decidingNonT(r, run.checkReads)
				k := deepestReason(r)
				if d == nil {
					k += " (no deciding check)"
				} else {
					k += fmt.Sprintf(" reads=%d", len(run.checkReads[d]))
				}
				debugMu.Lock()
				nonTStats[k]++
				debugMu.Unlock()
			}
		}
		if r != nil && r.Value == evaluate.False {
			if i > 0 {
				g.covers.add(run, r)
			}
			if d := decidingCheck(r, run.checkReads); d != nil {
				if key, ok := run.checkKeys[d]; ok {
					if g.refuted[key] {
						counted = false
					} else {
						g.refuted[key] = true
					}
				}
			}
		}
		if counted {
			attempts++
			g.mr.Attempts++
			if g.shareBound.passedAttempts(g.mr.Attempts) {
				g.stop()
				break
			}
		} else if r != nil && r.Value == evaluate.False {
			// a start-gate refutation or an F of an already counted
			// refutation class
			g.mr.Covered++
		}
		c := n.child(run, r)
		if c.uCause == "" && c.val == evaluate.Unknown && r != nil && r.Value == evaluate.Unknown {
			c.uCause = uCauseOf(stepName(g.p, i), r, run)
		}
		if g.tOnly && c.val != evaluate.True {
			if c.val == evaluate.Unknown {
				g.noteU(c.uCause)
			}
			g.droppedNonT(c.val)
			continue // cannot be a witness
		}
		if c.val != evaluate.True && g.idx > 0 && !g.e.opt.RetainAll {
			// only the first finished lineage and witnesses are reported
			// (findings): a lineage that cannot be a witness keeps no trace
			c.c.calcs, c.c.steps = nil, nil
		}
		if !c.dead && !g.noSettle {
			g.settle(i, c)
		} else if !c.dead {
			g.settleShared(i, c)
		}
		if c.dead {
			g.leaf(c, nil)
			continue
		}
		if g.stopOnU && i == len(g.p.steps) && c.val == evaluate.Unknown && !c.anyPending() {
			// every step ran and every requirement part is decided: this
			// lineage finishes U, which decides the path (T is impossible)
			// unless its U is only a resource limit
			g.leaf(c, nil)
			if g.uDecided {
				break
			}
			continue
		}
		ck := g.key(i, c)
		if v, ok := seen[ck]; ok && (c.val != evaluate.True || v == evaluate.True) {
			// an earlier round reached an equal state and searched it (or
			// left it U saturated, as it would leave this one): this lineage
			// has its future
			g.mr.Covered++
			continue
		}
		if ps := g.probeSeen[i]; ps != nil && probeCovered(ps, ck, c) {
			// an equal state with these prefix signatures was searched
			g.mr.Covered++
			continue
		}
		if children[bucket] == nil {
			children[bucket] = map[string]bool{}
		}
		children[bucket][ck] = true
		next.add(ck, c)
		if g.shareBound.passedStates(i, len(next.nodes)) {
			g.stop()
			break
		}
		if len(next.nodes) > stateGuard*budget {
			g.mr.BudgetExhausted = true
			g.stop()
			break
		}
	}
	return attempts, rest
}

// postpone records the deferrals of boundary i and, from the first
// deferral of the search on, the states each boundary reached: a later
// round does not search an equal state again.
func (g *graphRun) postpone(i int, later []deferral, next *frontier) {
	if len(later) > 0 {
		g.deferred = append(g.deferred, later...)
		if g.seen == nil {
			g.seen = map[int]map[string]evaluate.Value{}
		}
	}
	if g.seen == nil || g.noSettle {
		return
	}
	s := g.seen[i]
	if s == nil {
		s = make(map[string]evaluate.Value, len(next.nodes))
		g.seen[i] = s
	}
	for k, ix := range next.index {
		if v, ok := s[k]; !ok || rank(next.nodes[ix].val) > rank(v) {
			s[k] = next.nodes[ix].val
		}
	}
}

// decided: the path value cannot change any more (a witness decides T; in
// the U-against-F search a lineage that finished U on the input decides U).
func (g *graphRun) decided() bool { return g.uDecided || g.mr.witnesses > 0 }

// runDeferred expands the deferred assignments, oldest boundary first and
// in deferral order, while the path value is undecided.
func (g *graphRun) runDeferred() {
	for len(g.deferred) > 0 && !g.stopped && !g.decided() {
		i := g.deferred[0].i
		var batch, kept []deferral
		for _, d := range g.deferred {
			if d.i == i {
				batch = append(batch, d)
			} else {
				kept = append(kept, d)
			}
		}
		g.deferred = kept
		g.round++
		g.mr.DeferredRounds++
		next := &frontier{index: map[string]int{}}
		g.keyCache = nil
		var later []deferral
		for bi, d := range batch {
			if g.stopped || g.decided() {
				g.deferred = append(g.deferred, batch[bi:]...)
				break
			}
			_, rest := g.expandState(i, d.n, d.queue, next)
			g.mr.DeferredExpanded += len(d.queue) - len(rest)
			if len(rest) > 0 {
				later = append(later, deferral{i: i, n: d.n, queue: rest})
			}
		}
		g.postpone(i, later, next)
		g.mr.States += len(next.nodes)
		if !g.stopped {
			g.run(i+1, next.nodes)
		}
	}
	left := 0
	for _, d := range g.deferred {
		left += len(d.queue)
	}
	g.deferred = nil
	if left > 0 {
		// the path value was decided (or the search stopped) first: these
		// assignments are not searched; the witness enumeration is partial
		g.mr.DeferredLeft += left
		g.mr.BudgetExhausted = true
		g.mr.EnumerationComplete = false
	}
}

var graphDebug = os.Getenv("KUBESEEK_GRAPH_DEBUG") != ""

var nonTStats = map[string]int{}

// debugMu guards the debug counters (parallel jobs write them)
var debugMu sync.Mutex

// stateGuard bounds the states of one boundary to stateGuard x max-candidates.
const stateGuard = 1024

// debugFrontier reports, for a boundary, how many states remain and which
// referenced values tell them apart (development diagnostics).
func (g *graphRun) debugFrontier(i int, nodes []*gnode, attempts int) {
	distinct := map[string]map[string]bool{}
	unique := 0
	unres := map[string]bool{}
	for _, n := range nodes {
		refs := map[string]liveRef{}
		for _, r := range g.p.after[i] {
			refs[r.raw] = r
		}
		for ci, cj := range g.p.conj {
			if len(n.pending) > ci && n.pending[ci] && ci != g.p.linkConj {
				for _, r := range cj.refs {
					refs[r.raw] = r
				}
			}
		}
		for li, l := range g.p.links {
			if len(n.links) > li && n.links[li] == nil {
				for _, r := range l.refs {
					refs[r.raw] = r
				}
			}
		}
		if strings.HasPrefix(g.key(i, n), "!") {
			unique++
		}
		for k, r := range refs {
			d, ok := g.refDigest(n.c, r)
			if !ok {
				d = "<unresolved>"
				if !unres[k] && len(unres) < 3 {
					fmt.Fprintf(os.Stderr, "  unresolved %s = %s\n", k, truncate(string(wire.MustCanonical(toWire(refValue(n.c, r)))), 1500))
				}
				unres[k] = true
			}
			if distinct[k] == nil {
				distinct[k] = map[string]bool{}
			}
			distinct[k][d] = true
		}
	}
	var parts []string
	for _, k := range sortedKeys(distinct) {
		if len(distinct[k]) > 1 {
			parts = append(parts, k+"="+strconv.Itoa(len(distinct[k])))
		}
	}
	debugMu.Lock()
	defer debugMu.Unlock()
	fmt.Fprintf(os.Stderr, "prefilter %v\n", prefilterStats)
	fmt.Fprintf(os.Stderr, "nonT %v\n", nonTStats)
	fmt.Fprintf(os.Stderr, "graph %s/%s %s boundary %d: states %d (unmergeable %d %v) attempts %d varying %v\n", g.e.def.ID, g.e.path.ID, g.e.model.ID, i, len(nodes), unique, sortedKeys(unres), attempts, parts)
}

// chosen reports whether every entry input and path binding a reference
// set reads is already bound in the lineage.
func chosen(c *candidateRun, refs []liveRef) bool {
	for _, r := range refs {
		switch r.root {
		case rootEntry:
			if _, ok := c.choices["entry"]; !ok {
				return false
			}
		case rootBinding:
			if _, ok := c.choices["path."+r.name]; !ok {
				return false
			}
		}
	}
	return true
}

// settle decides the declared links and requirement conjuncts whose
// references exist after boundary i, inside the node's own lineage.
func (g *graphRun) settle(i int, n *gnode) {
	p := g.p
	for li, l := range p.links {
		if n.links[li] == nil && l.ready <= i && chosen(n.c, l.refs) {
			if r := n.c.linkCheck(l.decl); r != nil {
				n.links[li] = r
			} else {
				n.links[li] = linkHolds
			}
		}
	}
	if p.linkConj >= 0 && n.pending[p.linkConj] {
		done := true
		for _, r := range n.links {
			if r == nil {
				done = false
				break
			}
		}
		if done {
			n.pending[p.linkConj] = false
			n.apply(combineLinks(n.links))
			if n.dead {
				return
			}
		}
	}
	for ci, cj := range p.conj {
		if ci == p.linkConj || !n.pending[ci] || cj.maxStep > i || !chosen(n.c, cj.refs) {
			continue
		}
		f := n.c.fork()
		s := &actionScope{c: f, checks: map[string]*evaluate.Result{}}
		r := s.evalExpr(cj.expr)
		if len(f.siblings) > 0 || len(f.choices) != len(n.c.choices) {
			continue // it would bind something new: decided at the end
		}
		n.c = f
		n.pending[ci] = false
		n.apply(r)
		if n.dead {
			return
		}
	}
}

var linkHolds = evaluate.Decided(true, "declared_link_holds", nil)

// combineLinks reproduces declared_links: the first link that does not hold
// decides, in declaration order.
func combineLinks(links []*evaluate.Result) *evaluate.Result {
	// the links are an ALL (Kleene): a broken link decides F even after
	// an undecided one; otherwise the first undecided link
	var undecided *evaluate.Result
	for _, r := range links {
		if r == linkHolds {
			continue
		}
		if r.Value == evaluate.False {
			return r
		}
		if undecided == nil {
			undecided = r
		}
	}
	if undecided != nil {
		return undecided
	}
	return evaluate.Decided(true, "declared_links_hold", map[string]any{"links": len(links)})
}

// key is the merge key of a node after boundary i.
func (g *graphRun) key(i int, n *gnode) string {
	refs := map[string]liveRef{}
	for _, r := range g.p.after[i] {
		refs[r.raw] = r
	}
	for ci, cj := range g.p.conj {
		if n.pending[ci] && ci != g.p.linkConj {
			for _, r := range cj.refs {
				refs[r.raw] = r
			}
		}
	}
	for li, l := range g.p.links {
		if n.links[li] == nil {
			for _, r := range l.refs {
				refs[r.raw] = r
			}
		}
	}
	for _, it := range g.p.shared {
		if _, done := n.memo[it.key]; !done {
			for _, r := range it.refs {
				refs[r.raw] = r
			}
		}
	}
	// a path binding not yet bound is bound later from its declaration
	for changed := true; changed; {
		changed = false
		for _, r := range refs {
			if r.root != rootBinding {
				continue
			}
			if _, ok := n.c.choices["path."+r.name]; ok {
				continue
			}
			for _, d := range g.p.bindRefs[r.name] {
				if _, had := refs[d.raw]; !had {
					refs[d.raw] = d
					changed = true
				}
			}
		}
	}
	var b strings.Builder
	for ci, p := range n.pending {
		if p {
			b.WriteString("c" + strconv.Itoa(ci) + ";")
		}
	}
	for li, r := range n.links {
		if r != nil && r != linkHolds {
			b.WriteString("l" + strconv.Itoa(li) + "=" + r.Value.Letter() + "/" + r.Status + "/" + r.Reason + ";")
		}
	}
	for _, k := range sortedKeys(n.memo) {
		r := n.memo[k]
		b.WriteString("m" + k + "=" + r.Value.Letter() + "/" + r.Status + "/" + r.Reason + ";")
	}
	if g.p.abstract {
		// attacker-created objects are keyed up to fresh names
		// and workload kind
		names := sortedKeys(refs)
		var vals []any
		var idx []int
		marks := make([]string, len(names))
		for i, k := range names {
			v, mark := refLookup(n.c, refs[k])
			if mark != "" {
				marks[i] = mark
				continue
			}
			vals = append(vals, v)
			idx = append(idx, i)
		}
		ds, ok := abstractDigests(n.c, names, vals)
		if !ok {
			g.unique++
			return "!" + strconv.Itoa(g.unique)
		}
		for j, i := range idx {
			marks[i] = ds[j]
		}
		for i, k := range names {
			b.WriteString(k + "=" + marks[i] + ";")
		}
		return b.String()
	}
	for _, k := range sortedKeys(refs) {
		d, ok := g.refDigest(n.c, refs[k])
		if !ok {
			g.unique++
			return "!" + strconv.Itoa(g.unique)
		}
		b.WriteString(k + "=" + d + ";")
	}
	return b.String()
}

// refLookup resolves a live reference without binding anything; mark is
// set for a reference with no value yet.
func refLookup(c *candidateRun, r liveRef) (v any, mark string) {
	switch r.root {
	case rootEntry:
		e, ok := c.choices["entry"]
		if !ok {
			return nil, "$unbound"
		}
		return walkRef(e, r.parts, r.raw), ""
	case rootBinding:
		b, ok := c.choices["path."+r.name]
		if !ok {
			return nil, "$unbound"
		}
		return walkRef(b, r.parts, r.raw), ""
	case rootStep:
		out, ok := c.stepOut[r.name]
		if !ok {
			return nil, "$pending"
		}
		return walkRef(out, r.parts, r.raw), ""
	case rootStepInput:
		in, ok := c.stepIn[r.name]
		if !ok {
			return nil, "$pending"
		}
		x, ok := in[r.parts[0]]
		if !ok {
			return nil, "$absent"
		}
		return x, ""
	}
	return nil, "const"
}

func (g *graphRun) refDigest(c *candidateRun, r liveRef) (string, bool) {
	var v any
	switch r.root {
	case rootEntry:
		e, ok := c.choices["entry"]
		if !ok {
			return "$unbound", true
		}
		v = walkRef(e, r.parts, r.raw)
	case rootBinding:
		b, ok := c.choices["path."+r.name]
		if !ok {
			return "$unbound", true
		}
		v = walkRef(b, r.parts, r.raw)
	case rootStep:
		out, ok := c.stepOut[r.name]
		if !ok {
			return "$pending", true
		}
		v = walkRef(out, r.parts, r.raw)
	case rootStepInput:
		in, ok := c.stepIn[r.name]
		if !ok {
			return "$pending", true
		}
		x, ok := in[r.parts[0]]
		if !ok {
			return "$absent", true
		}
		v = x
	default:
		return "", true
	}
	return g.valueDigest(v)
}

// valueDigest digests a referenced value; false when it holds an unresolved
// part (such a lineage is never merged).
func (g *graphRun) valueDigest(v any) (string, bool) {
	var p uintptr
	switch x := v.(type) {
	case operators.Missing:
		return "", false
	case StateRef:
		return "state:" + x.ID, true
	case map[string]any:
		if x != nil {
			p = reflect.ValueOf(x).Pointer()
		}
	case []any:
		if len(x) > 0 {
			p = reflect.ValueOf(x).Pointer()
		}
	}
	if p != 0 {
		if ke, ok := g.keyCache[p]; ok {
			return ke.d, ke.ok
		}
	}
	w := toWire(v)
	ok := !wireUnresolved(w)
	d := ""
	if ok {
		d = wire.MustDigest(w)
	}
	if p != 0 {
		if g.keyCache == nil {
			g.keyCache = map[uintptr]keyEntry{}
		}
		g.keyCache[p] = keyEntry{ref: v, d: d, ok: ok}
	}
	return d, ok
}

func wireUnresolved(v any) bool {
	switch x := v.(type) {
	case map[string]any:
		if _, ok := x["$unresolved"]; ok && len(x) == 1 {
			return true
		}
		for _, e := range x {
			if wireUnresolved(e) {
				return true
			}
		}
	case []any:
		for _, e := range x {
			if wireUnresolved(e) {
				return true
			}
		}
	}
	return false
}

// finish evaluates what is left of the path requirement for every final
// state; the requirement may still bind path bindings.
func (g *graphRun) finish(nodes []*gnode) {
	dequeued := 0
	for _, n := range nodes {
		queue := []pendingChoice{{base: n.c.choices}}
		for len(queue) > 0 {
			if g.e.ctx.Err() != nil {
				g.mr.Canceled = true
				g.stop()
				return
			}
			if dequeued >= 32*g.e.opt.MaxCandidates {
				g.mr.BudgetExhausted = true
				g.stop()
				return
			}
			dequeued++
			ch := queue[0].choices()
			queue[0] = pendingChoice{}
			queue = queue[1:]
			run := n.c.forkOn(ch)
			var ops []evaluate.Lazy
			for ci, cj := range g.p.conj {
				if !n.pending[ci] {
					continue
				}
				if ci == g.p.linkConj {
					links := append([]*evaluate.Result(nil), n.links...)
					ops = append(ops, evaluate.Lazy{Eval: func() *evaluate.Result {
						for li, l := range g.p.links {
							if links[li] == nil {
								if r := run.linkCheck(l.decl); r != nil {
									links[li] = r
								} else {
									links[li] = linkHolds
								}
							}
						}
						return combineLinks(links)
					}, Expression: cj.expr})
					continue
				}
				expr := cj.expr
				ops = append(ops, evaluate.Lazy{Eval: func() *evaluate.Result {
					s := &actionScope{c: run, checks: map[string]*evaluate.Result{}}
					return s.evalExpr(expr)
				}, Expression: expr})
			}
			var r *evaluate.Result
			if len(ops) > 0 {
				r = evaluate.All(ops)
			}
			queue = append(queue, run.siblings...)
			run.siblings = nil
			leafNode := *n
			leafNode.c = run
			if len(queue) > 0 || len(run.choices) != len(n.c.choices) {
				// the requirement bound a new choice: this lineage alone
				leafNode.tClass = map[string]uint64{}
				for k, v := range n.tClass {
					leafNode.tClass[k] = v
				}
			}
			if r != nil {
				leafNode.uExtra = append([]*evaluate.Result(nil), n.uExtra...)
				leafNode.apply(r) // the merged lineages share it (witnessRep)
			}
			g.leaf(&leafNode, r)
		}
	}
}

// leaf records a finished lineage group.
func (g *graphRun) leaf(n *gnode, last *evaluate.Result) {
	mr := g.mr
	res := evaluate.MarkCandidate(n.prefix())
	results := []*evaluate.Result{res}
	for _, u := range n.uExtra {
		results = append(results, u)
	}
	if res.Value == evaluate.Unknown {
		cause := n.uCause
		if cause == "" {
			cause = "-|-|" + deepestReason(res)
		}
		g.noteU(cause)
		g.noteCombo(n.c.choices, len(g.p.steps), res, "FINISHED_LINEAGE", sat(n.nU, n.nT))
	}
	g.noteMembers(n, len(g.p.steps), "MERGED_LINEAGE")
	for _, r := range results {
		if r.Value == evaluate.Unknown {
			mr.UnresolvedCount++
			mr.EnumerationComplete = false
			switch {
			case !g.stopOnU:
				g.uSeen = true
			case r.Status != evaluate.StatusResourceLimit:
				// T is impossible: one lineage that finishes U on the input
				// decides U
				g.uSeen, g.stopped, g.uDecided = true, true, true
				if graphDebug {
					fmt.Fprintf(os.Stderr, "deciding U lineage %s/%s %s: cause %s\n  choices %s\n  result %s\n", g.e.def.ID, g.e.path.ID, g.e.model.ID,
						n.uCause, truncate(string(wire.MustCanonical(toWire(n.c.choices))), 3000), truncate(describeResult(res, 0), 12000))
				}
			}
		}
	}
	// a witness decides T, but the search goes on: DISTINCT_RELATIONS
	// checks the other connections within the budget and retention policy
	type rep struct {
		tr    *gtrace
		count uint64
	}
	reps := []rep{{tr: n.trace(), count: 1}}
	if n.val == evaluate.True {
		mr.WitnessLineages = sat(mr.WitnessLineages, n.nT)
		reps = reps[:0]
		for _, tr := range n.witnessTraces() {
			reps = append(reps, rep{tr: tr, count: 1})
		}
		if n.tDropped > 0 {
			// true lineages merged without a trace (maxWitnessReps)
			d := n.tDropped
			if d > 1<<30 {
				d = 1 << 30
			}
			mr.DroppedWitnesses += int(d)
			mr.UntracedWitnesses += int(d)
			mr.Dropped += int(d)
			// their relations: the seeds left when they merged (the
			// representative's target is that of a seed merged unbound)
			t, _ := g.e.lastTarget(n.c.choices)
			g.noteSeeds(n, t)
		}
	} else {
		reps[0].count = sat(n.nT, n.nU)
	}
	for ri, rp := range reps {
		r := res
		if ri > 0 {
			r = evaluate.MarkCandidate(evaluate.Combine(rp.tr.results, true, nil))
		}
		firstWitness := r.Value == evaluate.True && mr.witnesses == 0
		newConn := false
		var wc witnessConn
		var fg *FixGroup
		rs := int32(-1)
		var path func() *ExamplePath
		if r.Value == evaluate.True {
			mr.witnesses++
			// the budget goes first to connections not shown yet
			wch, _ := toWire(rp.tr.choices).(map[string]any)
			wc = g.e.connectionsOf(wch, rp.tr.steps)
			newConn = mr.noteWitness(wc)
			rs = g.e.noteRelations(mr, wch, wc, rp.tr.choices["entry"])
			fg = g.e.noteFixIn(mr, wch, rp.tr.results, rs) // fix points
			path = g.e.examplePathOf(wch)
		}
		// fix groups without an example first, then connections (5.5)
		newFix := r.Value == evaluate.True && fg.Example < 0
		tier := witnessTier(newFix, newConn)
		retain := g.idx == 0 || firstWitness ||
			(r.Value == evaluate.True && (newFix || newConn) && g.e.witnessFitsAt(mr, tier)) ||
			g.e.retainTrace(mr, r.Value)
		if retain && r.Value == evaluate.True {
			mr.retainedWitness(wc)
			mr.retainedRelations(rs, g.idx, path)
			if fg.Example < 0 {
				fg.Example = g.idx
				tier = tierFix
			}
		}
		mr.notePaths(rs, path) // the first witness of a relation names its steps
		at := -1
		if ri == 0 {
			// a lineage that is not retained contributes only its value,
			// status, reason and assumptions
			if retain {
				at = g.addResult(res)
			} else {
				g.addResult(res.WithoutOperands())
			}
			for _, u := range results[1:] {
				g.addResult(u.WithoutOperands())
			}
		}
		if !retain {
			mr.Dropped++
			if r.Value == evaluate.True {
				if newConn {
					mr.DroppedWitnesses++ // a connection the report does not show
				} else {
					mr.DuplicateWitnesses++
				}
			}
			g.idx++
			continue
		}
		steps := finalizeSteps(rp.tr.steps)
		cr := &candidateRun{choices: rp.tr.choices, calcs: rp.tr.calcs, steps: steps}
		size := retainedSize(rp.tr.choices, cr)
		if r.Value == evaluate.True {
			dropOps := func(at int) { g.results[at] = g.results[at].WithoutOperands() }
			if newConn || firstWitness || newFix {
				g.e.giveWay(mr, size, dropOps)
			}
			g.e.displace(mr, tier, dropOps)
			mr.keep(g.idx, at, size, tier, wc, rs)
		}
		mr.retained(r.Value, size, g.idx > 0, len(mr.Candidates), at)
		cand := &Candidate{
			Index: g.idx, Choices: toWire(rp.tr.choices).(map[string]any), Result: r, Calcs: finalizeCalcs(relabelCalcs(rp.tr.calcs, g.e.path.ID)),
			Steps: steps, Model: g.e.model, Lineages: rp.count,
			LineageID: wire.MustDigest(map[string]any{
				"definition_ref": g.e.def.Ref, "path_id": g.e.path.ID, "model_id": g.e.model.ID,
				"choices": toWire(rp.tr.choices), "index": g.idx, "context_sha256": g.e.oc.ContextSHA,
			}),
		}
		if r.Value == evaluate.True {
			cand.RelationshipID = wire.MustDigest(map[string]any{
				"definition_ref": g.e.def.Ref, "path_id": g.e.path.ID, "choices": toWire(rp.tr.choices),
			})
		}
		mr.Candidates = append(mr.Candidates, cand)
		g.idx++
	}
}

// addResult records a finished lineage's result for the path value. Results
// equal in value, status, reason and assumptions are recorded once: the
// ANY over them (Combine) is the same.
func (g *graphRun) addResult(r *evaluate.Result) int {
	sig := strconv.Itoa(int(r.Value)) + "|" + r.Status + "|" + r.Reason + "|" + strings.Join(r.Assumptions, ",")
	if g.resultSeen[sig] {
		return -1
	}
	if g.resultSeen == nil {
		g.resultSeen = map[string]bool{}
	}
	g.resultSeen[sig] = true
	g.results = append(g.results, r)
	return len(g.results) - 1
}

func (g *graphRun) result() *ModelRun {
	mr := g.mr
	if g.uDecided {
		// T is impossible and a lineage finished U: the unfinished parts of
		// the search cannot change U, so they are not reported as limits
		kept := g.results[:0]
		for _, r := range g.results {
			if r.Status != evaluate.StatusResourceLimit {
				kept = append(kept, r)
			}
		}
		g.results = kept
		mr.BudgetExhausted = false
	}
	r := evaluate.Combine(g.results, false, nil)
	if !mr.EnumerationComplete && r.Value == evaluate.False {
		reason := "candidate_budget_exhausted"
		if mr.Canceled {
			reason = limitReason(g.e.ctx)
		}
		r = evaluate.Combine(append(g.results, evaluate.Unresolved(evaluate.StatusResourceLimit, reason, nil)), false, nil)
	}
	mr.MemoryLimited = mr.Canceled && memoryLimited(g.e.ctx)
	if mr.Canceled {
		g.noteU("-|-|" + evaluate.StatusResourceLimit + ":" + limitReason(g.e.ctx))
	}
	mr.Result = r
	splitLimitCauses(mr)
	return mr
}

// splitLimitCauses: when a lineage that
// finished U on the input decided the model's U, the search limits the run
// met are not why it is U; they move from UCauses to ULimits.
func splitLimitCauses(mr *ModelRun) {
	if mr.Result == nil || mr.Result.Value != evaluate.Unknown || mr.Result.Status == evaluate.StatusResourceLimit {
		return
	}
	for k, v := range mr.UCauses {
		if !isLimitCause(k) {
			continue
		}
		if mr.ULimits == nil {
			mr.ULimits = map[string]uint64{}
		}
		mr.ULimits[k] = sat(mr.ULimits[k], v)
		delete(mr.UCauses, k)
	}
}

// isLimitCause: the cause's status ("<step>|<check>|<status>:<reason>") is
// RESOURCE_LIMIT.
func isLimitCause(cause string) bool {
	parts := strings.SplitN(cause, "|", 3)
	return len(parts) == 3 && strings.HasPrefix(parts[2], evaluate.StatusResourceLimit+":")
}

var _ = sort.Strings

// describeResult renders a result tree for the graph debug output: value,
// status, reason and the check name of each node.
func describeResult(r *evaluate.Result, depth int) string {
	if r == nil || depth > 12 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n" + strings.Repeat("  ", depth) + r.Value.Letter() + " " + r.Status + " " + r.Reason)
	for _, k := range []string{"check", "step", "action", "operation"} {
		if v, ok := r.Details[k]; ok {
			b.WriteString(" " + k + "=" + fmt.Sprint(v))
		}
	}
	for _, o := range r.Operands {
		b.WriteString(describeResult(o, depth+1))
	}
	return b.String()
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// refValue resolves a live reference without binding anything (diagnostics).
func refValue(c *candidateRun, r liveRef) any {
	switch r.root {
	case rootEntry:
		return walkRef(c.choices["entry"], r.parts, r.raw)
	case rootBinding:
		return walkRef(c.choices["path."+r.name], r.parts, r.raw)
	case rootStep:
		return walkRef(c.stepOut[r.name], r.parts, r.raw)
	case rootStepInput:
		return c.stepIn[r.name][r.parts[0]]
	}
	return nil
}

// maxUCauses bounds the distinct U causes kept per model run; further
// causes are counted under one overflow key.
const maxUCauses = 64

// noteU counts a finished U lineage (or a search limit) by its cause.
func (g *graphRun) noteU(cause string) {
	if cause == "" {
		cause = "-|-|unattributed"
	}
	mr := g.mr
	if mr.UCauses == nil {
		mr.UCauses = map[string]uint64{}
	}
	if _, ok := mr.UCauses[cause]; !ok && len(mr.UCauses) >= maxUCauses {
		cause = "-|-|other_causes"
	}
	mr.UCauses[cause] = sat(mr.UCauses[cause], 1)
}

// stepName names boundary i of the plan: the start gate or a step id.
func stepName(p *gplan, i int) string {
	if i == 0 || i > len(p.steps) {
		return "start"
	}
	if id, _ := p.steps[i-1]["id"].(string); id != "" {
		return id
	}
	return "step" + strconv.Itoa(i)
}

// uCauseOf names the step, the check (operation) and the leaf reason of a
// U step result: it follows the last non-T operand to a leaf like
// deepestReason and keeps the deepest operation result on the way.
func uCauseOf(step string, r *evaluate.Result, run *candidateRun) string {
	op := "-"
	for {
		if o, ok := run.checkOps[r]; ok {
			op = o
		}
		if len(r.Operands) == 0 {
			break
		}
		next := r.Operands[len(r.Operands)-1]
		for i := len(r.Operands) - 1; i >= 0; i-- {
			if r.Operands[i].Value != evaluate.True {
				next = r.Operands[i]
				break
			}
		}
		r = next
	}
	return step + "|" + op + "|" + r.Status + ":" + r.Reason
}

// deepestReason follows the last non-T operand to a leaf (diagnostics).
func deepestReason(r *evaluate.Result) string {
	r = deepestLeaf(r)
	return r.Value.Letter() + ":" + r.Reason
}

// deepestLeaf follows the last non-T operand to a leaf.
func deepestLeaf(r *evaluate.Result) *evaluate.Result {
	for len(r.Operands) > 0 {
		next := r.Operands[len(r.Operands)-1]
		for i := len(r.Operands) - 1; i >= 0; i-- {
			if r.Operands[i].Value != evaluate.True {
				next = r.Operands[i]
				break
			}
		}
		r = next
	}
	return r
}

// anyPending reports a requirement conjunct not decided yet.
func (n *gnode) anyPending() bool {
	for _, p := range n.pending {
		if p {
			return true
		}
	}
	return false
}
