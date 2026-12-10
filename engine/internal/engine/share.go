package engine

import (
	"strconv"
	"strings"

	"github.com/kubeseek-project/kubeseek/contracts/wire"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
)

// Step-prefix sharing between paths.
//
// Paths of one definition often start with the same steps. The states
// reached after a common prefix are computed once per model and reused when
// everything the prefix evaluation reads is the same: the definition, the
// model and the path's model-plan gates and core defaults (the operations
// see them), the entry inputs, and the step documents of the prefix. A
// shared prefix merges lineages only on the union of what any path of the
// group reads later (every later step reference, every requirement
// conjunct and declared link of every member), so a shared state is a valid
// state for each member; each member then decides its own requirement parts
// and merges further with its own key.

type shareCache struct {
	frontiers map[string]*sharedFrontier
	plans     map[string]*gplan
	sigs      map[string]string
}

type sharedFrontier struct {
	// abandoned: computing the prefix for the whole group took more than
	// its work bound; each member evaluates it with its own key instead
	abandoned  bool
	pending    map[string]bool // member paths not finished yet
	nodes      []*gnode
	results    []*evaluate.Result
	cands      []*Candidate
	attempts   int
	covered    int
	states     int
	unresolved int
	exhausted  bool
	canceled   bool
	// reads: the model-dependent answers computing the prefix used (model reuse);
	// every path that consults the frontier depends on them
	reads *modelReads
	// uCauses: U causes noted while computing the prefix
	uCauses map[string]uint64
}

func mergeCauses(dst map[string]uint64, src map[string]uint64) map[string]uint64 {
	if len(src) == 0 {
		return dst
	}
	if dst == nil {
		dst = map[string]uint64{}
	}
	for k, v := range src {
		dst[k] = sat(dst[k], v)
	}
	return dst
}

func newShareCache() *shareCache {
	return &shareCache{frontiers: map[string]*sharedFrontier{}, plans: map[string]*gplan{}, sigs: map[string]string{}}
}

// peer returns the evaluation of another selected path of the definition
// under the same model.
func (e *pathEval) peer(pathID string) *pathEval {
	decl, ok := e.def.Path(pathID)
	if !ok {
		return nil
	}
	return &pathEval{ctx: e.ctx, oc: e.oc, def: e.def, path: decl, model: e.model, opt: e.opt, share: e.share, selected: e.selected}
}

func (e *pathEval) planOf() *gplan {
	k := e.def.Ref + "/" + e.path.ID
	if p, ok := e.share.plans[k]; ok {
		return p
	}
	p := e.graphPlan()
	e.share.plans[k] = p
	return p
}

// prefixSig identifies what the evaluation of the first k steps reads.
func (e *pathEval) prefixSig(k int) string {
	ck := e.def.Ref + "/" + e.path.ID + "/" + e.model.ID + "/" + itoa(k)
	if s, ok := e.share.sigs[ck]; ok {
		return s
	}
	steps, _ := e.path.Doc["steps"].([]any)
	if k > len(steps) {
		e.share.sigs[ck] = ""
		return ""
	}
	prefix := make([]any, k)
	for i := 0; i < k; i++ {
		step, _ := steps[i].(map[string]any)
		prefix[i] = map[string]any{"id": step["id"], "use": step["use"], "with": step["with"]}
	}
	gates := []any{}
	defaults := []any{}
	plan := e.opt.ModelPlan.For(e.def.Namespace)
	if e.model.Kind != "NONE" && plan != nil {
		g := plan.ScopeGates(e.def.ID, e.path.ID)
		for _, n := range sortedKeys(g) {
			if g[n] {
				gates = append(gates, n)
			}
		}
	}
	if plan != nil {
		d := plan.CoreDefaults(e.def.ID, e.path.ID, e.model.Kind)
		for _, n := range sortedKeys(d) {
			if d[n] {
				defaults = append(defaults, n)
			}
		}
	}
	s := wire.MustDigest(map[string]any{"definition": e.def.Ref, "model": e.model.ID, "entry_inputs": toWire(e.path.Doc["entry_inputs"]),
		"steps": toWire(prefix), "scope_gates": gates, "core_defaults": defaults})
	e.share.sigs[ck] = s
	return s
}

func itoa(i int) string { return strconv.Itoa(i) }

// group lists the selected paths sharing the first k steps with e.
func (e *pathEval) group(k int) []*pathEval {
	sig := e.prefixSig(k)
	if sig == "" {
		return nil
	}
	var out []*pathEval
	for _, id := range e.selected {
		q := e.peer(id)
		if q != nil && q.prefixSig(k) == sig {
			out = append(out, q)
		}
	}
	return out
}

// sharedDepth is the longest prefix e shares with another selected path.
func (e *pathEval) sharedDepth() int {
	if e.share == nil || e.opt.NoPrefixSharing {
		return 0
	}
	steps, _ := e.path.Doc["steps"].([]any)
	for k := len(steps); k >= 1; k-- {
		if len(e.group(k)) >= 2 {
			return k
		}
	}
	return 0
}

// unionPlan merges lineages on everything any member reads after the
// boundaries of the shared prefix; it decides no requirement part.
func (e *pathEval) unionPlan(k int, members []*pathEval) *gplan {
	own := e.planOf()
	p := &gplan{steps: own.steps, pos: own.pos, linkConj: -1, bindRefs: own.bindRefs, after: make([][]liveRef, k+1), abstract: true}
	for _, m := range members {
		p.abstract = p.abstract && m.planOf().abstract
	}
	for i := 0; i <= k; i++ {
		refs := map[string]liveRef{}
		for _, m := range members {
			mp := m.planOf()
			for _, r := range mp.after[i] {
				refs[r.raw] = r
			}
			for ci, c := range mp.conj {
				if ci == mp.linkConj || sharedConjKey(c.expr) != "" {
					continue // decided in the shared prefix by key
				}
				for _, r := range c.refs {
					refs[r.raw] = r
				}
			}
		}
		p.after[i] = refList(refs)
	}
	seen := map[string]bool{}
	for _, m := range members {
		mp := m.planOf()
		for _, l := range mp.links {
			k := linkKey(l.decl)
			if !seen[k] {
				seen[k] = true
				p.shared = append(p.shared, sharedItem{key: k, link: l.decl, refs: l.refs, ready: l.ready})
			}
		}
		for ci, c := range mp.conj {
			if ci == mp.linkConj {
				continue
			}
			if k := sharedConjKey(c.expr); k != "" && !seen[k] {
				seen[k] = true
				p.shared = append(p.shared, sharedItem{key: k, expr: c.expr, refs: c.refs, ready: c.maxStep})
			}
		}
	}
	return p
}

// sharedItem is a declared link or a requirement conjunct a shared prefix
// decides inside each lineage and keeps by key (not folded into a value:
// each member folds it into its own requirement when it takes the states
// over).
type sharedItem struct {
	key   string
	link  map[string]any
	expr  any
	refs  []liveRef
	ready int
}

func linkKey(decl map[string]any) string {
	return "link:" + str(decl["from"]) + "->" + str(decl["to"])
}

// sharedConjKey keys a conjunct that reads nothing path-specific (no
// $links, $entry_requirements, conditions or declared links); "" otherwise.
func sharedConjKey(expr any) string {
	raw := string(wire.MustCanonical(toWire(expr)))
	for _, s := range []string{"$links", "$entry_requirements", "condition", "declared_links"} {
		if strings.Contains(raw, s) {
			return ""
		}
	}
	return "conj:" + wire.MustDigest(toWire(expr))
}

// settleShared decides, inside the lineage, the shared items whose
// references exist after boundary i.
func (g *graphRun) settleShared(i int, n *gnode) {
	for _, it := range g.p.shared {
		if _, done := n.memo[it.key]; done || it.ready > i || !chosen(n.c, it.refs) {
			continue
		}
		var r *evaluate.Result
		if it.link != nil {
			if r = n.c.linkCheck(it.link); r == nil {
				r = linkHolds
			}
		} else {
			f := n.c.fork()
			sc := &actionScope{c: f, checks: map[string]*evaluate.Result{}}
			r = sc.evalExpr(it.expr)
			if len(f.siblings) > 0 || len(f.choices) != len(n.c.choices) {
				continue
			}
			n.c = f
		}
		m := make(map[string]*evaluate.Result, len(n.memo)+1)
		for k, v := range n.memo {
			m[k] = v
		}
		m[it.key] = r
		n.memo = m
	}
}

// sharedFrontier returns the states after the first k steps for the group
// of paths sharing them, computing them once.
func (e *pathEval) sharedFrontier(k int) *sharedFrontier {
	key := e.prefixSig(k)
	if sf, ok := e.share.frontiers[key]; ok {
		return sf
	}
	members := e.group(k)
	g := &graphRun{e: e, p: e.unionPlan(k, members), mr: &ModelRun{Profile: e.model, EnumerationComplete: true},
		refuted: map[string]bool{}, noSettle: true}
	var nodes []*gnode
	sf := &sharedFrontier{reads: &modelReads{}}
	// the reads of this computation are the frontier's (and, through
	// consulting it, the caller's: searchGraph merges them)
	saved := e.reads
	e.reads = nil
	defer func() {
		sf.reads.merge(e.reads)
		e.reads = saved
	}()
	if k == 1 {
		root := &gnode{c: &candidateRun{e: e, choices: map[string]any{}, stepOut: map[string]map[string]any{}},
			val: evaluate.True, nT: 1, tClass: map[string]uint64{"": 1}}
		nodes = g.expand(0, []*gnode{root})
	} else {
		base := e.sharedFrontier(k - 1)
		sf.reads.merge(base.reads)
		sf.results = append(sf.results, base.results...)
		sf.cands = append(sf.cands, base.cands...)
		sf.attempts, sf.covered, sf.states, sf.unresolved = base.attempts, base.covered, base.states, base.unresolved
		sf.exhausted, sf.canceled, sf.abandoned = base.exhausted, base.canceled, base.abandoned
		sf.uCauses = mergeCauses(sf.uCauses, base.uCauses)
		nodes = rehome(base.nodes, e)
		g.idx = len(base.cands)
	}
	remaining := 4*e.opt.MaxCandidates - sf.attempts
	computed := false
	if !g.stopped && !sf.abandoned && !sf.canceled {
		if !e.opt.NoEarlyAbandon {
			// the bound below is passed as soon as the attempts or the
			// states of step k pass it (neither decreases while step k is
			// expanded), so the expansion stops there: the group abandons
			// the prefix either way
			g.shareBound = &shareBound{attempts: remaining, at: k, states: e.opt.MaxCandidates}
		}
		nodes = g.expand(k, nodes)
		computed = true
	}
	if len(g.deferred) > 0 {
		// a state of the prefix has deferred assignments; the
		// members search their own prefix, where the deferral is expanded
		// while the member's value is undecided
		g.deferred = nil
		sf.abandoned = true
	}
	sf.nodes = nodes
	sf.results = append(sf.results, g.results...)
	sf.cands = append(sf.cands, g.mr.Candidates...)
	sf.attempts += g.mr.Attempts
	sf.covered += g.mr.Covered
	sf.states += g.mr.States
	sf.unresolved += g.mr.UnresolvedCount
	sf.exhausted = sf.exhausted || g.mr.BudgetExhausted
	sf.canceled = sf.canceled || g.mr.Canceled
	sf.uCauses = mergeCauses(sf.uCauses, g.mr.UCauses)
	// a shared prefix merges less than a member's own key and is not U
	// saturated: past this bound the group does not share it
	if g.stopped || sf.attempts > 4*e.opt.MaxCandidates || len(sf.nodes) > e.opt.MaxCandidates {
		if computed && !sf.abandoned && shareAbandonHook != nil {
			shareAbandonHook(e.def.ID, k, g.mr.Attempts, remaining, len(nodes))
		}
		sf.abandoned = true
		sf.nodes = nil
	}
	sf.pending = map[string]bool{}
	for _, m := range members {
		sf.pending[m.path.ID] = true
	}
	e.share.frontiers[key] = sf
	return sf
}

// shareBound is the work bound of a shared prefix while its last step is
// expanded: the attempts left to it and the states its last boundary may
// reach. Passing either abandons the prefix (sharedFrontier).
type shareBound struct {
	attempts int
	at       int
	states   int
}

func (b *shareBound) passedAttempts(n int) bool { return b != nil && n > b.attempts }

func (b *shareBound) passedStates(i, n int) bool { return b != nil && i == b.at && n > b.states }

// shareAbandonHook, when set (tests), is told the attempts the last step of
// a prefix the group abandons at its bound took, the attempts it had left and
// the states it reached.
var shareAbandonHook func(def string, k, attempts, left, states int)

// rehome continues the cached states of a shorter shared prefix under
// e. The cached frontier may have been computed by another member path; the
// operations of the next step report their model-dependent reads to the
// lineage's pathEval, which must be the one computing this frontier, or the
// reads are lost and model reuse may reuse a model-dependent run. The cached nodes
// are left unchanged (other members still consult them).
func rehome(nodes []*gnode, e *pathEval) []*gnode {
	out := make([]*gnode, len(nodes))
	for i, n := range nodes {
		c := *n
		c.c = n.c.fork()
		c.c.e = e
		out[i] = &c
	}
	return out
}

// release drops the shared states every member of which has finished.
func (sc *shareCache) release(pathID string) {
	for k, sf := range sc.frontiers {
		delete(sf.pending, pathID)
		if len(sf.pending) == 0 {
			delete(sc.frontiers, k)
		}
	}
}

// adopt continues this path from a shared frontier: its counts and finished
// lineages are this path's too; each state decides this path's
// requirement parts and is merged with this path's key.
func (g *graphRun) adopt(k int, sf *sharedFrontier) []*gnode {
	mr := g.mr
	mr.Attempts += sf.attempts
	mr.Covered += sf.covered
	mr.States += sf.states
	mr.UnresolvedCount += sf.unresolved
	mr.SharedSteps = k
	mr.UCauses = mergeCauses(mr.UCauses, sf.uCauses)
	for _, r := range sf.results {
		g.addResult(r)
	}
	for _, c := range sf.cands {
		cp := *c
		cp.Index = g.idx
		cp.LineageID = wire.MustDigest(map[string]any{
			"definition_ref": g.e.def.Ref, "path_id": g.e.path.ID, "model_id": g.e.model.ID,
			"choices": cp.Choices, "index": g.idx, "context_sha256": g.e.oc.ContextSHA,
		})
		cp.Calcs = relabelCalcs(cp.Calcs, g.e.path.ID)
		mr.Candidates = append(mr.Candidates, &cp)
		g.idx++
	}
	if sf.unresolved > 0 {
		mr.EnumerationComplete = false
	}
	if sf.canceled {
		mr.Canceled = true
		g.stop()
		return nil
	}
	if sf.exhausted {
		// an unfinished state of the prefix is a U (RESOURCE_LIMIT) lineage
		mr.BudgetExhausted = true
		mr.EnumerationComplete = false
		g.limitU()
	}
	next := &frontier{index: map[string]int{}}
	for _, n := range sf.nodes {
		c := *n
		// the lineage continues as this path's: path-level references
		// ($links, $entry_requirements, entry inputs) resolve against it
		c.c = n.c.fork()
		c.c.e = g.e
		c.c.tOnly = g.tOnly
		if g.tOnly && n.val != evaluate.True {
			if n.val == evaluate.Unknown {
				g.noteU(n.uCause)
			}
			g.droppedNonT(n.val)
			continue
		}
		c.pending = make([]bool, len(g.p.conj))
		for i := range c.pending {
			c.pending[i] = true
		}
		c.links = make([]*evaluate.Result, len(g.p.links))
		c.results = append([]*evaluate.Result(nil), n.results...)
		c.uExtra = append([]*evaluate.Result(nil), n.uExtra...)
		if n.tClass != nil {
			c.tClass = map[string]uint64{}
			for k, v := range n.tClass {
				c.tClass[k] = v
			}
		}
		// c.reps is shared (read-only; merges copy it before a change)
		for li, l := range g.p.links {
			if r, ok := n.memo[linkKey(l.decl)]; ok {
				c.links[li] = r
			}
		}
		for ci, cj := range g.p.conj {
			if ci == g.p.linkConj || c.dead {
				continue
			}
			if key := sharedConjKey(cj.expr); key != "" {
				if r, ok := n.memo[key]; ok {
					c.pending[ci] = false
					c.apply(r)
				}
			}
		}
		c.memo = nil
		if !c.dead {
			g.settle(k, &c)
		}
		if c.dead {
			g.leaf(&c, nil)
			continue
		}
		next.add(g.key(k, &c), &c)
	}
	return next.nodes
}

// relabelCalcs names this path in the scope of calculations a shared
// prefix recorded.
func relabelCalcs(calcs []Calc, pathID string) []Calc {
	out := make([]Calc, len(calcs))
	for i, c := range calcs {
		if j := strings.Index(c.Scope, "/"); j >= 0 {
			c.Scope = pathID + c.Scope[j:]
		}
		out[i] = c
	}
	return out
}
