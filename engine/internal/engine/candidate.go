package engine

import (
	"context"
	"github.com/kubeseek-project/kubeseek/engine/internal/native"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
	"github.com/kubeseek-project/kubeseek/engine/internal/catalog"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
	"github.com/kubeseek-project/kubeseek/engine/internal/operators"
)

// StateRef is the state reference shared with fact producers.
type StateRef = facts.State

// emptyDomain marks a binding whose complete source produced no row.
// Assumptions records comma-joined sorted assumption names when row pruning
// relied on an approved assumption (e.g. EKS_AUTHORIZER_CHAIN_DEFAULT).
type emptyDomain struct {
	Key, Source string
	Assumptions string
}

func (e emptyDomain) assumptionsList() []string {
	if e.Assumptions == "" {
		return nil
	}
	return strings.Split(e.Assumptions, ",")
}

func joinSortedAssumptions(list []string) string {
	if len(list) == 0 {
		return ""
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(list))
	for _, a := range list {
		if a != "" && !seen[a] {
			seen[a] = true
			out = append(out, a)
		}
	}
	sort.Strings(out)
	return strings.Join(out, ",")
}

// pathEval evaluates one path under one model.
type pathEval struct {
	ctx          context.Context
	oc           *observation.Context
	def          *catalog.Definition
	path         catalog.PathDecl
	model        ModelProfile
	opt          Options
	cache        map[string]facts.Result
	gates        map[string]bool
	gate         *startGate
	stepGates    map[string]*stepGate
	pruned       int
	coreDefaults map[string]bool
	digests      map[uintptr]digestEntry
	// share and selected: step-prefix sharing within a definition
	share      *shareCache
	canon      map[string]string
	nsIndex    map[string]nsBucket
	rowIndexes map[string]*rowIndex
	rowGrants  map[string]*rowGrants // per-row parts of row indexes
	rowStatic  map[string]rowStatic  // per action and binding: the request a row index matches
	// hostReaders: per step id, whether a later step reads host files
	hostReaders map[string]bool
	// linkCover: while a plan is built, the keys of the path's declared
	// links (settled per lineage, see graphPlan)
	linkCover map[string]bool
	eqIndexes map[string]eqIndex
	eqRows    int
	// overlay key -> position of a source's observed rows (row sharing)
	overlayPos map[string]map[string]int
	selected   []string
	reads      *modelReads // model-dependent answers used (model reuse)
	borrowed   int64       // witness retention beyond EvidenceBudget (evidence pool)
	// tImpossibleBy: why no lineage can be T under this model, known
	// from another model's finished search (modelbound.go); "" when unknown
	tImpossibleBy string
	// relations (relations.go): starts by entry row, the last step's id,
	// those of the definition's paths
	relStarts  map[uintptr]relStartEntry
	chainFrom  map[uintptr]chainFromEntry // identitychain.go: seed start states
	relLast    string
	relLastAll []string
}

func (e *pathEval) ModelID() string    { e.noteKind(); return e.model.ID }
func (e *pathEval) ContextSHA() string { return e.oc.ContextSHA }
func (e *pathEval) StateID(state any) string {
	if s, ok := state.(StateRef); ok {
		return s.ID
	}
	return ""
}

// ScopeGate reports whether a scope gate of the model plan applies to this
// path. Gates are general semantic policies: they apply under the general
// and vulnerable models, never with --models NONE.
func (e *pathEval) ScopeGate(name string) bool {
	if e.model.Kind == "NONE" || e.opt.ModelPlan == nil {
		return false
	}
	if e.gates == nil {
		plan := e.opt.ModelPlan.For(e.def.Namespace)
		if plan == nil {
			return false
		}
		e.gates = plan.ScopeGates(e.def.ID, e.path.ID)
	}
	return e.gates[name]
}

// CoreDefault reports whether the active model approves a core
// assumption kind for this path (model-plan core_defaults).
func (e *pathEval) CoreDefault(kind string) bool {
	e.noteCore(kind)
	if e.coreDefaults == nil {
		e.coreDefaults = map[string]bool{}
		if plan := e.opt.ModelPlan.For(e.def.Namespace); plan != nil {
			e.coreDefaults = plan.CoreDefaults(e.def.ID, e.path.ID, e.model.Kind)
		}
	}
	return e.coreDefaults[kind]
}

// CoreKeyCount is the number of core assumption kinds the model plan
// approves for this path under the active model (at most two by the plan).
func (e *pathEval) CoreKeyCount() int {
	e.noteKind()
	e.CoreDefault("")
	return len(e.coreDefaults)
}

// ModelKind exposes the active model profile kind to operations.
func (e *pathEval) ModelKind() string { e.noteKind(); return e.model.Kind }

// ModelActive reports whether a configuration model (GENERAL or
// VULNERABLE) is active, without telling which (operators.ModelActiveEnv).
func (e *pathEval) ModelActive() bool {
	return e.model.Kind == "GENERAL" || e.model.Kind == "VULNERABLE"
}

// Context exposes the observation context to operations.
func (e *pathEval) Context() *observation.Context { return e.oc }

var _ operators.Env = (*pathEval)(nil)

func (e *pathEval) currentState() StateRef { return facts.Observed(e.oc) }

func (e *pathEval) env(state StateRef, requests map[string]any) *facts.Env {
	return &facts.Env{Ctx: e.oc, Index: facts.IndexOf(e.oc), State: state, Model: e.model.ID, Requests: requests, Hints: map[string]any{}}
}

func (e *pathEval) produce(state StateRef, requests map[string]any, source string, hints map[string]any) facts.Result {
	if facts.HintFree(source) && !e.opt.NoRowSharing {
		hints = map[string]any{} // row sharing: one row set per state
	}
	if state.Hypothetical && facts.StateFree(source) && !e.opt.NoRowSharing {
		// the observed state's rows; only completeness depends on the
		// state (Produce's safety net)
		r := e.produce(e.currentState(), requests, source, hints)
		if r.Complete {
			for _, req := range state.Applied {
				if facts.HasUnresolved(req) {
					r.Complete, r.Status, r.Reason = false, "INPUT_MISSING", "hypothetical_request_unresolved"
					break
				}
			}
		}
		return r
	}
	key := state.ID + "\x00" + source + "\x00" + wire.MustDigest(toWire(hints))
	if !state.Hypothetical {
		if r, ok := e.cache[key]; ok {
			return r
		}
	}
	env := e.env(state, requests)
	env.Hints = hints
	r := facts.Produce(env, source)
	if !state.Hypothetical {
		if e.cache == nil {
			e.cache = map[string]facts.Result{}
		}
		e.cache[key] = r
	}
	return r
}

// pendingChoice is a queued choice assignment: base with key set to val
// (no key: base itself). The siblings of one branch point share one base,
// copied once when they branch and never changed afterwards; the
// assignment is built only when it is taken from the queue, so siblings
// that are never evaluated (a spent state budget) cost no copy.
type pendingChoice struct {
	base map[string]any
	key  string
	val  any
}

// choices builds the assignment (a new map the caller owns).
func (p pendingChoice) choices() map[string]any {
	out := make(map[string]any, len(p.base)+1)
	for k, v := range p.base {
		out[k] = v
	}
	if p.key != "" {
		out[p.key] = p.val
	}
	return out
}

// branch queues one sibling per value: c's current choices with key set to
// that value.
func (c *candidateRun) branch(key string, vals []any) {
	if len(vals) == 0 {
		return
	}
	base := cloneChoices(c.choices)
	for _, v := range vals {
		c.siblings = append(c.siblings, pendingChoice{base: base, key: key, val: v})
	}
}

func cloneChoices(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// bind resolves one binding declaration for the candidate.
// The first matching row continues this candidate; every further row is
// queued as a sibling candidate sharing the same prefix of choices.
func (c *candidateRun) bind(key string, decl map[string]any, state StateRef, requests map[string]any, filterScope *actionScope) any {
	v := c.bindValue(key, decl, state, requests, filterScope)
	c.noteRead(key, v)
	return v
}

// ownHypotheticalIdentities keeps a controlled identity that enters without
// a held carrier (a start hypothesis, "the attacker holds this
// token") only in the lineage that starts as that identity; another lineage
// would hold two tokens on two hypotheses. Held identities stay. Before the
// entry is chosen nothing is dropped.
func (c *candidateRun) ownHypotheticalIdentities(rows []map[string]any) []map[string]any {
	entry, _ := c.choices["entry"].(map[string]any)
	op, _ := entry["operator"].(map[string]any)
	if op == nil {
		return rows
	}
	own := func(r map[string]any) bool {
		a, _ := r["resource_ref"].(map[string]any)
		b, _ := op["resource_ref"].(map[string]any)
		return str(a["kind"]) == str(b["kind"]) && str(a["namespace"]) == str(b["namespace"]) && str(a["name"]) == str(b["name"])
	}
	var kept []map[string]any
	for _, r := range rows {
		if str(get(r, "authentication", "evidence")) == "serviceaccount_carrier_not_observed" && !own(r) {
			continue
		}
		kept = append(kept, r)
	}
	return kept
}

func (c *candidateRun) bindValue(key string, decl map[string]any, state StateRef, requests map[string]any, filterScope *actionScope) any {
	if v, ok := c.choices[key]; ok {
		return v
	}
	from, _ := decl["from"].(string)
	where, _ := decl["where"].([]any)
	hints := hintsOf(decl, filterScope)
	// a source with an overlay gives a hypothetical state's rows as
	// the observed rows (narrowed through their shared index) with the
	// state's changes
	res, overlaid := c.e.overlayRows(state, requests, from, hints, where, filterScope)
	if !overlaid {
		res = c.e.produce(state, requests, from, hints)
	}
	rows := res.Rows
	if from == "context.controlled_identities" {
		rows = c.ownHypotheticalIdentities(rows)
	}
	if len(where) > 0 {
		var kept []map[string]any
		// an equality filter narrows the rows of the observed state
		// (cached by produce, so the row set is shared) through a hash index
		// built once; a hypothetical state's rows are fresh on every call and
		// are scanned unless its source has an overlay. The full
		// filter still decides each row
		if !state.Hypothetical {
			rows = c.e.narrowByEq(rows, where, filterScope)
		}
		for _, row := range rows {
			match, unresolved := matchWhere(row, where, filterScope)
			if unresolved != "" {
				// the filter cannot exclude anything: this candidate stands
				// for the whole unresolved domain
				v := operators.Missing{Ref: "$bindings." + key, Status: evaluate.StatusInputMissing, Reason: "binding_filter_unresolved:" + unresolved}
				c.choices[key] = v
				return v
			}
			if match {
				kept = append(kept, row)
			}
		}
		rows = kept
	}
	if decl["select"] == "ALL" {
		// the whole filtered domain is one value (a result set with its
		// completeness) and the candidate does not branch on it
		v := resultSet(rows, res.Complete, res.Reason, from)
		c.choices[key] = v
		return v
	}
	before := len(rows)
	var prunedAssumptions []string
	rows, prunedAssumptions = c.pruneRows(key, rows, filterScope)
	if len(rows) == 0 && before > 0 {
		from += "(all_rows_refused_by_mandatory_rbac)"
	}
	return c.chooseEachWithAssumptions(key, "$bindings."+key, rows, res.Complete, statusOr(res.Status), res.Reason, from, prunedAssumptions)
}

// chooseEach makes one row the candidate's choice for key and queues every
// further row (and, for an incomplete domain, the unvisited rest) as a
// sibling candidate. An empty complete domain is an emptyDomain value.
func (c *candidateRun) chooseEach(key, ref string, rows []map[string]any, complete bool, status, reason, source string) any {
	return c.chooseEachWithAssumptions(key, ref, rows, complete, status, reason, source, nil)
}

func (c *candidateRun) chooseEachWithAssumptions(key, ref string, rows []map[string]any, complete bool, status, reason, source string, assumptions []string) any {
	unvisited := operators.Missing{Ref: ref, Status: status, Reason: "binding_source_incomplete:" + reason}
	if len(rows) == 0 {
		if complete {
			v := emptyDomain{Key: key, Source: source, Assumptions: joinSortedAssumptions(assumptions)}
			c.choices[key] = v
			return v
		}
		// this candidate represents the unvisited domain: only a
		// rejection that does not depend on the binding can make it F
		c.choices[key] = unvisited
		return unvisited
	}
	vals := make([]any, 0, len(rows))
	for _, r := range rows[1:] {
		vals = append(vals, r)
	}
	if !complete {
		vals = append(vals, unvisited)
	}
	c.branch(key, vals)
	c.choices[key] = rows[0]
	return rows[0]
}

// ResultSetKind marks a `select: ALL` binding value.
const ResultSetKind = "ResultSet"

// resultSet renders a set binding: its members in source order, whether
// the domain was completely enumerated, and the source.
func resultSet(rows []map[string]any, complete bool, reason, source string) map[string]any {
	members := make([]any, 0, len(rows))
	for _, r := range rows {
		members = append(members, r)
	}
	v := map[string]any{"kind": ResultSetKind, "members": members, "complete": complete, "source": source}
	if !complete {
		v["incomplete_reason"] = reason
	}
	return v
}

// setMembers decodes a result set value.
func setMembers(v any) (members []map[string]any, complete bool, reason string, ok bool) {
	m, isMap := v.(map[string]any)
	if !isMap || m["kind"] != ResultSetKind {
		return nil, false, "", false
	}
	list, _ := m["members"].([]any)
	for _, x := range list {
		if row, isRow := x.(map[string]any); isRow {
			members = append(members, row)
		}
	}
	complete, _ = m["complete"].(bool)
	reason, _ = m["incomplete_reason"].(string)
	return members, complete, reason, true
}

// pruneRows drops rows whose candidate is refuted by the step's mandatory
// RBAC check (row-level form of the step gate). When pruning relies on an
// approved assumption (such as EKS_AUTHORIZER_CHAIN_DEFAULT), those assumption
// names are returned so emptyDomain preserves them; if some rows survive while
// others were pruned via an assumption, one representative pruned row is kept
// so the surviving branch cannot produce an assumption-free FALSE.
func (c *candidateRun) pruneRows(key string, rows []map[string]any, s *actionScope) ([]map[string]any, []string) {
	if s == nil || s.pathLevel {
		return rows, nil
	}
	name := strings.TrimPrefix(key, s.stepID+".")
	rows = s.indexPrefilter(name, rows)
	rows = s.namespacePrefilter(name, rows)
	via := s.proposalAncestor(name)
	var (
		kept              []map[string]any
		prunedAssumptions []string
		assumedReps       []map[string]any
		seenAsmSig        map[string]bool
	)
	for _, r := range rows {
		refuted, asms := s.rowRefuted(name, r)
		if !refuted && via {
			refuted, asms = s.rowRefutedVia(name, r)
		}
		if refuted {
			if len(asms) > 0 {
				prunedAssumptions = append(prunedAssumptions, asms...)
				sig := joinSortedAssumptions(asms)
				if seenAsmSig == nil {
					seenAsmSig = map[string]bool{}
				}
				if !seenAsmSig[sig] {
					seenAsmSig[sig] = true
					assumedReps = append(assumedReps, r)
				}
			}
			c.e.pruned++
			continue
		}
		kept = append(kept, r)
	}
	if len(kept) > 0 && len(assumedReps) > 0 {
		kept = append(kept, assumedReps...)
		c.e.pruned -= len(assumedReps)
	}
	return kept, prunedAssumptions
}

// whereOps lists the operators of a `where` condition in key order
// (resolving an operand may bind a choice: the order must not depend on
// map iteration).
func whereOps(wm map[string]any) []string {
	if _, hasField := wm["field"]; hasField && len(wm) <= 2 {
		for k := range wm {
			if k != "field" {
				return []string{k} // a single operator: no order to fix
			}
		}
		return nil
	}
	var ops []string
	for _, k := range sortedKeys(wm) {
		if k != "field" {
			ops = append(ops, k)
		}
	}
	return ops
}

// matchWhere applies `where` conditions. unresolved names the reference
// that could not be resolved (the filter then cannot exclude anything).
func matchWhere(row map[string]any, where []any, s *actionScope) (bool, string) {
	for _, w := range where {
		wm, _ := w.(map[string]any)
		field, _ := wm["field"].(string)
		got, found, _ := operators.Lookup(row, field)
		ops := whereOps(wm)
		for _, op := range ops {
			raw := wm[op]
			want := raw
			if s != nil {
				want = s.resolve(raw)
			}
			if m, ok := want.(operators.Missing); ok {
				return false, m.Ref
			}
			if _, ok := want.(emptyDomain); ok {
				return false, ""
			}
			switch op {
			case "eq":
				if !found || !SameValue(got, want) {
					return false, ""
				}
			case "ne":
				if found && SameValue(got, want) {
					return false, ""
				}
			case "in":
				list, _ := want.([]any)
				hit := false
				for _, x := range list {
					if found && SameValue(got, x) {
						hit = true
					}
				}
				if !hit {
					return false, ""
				}
			default:
				return false, "unsupported_filter_operator:" + op
			}
		}
	}
	return true, ""
}

// eqKey is a hash key that equal values (SameValue) share: kind, namespace
// and name for resource references (cluster and UID compare loosely),
// the canonical digest otherwise.
func eqKey(v any) string {
	if m, ok := v.(map[string]any); ok && isRef(m) {
		return "ref:" + str(m["kind"]) + "/" + ns(m) + "/" + str(m["name"])
	}
	if s, ok := v.(string); ok {
		return "s:" + s
	}
	d, err := wire.Digest(toWire(v))
	if err != nil {
		return ""
	}
	return d
}

const eqIndexRows = 1 << 21

type eqIndex struct {
	rows []map[string]any
	m    map[string][]int
}

// narrowByEq returns the rows whose value at the field of the first
// resolvable `eq` filter has the hash key of the wanted value, in their
// original order. Rows outside cannot satisfy that filter. rows must be a
// row set produce cached (the index is keyed by its address).
func (e *pathEval) narrowByEq(rows []map[string]any, where []any, s *actionScope) []map[string]any {
	idx, ok := e.narrowIdx(rows, where, s)
	if !ok {
		return rows
	}
	out := make([]map[string]any, len(idx))
	for i, j := range idx {
		out[i] = rows[j]
	}
	return out
}

// narrowIdx is narrowByEq as sorted row positions; ok is false when no
// filter narrows the rows.
func (e *pathEval) narrowIdx(rows []map[string]any, where []any, s *actionScope) ([]int, bool) {
	if len(rows) < 64 {
		return nil, false
	}
	for _, w := range where {
		wm, _ := w.(map[string]any)
		field, _ := wm["field"].(string)
		raw, ok := wm["eq"]
		if !ok || field == "" {
			continue
		}
		want := raw
		if s != nil {
			saved := s.c.trackers
			s.c.trackers = nil
			want = s.resolve(raw)
			s.c.trackers = saved
		}
		switch want.(type) {
		case operators.Missing, emptyDomain:
			continue
		}
		wk := eqKey(want)
		if wk == "" {
			continue
		}
		key := strconv.FormatUint(uint64(reflect.ValueOf(rows).Pointer()), 16) + "/" + strconv.Itoa(len(rows)) + "/" + field
		ix, ok := e.eqIndexes[key]
		if !ok {
			ix = eqIndex{rows: rows, m: map[string][]int{}}
			for i, r := range rows {
				got, found, _ := operators.Lookup(r, field)
				if !found {
					continue
				}
				if k := eqKey(got); k != "" {
					ix.m[k] = append(ix.m[k], i)
				} else {
					ix.m["\x00all"] = append(ix.m["\x00all"], i)
				}
			}
			// the indexes hold at most eqIndexRows rows in all: retained row
			// sets are live heap the collector scans on every cycle
			if e.eqIndexes == nil || e.eqRows+len(rows) > eqIndexRows {
				e.eqIndexes, e.eqRows = map[string]eqIndex{}, 0
			}
			e.eqIndexes[key] = ix // keeps the row set alive: its address is not reused
			e.eqRows += len(rows)
		}
		idx := append(append([]int(nil), ix.m[wk]...), ix.m["\x00all"]...)
		sort.Ints(idx)
		return idx, true
	}
	return nil, false
}

// overlayRows returns the rows of a source with an overlay over a
// hypothetical state, narrowed like the observed state's rows: the
// observed rows an equality filter keeps (through the shared index) and
// the rows the state changed, in the order of the state's full row set,
// then the rows it created. Rows outside cannot satisfy the filter: they
// are observed rows the state did not change. The full filter still
// decides each returned row.
func (e *pathEval) overlayRows(state StateRef, requests map[string]any, from string, hints map[string]any, where []any, s *actionScope) (facts.Result, bool) {
	if !state.Hypothetical || !facts.HasOverlay(from) || e.opt.NoRowSharing {
		return facts.Result{}, false
	}
	if facts.HintFree(from) {
		hints = map[string]any{}
	}
	env := e.env(state, requests)
	env.Hints = hints
	ov, ok := facts.ProduceOverlay(env, from)
	if !ok {
		return facts.Result{}, false
	}
	obs := e.produce(e.currentState(), requests, from, hints).Rows
	res := facts.Result{Complete: ov.Complete, Status: ov.Status, Reason: ov.Reason}
	idx, narrowed := e.narrowIdx(obs, where, s)
	if !narrowed {
		res.Rows = ov.Merge(obs)
		return res, true
	}
	if len(ov.Changed) > 0 {
		pos := e.overlayPositions(from, hints, obs, ov.Key)
		for k := range ov.Changed {
			if i, ok := pos[k]; ok {
				idx = append(idx, i)
			}
		}
		sort.Ints(idx)
		idx = slices.Compact(idx)
	}
	rows := make([]map[string]any, 0, len(idx)+len(ov.Created))
	for _, i := range idx {
		if r, ok := ov.Apply(obs[i]); ok {
			rows = append(rows, r)
		}
	}
	res.Rows = append(rows, ov.Created...)
	return res, true
}

// overlayPositions maps the overlay key of every observed row of a source
// to its position (built once per source and hints).
func (e *pathEval) overlayPositions(from string, hints map[string]any, obs []map[string]any, key func(map[string]any) string) map[string]int {
	k := from + "\x00" + wire.MustDigest(toWire(hints))
	if pos, ok := e.overlayPos[k]; ok {
		return pos
	}
	pos := make(map[string]int, len(obs))
	for i, r := range obs {
		pos[key(r)] = i
	}
	if e.overlayPos == nil {
		e.overlayPos = map[string]map[string]int{}
	}
	e.overlayPos[k] = pos
	return pos
}

// SameValue compares wire values; resource references are compared by
// identity (cluster, kind, namespace, name and UID when both carry one).
func SameValue(a, b any) bool {
	am, aok := a.(map[string]any)
	bm, bok := b.(map[string]any)
	if aok && bok && isRef(am) && isRef(bm) {
		return SameRef(am, bm)
	}
	return wire.Equal(toWire(a), toWire(b))
}

func isRef(m map[string]any) bool {
	_, k := m["kind"].(string)
	_, n := m["name"].(string)
	return k && n
}

// SameRef compares two resource references.
func SameRef(a, b map[string]any) bool {
	for _, f := range []string{"kind", "name"} {
		if a[f] != b[f] {
			return false
		}
	}
	if ns(a) != ns(b) {
		return false
	}
	if ca, cb := str(a["cluster_id"]), str(b["cluster_id"]); ca != "" && cb != "" && ca != cb {
		return false
	}
	if ua, ub := str(a["uid"]), str(b["uid"]); ua != "" && ub != "" && ua != ub {
		return false
	}
	return true
}

func ns(m map[string]any) string { return str(m["namespace"]) }

func str(v any) string { s, _ := v.(string); return s }

// orderBindings returns binding names so that a binding comes after the
// bindings its filters reference.
func orderBindings(decl map[string]any) []string {
	names := sortedKeys(decl)
	deps := map[string][]string{}
	for _, n := range names {
		raw := string(wire.MustCanonical(decl[n]))
		for _, m := range names {
			if m != n && (strings.Contains(raw, "$bindings."+m+".") || strings.Contains(raw, "\"$bindings."+m+"\"")) {
				deps[n] = append(deps[n], m)
			}
		}
	}
	var out []string
	done := map[string]bool{}
	var visit func(n string, stack map[string]bool)
	visit = func(n string, stack map[string]bool) {
		if done[n] || stack[n] {
			return
		}
		stack[n] = true
		for _, d := range deps[n] {
			visit(d, stack)
		}
		done[n] = true
		out = append(out, n)
	}
	for _, n := range names {
		visit(n, map[string]bool{})
	}
	return out
}

func statusOr(s string) string {
	if s == "" {
		return evaluate.StatusInputMissing
	}
	return s
}

// laterReadsHostFiles reports whether a later step that binds
// facts.host_files may act on a workload created by stepID: only then
// does the step's attacker workload need a hostPath variant.
func (e *pathEval) laterReadsHostFiles(stepID string) bool {
	if e.hostReaders == nil {
		e.hostReaders = map[string]bool{}
		steps, _ := e.path.Doc["steps"].([]any)
		actions, _ := e.def.Doc["actions"].(map[string]any)
		for i, s := range steps {
			step, _ := s.(map[string]any)
			doc, _ := actions[str(step["use"])].(map[string]any)
			if strings.Contains(e.canonOf(str(step["use"])+"/bindings", doc["bindings"]), `"facts.host_files"`) {
				for k := range workloadOrigins(steps, actions, i) {
					e.hostReaders[k] = true
				}
			}
		}
	}
	return e.hostReaders[stepID]
}

// executionInputTypes are the action input types that carry a workload or
// an execution to the action.
var executionInputTypes = map[string]bool{"Execution": true, "ResourceSet<Execution>": true,
	"ScheduleDefinition": true, "WorkloadProposal": true, "StaticDefinition": true}

// workloadOrigins returns the ids of the steps before steps[i] whose created
// workload may be what steps[i] acts on, by following the action's
// execution-valued bindings and inputs back through the path:
//   - a binding of the step's own result (state after, filtered by its own
//     request) is the step's own workload;
//   - a binding filtered by an input (run_from_schedule: the schedule's
//     executions) follows that input's step reference;
//   - an unfiltered choice among the executions before the step
//     (exec_in_pod) may be any earlier workload, and so may anything not
//     recognized here.
func workloadOrigins(steps []any, actions map[string]any, i int) map[string]bool {
	ids := make([]string, len(steps))
	index := map[string]int{}
	for j, s := range steps {
		sm, _ := s.(map[string]any)
		ids[j] = str(sm["id"])
		index[ids[j]] = j
	}
	out := map[string]bool{}
	seen := map[int]bool{}
	var visit func(j int)
	allBefore := func(j int) {
		for k := 0; k < j; k++ {
			out[ids[k]] = true
		}
	}
	var fromRef func(v any, j int)
	fromRef = func(v any, j int) {
		switch x := v.(type) {
		case nil:
		case string:
			switch {
			case strings.HasPrefix(x, "$s"):
				id := strings.TrimPrefix(strings.SplitN(x, ".", 2)[0], "$")
				if k, ok := index[id]; ok && k < j {
					visit(k)
					return
				}
				allBefore(j)
			case strings.HasPrefix(x, "$entry"):
				// the foothold exists before the path: no step created it
			default:
				allBefore(j)
			}
		case []any:
			for _, y := range x {
				fromRef(y, j)
			}
		default:
			allBefore(j)
		}
	}
	visit = func(j int) {
		if seen[j] {
			return
		}
		seen[j] = true
		step, _ := steps[j].(map[string]any)
		doc, _ := actions[str(step["use"])].(map[string]any)
		with, _ := step["with"].(map[string]any)
		inputs, _ := doc["inputs"].(map[string]any)
		bindings, _ := doc["bindings"].(map[string]any)
		for _, name := range sortedKeys(bindings) {
			b, _ := bindings[name].(map[string]any)
			from := strings.ToLower(str(b["from"]))
			if from == "context.action_proposals" {
				out[ids[j]] = true
				continue
			}
			if !strings.Contains(from, "execution") && !strings.Contains(from, "schedule") &&
				!strings.Contains(from, "pod") && !strings.Contains(from, "workload") {
				continue
			}
			where, _ := b["where"].([]any)
			var byInput []string
			own := false
			for _, w := range where {
				wm, _ := w.(map[string]any)
				for _, op := range []string{"eq", "in"} {
					ref, _ := wm[op].(string)
					switch {
					case strings.HasPrefix(ref, "$inputs."):
						byInput = append(byInput, strings.SplitN(strings.TrimPrefix(ref, "$inputs."), ".", 2)[0])
					case strings.HasPrefix(ref, "$requests.selected"):
						own = true
					}
				}
			}
			switch {
			case own && str(b["state"]) == "after":
				out[ids[j]] = true
			case len(byInput) > 0:
				for _, in := range byInput {
					fromRef(with[in], j)
				}
			default:
				allBefore(j)
			}
		}
		for _, name := range sortedKeys(inputs) {
			im, _ := inputs[name].(map[string]any)
			if executionInputTypes[str(im["type"])] {
				fromRef(with[name], j)
			}
		}
	}
	visit(i)
	delete(out, ids[i]) // the reader's own proposal is not an earlier workload
	return out
}

// hintsOf extracts resolved equality filters (field -> value).
func hintsOf(decl map[string]any, s *actionScope) map[string]any {
	out := map[string]any{}
	where, _ := decl["where"].([]any)
	for _, w := range where {
		wm, _ := w.(map[string]any)
		field, _ := wm["field"].(string)
		raw, ok := wm["eq"]
		if !ok || field == "" {
			continue
		}
		v := raw
		if s != nil {
			v = s.resolve(raw)
		}
		switch v.(type) {
		case operators.Missing, emptyDomain:
			continue
		}
		out[field] = v
	}
	// action parameters: a proposal embeds the parameters its action
	// declares as inputs (the schedule definition of a schedule-creating
	// action), so an action that declares none gets no such proposal
	if from, _ := decl["from"].(string); from == "context.action_proposals" && s != nil && !s.pathLevel {
		if declared, _ := s.doc["inputs"].(map[string]any); declared != nil {
			if _, ok := declared["schedule"]; ok {
				switch v := s.inputValue("schedule").(type) {
				case nil, operators.Missing, emptyDomain:
					out["$inputs.schedule"] = "$unresolved"
				default:
					out["$inputs.schedule"] = v
				}
			}
		}
	}
	// a source whose rows depend on who sends the step's requests (a
	// SelfSubjectRulesReview answers with the sender's own rules) gets the
	// step's `operator` input; as a hint it keys the row cache too
	if from, _ := decl["from"].(string); facts.SenderDependent(from) && s != nil && !s.pathLevel {
		if declared, _ := s.doc["inputs"].(map[string]any); declared != nil {
			if _, ok := declared["operator"]; ok {
				if v, ok := s.inputValue("operator").(map[string]any); ok {
					out[facts.SenderHint] = v
				}
			}
		}
	}
	// when a later step of the path reads host files, the attacker's
	// workload may mount the node's filesystem (admission decides whether
	// the namespace allows it)
	if from, _ := decl["from"].(string); from == "context.action_proposals" && s != nil && !s.pathLevel && s.c.e.laterReadsHostFiles(s.stepID) {
		out["$host_path_variant"] = true
	}
	// an action that binds the admission scope its proposal relies on
	// (KubeSeek-038) asks for proposals naming it
	if from, _ := decl["from"].(string); from == "context.action_proposals" && s != nil && !s.pathLevel {
		if strings.Contains(s.c.e.canonOf(s.action+"/bindings", s.bindingDecl), "$bindings.proposal.exception_binding_ref") {
			out["$exception_scopes"] = true
		}
	}
	// a role change proposal adds the rule the action's goal request
	// needs, so the goal is a parameter of the proposal; it binds the role to
	// the action's changed subject only (a proposal for another subject
	// fails rbac.role_attached for it)
	if from, _ := decl["from"].(string); from == "context.action_proposals" && s != nil && !s.pathLevel {
		// only the inputs the generator reads: the hints key the proposal
		// cache, so an unread parameter would multiply its entries
		action, _ := out["action"].(string)
		if declared, _ := s.doc["inputs"].(map[string]any); declared != nil {
			for _, in := range facts.GeneratorInputs(action) {
				if _, ok := declared[in]; !ok {
					continue
				}
				if s.shapeOnly && slices.Contains(facts.GeneratorBodyInputs(action), in) {
					// shape-only proposals: the request shape does not depend
					// on it; it is not resolved (resolving binds it before the
					// row is chosen)
					out["$inputs."+in] = facts.ShapeOnly
					continue
				}
				switch v := s.inputValue(in).(type) {
				case nil, operators.Missing, emptyDomain:
					out["$inputs."+in] = "$unresolved"
				case map[string]any:
					if in == "changed_subject" {
						// the generator names the subject by its reference: the
						// rest of the identity row would only split the cache
						out["$inputs."+in] = map[string]any{"resource_ref": v["resource_ref"]}
					} else {
						out["$inputs."+in] = v
					}
				default:
					out["$inputs."+in] = v
				}
			}
		}
	}
	// a follow-up workload request is sent by the step's operator
	if from, _ := decl["from"].(string); from == "context.workload_requests" && s != nil && !s.pathLevel {
		declared, _ := s.doc["inputs"].(map[string]any)
		if _, ok := declared["operator"]; ok {
			switch v := s.inputValue("operator").(type) {
			case nil, operators.Missing, emptyDomain:
				out["$inputs.operator"] = "$unresolved"
			default:
				out["$inputs.operator"] = v
			}
		}
	}
	return out
}

// Native exposes the verified local evaluator registry (nil when none).
func (e *pathEval) Native() *native.Registry { return e.opt.Native }
