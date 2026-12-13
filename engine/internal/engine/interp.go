package engine

import (
	"strings"

	"github.com/kubeseek-project/kubeseek/contracts/wire"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
	"github.com/kubeseek-project/kubeseek/engine/internal/operators"
)

// Calc is one recorded operation call.
type Calc struct {
	Operation string
	ArgsSHA   string // set by finalize for retained candidates
	Result    *evaluate.Result
	Scope     string
	StateID   string
	args      map[string]any
}

// finalizeCalcs computes the argument digests of a retained candidate.
func finalizeCalcs(calcs []Calc) []Calc {
	for i := range calcs {
		if calcs[i].args != nil {
			calcs[i].ArgsSHA = digestArgs(calcs[i].args)
			calcs[i].args = nil
		}
	}
	return calcs
}

// finalizeSteps returns the steps of a reported candidate with their
// resolved inputs in wire form.
func finalizeSteps(steps []StepTrace) []StepTrace {
	out := make([]StepTrace, len(steps))
	for i, s := range steps {
		if s.ResolvedInputs == nil && s.inputs != nil {
			w := map[string]any{}
			for k, v := range s.inputs {
				w[k] = toWire(v)
			}
			s.ResolvedInputs = w
		}
		out[i] = s
	}
	return out
}

// StepTrace records one evaluated step.
type StepTrace struct {
	Step           string
	Action         string
	ResolvedInputs map[string]any
	// inputs are the step's resolved inputs; ResolvedInputs is their wire
	// form, computed only for a reported candidate (finalizeSteps)
	inputs        map[string]any
	Result        *evaluate.Result
	RequestStatus string
}

// candidateRun evaluates one candidate (one choice assignment) of a path.
type candidateRun struct {
	e        *pathEval
	choices  map[string]any
	calcs    []Calc
	steps    []StepTrace
	stepOut  map[string]map[string]any // step id -> {"outputs":..., "requests":...}
	stepIn   map[string]map[string]any // step id -> resolved inputs
	siblings []pendingChoice           // further assignments found while binding
	// dependency tracking for refutation-based representative selection
	trackers   []map[string]string // active read sets (key -> value digest)
	checkReads map[*evaluate.Result]map[string]string
	// checkOps names the operation of each U check result of the step
	// (U cause diagnostics)
	checkOps   map[*evaluate.Result]string
	inputReads map[string]map[string]string // "<step>.<input>" -> reads
	stepReads  map[string]map[string]string // step id -> reads during the step
	// checkKeys identify a false check by step, declaration and the
	// arguments it decided on (value equivalence)
	checkKeys map[*evaluate.Result]string
	// tOnly: a T-only search stops ALL at the first non-T operand
	tOnly bool
}

// checkKey digests a check call: the step, the check declaration and the
// argument values (only the DependsOn fields when the operation names
// them).
func checkKey(step string, def map[string]any, args map[string]any, dependsOn []string) string {
	vals := map[string]any{}
	if dependsOn == nil {
		for k, v := range args {
			vals[k] = toWire(v)
		}
	} else {
		for _, k := range dependsOn {
			parts := strings.Split(k, ".")
			v, ok := any(args[parts[0]]), true
			for _, p := range parts[1:] {
				m, isMap := v.(map[string]any)
				if !isMap {
					ok = false
					break
				}
				v, ok = m[p]
				if !ok {
					break
				}
			}
			if ok {
				vals[k] = toWire(v)
			} else {
				vals[k] = "$absent"
			}
		}
	}
	return wire.MustDigest(map[string]any{"step": step, "check": toWire(def), "args": vals})
}

// noteRead records that the current evaluation depends on a choice value.
func (c *candidateRun) noteRead(key string, val any) {
	if len(c.trackers) == 0 {
		return
	}
	d := c.e.digestOf(val)
	for _, t := range c.trackers {
		t[key] = d
	}
}

func (c *candidateRun) noteReads(reads map[string]string) {
	for _, t := range c.trackers {
		for k, v := range reads {
			t[k] = v
		}
	}
}

func (c *candidateRun) push() map[string]string {
	t := map[string]string{}
	c.trackers = append(c.trackers, t)
	return t
}

func (c *candidateRun) pop() { c.trackers = c.trackers[:len(c.trackers)-1] }

// actionScope is the reference environment while evaluating one step.
type actionScope struct {
	c        *candidateRun
	stepID   string
	action   string
	doc      map[string]any
	inputs   map[string]any
	withDecl map[string]any // the step's with: inputs resolved on first use
	// negations counts the NOT expressions being evaluated (T-only search)
	negations int
	states    map[string]any
	requests  map[string]any
	bindings  map[string]any
	checks    map[string]*evaluate.Result
	// lazy resolution state: bindings, requests and the after state are
	// resolved only when referenced, so a rejection that does not depend on
	// a binding never expands its domain
	bindingDecl map[string]any
	reqDecl     map[string]any
	inProgress  map[string]bool
	afterDone   bool
	// stateReads are the choice reads that determined each step state
	// (its provenance), noted again whenever a check reads the state
	stateReads   map[string]map[string]string
	requestReads map[string]map[string]string
	// requestFieldReads are the reads of each top-level field of a request
	// declared as a field map: an operation that names the request
	// fields it decided on (DependsOn "request.<field>") is narrowed to them
	requestFieldReads map[string]map[string]map[string]string
	// shapeOnly: proposals are produced for their request shape only (row
	// pruning); generator body inputs are not resolved
	shapeOnly bool
	// pathLevel resolves every reference against the path scope
	// ($states.current, $entry.*, $bindings.* of the definition, $sNN.*).
	pathLevel bool
}

// resolve turns a `with` value into a wire value, replacing $references.
func (s *actionScope) resolve(v any) any {
	switch x := v.(type) {
	case string:
		if strings.HasPrefix(x, "$") {
			return s.lookupRef(x)
		}
		return x
	case map[string]any:
		// in key order: resolving binds choices, and the order of binding
		// decides which choices queued siblings already hold (determinism)
		out := make(map[string]any, len(x))
		for _, k := range sortedKeys(x) {
			out[k] = s.resolve(x[k])
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = s.resolve(e)
		}
		return out
	}
	return v
}

// input resolves one step input on first use and notes its reads.
func (s *actionScope) input(name string) (any, bool) {
	if v, ok := s.inputs[name]; ok {
		s.c.noteReads(s.c.inputReads[s.stepID+"."+name])
		return v, true
	}
	raw, ok := s.withDecl[name]
	if !ok {
		return nil, false
	}
	in := s.c.push()
	val := s.c.resolvePathValue(raw)
	s.c.pop()
	s.c.noteReads(in)
	if s.c.inputReads == nil {
		s.c.inputReads = map[string]map[string]string{}
	}
	s.c.inputReads[s.stepID+"."+name] = in
	s.inputs[name] = val
	return val, true
}

// boundOnly reports whether resolving a path-level value binds nothing
// new: every entry input and path binding it references is already bound.
func (c *candidateRun) boundOnly(v any) bool {
	switch x := v.(type) {
	case string:
		if !strings.HasPrefix(x, "$") {
			return true
		}
		parts := strings.Split(strings.TrimPrefix(x, "$"), ".")
		switch parts[0] {
		case "entry":
			_, ok := c.choices["entry"]
			return ok
		case "bindings":
			if len(parts) < 2 {
				return false
			}
			_, ok := c.choices["path."+parts[1]]
			return ok
		}
		return true
	case map[string]any:
		for _, e := range x {
			if !c.boundOnly(e) {
				return false
			}
		}
	case []any:
		for _, e := range x {
			if !c.boundOnly(e) {
				return false
			}
		}
	}
	return true
}

// inputValue is the value of an input (nil when the step has none).
func (s *actionScope) inputValue(name string) any {
	v, _ := s.input(name)
	return v
}

// allInputs resolves every input of the step.
func (s *actionScope) allInputs() map[string]any {
	for _, k := range sortedKeys(s.withDecl) {
		s.input(k)
	}
	return s.inputs
}

func missing(ref, reason string) operators.Missing {
	return operators.Missing{Ref: ref, Status: evaluate.StatusInputMissing, Reason: reason}
}

func (s *actionScope) lookupRef(ref string) any {
	if s.pathLevel {
		return s.c.pathRef(ref)
	}
	parts := strings.Split(strings.TrimPrefix(ref, "$"), ".")
	var root any
	switch parts[0] {
	case "inputs":
		if len(parts) >= 2 {
			v, ok := s.input(parts[1])
			if !ok {
				return missing(ref, "reference_unresolved")
			}
			return walkRef(v, parts[2:], ref)
		}
		root = s.allInputs()
	case "states":
		if len(parts) >= 2 {
			if parts[1] == "after" {
				s.ensureAfter()
			}
			s.c.noteReads(s.stateReads[parts[1]])
		}
		root = s.states
	case "requests":
		if len(parts) >= 2 {
			return walkRef(s.request(parts[1]), parts[2:], ref)
		}
		root = s.allRequests()
	case "bindings":
		if len(parts) >= 2 {
			return walkRef(s.binding(parts[1]), parts[2:], ref)
		}
		root = s.bindings
	case "outputs":
		root = s.c.e.actionOutputs(s)
	case "context":
		if len(parts) >= 2 && contextNamespaces[parts[1]] {
			return walkRef(s.contextNamespace(parts[1]), parts[2:], ref)
		}
		root = s.c.e.contextValues()
	case "observations":
		return missing(ref, "observation_not_collected")
	default:
		if as, ok := s.emitName(); ok && parts[0] == as {
			return walkRef(s.emitMember(), parts[1:], ref)
		}
		return s.c.pathRef(ref)
	}
	return walkRef(root, parts[1:], ref)
}

// emitName is the `emit.as` variable of the step, if it declares one.
func (s *actionScope) emitName() (string, bool) {
	em, _ := s.doc["emit"].(map[string]any)
	as, _ := em["as"].(string)
	return as, as != ""
}

// emitMember (`emit` with evaluation_phase BEFORE_ACTION_CHECKS): the
// step is evaluated once per member of the emitted result set. The member
// is a candidate choice like an EACH binding: further members become
// sibling candidates, an incompletely enumerated set keeps an unvisited
// member (missing_member PRESERVE_UNKNOWN_MEMBER), an empty complete set is
// an empty domain.
func (s *actionScope) emitMember() any {
	em, _ := s.doc["emit"].(map[string]any)
	as, _ := em["as"].(string)
	key := s.stepID + ".emit." + as
	if v, ok := s.c.choices[key]; ok {
		s.c.noteRead(key, v)
		return v
	}
	if s.inProgress["e:"+as] {
		return missing("$"+as, "emit_cycle")
	}
	s.inProgress["e:"+as] = true
	defer delete(s.inProgress, "e:"+as)
	set := s.resolve(em["each"])
	var v any
	switch x := set.(type) {
	case operators.Missing, emptyDomain:
		v = x
	default:
		members, complete, reason, ok := setMembers(set)
		if !ok {
			v = missing("$"+as, "emit_source_not_a_result_set")
		} else {
			v = s.c.chooseEach(key, "$"+as, members, complete, evaluate.StatusInputMissing, reason, "emit:"+as)
		}
	}
	s.c.choices[key] = v
	s.c.noteRead(key, v)
	return v
}

func walkRef(root any, parts []string, ref string) any {
	cur := root
	for _, p := range parts {
		switch x := cur.(type) {
		case operators.Missing:
			return x
		case emptyDomain:
			return x
		case map[string]any:
			v, ok := x[p]
			if !ok {
				return missing(ref, "reference_unresolved")
			}
			cur = v
		default:
			return missing(ref, "reference_unresolved")
		}
	}
	return cur
}

// contextNamespaces are the `$context.*` namespaces an action compares its
// request against (KubeSeek-034 other_namespace, KubeSeek-038 exception_namespace
// and normal_namespace).
var contextNamespaces = map[string]bool{"exception_namespace": true, "normal_namespace": true, "other_namespace": true}

// contextNamespace: the namespaces are derived
// from the step's selected request. The exception namespace is the
// request's own namespace; a normal or other namespace is each other
// namespace of the before state (a choice of the step, like an EACH
// binding: the counterfactual holds when some other namespace differs).
func (s *actionScope) contextNamespace(name string) any {
	key := s.stepID + ".context." + name
	if v, ok := s.c.choices[key]; ok {
		s.c.noteRead(key, v)
		return v
	}
	ref := "$context." + name
	sel, ok := s.request("selected").(map[string]any)
	if !ok || wireUnresolved(sel["namespace"]) {
		return missing(ref, "selected_request_unresolved")
	}
	ns := str(sel["namespace"])
	if ns == "" {
		return missing(ref, "selected_request_has_no_namespace")
	}
	st, ok := s.states["before"].(StateRef)
	if !ok {
		st = s.c.e.currentState()
	}
	res := s.c.e.produce(st, nil, "resources.Namespace", nil)
	var rows []map[string]any
	for _, r := range res.Rows {
		if (str(get(r, "resource_ref", "name")) == ns) == (name == "exception_namespace") {
			rows = append(rows, r)
		}
	}
	var v any
	if name == "exception_namespace" {
		switch {
		case len(rows) > 0:
			v = rows[0]
		case res.Complete:
			v = emptyDomain{Key: key, Source: "resources.Namespace"}
		default:
			v = operators.Missing{Ref: ref, Status: statusOr(res.Status), Reason: "binding_source_incomplete:" + res.Reason}
		}
		s.c.choices[key] = v
	} else {
		v = s.c.chooseEach(key, ref, rows, res.Complete, statusOr(res.Status), res.Reason, "resources.Namespace")
	}
	s.c.noteRead(key, v)
	return v
}

// contextValues are the `$context.*` values of a run.
func (e *pathEval) contextValues() map[string]any {
	return map[string]any{"kubernetes_api_endpoint": facts.APIEndpoint(e.env(e.currentState(), nil)),
		"cluster_id": e.oc.Snapshot.ClusterID}
}

// pathRef resolves references valid at path level.
func (c *candidateRun) pathRef(ref string) any {
	parts := strings.Split(strings.TrimPrefix(ref, "$"), ".")
	switch parts[0] {
	case "states":
		if len(parts) == 2 && parts[1] == "current" {
			return c.e.currentState()
		}
	case "entry":
		e := c.entry()
		if len(parts) >= 2 {
			if m, ok := e.(map[string]any); ok {
				c.noteRead("entry/"+parts[1], m[parts[1]])
			} else {
				c.noteRead("entry", e)
			}
		}
		return walkRef(e, parts[1:], ref)
	case "bindings":
		if len(parts) >= 2 {
			return walkRef(c.pathBinding(parts[1]), parts[2:], ref)
		}
	case "context":
		return walkRef(c.e.contextValues(), parts[1:], ref)
	default:
		if out, ok := c.stepOut[parts[0]]; ok {
			c.noteReads(c.stepReads[parts[0]])
			return walkRef(out, parts[1:], ref)
		}
	}
	return missing(ref, "reference_unresolved")
}

// entry binds the path's start inputs to one consistent foothold row.
func (c *candidateRun) entry() any {
	if v, ok := c.choices["entry"]; ok {
		return v
	}
	names, _ := c.e.path.Doc["entry_inputs"].([]any)
	if len(names) == 0 {
		c.choices["entry"] = map[string]any{}
		return c.choices["entry"]
	}
	decl, _ := c.e.def.Doc["entry"].(map[string]any)
	inputs, _ := decl["inputs"].(map[string]any)
	kinds := map[string]string{}
	for _, n := range names {
		name, _ := n.(string)
		in, _ := inputs[name].(map[string]any)
		from, _ := in["from"].(string)
		kinds[name] = from
	}
	env := c.e.env(c.e.currentState(), nil)
	if c.e.declaresNodeStart() {
		env.Hints[facts.NodeStartHint] = true
	}
	rows, complete, reason := facts.EntryRows(env, kinds)
	unvisited := missing("$entry", "entry_pool_incomplete:"+reason)
	if len(rows) == 0 {
		if complete {
			v := emptyDomain{Key: "entry", Source: facts.StartModel}
			c.choices["entry"] = v
			return v
		}
		c.choices["entry"] = unvisited
		return unvisited
	}
	vals := make([]any, 0, len(rows))
	for _, r := range rows[1:] {
		vals = append(vals, r)
	}
	if !complete {
		vals = append(vals, unvisited)
	}
	c.branch("entry", vals)
	c.choices["entry"] = rows[0]
	return rows[0]
}

// declaresNodeStart: the path's first action checks that its
// operator is a usable node identity, so node identities held through host
// access belong to its start pool.
func (e *pathEval) declaresNodeStart() bool {
	steps, _ := e.path.Doc["steps"].([]any)
	if len(steps) == 0 {
		return false
	}
	step, _ := steps[0].(map[string]any)
	actions, _ := e.def.Doc["actions"].(map[string]any)
	doc, _ := actions[str(step["use"])].(map[string]any)
	checks, _ := doc["checks"].(map[string]any)
	for _, c := range checks {
		cm, _ := c.(map[string]any)
		if cm["check"] == "identity.node_subject_usable" {
			return true
		}
	}
	return false
}

// pathBinding resolves a definition-level binding (bindings: at the top).
func (c *candidateRun) pathBinding(name string) any {
	decls, _ := c.e.def.Doc["bindings"].(map[string]any)
	decl, ok := decls[name].(map[string]any)
	if !ok {
		return missing("$bindings."+name, "binding_undefined")
	}
	scope := &actionScope{c: c, pathLevel: true}
	return c.bind("path."+name, decl, c.e.currentState(), nil, scope)
}

func (c *candidateRun) resolvePathValue(v any) any {
	s := &actionScope{c: c, pathLevel: true}
	switch x := v.(type) {
	case string:
		if strings.HasPrefix(x, "$") {
			return c.pathRef(x)
		}
	case map[string]any, []any:
		return s.resolve(v)
	}
	return v
}

// ---- expressions ------------------------------------------------------

// evalExpr evaluates an action-level expression.
func (s *actionScope) evalExpr(expr any) *evaluate.Result {
	m, ok := expr.(map[string]any)
	if !ok {
		return evaluate.Unresolved(evaluate.StatusInputInvalid, "expression_invalid", nil)
	}
	switch {
	case m["check"] != nil:
		return s.callCheck(m)
	case m["result"] != nil:
		name, _ := m["result"].(string)
		return s.checkResult(name)
	case m["all"] != nil:
		if s.c.tOnly && s.negations == 0 {
			// a T-only search stops at the first operand that is not
			// T (never under a negation, where F and U differ)
			return evaluate.AllUntilNotTrue(s.lazies(m["all"]))
		}
		return evaluate.All(s.lazies(m["all"]))
	case m["any"] != nil:
		return evaluate.Any(s.lazies(m["any"]))
	case m["not"] != nil:
		s.negations++
		defer func() { s.negations-- }()
		return negate(s.evalExpr(m["not"]))
	case m["condition"] != nil:
		return s.condition(m)
	case m["by_action"] != nil:
		ba, _ := m["by_action"].(map[string]any)
		sub, ok := ba[s.action]
		if !ok || sub == nil {
			return evaluate.Decided(true, "condition_not_applicable_to_action", nil)
		}
		return s.evalExpr(sub)
	case m["input_available"] != nil:
		return s.c.inputAvailable(m["input_available"])
	case m["declared_links"] != nil:
		return s.c.declaredLinks(m["declared_links"])
	case m[pathScopeKey] != nil:
		return s.pathScoped(m[pathScopeKey])
	}
	return evaluate.Unresolved(evaluate.StatusEngineUnsupported, "expression_form_unsupported", nil)
}

func (s *actionScope) lazies(v any) []evaluate.Lazy {
	list, _ := v.([]any)
	out := make([]evaluate.Lazy, 0, len(list))
	for _, e := range list {
		e := e
		out = append(out, evaluate.Lazy{Eval: func() *evaluate.Result { return s.evalExpr(e) }, Expression: e})
	}
	return out
}

// emptyDomainFalse reports whether an F is decided by an empty binding
// domain: the deciding F operands lead to a binding_domain_empty leaf.
func emptyDomainFalse(r *evaluate.Result) bool {
	for depth := 0; depth < 64 && r != nil; depth++ {
		if strings.HasPrefix(r.Reason, "binding_domain_empty") {
			return true
		}
		var next *evaluate.Result
		for _, op := range r.Operands {
			if op != nil && op.Value == evaluate.False {
				next = op
				break
			}
		}
		r = next
	}
	return false
}

// setOverride sets one copy_of override. A dotted key names a nested field
// (`body.metadata.namespace`, KubeSeek-034·038); the maps along the path are
// copied, so the copied value is not changed. A path through a value that
// is not an object (an unresolved marker) is left as it is: the marker
// keeps the request unresolved.
func setOverride(out map[string]any, key string, v any) {
	parts := strings.Split(key, ".")
	cur := out
	for _, p := range parts[:len(parts)-1] {
		x, present := cur[p]
		next, isMap := x.(map[string]any)
		if present && !isMap {
			return
		}
		cp := make(map[string]any, len(next)+1)
		for k, e := range next {
			cp[k] = e
		}
		cur[p] = cp
		cur = cp
	}
	cur[parts[len(parts)-1]] = v
}

func negate(r *evaluate.Result) *evaluate.Result {
	if r.Value != evaluate.Unknown && len(r.Assumptions) > 0 {
		// a value reached through an approved assumption stands for
		// "possible"; its negation is not proven by the assumption (an
		// attacker-favourable assumption would turn into a proof that the
		// attack is impossible), so it is undecided
		u := evaluate.Unresolved(evaluate.StatusInputMissing, "negated_assumed_result:"+r.Reason,
			map[string]any{"assumptions": append([]string(nil), r.Assumptions...)})
		u.Operands = []*evaluate.Result{r}
		return u
	}
	if r.Value == evaluate.False && emptyDomainFalse(r) {
		// an F because a binding has no member says there is no
		// candidate, not that the check fails for one; its negation is no
		// candidate either (a vacuous T otherwise: KubeSeek-038 c01 with no
		// normal namespace)
		return r
	}
	c := r.Clone()
	switch r.Value {
	case evaluate.True:
		c.Value = evaluate.False
	case evaluate.False:
		c.Value = evaluate.True
	}
	c.Reason = "not:" + r.Reason
	c.Operands = []*evaluate.Result{r}
	return c
}

func (s *actionScope) checkResult(name string) *evaluate.Result {
	if r, ok := s.checks[name]; ok {
		return r
	}
	checks, _ := s.doc["checks"].(map[string]any)
	def, ok := checks[name].(map[string]any)
	if !ok {
		return evaluate.Unresolved(evaluate.StatusInputInvalid, "check_undefined:"+name, nil)
	}
	r := s.callCheck(def)
	s.checks[name] = r
	return r
}

func (s *actionScope) callCheck(def map[string]any) *evaluate.Result {
	op, _ := def["check"].(string)
	with, _ := def["with"].(map[string]any)
	reads := s.c.push()
	args := map[string]any{}
	argReads := map[string]map[string]string{}
	for _, k := range sortedKeys(with) { // key order: binding order is deterministic
		at := s.c.push()
		args[k] = s.resolve(with[k])
		s.c.pop()
		argReads[k] = at
	}
	s.c.pop()
	s.c.noteReads(reads)
	var r *evaluate.Result
	if ed, ok := firstEmpty(args); ok {
		// a complete source without a matching row: the action has no
		// candidate in this branch
		r = evaluate.Decided(false, "binding_domain_empty:"+ed.Source, map[string]any{"binding": ed.Key})
		if asms := ed.assumptionsList(); len(asms) > 0 {
			r.Assumptions = asms
		}
	} else {
		r = operators.Call(s.c.e, op, args)
	}
	stateID := s.c.e.currentState().ID
	if st, ok := args["state"].(StateRef); ok {
		stateID = st.ID
	}
	if s.c.checkReads == nil {
		s.c.checkReads = map[*evaluate.Result]map[string]string{}
	}
	if r.DependsOn != nil {
		// the operation decided on these arguments only
		narrow := map[string]string{}
		for _, k := range r.DependsOn {
			for rk, rv := range s.dependsOnReads(k, with, argReads) {
				narrow[rk] = rv
			}
		}
		reads = narrow
	}
	if r.Value == evaluate.Unknown && r.DependsOn == nil && operators.MissingDecides(op) {
		// the call is UNKNOWN because of its first unresolved argument, whatever
		// the others are: its reads decide (the T-only search's non-T cover)
		for _, k := range sortedKeys(args) {
			if operators.HasMissing(args[k]) {
				reads = argReads[k]
				break
			}
		}
	}
	s.c.checkReads[r] = reads
	if r.Value == evaluate.Unknown {
		if s.c.checkOps == nil {
			s.c.checkOps = map[*evaluate.Result]string{}
		}
		s.c.checkOps[r] = op
	}
	if r.Value == evaluate.False {
		if s.c.checkKeys == nil {
			s.c.checkKeys = map[*evaluate.Result]string{}
		}
		s.c.checkKeys[r] = checkKey(s.stepID, def, args, r.DependsOn)
		if op == "rbac.allowed" || op == "authorization.allowed" {
			a := args
			if op == "authorization.allowed" {
				// authorization.allowed is rbac.allowed of the actor
				a = map[string]any{"subject": args["actor"], "request": args["request"], "state": args["state"]}
			}
			if k := s.c.rbacDeniedClass(a); k != "" {
				s.c.checkKeys[r] = k
			}
		}
	}
	s.c.calcs = append(s.c.calcs, Calc{
		Operation: op, args: args, Result: r,
		Scope: s.c.e.path.ID + "/" + s.stepID, StateID: stateID,
	})
	return r
}

func digestArgs(args map[string]any) string {
	d, err := wire.Digest(toWire(args))
	if err != nil {
		return ""
	}
	return d
}

// toWire converts engine values (states, markers) for hashing and traces.
func toWire(v any) any {
	switch x := v.(type) {
	case StateRef:
		return x.Wire()
	case operators.Missing:
		return map[string]any{"$unresolved": x.Ref}
	case emptyDomain:
		if x.Assumptions != "" {
			return map[string]any{"$empty_domain": x.Source, "assumptions": x.Assumptions}
		}
		return map[string]any{"$empty_domain": x.Source}
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, e := range x {
			out[k] = toWire(e)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = toWire(e)
		}
		return out
	}
	return v
}

func (s *actionScope) condition(m map[string]any) *evaluate.Result {
	id, _ := m["condition"].(string)
	conds, _ := s.c.e.def.Doc["conditions"].([]any)
	for _, c := range conds {
		cm, _ := c.(map[string]any)
		if cm["id"] != id {
			continue
		}
		req, ok := cm["requires"]
		// configuration potential: a condition may declare the requirement
		// that replaces its runtime-observation requirement
		if mode, _ := m["mode"].(string); mode == "POTENTIAL" {
			if pr, ok2 := cm["potential_requires"]; ok2 && pr != nil {
				req, ok = pr, true
			}
		}
		if !ok || req == nil {
			return evaluate.Decided(true, "condition_without_requirement:"+id, nil)
		}
		return s.evalExpr(req)
	}
	return evaluate.Unresolved(evaluate.StatusInputInvalid, "condition_undefined:"+id, nil)
}

// inputAvailable checks that each referenced entry input resolved.
func (c *candidateRun) inputAvailable(v any) *evaluate.Result {
	var refs []any
	switch x := v.(type) {
	case []any:
		refs = x
	case string:
		if x == "$entry_requirements" {
			refs, _ = c.e.path.Doc["entry_requirements"].([]any)
		} else {
			refs = []any{x}
		}
	}
	for _, r := range refs {
		ref, _ := r.(string)
		var val any
		if ref == "$entry" {
			val = c.entry()
		} else {
			val = c.resolvePathValue(ref)
		}
		switch m := val.(type) {
		case operators.Missing:
			return evaluate.Unresolved(evaluate.StatusInputMissing, "entry_input_unavailable:"+strings.TrimPrefix(m.Ref, "$"), nil)
		case emptyDomain:
			res := evaluate.Decided(false, "entry_domain_empty:"+m.Source, nil)
			if asms := m.assumptionsList(); len(asms) > 0 {
				res.Assumptions = asms
			}
			return res
		}
	}
	return evaluate.Decided(true, "entry_inputs_available", nil)
}

// runStep evaluates one step against the candidate's choices.
func (c *candidateRun) runStep(step map[string]any) *evaluate.Result {
	sid, _ := step["id"].(string)
	use, _ := step["use"].(string)
	actions, _ := c.e.def.Doc["actions"].(map[string]any)
	doc, ok := actions[use].(map[string]any)
	if !ok {
		return evaluate.Unresolved(evaluate.StatusInputInvalid, "action_undefined:"+use, nil)
	}
	s := &actionScope{c: c, stepID: sid, action: use, doc: doc, checks: map[string]*evaluate.Result{},
		states: map[string]any{}, bindings: map[string]any{}, requests: map[string]any{}}
	with, _ := step["with"].(map[string]any)
	// inputs are resolved on first reference, like bindings: a rejection
	// that does not read an input never expands the path binding behind it;
	// a step that is not F resolves the rest at the end (declared links,
	// outputs and traces read them)
	s.inputs = map[string]any{}
	s.withDecl = with
	stepReads := c.push()
	if c.inputReads == nil {
		c.inputReads = map[string]map[string]string{}
		c.stepReads = map[string]map[string]string{}
	}
	if c.stepIn == nil {
		c.stepIn = map[string]map[string]any{}
	}
	c.stepIn[sid] = s.inputs
	defer func() { c.pop(); c.stepReads[sid] = stepReads }()
	c.e.beforeState(s)
	s.bindingDecl, _ = doc["bindings"].(map[string]any)
	s.reqDecl, _ = doc["requests"].(map[string]any)
	s.inProgress = map[string]bool{}
	res := s.stepRefutation()
	if res != nil {
		c.classifyStepRefutation(s, res)
	} else {
		res = s.evalExpr(doc["requires"])
	}
	if res.Value != evaluate.False {
		s.allInputs()
	} else {
		// a refuted step keeps, for its trace, the inputs that bind nothing
		for _, k := range sortedKeys(s.withDecl) {
			if _, done := s.inputs[k]; !done && c.boundOnly(s.withDecl[k]) {
				s.input(k)
			}
		}
	}
	c.steps = append(c.steps, StepTrace{Step: sid, Action: use, inputs: s.inputs, Result: res})
	if res.Value != evaluate.False {
		// later steps may reference this step's outputs and requests
		c.stepOut[sid] = map[string]any{"outputs": c.e.actionOutputs(s), "requests": s.allRequests()}
	}
	return res
}

// binding resolves one step binding on first use.
func (s *actionScope) binding(name string) any {
	if v, ok := s.bindings[name]; ok {
		s.c.noteRead(s.stepID+"."+name, v)
		return v
	}
	b, ok := s.bindingDecl[name].(map[string]any)
	if !ok {
		return missing("$bindings."+name, "binding_undefined")
	}
	if s.inProgress["b:"+name] {
		return missing("$bindings."+name, "binding_cycle")
	}
	s.inProgress["b:"+name] = true
	defer delete(s.inProgress, "b:"+name)
	var v any
	if expr, ok := b["value"]; ok && b["from"] == nil {
		// a `value:` binding is the value of its expression (an input or
		// another binding passed on as is): one value, no domain to branch on
		v = s.resolve(expr)
		s.bindings[name] = v
		return v
	}
	if b["state"] == "after" {
		s.ensureAfter()
		st, ok := s.states["after"].(StateRef)
		if !ok {
			v = missing("$bindings."+name, "after_state_unresolved")
		} else {
			// resolve only the requests this binding refers to (plus the
			// selected request): resolving all requests could recurse into
			// requests that depend on bindings still being resolved
			s.request("selected")
			raw := string(wire.MustCanonical(b))
			for _, k := range sortedKeys(s.reqDecl) {
				if strings.Contains(raw, "$requests."+k+".") || strings.Contains(raw, "\"$requests."+k+"\"") {
					s.request(k)
				}
			}
			reqs := map[string]any{}
			for k, r := range s.requests {
				reqs[k] = r
			}
			v = s.c.bind(s.stepID+"."+name, b, st, reqs, s)
		}
	} else {
		st, ok := s.states["before"].(StateRef)
		if !ok {
			st = s.c.e.currentState()
		}
		v = s.c.bind(s.stepID+"."+name, b, st, s.referencedRequests(b), s)
	}
	s.bindings[name] = v
	return v
}

// request resolves one named request on first use and fingerprints it.
func (s *actionScope) request(name string) any {
	if v, ok := s.requests[name]; ok {
		s.c.noteReads(s.requestReads[name])
		return v
	}
	decl, ok := s.reqDecl[name]
	if !ok {
		return missing("$requests."+name, "request_undefined")
	}
	if s.inProgress["r:"+name] {
		return missing("$requests."+name, "request_cycle")
	}
	s.inProgress["r:"+name] = true
	defer delete(s.inProgress, "r:"+name)
	t := s.c.push()
	defer func() {
		s.c.pop()
		s.c.noteReads(t)
		if s.requestReads == nil {
			s.requestReads = map[string]map[string]string{}
		}
		s.requestReads[name] = t
	}()
	var v any
	if dm, ok := decl.(map[string]any); ok && dm["copy_of"] != nil {
		// a request copied from another value with field overrides
		base := s.resolve(dm["copy_of"])
		bm, ok := base.(map[string]any)
		if !ok {
			v = base // unresolved: keep the marker
		} else {
			out := wire.Clone(toWire(bm)).(map[string]any)
			for k, o := range bm {
				out[k] = o
			}
			if ov, ok := dm["overrides"].(map[string]any); ok {
				for _, k := range sortedKeys(ov) {
					setOverride(out, k, s.resolve(ov[k]))
				}
			}
			delete(out, "fingerprint")
			v = fingerprint(out)
			if pd, ok := dm["apply_json_patch"]; ok {
				// the request as an admission webhook's JSONPatch
				// response leaves it (the patch applies to the object)
				switch p := s.resolve(pd).(type) {
				case operators.Missing, emptyDomain:
					v = missing("$requests."+name, "json_patch_unresolved")
				default:
					body, err := applyJSONPatch(out["body"], p)
					if err != nil {
						v = missing("$requests."+name, "json_patch_failed:"+err.Error())
					} else {
						out["body"] = body
						v = fingerprint(out)
					}
				}
			}
		}
	} else if dm, ok := decl.(map[string]any); ok {
		// field by field in key order, as resolve does (same binding order),
		// each field with its own read set
		out := make(map[string]any, len(dm))
		fields := make(map[string]map[string]string, len(dm))
		for _, k := range sortedKeys(dm) {
			ft := s.c.push()
			out[k] = s.resolve(dm[k])
			s.c.pop()
			s.c.noteReads(ft)
			fields[k] = ft
		}
		if s.requestFieldReads == nil {
			s.requestFieldReads = map[string]map[string]map[string]string{}
		}
		s.requestFieldReads[name] = fields
		v = fingerprint(out)
	} else {
		v = fingerprint(s.resolve(decl))
	}
	s.requests[name] = v
	return v
}

// dependsOnReads are the reads of one DependsOn name: a dotted field
// of an argument given as a whole request ($requests.<name>) has the reads of
// that request field; otherwise the argument's reads.
func (s *actionScope) dependsOnReads(dep string, with map[string]any, argReads map[string]map[string]string) map[string]string {
	top, rest, dotted := strings.Cut(dep, ".")
	if dotted && !s.c.e.opt.NoFieldReads {
		if ref, ok := with[top].(string); ok && strings.HasPrefix(ref, "$requests.") {
			name := strings.TrimPrefix(ref, "$requests.")
			if fields, ok := s.requestFieldReads[name]; ok && !strings.Contains(name, ".") {
				field, _, _ := strings.Cut(rest, ".")
				return fields[field] // an undeclared field reads nothing
			}
		}
	}
	return argReads[top]
}

func (s *actionScope) allRequests() map[string]any {
	for _, k := range sortedKeys(s.reqDecl) {
		s.request(k)
	}
	return s.requests
}

func (s *actionScope) ensureAfter() {
	if s.afterDone {
		return
	}
	s.afterDone = true
	t := s.c.push()
	s.c.noteReads(s.stateReads["before"]) // the after state builds on before
	s.c.e.afterState(s)
	s.c.pop()
	s.setStateReads("after", t)
}

func (s *actionScope) setStateReads(name string, t map[string]string) {
	if s.stateReads == nil {
		s.stateReads = map[string]map[string]string{}
	}
	s.stateReads[name] = t
}

func (e *pathEval) beforeState(s *actionScope) {
	decl, _ := s.doc["states"].(map[string]any)
	if b, ok := decl["before"].(map[string]any); ok {
		if from, ok := b["from"].(string); ok {
			t := s.c.push()
			s.states["before"] = s.resolve(from)
			s.c.pop()
			s.setStateReads("before", t)
		}
	}
}

// afterState derives the hypothetical state of the step from its declared
// apply_requests; same_as aliases another state.
func (e *pathEval) afterState(s *actionScope) {
	decl, _ := s.doc["states"].(map[string]any)
	a, ok := decl["after"].(map[string]any)
	if !ok {
		return
	}
	if same, _ := a["same_as"].(string); same != "" {
		s.states["after"] = s.states[same]
		return
	}
	baseName, _ := a["base"].(string)
	if baseName == "" {
		baseName = "before"
	}
	base, ok := s.states[baseName].(StateRef)
	if !ok {
		s.states["after"] = missing("$states.after", "base_state_unresolved")
		return
	}
	var reqs []map[string]any
	var collect func(v any)
	collect = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			// unresolved parts are kept as explicit markers; producers and
			// operations treat them as unknown
			reqs = append(reqs, toWire(x).(map[string]any))
		case []any:
			for _, e := range x {
				collect(e)
			}
		case operators.Missing:
			// a whole request that is unresolved still changes the state:
			// keep it as a marker so no source claims a complete domain
			reqs = append(reqs, map[string]any{"$unresolved": x.Ref})
		case emptyDomain:
			reqs = append(reqs, map[string]any{"$unresolved": "$empty_domain:" + x.Source})
		}
	}
	collect(s.resolve(a["apply_requests"]))
	collect(s.resolve(a["apply_request"]))
	// the label names the step, not the path: two paths that apply the
	// same requests to the same base reach the same state (prefix
	// sharing); the requests and the base already identify the state
	label := e.def.Ref + "/" + s.stepID + "/" + s.action
	s.states["after"] = base.Derive(label, reqs)
}

func fingerprint(v any) any {
	m, ok := v.(map[string]any)
	if !ok {
		return v
	}
	c := make(map[string]any, len(m)+1)
	for k, x := range m {
		if k != "fingerprint" {
			c[k] = x
		}
	}
	c["fingerprint"] = wire.MustDigest(toWire(c))
	return c
}

func (e *pathEval) actionOutputs(s *actionScope) map[string]any {
	decl, _ := s.doc["outputs"].(map[string]any)
	out := map[string]any{}
	for _, k := range sortedKeys(decl) {
		v := decl[k]
		if str, ok := v.(string); ok && strings.HasPrefix(str, "$outputs.") {
			continue
		}
		out[k] = s.resolve(v)
	}
	return out
}

func firstEmpty(v any) (emptyDomain, bool) {
	switch x := v.(type) {
	case emptyDomain:
		return x, true
	case map[string]any:
		for _, k := range sortedKeys(x) {
			if e, ok := firstEmpty(x[k]); ok {
				return e, true
			}
		}
	case []any:
		for _, e := range x {
			if r, ok := firstEmpty(e); ok {
				return r, true
			}
		}
	}
	return emptyDomain{}, false
}

// declaredLinks verifies the path's data-flow links: the value produced at
// `from` is the value the target step received at `to`. A link into a step
// that was not reached stays undecided (the reducer only gets here when no
// earlier operand rejected the candidate).
func (c *candidateRun) declaredLinks(v any) *evaluate.Result {
	if s, ok := v.(string); ok && s == "$links" {
		v = c.e.path.Doc["links"]
	}
	links, ok := v.([]any)
	if !ok {
		return evaluate.Unresolved(evaluate.StatusInputInvalid, "declared_links_invalid", nil)
	}
	// Kleene ALL — a broken link decides F even after an undecided one
	var undecided *evaluate.Result
	for _, l := range links {
		lm, _ := l.(map[string]any)
		r := c.linkCheck(lm)
		if r == nil {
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

// linkCheck decides one declared link: nil when it holds, else the
// rejecting or undecided result.
func (c *candidateRun) linkCheck(lm map[string]any) *evaluate.Result {
	from, _ := lm["from"].(string)
	to, _ := lm["to"].(string)
	parts := strings.SplitN(to, ".", 3)
	if len(parts) == 3 && parts[1] == "requests" {
		return c.requestLink(from, to, parts[0], parts[2])
	}
	if len(parts) != 3 || parts[1] != "inputs" {
		return evaluate.Unresolved(evaluate.StatusInputInvalid, "declared_link_target_invalid:"+to, nil)
	}
	in, ran := c.stepIn[parts[0]]
	if !ran {
		return evaluate.Unresolved(evaluate.StatusLinkPending, "declared_link_step_not_reached:"+parts[0], nil)
	}
	got, ok := in[parts[2]]
	if !ok {
		return evaluate.Decided(false, "declared_link_input_absent:"+to, nil)
	}
	want := c.pathRef(from)
	switch want.(type) {
	case operators.Missing:
		return evaluate.Unresolved(evaluate.StatusInputMissing, "declared_link_source_unresolved:"+from, nil)
	}
	if _, isMissing := got.(operators.Missing); isMissing {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "declared_link_target_unresolved:"+to, nil)
	}
	if !wire.Equal(toWire(want), toWire(got)) {
		return evaluate.Decided(false, "declared_link_broken:"+from+"->"+to, nil)
	}
	return nil
}

// referencedRequests resolves the requests a binding declaration refers to.
func (s *actionScope) referencedRequests(b map[string]any) map[string]any {
	raw := string(wire.MustCanonical(b))
	if !strings.Contains(raw, "$requests.") {
		return nil
	}
	out := map[string]any{}
	for _, k := range sortedKeys(s.reqDecl) {
		if strings.Contains(raw, "$requests."+k+".") || strings.Contains(raw, "\"$requests."+k+"\"") {
			out[k] = s.request(k)
		}
	}
	return out
}

// requestSemanticFields identify what a request asks the API server to do.
var requestSemanticFields = []string{"subject", "target", "api_group", "resource", "subresource", "verb", "namespace", "name", "body", "serviceaccount_ref"}

// requestLink verifies a request-to-request link: the request named
// at `from` (for example the follow-up request an admission scope change
// was made for) is the request the target step actually sent. Requests are
// compared on their semantic fields; nil when the link holds.
func (c *candidateRun) requestLink(from, to, stepID, name string) *evaluate.Result {
	out, ran := c.stepOut[stepID]
	if !ran {
		return evaluate.Unresolved(evaluate.StatusLinkPending, "declared_link_step_not_reached:"+stepID, nil)
	}
	reqs, _ := out["requests"].(map[string]any)
	got, ok := reqs[name].(map[string]any)
	if !ok {
		if _, isMissing := reqs[name].(operators.Missing); isMissing {
			return evaluate.Unresolved(evaluate.StatusInputMissing, "declared_link_target_unresolved:"+to, nil)
		}
		return evaluate.Decided(false, "declared_link_request_absent:"+to, nil)
	}
	want, ok := c.pathRef(from).(map[string]any)
	if !ok {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "declared_link_source_unresolved:"+from, nil)
	}
	return compareLinkedRequest(want, got, from, to)
}

// compareLinkedRequest: every semantic field of a linked request must
// agree (Kleene ALL): a differing field decides F even after an unresolved
// one; nil when they agree.
func compareLinkedRequest(want, got map[string]any, from, to string) *evaluate.Result {
	var undecided *evaluate.Result
	for _, f := range requestSemanticFields {
		a, b := want[f], got[f]
		_, ma := a.(operators.Missing)
		_, mb := b.(operators.Missing)
		switch {
		case ma:
			if undecided == nil {
				undecided = evaluate.Unresolved(evaluate.StatusInputMissing, "declared_link_source_unresolved:"+from+"."+f, nil)
			}
		case mb:
			if undecided == nil {
				undecided = evaluate.Unresolved(evaluate.StatusInputMissing, "declared_link_target_unresolved:"+to+"."+f, nil)
			}
		case !SameValue(a, b):
			return evaluate.Decided(false, "declared_link_broken:"+from+"->"+to+":"+f, nil)
		}
	}
	return undecided
}
