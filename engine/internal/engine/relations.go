package engine

import (
	"reflect"
	"sort"
	"strconv"
	"strings"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/workload"
	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
)

// Relations (start -> target).
//
// Every true witness of a path is also recorded as the (start, target) pairs
// it shows, apart from the evidence retention: the report keeps the
// witnesses its budget allows, the relations of every witness are counted.
// The start is named like the fix points' starts (a Pod by the workload
// controller that owns it). The target is the witness's semantic connection
// target when the connection projection rebuilds it (CONNECTION), else the
// object its path's last step chose (LAST_STEP_CHOICE: a reference choice,
// or a proposal's target_ref), else none.
//
// True lineages merged into a state past maxWitnessReps keep no trace. A
// merged lineage continues as the representative (same key, same
// evaluation), but the key holds only what later steps read, so its start
// and a target chosen before the merge can differ from the
// representative's. Each such lineage leaves a seed when it is merged: its
// entry and the targets it chose already at steps that end a path of the
// definition (a shared prefix is searched once for all of them). At the
// path's end a seed's target is the one its last step chose, or else the
// one the representative chose (the lineage continued as it). Seeds carry
// no trace: their target is a LAST_STEP_CHOICE and they rest on no fix
// point.

// Target bases.
const (
	BasisConnection = "CONNECTION"
	BasisLastStep   = "LAST_STEP_CHOICE"
	BasisNone       = "NONE"
)

// maxRelations bounds the distinct relations one model run records; the
// witnesses of the others are only counted (RelationPlan.Bound).
const maxRelations = 8192

// maxSeeds bounds the distinct seeds a state keeps; the lineages past it
// are only counted (RelationPlan.Unseeded). A state can hold more than
// 1,024 distinct starts and targets (a few starts, hundreds of targets).
const maxSeeds = 4096

// RelEnd is one end of a relation: its label ("Kind namespace/name", a
// start's workload), kind and UID ("" when there is none: several starts,
// attacker-created or unobserved objects).
//
// Infra marks node infrastructure (workload.InfraDaemonSet or
// workload.InfraControlPlane, "" when it is not): a start whose every part
// is, a target object that is. It does not identify the end (key).
//
// Variant is set on a folded target (foldTarget): the key of the concrete
// target it stands for. It does not identify the end either.
type RelEnd struct {
	Label, Kind, UID string
	Infra            string
	Variant          string
}

// maxVariants bounds the distinct concrete targets counted per folded
// relation.
const maxVariants = 4096

// foldTarget folds the variants of one attack into one target
// (relations-inventory-design.md 15): a Pod the attacker makes, whose
// generated name carries the node and the request it was made by
// (kubeseek-<kind>-<ServiceAccount>-<8 hex digits>, a static Pod
// kubeseek-static-<8 hex digits>-<node>), keeps its namespace, kind and
// ServiceAccount; a host file loses its node. Other ends are kept as they
// are.
func (e *pathEval) foldTarget(t *RelEnd) *RelEnd {
	if t == nil || t.Variant != "" {
		return t
	}
	switch t.Kind {
	case "Pod":
		ref, ok := strings.CutPrefix(t.Label, "Pod ")
		ns, name, hasNS := strings.Cut(ref, "/")
		if !ok || !hasNS || t.UID != "" || !strings.HasPrefix(name, "kubeseek-") {
			return t
		}
		folded := ""
		if strings.HasPrefix(name, "kubeseek-static-") {
			folded = "kubeseek-static-*"
		} else if base, ok := podBase(name); ok {
			folded = base + "-*"
		} else {
			return t
		}
		return &RelEnd{Label: "Pod " + ns + "/" + folded, Kind: "Pod", Variant: t.key()}
	case "HostFile":
		rest := strings.TrimPrefix(t.Label, "HostFile ")
		if node, file, ok := strings.Cut(rest, ":"); ok && e.isNode(node) {
			rest = file
		}
		return &RelEnd{Label: "HostFile *:" + rest, Kind: "HostFile", Variant: t.key()}
	}
	return t
}

// isNode reports whether s names an observed Node (by UID or name).
func (e *pathEval) isNode(s string) bool {
	if s == "" || e.oc == nil || e.oc.Snapshot == nil {
		return false
	}
	if r := e.oc.Snapshot.ByUID[s]; r != nil {
		return r.Ref.Kind == "Node"
	}
	return facts.IndexOf(e.oc).Find("Node", "", s) != nil
}

// objectInfra is the node infrastructure kind of an observed object: a Pod
// judged by itself and its owners, a workload by its Pod template.
func objectInfra(snap *observation.Snapshot, uid string) string {
	if snap == nil || uid == "" {
		return ""
	}
	r := snap.ByUID[uid]
	if r == nil {
		return ""
	}
	if r.Ref.Kind == "Pod" {
		k, _, _ := workload.NodeInfrastructure(snap, r)
		return k
	}
	return workload.WorkloadNodeInfrastructure(r)
}

// markTargetInfra marks the targets of a path's relations that are node
// infrastructure (the starts are marked as they are recorded).
func markTargetInfra(p *RelationPlan, snap *observation.Snapshot) {
	if p == nil {
		return
	}
	for _, r := range p.Items {
		if r.Target != nil {
			r.Target.Infra = objectInfra(snap, r.Target.UID)
		}
	}
}

// key identifies an end: an observed object by kind and UID, anything else
// by its label.
func (r *RelEnd) key() string {
	if r == nil {
		return ""
	}
	if r.UID != "" {
		return "u:" + r.Kind + "|" + r.UID
	}
	return "l:" + r.Label
}

// relation is one (start, target) pair of a model run.
type relation struct {
	key        string
	source     RelEnd
	target     *RelEnd // nil: not determined
	connection bool    // a witness's connection projection named the target
	lastStep   bool    // a witness's (or seed's) last step choice named it
	example    int     // candidate index of a retained witness; -1 when none is
	untraced   uint64  // untraced lineages (seeds)
	// variants: the concrete targets a folded target stands for (at most
	// maxVariants)
	variants map[string]struct{}
	// path: the example path (examplepath.go) of the retained example, or
	// of the first witness when none is retained
	path *ExamplePath
}

// relRun is the relation record of a model run. A traced witness keeps the
// index of its relation set in its fix group (FixGroup.keys), so a witness
// several models found counts once.
type relRun struct {
	byKey  map[string]int32
	list   []*relation
	sets   [][]int32
	setIdx map[string]int32
	// bound counts the witnesses and untraced lineages with a relation past
	// maxRelations; unseeded the true lineages whose relation is not
	// recorded (untraced lineages past maxSeeds, lineages covered by an
	// equal state searched in an earlier round)
	bound, unseeded uint64
}

func (mr *ModelRun) relations() *relRun {
	if mr.rel == nil {
		mr.rel = &relRun{byKey: map[string]int32{}, setIdx: map[string]int32{}}
	}
	return mr.rel
}

// relationOf returns the index of the relation (source, target), adding it
// (-1 past maxRelations).
func (rr *relRun) relationOf(source RelEnd, target *RelEnd, basis string) int32 {
	k := source.Label + "\x00" + source.UID + "\x00" + target.key()
	i, ok := rr.byKey[k]
	if !ok {
		if len(rr.list) >= maxRelations {
			return -1
		}
		i = int32(len(rr.list))
		rr.byKey[k] = i
		rr.list = append(rr.list, &relation{key: k, source: source, target: target, example: -1})
	}
	r := rr.list[i]
	switch basis {
	case BasisConnection:
		r.connection = true
	case BasisLastStep:
		r.lastStep = true
	}
	if target != nil && target.Variant != "" {
		addVariant(&r.variants, target.Variant)
	}
	return i
}

func addVariant(set *map[string]struct{}, v string) {
	if *set == nil {
		*set = map[string]struct{}{}
	}
	if len(*set) < maxVariants {
		(*set)[v] = struct{}{}
	}
}

// setOf returns the index of a relation set (sorted, distinct).
func (rr *relRun) setOf(rels []int32) int32 {
	var b strings.Builder
	for _, r := range rels {
		b.WriteString(strconv.Itoa(int(r)))
		b.WriteByte(',')
	}
	k := b.String()
	if i, ok := rr.setIdx[k]; ok {
		return i
	}
	i := int32(len(rr.sets))
	rr.setIdx[k] = i
	rr.sets = append(rr.sets, append([]int32(nil), rels...))
	return i
}

// relTarget is a target of a witness with its basis.
type relTarget struct {
	end   *RelEnd
	basis string
}

// noteRelations records the relations of one traced witness (wire choices,
// its connection projection; entry is its internal entry choice) and
// returns the index of its relation set (-1 when every relation is past
// maxRelations).
func (e *pathEval) noteRelations(mr *ModelRun, wchoices map[string]any, wc witnessConn, entry any) int32 {
	rr := mr.relations()
	went, _ := wchoices["entry"].(map[string]any)
	src := e.relStart(entry, went)
	var targets []relTarget
	for _, t := range wc.targets {
		if end := e.connectionTarget(t); end != nil {
			targets = append(targets, relTarget{end, BasisConnection})
		}
	}
	if len(targets) == 0 {
		if end, _ := e.lastStepTarget(func(k string) any { return wchoices[k] }); end != nil {
			targets = append(targets, relTarget{end, BasisLastStep})
		} else {
			targets = append(targets, relTarget{nil, BasisNone})
		}
	}
	var rels []int32
	past := false
	ends := make([]*RelEnd, len(targets))
	folded := make([]*RelEnd, len(targets))
	for i, t := range targets {
		ends[i], folded[i] = t.end, e.foldTarget(t.end)
	}
	e.noteChain(mr, wchoices, e.chainSource(wchoices, went, false), false, src.Label, ends, folded)
	for ti, t := range targets {
		i := rr.relationOf(src, folded[ti], t.basis)
		if i < 0 {
			past = true
			continue
		}
		rels = append(rels, i)
	}
	if past {
		rr.bound++
	}
	if len(rels) == 0 {
		return -1
	}
	sort.Slice(rels, func(i, j int) bool { return rels[i] < rels[j] })
	out := rels[:1]
	for _, r := range rels[1:] {
		if r != out[len(out)-1] {
			out = append(out, r)
		}
	}
	return rr.setOf(out)
}

// retainedRelations notes the candidate index of a retained witness in its
// relations; a relation it becomes the example of takes its example path
// (path, nil: kept as it is).
func (mr *ModelRun) retainedRelations(set int32, idx int, path func() *ExamplePath) {
	if mr.rel == nil || set < 0 {
		return
	}
	for _, r := range mr.rel.sets[set] {
		if rel := mr.rel.list[r]; rel.example < 0 {
			rel.example = idx
			if path != nil {
				rel.path = path()
			}
		}
	}
}

// relStartEntry caches the start of an entry row; it holds the row, so the
// address is not reused while the cache lives.
type relStartEntry struct {
	row any
	end RelEnd
}

// relStart is the start of a witness: the fix points' start label, with
// the kind and UID of a single start (the workload a Pod folds into). It
// is cached by the internal entry row (shared by the lineages of a start).
func (e *pathEval) relStart(entry any, wentry map[string]any) RelEnd {
	p := rowPointer(entry)
	if p != 0 {
		if s, ok := e.relStarts[p]; ok {
			return s.end
		}
	}
	if wentry == nil {
		wentry, _ = toWire(entry).(map[string]any)
	}
	parts := e.startParts(wentry)
	var s RelEnd
	labels := make([]string, len(parts))
	for i, pt := range parts {
		labels[i] = pt.Label
	}
	s.Label = strings.Join(labels, " + ")
	if len(parts) == 1 {
		s.Kind, s.UID = parts[0].Kind, parts[0].UID
	}
	// node infrastructure when every part is: the first part's kind
	for i, pt := range parts {
		if pt.Infra == "" {
			s.Infra = ""
			break
		}
		if i == 0 {
			s.Infra = pt.Infra
		}
	}
	if p != 0 {
		if e.relStarts == nil {
			e.relStarts = map[uintptr]relStartEntry{}
		}
		e.relStarts[p] = relStartEntry{row: entry, end: s}
	}
	return s
}

// rowPointer identifies a shared row (0 for anything else).
func rowPointer(v any) uintptr {
	if m, ok := v.(map[string]any); ok && m != nil {
		return reflect.ValueOf(m).Pointer()
	}
	return 0
}

// lastStepID is the id of the path's last step.
func (e *pathEval) lastStepID() string {
	if e.relLast == "" {
		e.relLast = pathLastStep(e.path.Doc)
	}
	return e.relLast
}

func pathLastStep(doc map[string]any) string {
	steps, _ := doc["steps"].([]any)
	if n := len(steps); n > 0 {
		if s, _ := steps[n-1].(map[string]any); s != nil && str(s["id"]) != "" {
			return str(s["id"])
		}
	}
	return "-"
}

// lastSteps are the last step ids of the definition's paths and the
// path's own, sorted: a shared prefix is searched once for every path that
// starts with it, so a seed keeps the target of each.
func (e *pathEval) lastSteps() []string {
	if e.relLastAll == nil {
		set := map[string]bool{e.lastStepID(): true}
		if e.def != nil {
			for _, p := range e.def.Paths {
				set[pathLastStep(p.Doc)] = true
			}
		}
		e.relLastAll = sortedKeys(set)
	}
	return e.relLastAll
}

// lastStepTarget is the object the path's last step chose (get returns a
// choice in wire form): the reference of its target choice, else its
// proposal's target_ref, else the kind and name of the object its target
// creates. bound is false while the step has not chosen.
func (e *pathEval) lastStepTarget(get func(string) any) (end *RelEnd, bound bool) {
	return stepTarget(e.lastStepID(), get)
}

func stepTarget(last string, get func(string) any) (end *RelEnd, bound bool) {
	t, _ := get(last + ".target").(map[string]any)
	p, _ := get(last + ".proposal").(map[string]any)
	if t == nil && p == nil {
		return nil, false
	}
	if end := refEnd(t); end != nil {
		return end, true
	}
	if tr, _ := p["target_ref"].(map[string]any); tr != nil {
		if end := refEnd(tr); end != nil {
			return end, true
		}
	}
	if t != nil {
		body, _ := t["body"].(map[string]any)
		meta, _ := body["metadata"].(map[string]any)
		kind := str(t["kind"])
		if kind == "" {
			kind = str(body["kind"])
		}
		ns, name := str(t["namespace"]), str(t["name"])
		if ns == "" {
			ns = str(meta["namespace"])
		}
		if name == "" {
			name = str(meta["name"])
		}
		if name == "" && str(meta["generateName"]) != "" {
			name = str(meta["generateName"]) + "*"
		}
		if kind != "" && name != "" {
			l := kind + " " + name
			if ns != "" {
				l = kind + " " + ns + "/" + name
			}
			return &RelEnd{Label: l, Kind: kind}, true
		}
	}
	return nil, true
}

// refEnd is the end of a reference (or of a value carrying one in
// resource_ref).
func refEnd(m map[string]any) *RelEnd {
	if m == nil {
		return nil
	}
	l := refLabel(m)
	if l == "" {
		return nil
	}
	r := m
	if rr, _ := m["resource_ref"].(map[string]any); rr != nil {
		r = rr
	}
	return &RelEnd{Label: l, Kind: str(r["kind"]), UID: str(r["uid"])}
}

// connectionTarget is the end of a connection's target object (nil when it
// names nothing the report can show).
func (e *pathEval) connectionTarget(t any) *RelEnd {
	m, _ := t.(map[string]any)
	if m == nil {
		return nil
	}
	kind := str(m["kind"])
	switch kind {
	case "ServiceEndpoint":
		b := e.observedEnd(m["backend_ref"])
		if b == nil {
			if bm, _ := m["backend_ref"].(map[string]any); bm != nil && str(bm["address"]) != "" {
				b = &RelEnd{Label: "IPAddress " + str(bm["address"]), Kind: "IPAddress"}
			}
		}
		if b == nil {
			return nil
		}
		if s := e.observedEnd(m["service_ref"]); s != nil {
			b.Label += " via " + s.Label
		}
		return b
	case "HostFile":
		node := str(m["node_uid"])
		if n := e.observedEnd(map[string]any{"kind": "Node", "uid": node}); n != nil {
			node = strings.TrimPrefix(n.Label, "Node ")
		}
		if str(m["path"]) == "" {
			return nil
		}
		return &RelEnd{Label: "HostFile " + node + ":" + str(m["path"]), Kind: kind}
	case "CloudIdentity":
		if str(m["id"]) == "" {
			return nil
		}
		return &RelEnd{Label: "CloudIdentity " + str(m["id"]), Kind: kind}
	case "Receiver":
		if str(m["name"]) == "" {
			return nil
		}
		return &RelEnd{Label: "Receiver " + str(m["name"]), Kind: kind}
	}
	return e.observedEnd(m)
}

// observedEnd is the end of an observed object reference ({kind, uid}),
// named from the snapshot.
func (e *pathEval) observedEnd(v any) *RelEnd {
	m, _ := v.(map[string]any)
	uid := str(m["uid"])
	if uid == "" {
		return nil
	}
	kind := str(m["kind"])
	if e.oc != nil && e.oc.Snapshot != nil {
		if r := e.oc.Snapshot.ByUID[uid]; r != nil {
			l := r.Ref.Kind + " " + r.Ref.Name
			if r.Ref.Namespace != "" {
				l = r.Ref.Kind + " " + r.Ref.Namespace + "/" + r.Ref.Name
			}
			return &RelEnd{Label: l, Kind: r.Ref.Kind, UID: uid}
		}
	}
	return &RelEnd{Label: kind + " " + uid, Kind: kind, UID: uid}
}

// ---- seeds (untraced lineages) --------------------------------------------

// stepTargetOf is a target a lineage chose at a step that is the last step
// of one of the definition's paths.
type stepTargetOf struct {
	step string
	end  *RelEnd // nil: the step chose nothing the report can name
}

// seed is a group of untraced true lineages with the same start and the
// same target chosen at the searching path's last step (or none yet); at a
// path's end the target its last step chose is the seed's, or else the
// representative's. The targets of the other paths' last steps (a shared
// prefix) are kept too; where the lineages of a seed chose differently the
// step is mixed and its paths cannot name the seed's target.
type seed struct {
	entry   any            // internal entry choice
	targets []stepTargetOf // by step id
	mixed   []string       // step ids
	n       uint64
}

type seedKey struct {
	entry  uintptr
	target string // at the searching path's last step
}

func (sd *seed) targetAt(step string) (*RelEnd, bool) {
	for _, t := range sd.targets {
		if t.step == step {
			return t.end, true
		}
	}
	return nil, false
}

func (sd *seed) isMixed(step string) bool {
	for _, m := range sd.mixed {
		if m == step {
			return true
		}
	}
	return false
}

// absorb counts o in sd; the steps where they chose differently are mixed.
func (sd *seed) absorb(o seed) {
	sd.n = sat(sd.n, o.n)
	steps := map[string]bool{}
	for _, t := range sd.targets {
		steps[t.step] = true
	}
	for _, t := range o.targets {
		steps[t.step] = true
	}
	for _, m := range o.mixed {
		steps[m] = true
	}
	for _, st := range sortedKeys(steps) {
		if sd.isMixed(st) {
			continue
		}
		a, ab := sd.targetAt(st)
		b, bb := o.targetAt(st)
		if o.isMixed(st) || ab != bb || a.key() != b.key() {
			sd.mixed = append(append([]string(nil), sd.mixed...), st)
		}
	}
}

// seedSet is the seeds of a state (shared with its children and copies;
// the state that owns it changes it in place).
type seedSet struct {
	list []seed
	idx  map[seedKey]int
	lost uint64 // lineages past maxSeeds
}

func (s *seedSet) clone() *seedSet {
	out := &seedSet{list: append([]seed(nil), s.list...), idx: make(map[seedKey]int, len(s.idx)), lost: s.lost}
	for k, v := range s.idx {
		out.idx[k] = v
	}
	return out
}

// add counts a seed; own is the searching path's last step.
func (s *seedSet) add(sd seed, own string) {
	k := seedKey{entry: rowPointer(sd.entry), target: "u"}
	if sd.isMixed(own) {
		k.target = "m"
	} else if t, ok := sd.targetAt(own); ok {
		k.target = "b:" + t.key()
	}
	if k.entry != 0 {
		if i, ok := s.idx[k]; ok {
			s.list[i].absorb(sd)
			return
		}
	}
	if len(s.list) >= maxSeeds {
		s.lost = sat(s.lost, sd.n)
		return
	}
	if k.entry != 0 {
		s.idx[k] = len(s.list)
	}
	s.list = append(s.list, sd)
}

// ownSeeds returns the node's seed set, copied first when it is shared.
func (n *gnode) ownSeeds() *seedSet {
	if n.seeds == nil {
		n.seeds = &seedSet{idx: map[seedKey]int{}}
	} else if n.seedsOwner != n {
		n.seeds = n.seeds.clone()
	}
	n.seedsOwner = n
	return n.seeds
}

// choiceGetter reads a lineage's (internal) choices in wire form; of a
// proposal only its target_ref (a proposal's body can be large).
func choiceGetter(choices map[string]any) func(string) any {
	return func(k string) any {
		v, ok := choices[k]
		if !ok {
			return nil
		}
		if strings.HasSuffix(k, ".proposal") {
			m, _ := v.(map[string]any)
			return map[string]any{"target_ref": toWire(m["target_ref"])}
		}
		return toWire(v)
	}
}

// lastTarget is the target a lineage with these (internal) choices chose
// at the path's last step.
func (e *pathEval) lastTarget(choices map[string]any) (*RelEnd, bool) {
	return e.lastStepTarget(choiceGetter(choices))
}

// stepTargets are the targets a lineage with these (internal) choices
// chose at the definition's last steps, by step id.
func (e *pathEval) stepTargets(choices map[string]any) []stepTargetOf {
	get := choiceGetter(choices)
	var out []stepTargetOf
	for _, id := range e.lastSteps() {
		if end, bound := stepTarget(id, get); bound {
			out = append(out, stepTargetOf{id, end})
		}
	}
	return out
}

// nodeTargets are the targets of a state's representative lineage (none
// without a path evaluation).
func nodeTargets(x *gnode) []stepTargetOf {
	if x.c == nil || x.c.e == nil {
		return nil
	}
	return x.c.e.stepTargets(x.c.choices)
}

// nodeLastStep is the last step of the path searching the state.
func nodeLastStep(x *gnode) string {
	if x.c == nil || x.c.e == nil {
		return "-"
	}
	return x.c.e.lastStepID()
}

// withTargets is own followed by the steps of later it does not choose
// (later: what the lineage continued as).
func withTargets(own, later []stepTargetOf) []stepTargetOf {
	if len(later) == 0 {
		return own
	}
	out := append([]stepTargetOf(nil), own...)
	for _, t := range later {
		had := false
		for _, o := range own {
			if o.step == t.step {
				had = true
				break
			}
		}
		if !had {
			out = append(out, t)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].step < out[j].step })
	return out
}

// carrySeeds adds b's seeds to a (b is merged into a): after they merged
// into b they continued as b's representative.
func carrySeeds(a, b *gnode) {
	if b.seeds == nil || (len(b.seeds.list) == 0 && b.seeds.lost == 0) {
		return
	}
	bt := nodeTargets(b)
	own := nodeLastStep(b)
	s := a.ownSeeds()
	for _, sd := range b.seeds.list {
		sd.targets = withTargets(sd.targets, bt)
		s.add(sd, own)
	}
	s.lost = sat(s.lost, b.seeds.lost)
}

// seedLineages adds b's traced lineages (its representative and the
// lineages merged into it) to a as seeds: they are merged into a without a
// trace.
func seedLineages(a, b *gnode) {
	s := a.ownSeeds()
	own := nodeLastStep(b)
	var walk func(x *gnode, later []stepTargetOf)
	walk = func(x *gnode, later []stepTargetOf) {
		ts := withTargets(nodeTargets(x), later)
		var entry any
		if x.c != nil {
			entry = x.c.choices["entry"]
		}
		s.add(seed{entry: entry, targets: ts, n: 1}, own)
		for _, r := range x.reps {
			// r continued as x's representative after it merged
			walk(r.node, ts)
		}
	}
	walk(b, nil)
}

// noteSeeds records the seeds of a finished true state; rep is the target
// of its representative.
func (g *graphRun) noteSeeds(n *gnode, rep *RelEnd) {
	if n.tDropped == 0 {
		return
	}
	rr := g.mr.relations()
	last := g.e.lastStepID()
	var seeded uint64
	if n.seeds != nil {
		for _, sd := range n.seeds.list {
			if sd.isMixed(last) {
				continue // its lineages chose different targets here: unseeded
			}
			t := rep
			if st, ok := sd.targetAt(last); ok {
				t = st
			}
			basis := BasisLastStep
			if t == nil {
				basis = BasisNone
			}
			src := g.e.relStart(sd.entry, nil)
			ft := g.e.foldTarget(t)
			g.e.noteChain(g.mr, nil, g.e.seedSource(sd.entry), true, src.Label, []*RelEnd{t}, []*RelEnd{ft})
			if i := rr.relationOf(src, ft, basis); i >= 0 {
				r := rr.list[i]
				r.untraced = sat(r.untraced, sd.n)
			} else {
				rr.bound = sat(rr.bound, sd.n)
			}
			seeded = sat(seeded, sd.n)
		}
	}
	if seeded < n.tDropped {
		rr.unseeded = sat(rr.unseeded, n.tDropped-seeded)
	}
}

// ---- path plan -------------------------------------------------------------

// Relation is one (start, target) pair of a path over all its models.
type Relation struct {
	Source RelEnd
	Target *RelEnd // nil: not determined
	Basis  string  // CONNECTION when a witness's connection named the target
	Models []string
	// Witnesses counts the distinct traced witnesses (a witness several
	// models found once); Untraced the untraced lineages (seeds) of the
	// models evaluated apart
	Witnesses, Untraced uint64
	// Points are the positions in FixPlan.Points of the points its traced
	// witnesses rest on; PointsOmitted counts those past MaxFixPoints
	Points        []int
	PointsOmitted int
	Example       FixExample
	// Path is the example path (examplepath.go) of its retained example,
	// else of the first witness that showed it; nil for a relation of
	// untraced lineages only, or when the run's bound let it go
	// (PathOmitted)
	Path        *ExamplePath
	PathOmitted bool
	// Variants counts the concrete targets a folded target stands for (0:
	// not folded; at most maxVariants)
	Variants int
}

// RelationPlan is the relations of a path.
type RelationPlan struct {
	Items []*Relation
	// Untraced: the untraced true lineages (FixPlan.Untraced); Unseeded:
	// true lineages whose relation is not recorded; TargetUnresolved:
	// witnesses and untraced lineages without a target; Bound: witnesses
	// and lineages with a relation past maxRelations; SearchLimited: a
	// model's search stopped at a limit (its witnesses are not all found)
	Untraced, Unseeded, TargetUnresolved, Bound uint64
	SearchLimited                               bool
}

// Complete reports whether the items are every relation with a true
// witness or lineage of the path.
func (p *RelationPlan) Complete() bool {
	return p.Unseeded == 0 && p.TargetUnresolved == 0 && p.Bound == 0 && !p.SearchLimited
}

// planRelations merges the relations of a path's models; plan is its fix
// plan (nil without witnesses).
func planRelations(pr *PathRun, plan *FixPlan) *RelationPlan {
	if plan == nil {
		return nil
	}
	out := &RelationPlan{Untraced: plan.Untraced}
	type merged struct {
		r        *Relation
		sigs     map[string]bool
		models   map[string]bool
		variants map[string]struct{}
	}
	byKey := map[string]*merged{}
	get := func(rel *relation) *merged {
		m := byKey[rel.key]
		if m == nil {
			m = &merged{r: &Relation{Source: rel.source, Target: rel.target, Example: FixExample{Model: -1}},
				sigs: map[string]bool{}, models: map[string]bool{}}
			byKey[rel.key] = m
		}
		if rel.connection {
			m.r.Basis = BasisConnection
		} else if rel.lastStep && m.r.Basis == "" {
			m.r.Basis = BasisLastStep
		}
		return m
	}
	seen := map[witnessKey]struct{}{}
	for mi, mr := range pr.Models {
		if mr.Canceled || mr.MemoryLimited || mr.BudgetExhausted {
			out.SearchLimited = true
		}
		rr := mr.rel
		if rr == nil {
			continue
		}
		apart := mr.ReusedFrom == ""
		if apart {
			out.Bound = sat(out.Bound, rr.bound)
			out.Unseeded = sat(out.Unseeded, rr.unseeded)
		}
		for _, rel := range rr.list {
			m := get(rel)
			if !m.models[mr.Profile.ID] {
				m.models[mr.Profile.ID] = true
				m.r.Models = append(m.r.Models, mr.Profile.ID)
			}
			if apart {
				m.r.Untraced = sat(m.r.Untraced, rel.untraced)
			}
			for v := range rel.variants {
				addVariant(&m.variants, v)
			}
			if m.r.Example.Model < 0 && rel.example >= 0 {
				m.r.Example = FixExample{Model: mi, Index: rel.example}
				if rel.path != nil {
					m.r.Path = rel.path // the retained example's own path
				}
			} else if m.r.Path == nil {
				m.r.Path = rel.path
			}
		}
		for s, g := range mr.FixGroups {
			for k, set := range g.keys {
				_, dup := seen[k]
				if !dup {
					seen[k] = struct{}{}
				}
				if set < 0 {
					continue
				}
				for _, ri := range rr.sets[set] {
					m := get(rr.list[ri])
					if !dup {
						m.r.Witnesses++
					}
					m.sigs[s] = true
				}
			}
		}
	}
	for _, m := range byKey {
		if m.r.Basis == "" {
			m.r.Basis = BasisNone
		}
		if m.r.Target == nil {
			out.TargetUnresolved = sat(out.TargetUnresolved, sat(m.r.Witnesses, m.r.Untraced))
		}
		pts := map[int]bool{}
		omitted := map[int]bool{}
		for s := range m.sigs {
			for _, p := range plan.pointsOf[s] {
				pts[p] = true
			}
			for _, c := range plan.omittedOf[s] {
				omitted[c] = true
			}
		}
		for p := range pts {
			m.r.Points = append(m.r.Points, p)
		}
		sort.Ints(m.r.Points)
		m.r.PointsOmitted = len(omitted)
		m.r.Variants = len(m.variants)
		out.Items = append(out.Items, m.r)
	}
	sort.Slice(out.Items, func(i, j int) bool {
		a, b := out.Items[i], out.Items[j]
		if a.Witnesses != b.Witnesses {
			return a.Witnesses > b.Witnesses
		}
		if a.Untraced != b.Untraced {
			return a.Untraced > b.Untraced
		}
		if a.Source.Label != b.Source.Label {
			return a.Source.Label < b.Source.Label
		}
		at, bt := endLabel(a.Target), endLabel(b.Target)
		if at != bt {
			return at < bt
		}
		if a.Source.UID != b.Source.UID {
			return a.Source.UID < b.Source.UID
		}
		return endUID(a.Target) < endUID(b.Target)
	})
	return out
}

func endLabel(r *RelEnd) string {
	if r == nil {
		return ""
	}
	return r.Label
}

func endUID(r *RelEnd) string {
	if r == nil {
		return ""
	}
	return r.UID
}
