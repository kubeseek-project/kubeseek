package engine

import (
	"crypto/sha256"
	"fmt"
	"sort"
	"strings"

	"github.com/kubeseek-project/kubeseek/contracts/wire"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
)

// Fix points.
//
// A path with hundreds of witnesses rarely has hundreds of weaknesses: the
// witnesses differ in what the attacker picks (names, ServiceAccounts,
// namespaces, workload kinds, target files, nodes). Each witness is reduced
// to the observed cluster settings its value rests on (the enablers of its
// true results that are necessary for it), the witnesses are grouped by
// that signature, and a greedy hitting set names the fewest settings whose
// change leaves none of the observed witnesses standing. Starts and the
// attacker's other choices are only counted.
//
// The plan rests on the witnesses the search found (every witness with a
// trace, retained in the report or not); it is an estimate, not a proof
// that the path is cut (only re-evaluating the path with the change applied
// would verify it).

// maxDimValues bounds the distinct values counted per choice dimension.
const maxDimValues = 256

// maxDimExamples is how many values a dimension keeps once its path is
// planned (compact).
const maxDimExamples = 3

// DimSet counts the distinct values of one dimension (bounded). Once
// compacted it keeps only the count and the first values in order.
type DimSet struct {
	vals map[string]bool
	More bool // values past maxDimValues were not kept

	compacted bool
	n         int
	ex        []string
}

func (d *DimSet) add(v string) {
	if d.compacted {
		panic("fix points: add to a compacted DimSet")
	}
	if v == "" || d.vals[v] {
		return
	}
	if d.vals == nil {
		d.vals = map[string]bool{}
	}
	if len(d.vals) >= maxDimValues {
		d.More = true
		return
	}
	d.vals[v] = true
}

func (d *DimSet) merge(o *DimSet) {
	if o == nil {
		return
	}
	if o.compacted {
		panic("fix points: merge from a compacted DimSet")
	}
	for _, v := range o.Values() {
		d.add(v)
	}
	d.More = d.More || o.More
}

// Values lists the counted values, sorted (only the examples once
// compacted).
func (d *DimSet) Values() []string {
	if d.compacted {
		return append([]string(nil), d.ex...)
	}
	out := make([]string, 0, len(d.vals))
	for v := range d.vals {
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

// Count is the number of distinct values counted.
func (d *DimSet) Count() int {
	if d.compacted {
		return d.n
	}
	return len(d.vals)
}

// Examples returns up to n of the values, in order.
func (d *DimSet) Examples(n int) []string {
	v := d.Values()
	if len(v) > n {
		v = v[:n]
	}
	return v
}

// compact drops the values past the examples: a planned path keeps its
// plan until the report is written, and the paths before it must not hold
// the memory of every counted name.
func (d *DimSet) compact() {
	if d.compacted {
		return
	}
	d.n, d.ex = len(d.vals), d.Examples(maxDimExamples)
	d.vals, d.compacted = nil, true
}

// FixGroup is the witnesses of one model that rest on the same settings.
type FixGroup struct {
	Enablers  []*evaluate.Enabler        // by key
	Requests  map[string]map[string]bool // enabler key -> requests it granted
	Witnesses uint64                     // distinct witnesses (len(keys))
	Starts    DimSet
	Choices   map[string]*DimSet
	Example   int // candidate index of a retained witness; -1 when none is

	// keys identify the witnesses (fixWitnessKey): the models of a path
	// find many of the same witnesses, and a model that reuses another's
	// run holds the very same groups; the plan counts each once. The value
	// is the witness's relation set (relRun.sets; -1: none recorded)
	keys map[witnessKey]int32
	sig  string // the signature (sorted enabler keys)
}

// witnessKey identifies a witness by its lineage of attacker choices.
type witnessKey [16]byte

// fixWitnessKey is the key of a witness's wire choices (its entry and every
// step's pick), which do not depend on the model.
func fixWitnessKey(wchoices map[string]any) witnessKey {
	sum := sha256.Sum256(wire.MustCanonical(wchoices))
	var k witnessKey
	copy(k[:], sum[:])
	return k
}

// addWitness counts a witness once; false when the group has it already.
func (g *FixGroup) addWitness(k witnessKey) bool { return g.addWitnessIn(k, -1) }

// addWitnessIn counts a witness of relation set rs once.
func (g *FixGroup) addWitnessIn(k witnessKey, rs int32) bool {
	if _, ok := g.keys[k]; ok {
		return false
	}
	if g.keys == nil {
		g.keys = map[witnessKey]int32{}
	}
	g.keys[k] = rs
	g.Witnesses++
	return true
}

// necessaryEnablers collects the enablers a true result rests on: those of
// every operand of a complete ALL, those of the deciding operand of an ANY
// when no other operand was skipped or left unresolved (otherwise another
// operand could make the ANY true without it), and the result's own.
func necessaryEnablers(r *evaluate.Result, out map[string]*evaluate.Enabler, reqs map[string]map[string]bool) {
	if r == nil || r.Value != evaluate.True {
		return
	}
	for _, en := range r.EnablerList() {
		if out[en.Key] == nil {
			out[en.Key] = en
		}
		if en.Request != "" {
			if reqs[en.Key] == nil {
				reqs[en.Key] = map[string]bool{}
			}
			reqs[en.Key][en.Request] = true
		}
	}
	switch r.Reason {
	case "complete_all":
		for _, k := range r.Operands {
			necessaryEnablers(k, out, reqs)
		}
	case "decisive_any":
		if len(r.NotEvaluated) > 0 {
			return
		}
		var t *evaluate.Result
		for _, k := range r.Operands {
			switch k.Value {
			case evaluate.True:
				if t != nil {
					return
				}
				t = k
			case evaluate.Unknown:
				return
			}
		}
		necessaryEnablers(t, out, reqs)
	}
}

// noteFix records one witness (wire choices, the results of its lineage)
// in the run's fix groups and returns its group.
func (e *pathEval) noteFix(mr *ModelRun, wchoices map[string]any, results []*evaluate.Result) *FixGroup {
	return e.noteFixIn(mr, wchoices, results, -1)
}

// noteFixIn is noteFix for a witness of relation set rs (relations.go).
func (e *pathEval) noteFixIn(mr *ModelRun, wchoices map[string]any, results []*evaluate.Result, rs int32) *FixGroup {
	ens := map[string]*evaluate.Enabler{}
	reqs := map[string]map[string]bool{}
	for _, r := range results {
		necessaryEnablers(r, ens, reqs)
	}
	keys := make([]string, 0, len(ens))
	for k := range ens {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	sig := strings.Join(keys, "\n")
	if mr.FixGroups == nil {
		mr.FixGroups = map[string]*FixGroup{}
	}
	g := mr.FixGroups[sig]
	if g == nil {
		g = &FixGroup{Requests: map[string]map[string]bool{}, Choices: map[string]*DimSet{}, Example: -1, sig: sig}
		for _, k := range keys {
			g.Enablers = append(g.Enablers, ens[k])
		}
		mr.FixGroups[sig] = g
	}
	if !g.addWitnessIn(fixWitnessKey(wchoices), rs) {
		return g // the same lineage traced again: its values are counted
	}
	for k, rs := range reqs {
		if g.Requests[k] == nil {
			g.Requests[k] = map[string]bool{}
		}
		for r := range rs {
			g.Requests[k][r] = true
		}
	}
	entry, _ := wchoices["entry"].(map[string]any)
	g.Starts.add(e.startLabel(entry))
	for dim, v := range choiceDims(wchoices) {
		d := g.Choices[dim]
		if d == nil {
			d = &DimSet{}
			g.Choices[dim] = d
		}
		d.add(v)
	}
	return g
}

// startLabel names where a witness starts: its entry identities and
// executions, a Pod by the workload controller that owns it.
func (e *pathEval) startLabel(entry map[string]any) string {
	parts := e.startParts(entry)
	labels := make([]string, len(parts))
	for i, p := range parts {
		labels[i] = p.Label
	}
	return strings.Join(labels, " + ")
}

// startParts are the entry's identities and executions in key order, each
// with the kind and UID of what its label names.
func (e *pathEval) startParts(entry map[string]any) []RelEnd {
	keys := make([]string, 0, len(entry))
	for k := range entry {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []RelEnd
	for _, k := range keys {
		m, _ := entry[k].(map[string]any)
		if m == nil {
			continue
		}
		switch {
		case m["pod_ref"] != nil:
			pr, _ := m["pod_ref"].(map[string]any)
			p := e.workloadOf(pr)
			p.Infra = e.infraOf(str(pr["uid"])) // the Pod itself, before folding
			parts = append(parts, p)
		case m["resource_ref"] != nil:
			p := RelEnd{Label: refLabel(m)}
			if rr, _ := m["resource_ref"].(map[string]any); rr != nil {
				p.Kind, p.UID = str(rr["kind"]), str(rr["uid"])
				p.Infra = e.infraOf(p.UID)
			}
			if auth, _ := m["authentication"].(map[string]any); auth != nil {
				if pr, _ := auth["source_pod_ref"].(map[string]any); pr != nil {
					p.Label += " (" + e.workloadOf(pr).Label + ")"
					// a credential taken from a Pod is that Pod's
					p.Infra = e.infraOf(str(pr["uid"]))
				}
			}
			parts = append(parts, p)
		}
	}
	return parts
}

// infraOf is objectInfra in the path's snapshot.
func (e *pathEval) infraOf(uid string) string {
	if e.oc == nil {
		return ""
	}
	return objectInfra(e.oc.Snapshot, uid)
}

// workloadKinds are the controllers a Pod is folded into; owners above
// them (operator custom resources) are not followed.
var workloadKinds = map[string]bool{"Deployment": true, "ReplicaSet": true, "DaemonSet": true, "StatefulSet": true,
	"Job": true, "CronJob": true, "ReplicationController": true}

// workloadOf names the workload controller that owns the Pod (a mirror Pod
// stays a static Pod of its node; an owner that is not observed is named
// by the owner reference), with its kind and UID.
func (e *pathEval) workloadOf(pod map[string]any) RelEnd {
	out := RelEnd{Label: refLabel(pod), Kind: str(pod["kind"]), UID: str(pod["uid"])}
	if e.oc == nil || e.oc.Snapshot == nil {
		return out
	}
	cur := e.oc.Snapshot.ByUID[str(pod["uid"])]
	for i := 0; cur != nil && i < 8; i++ {
		refs, _ := cur.Row["owner_references"].([]any)
		var om map[string]any
		for _, x := range refs {
			if m, _ := x.(map[string]any); m != nil && m["controller"] == true {
				om = m
			}
		}
		if om == nil {
			break
		}
		kind := str(om["kind"])
		if kind == "Node" {
			out.Label += " (static Pod of Node " + str(om["name"]) + ")"
			return out
		}
		if !workloadKinds[kind] {
			break
		}
		out = RelEnd{Label: kind + " " + cur.Ref.Namespace + "/" + str(om["name"]), Kind: kind, UID: str(om["uid"])}
		cur = e.oc.Snapshot.ByUID[str(om["uid"])]
	}
	return out
}

// refLabel is "Kind namespace/name" of a reference (or of an object that
// carries one in resource_ref).
func refLabel(m map[string]any) string {
	if rr, _ := m["resource_ref"].(map[string]any); rr != nil {
		m = rr
	}
	kind, name := str(m["kind"]), str(m["name"])
	if kind == "" || name == "" {
		return ""
	}
	if ns := str(m["namespace"]); ns != "" {
		return kind + " " + ns + "/" + name
	}
	return kind + " " + name
}

// choiceDims flattens a witness's choices (other than its entry) into the
// dimensions the attacker picks: a proposal by its namespace,
// ServiceAccount, target and kind; anything else by its reference or value.
func choiceDims(wchoices map[string]any) map[string]string {
	out := map[string]string{}
	for k, v := range wchoices {
		if k == "entry" {
			continue
		}
		m, _ := v.(map[string]any)
		switch {
		case m != nil && m["action"] != nil:
			if ns := str(m["namespace"]); ns != "" {
				out[k+".namespace"] = ns
			}
			if sa, _ := m["serviceaccount_ref"].(map[string]any); sa != nil {
				out[k+".serviceaccount"] = refLabel(sa)
			}
			if t, _ := m["target_ref"].(map[string]any); t != nil {
				out[k+".target"] = refLabel(t)
			}
			if b, _ := m["body"].(map[string]any); b != nil && str(b["kind"]) != "" {
				out[k+".kind"] = str(b["kind"])
			}
		case m != nil && refLabel(m) != "":
			out[k] = refLabel(m)
		case m == nil && v != nil:
			out[k] = fmt.Sprint(v)
		}
	}
	return out
}

// FixPoint is one setting (or several that cut exactly the same
// witnesses: alternatives) of a path: a point of the greedy cut, or one the
// cut did not pick (another setting the same witnesses rest on).
type FixPoint struct {
	Alternatives []*evaluate.Enabler
	Requests     map[string][]string // enabler key -> requests, sorted
	// Covers counts the witnesses first cut by this point in the greedy
	// order (0 when the cut did not pick it); CoversTotal every witness
	// resting on it, whatever else is picked
	Covers, CoversTotal uint64
	// CutOrder is the point's place in the greedy cut, from 1; 0 when the
	// cut did not pick it
	CutOrder int
	// Starts, Choices and Example are those of the witnesses Covers counts
	// (of every witness resting on it when the cut did not pick it)
	Starts  DimSet
	Choices map[string]*DimSet
	Example FixExample
}

// MaxFixPoints bounds the points a plan keeps: every point of the greedy
// cut, then the others up to this many in all (FixPlan.Omitted counts the
// rest). The report shows at most this many.
const MaxFixPoints = 64

// FixExample locates a retained witness: model index in the path run and
// candidate index in that model (Model < 0: none retained).
type FixExample struct{ Model, Index int }

// FixPlan is a path's fix points over the witnesses of all its models.
type FixPlan struct {
	Witnesses uint64 // distinct witnesses with a trace
	// Untraced counts true lineages merged past maxWitnessReps (no trace,
	// no signature, no key). It is a lineage count, not one of distinct
	// witnesses: one witness can be many lineages, and some may be traced
	// witnesses again. Reported as untraced_witnesses (name kept).
	Untraced uint64
	// Points are the greedy cut in its order, then the points it did not
	// pick: most witnesses resting on them first, then kind and key
	Points []*FixPoint
	// Omitted counts the points past MaxFixPoints the cut did not pick
	// (not kept)
	Omitted int
	// Unexplained gathers the witnesses with no necessary enabler (their
	// settings are not recorded yet): Covers counts them
	Unexplained *FixPoint
	// pointsOf: group signature -> the positions in Points of the points
	// its witnesses rest on; omittedOf: -> the omitted points (by class),
	// for the relations (planRelations); dropped once planned
	pointsOf, omittedOf map[string][]int
}

// kindRank orders enabler kinds for ties.
var kindRank = map[string]int{"RBAC_GRANT": 0, "ADMISSION_GAP": 1, "WORKLOAD_SECURITY": 2, "NODE_SETTING": 3,
	"TOKEN_EXPOSURE": 4, "NETWORK_GAP": 5, "CLOUD_IAM_TRUST": 6, "CLOUD_POD_IDENTITY_ASSOCIATION": 7}

type mergedGroup struct {
	sig     string
	g       *FixGroup
	example FixExample
}

// finishFixes plans a finished path (PathRun.Fixes) and releases its
// models' fix groups: the plan, compacted, is all the report reads, and a
// run keeps every finished path until the report is written.
func finishFixes(pr *PathRun) {
	pr.Fixes = PlanFixes(pr)
	pr.Relations = planRelations(pr, pr.Fixes)
	if pr.Fixes != nil {
		pr.Chain = planChain(pr)
	}
	if p := pr.Fixes; p != nil {
		p.pointsOf, p.omittedOf = nil, nil
		for _, fp := range append(append([]*FixPoint(nil), p.Points...), p.Unexplained) {
			if fp == nil {
				continue
			}
			fp.Starts.compact()
			for _, d := range fp.Choices {
				d.compact()
			}
		}
	}
	for _, mr := range pr.Models {
		mr.FixGroups, mr.rel, mr.chain = nil, nil, nil
	}
}

// PlanFixes computes the fix plan of a path run (nil without witnesses).
// A witness several models found counts once, in the group of the first
// model (in model order) that found it. Untraced lineages have no key: a
// reused run's are its source's, and those of models evaluated apart are
// added (the same witness may be among them in several models).
func PlanFixes(pr *PathRun) *FixPlan {
	merged := map[string]*mergedGroup{}
	plan := &FixPlan{pointsOf: map[string][]int{}, omittedOf: map[string][]int{}}
	seen := map[witnessKey]struct{}{}
	for mi, mr := range pr.Models {
		if mr.ReusedFrom == "" {
			plan.Untraced += uint64(mr.UntracedWitnesses)
		}
		sigs := make([]string, 0, len(mr.FixGroups))
		for s := range mr.FixGroups {
			sigs = append(sigs, s)
		}
		sort.Strings(sigs)
		for _, s := range sigs {
			g := mr.FixGroups[s]
			var n uint64
			for k := range g.keys {
				if _, ok := seen[k]; !ok {
					seen[k] = struct{}{}
					n++
				}
			}
			if n == 0 {
				continue // every witness counted with an earlier model
			}
			m := merged[s]
			if m == nil {
				m = &mergedGroup{sig: s, g: &FixGroup{Enablers: g.Enablers, Requests: map[string]map[string]bool{}, Choices: map[string]*DimSet{}},
					example: FixExample{Model: -1}}
				merged[s] = m
			}
			m.g.Witnesses += n
			for k, rs := range g.Requests {
				if m.g.Requests[k] == nil {
					m.g.Requests[k] = map[string]bool{}
				}
				for r := range rs {
					m.g.Requests[k][r] = true
				}
			}
			m.g.Starts.merge(&g.Starts)
			mergeDims(m.g.Choices, g.Choices)
			if m.example.Model < 0 && g.Example >= 0 {
				m.example = FixExample{Model: mi, Index: g.Example}
			}
			plan.Witnesses += n
		}
	}
	if plan.Witnesses == 0 && plan.Untraced == 0 {
		return nil
	}
	sigs := make([]string, 0, len(merged))
	for s := range merged {
		sigs = append(sigs, s)
	}
	sort.Strings(sigs)
	var groups []*mergedGroup
	for _, s := range sigs {
		if s == "" {
			m := merged[s]
			plan.Unexplained = &FixPoint{Covers: m.g.Witnesses, Choices: map[string]*DimSet{}, Example: m.example}
			plan.Unexplained.Starts.merge(&m.g.Starts)
			mergeDims(plan.Unexplained.Choices, m.g.Choices)
			continue
		}
		groups = append(groups, merged[s])
	}
	// enabler key -> the groups resting on it; keys resting on the same
	// groups cut the same witnesses: one point with alternatives
	byKey := map[string][]int{}
	enabler := map[string]*evaluate.Enabler{}
	for gi, m := range groups {
		for _, en := range m.g.Enablers {
			byKey[en.Key] = append(byKey[en.Key], gi)
			if enabler[en.Key] == nil {
				enabler[en.Key] = en
			}
		}
	}
	type class struct {
		groups []int
		keys   []string
		total  uint64 // witnesses of its groups
		picked bool
	}
	classes := map[string]*class{}
	for k, gs := range byKey {
		id := fmt.Sprint(gs)
		if classes[id] == nil {
			classes[id] = &class{groups: gs}
		}
		classes[id].keys = append(classes[id].keys, k)
	}
	var cls []*class
	for _, c := range classes {
		sort.Slice(c.keys, func(i, j int) bool { return lessEnabler(enabler[c.keys[i]], enabler[c.keys[j]]) })
		for _, gi := range c.groups {
			c.total += groups[gi].g.Witnesses
		}
		cls = append(cls, c)
	}
	sort.Slice(cls, func(i, j int) bool { return lessEnabler(enabler[cls[i].keys[0]], enabler[cls[j].keys[0]]) })
	covered := make([]bool, len(groups))
	left := len(groups)
	for left > 0 {
		var best *class
		var bestW uint64
		for _, c := range cls {
			var w uint64
			for _, gi := range c.groups {
				if !covered[gi] {
					w += groups[gi].g.Witnesses
				}
			}
			if w > bestW { // cls is in tie order: the first of the heaviest wins
				best, bestW = c, w
			}
		}
		if best == nil {
			break
		}
		best.picked = true
		for _, gi := range best.groups {
			plan.pointsOf[groups[gi].sig] = append(plan.pointsOf[groups[gi].sig], len(plan.Points))
		}
		p := newFixPoint(best.keys, enabler)
		p.Covers, p.CoversTotal, p.CutOrder = bestW, best.total, len(plan.Points)+1
		for _, gi := range best.groups {
			if covered[gi] {
				continue
			}
			covered[gi] = true
			left--
			p.addGroup(groups[gi], best.keys)
		}
		p.sortRequests()
		plan.Points = append(plan.Points, p)
	}
	// the settings the cut did not pick are other places to cut (part of)
	// the same witnesses: kept, most witnesses first, up to MaxFixPoints
	var rest []*class
	for _, c := range cls {
		if !c.picked {
			rest = append(rest, c)
		}
	}
	sort.SliceStable(rest, func(i, j int) bool { return rest[i].total > rest[j].total }) // ties: cls order
	room := MaxFixPoints - len(plan.Points)
	if room < 0 {
		room = 0
	}
	if len(rest) > room {
		plan.Omitted = len(rest) - room
		for ci, c := range rest[room:] {
			for _, gi := range c.groups {
				plan.omittedOf[groups[gi].sig] = append(plan.omittedOf[groups[gi].sig], ci)
			}
		}
		rest = rest[:room]
	}
	for _, c := range rest {
		for _, gi := range c.groups {
			plan.pointsOf[groups[gi].sig] = append(plan.pointsOf[groups[gi].sig], len(plan.Points))
		}
		p := newFixPoint(c.keys, enabler)
		p.CoversTotal = c.total
		for _, gi := range c.groups {
			p.addGroup(groups[gi], c.keys)
		}
		p.sortRequests()
		plan.Points = append(plan.Points, p)
	}
	return plan
}

func newFixPoint(keys []string, enabler map[string]*evaluate.Enabler) *FixPoint {
	p := &FixPoint{Requests: map[string][]string{}, Choices: map[string]*DimSet{}, Example: FixExample{Model: -1}}
	for _, k := range keys {
		p.Alternatives = append(p.Alternatives, enabler[k])
	}
	return p
}

// addGroup counts a group's requests (of the point's keys), starts,
// choices and example in the point.
func (p *FixPoint) addGroup(m *mergedGroup, keys []string) {
	for _, k := range keys {
		for r := range m.g.Requests[k] {
			p.Requests[k] = appendUnique(p.Requests[k], r)
		}
	}
	p.Starts.merge(&m.g.Starts)
	mergeDims(p.Choices, m.g.Choices)
	if p.Example.Model < 0 {
		p.Example = m.example
	}
}

func (p *FixPoint) sortRequests() {
	for k := range p.Requests {
		sort.Strings(p.Requests[k])
	}
}

func lessEnabler(a, b *evaluate.Enabler) bool {
	ra, oka := kindRank[a.Kind]
	rb, okb := kindRank[b.Kind]
	if !oka {
		ra = len(kindRank)
	}
	if !okb {
		rb = len(kindRank)
	}
	if ra != rb {
		return ra < rb
	}
	return a.Key < b.Key
}

func mergeDims(dst, src map[string]*DimSet) {
	for k, d := range src {
		if dst[k] == nil {
			dst[k] = &DimSet{}
		}
		dst[k].merge(d)
	}
}

func appendUnique(xs []string, x string) []string {
	for _, y := range xs {
		if y == x {
			return xs
		}
	}
	return append(xs, x)
}
