package engine

import (
	"fmt"
	"reflect"
	"sort"
	"testing"

	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
)

func en(key string) *evaluate.Enabler {
	return &evaluate.Enabler{Kind: "RBAC_GRANT", Key: key, Request: "req-" + key}
}

func leafWith(v evaluate.Value, keys ...string) *evaluate.Result {
	r := evaluate.Decided(v == evaluate.True, "leaf", nil)
	if v == evaluate.Unknown {
		r = evaluate.Unresolved(evaluate.StatusInputMissing, "leaf", nil)
	}
	if len(keys) > 0 {
		r.Enablers = &evaluate.Enablers{}
	}
	for _, k := range keys {
		r.Enablers.List = append(r.Enablers.List, en(k))
	}
	return r
}

func necessaryKeys(r *evaluate.Result) []string {
	out := map[string]*evaluate.Enabler{}
	necessaryEnablers(r, out, map[string]map[string]bool{})
	var ks []string
	for k := range out {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}

// A setting is necessary for a true result only when the result cannot be
// true without it: every operand of an ALL, the deciding operand of an ANY
// only when no other operand was skipped or left unresolved.
func TestNecessaryEnablers(t *testing.T) {
	all := evaluate.All([]evaluate.Lazy{evaluate.Of(leafWith(evaluate.True, "a")), evaluate.Of(leafWith(evaluate.True, "b"))})
	if got := necessaryKeys(all); !reflect.DeepEqual(got, []string{"a", "b"}) {
		t.Fatalf("ALL: %v", got)
	}
	// the true operand comes last: the others were evaluated false
	anyLast := evaluate.Any([]evaluate.Lazy{evaluate.Of(leafWith(evaluate.False, "x")), evaluate.Of(leafWith(evaluate.True, "c"))})
	if got := necessaryKeys(anyLast); !reflect.DeepEqual(got, []string{"c"}) {
		t.Fatalf("ANY decided by its last operand: %v", got)
	}
	// an operand after the deciding one was skipped: it may be true too
	anySkip := evaluate.Any([]evaluate.Lazy{evaluate.Of(leafWith(evaluate.True, "c")), evaluate.Of(leafWith(evaluate.True, "d"))})
	if got := necessaryKeys(anySkip); len(got) != 0 {
		t.Fatalf("ANY with a skipped operand: %v", got)
	}
	// an unresolved operand may be true as well
	anyU := evaluate.Any([]evaluate.Lazy{evaluate.Of(leafWith(evaluate.Unknown)), evaluate.Of(leafWith(evaluate.True, "c"))})
	if got := necessaryKeys(anyU); len(got) != 0 {
		t.Fatalf("ANY with an unresolved operand: %v", got)
	}
	nested := evaluate.All([]evaluate.Lazy{evaluate.Of(all), evaluate.Of(anyLast), evaluate.Of(anySkip)})
	if got := necessaryKeys(nested); !reflect.DeepEqual(got, []string{"a", "b", "c"}) {
		t.Fatalf("nested: %v", got)
	}
	if got := necessaryKeys(leafWith(evaluate.False, "a")); len(got) != 0 {
		t.Fatalf("false result: %v", got)
	}
}

// testWitnesses numbers the witnesses groupOf makes: each is a different
// witness (fixWitnessKey of a distinct name).
var testWitnesses int

func groupOf(n uint64, ex int, keys ...string) *FixGroup {
	g := &FixGroup{Requests: map[string]map[string]bool{}, Choices: map[string]*DimSet{"s01.target": {}}, Example: ex}
	for i := uint64(0); i < n; i++ {
		testWitnesses++
		g.addWitness(fixWitnessKey(map[string]any{"test": float64(testWitnesses)}))
	}
	for _, k := range keys {
		g.Enablers = append(g.Enablers, en(k))
		g.Requests[k] = map[string]bool{"req-" + k: true}
	}
	g.Starts.add("start-" + keys0(keys))
	g.Choices["s01.target"].add("t-" + keys0(keys))
	return g
}

func keys0(ks []string) string {
	if len(ks) == 0 {
		return "none"
	}
	return ks[0]
}

func sigOf(keys ...string) string {
	s := ""
	for i, k := range keys {
		if i > 0 {
			s += "\n"
		}
		s += k
	}
	return s
}

// The greedy cut picks the setting under most witnesses first; settings
// under exactly the same witnesses are one point with alternatives; the
// witnesses without a setting are counted apart; the plan merges models.
func TestPlanFixesGreedyCut(t *testing.T) {
	m1 := &ModelRun{FixGroups: map[string]*FixGroup{
		sigOf("crb", "token"): groupOf(100, 0, "crb", "token"), // crb and token cut the same witnesses
		sigOf("rb"):           groupOf(3, -1, "rb"),
		"":                    groupOf(5, 2),
	}, UntracedWitnesses: 7}
	m2 := &ModelRun{FixGroups: map[string]*FixGroup{
		sigOf("crb", "token"): groupOf(10, -1, "crb", "token"),
		sigOf("rb", "z"):      groupOf(4, 1, "rb", "z"),
	}}
	pr := &PathRun{Models: []*ModelRun{m1, m2}}
	plan := PlanFixes(pr)
	if plan == nil || plan.Witnesses != 122 || plan.Untraced != 7 {
		t.Fatalf("totals: %+v", plan)
	}
	// the cut is crb/token then rb; z, under witnesses rb cuts already, is
	// a point the cut did not pick
	if len(plan.Points) != 3 || plan.Points[2].CutOrder != 0 || plan.Points[2].Alternatives[0].Key != "z" {
		t.Fatalf("points: %d", len(plan.Points))
	}
	p0, p1 := plan.Points[0], plan.Points[1]
	if p0.CutOrder != 1 || p1.CutOrder != 2 || p0.CoversTotal != 110 || p1.CoversTotal != 7 {
		t.Fatalf("cut order %d %d, totals %d %d", p0.CutOrder, p1.CutOrder, p0.CoversTotal, p1.CoversTotal)
	}
	if p0.Covers != 110 || len(p0.Alternatives) != 2 || p0.Alternatives[0].Key != "crb" || p0.Alternatives[1].Key != "token" {
		t.Fatalf("first point: covers %d alts %v", p0.Covers, p0.Alternatives)
	}
	if p0.Example != (FixExample{Model: 0, Index: 0}) {
		t.Fatalf("first example: %+v", p0.Example)
	}
	if p1.Covers != 7 || len(p1.Alternatives) != 1 || p1.Alternatives[0].Key != "rb" || p1.Example != (FixExample{Model: 1, Index: 1}) {
		t.Fatalf("second point: covers %d alts %v ex %+v", p1.Covers, p1.Alternatives, p1.Example)
	}
	if !reflect.DeepEqual(p1.Requests["rb"], []string{"req-rb"}) || p1.Starts.Count() != 1 || p1.Choices["s01.target"].Count() != 1 {
		t.Fatalf("second point dims: %v %v", p1.Requests, p1.Starts.Values())
	}
	if u := plan.Unexplained; u == nil || u.Covers != 5 || u.Example != (FixExample{Model: 0, Index: 2}) {
		t.Fatalf("without enabler: %+v", u)
	}
	// deterministic: the same plan again
	if again := PlanFixes(pr); !reflect.DeepEqual(again, plan) {
		t.Fatal("plan differs on a second computation")
	}
	if PlanFixes(&PathRun{Models: []*ModelRun{{}}}) != nil {
		t.Fatal("a path without witnesses has no plan")
	}
}

// A setting the greedy cut does not pick is still a place to cut the
// witnesses that rest on it: binding a is under every witness and is the
// cut; binding b is under half of them and is reported with covers 0, no
// cut order and the witnesses it cuts on its own (covers_total), with the
// starts and choices of those witnesses.
func TestPlanFixesKeepsPointsTheCutDoesNotPick(t *testing.T) {
	m := &ModelRun{FixGroups: map[string]*FixGroup{
		sigOf("a", "b"): groupOf(50, 0, "a", "b"),
		sigOf("a"):      groupOf(50, 1, "a"),
	}}
	plan := PlanFixes(&PathRun{Models: []*ModelRun{m}})
	if plan == nil || len(plan.Points) != 2 || plan.Omitted != 0 {
		t.Fatalf("plan: %+v", plan)
	}
	a, b := plan.Points[0], plan.Points[1]
	if a.Alternatives[0].Key != "a" || a.CutOrder != 1 || a.Covers != 100 || a.CoversTotal != 100 {
		t.Fatalf("a: order %d covers %d total %d", a.CutOrder, a.Covers, a.CoversTotal)
	}
	if b.Alternatives[0].Key != "b" || b.CutOrder != 0 || b.Covers != 0 || b.CoversTotal != 50 {
		t.Fatalf("b: order %d covers %d total %d", b.CutOrder, b.Covers, b.CoversTotal)
	}
	if b.Starts.Count() != 1 || b.Choices["s01.target"].Count() != 1 || b.Example != (FixExample{Model: 0, Index: 0}) ||
		!reflect.DeepEqual(b.Requests["b"], []string{"req-b"}) {
		t.Fatalf("b dims: %v %+v %v", b.Starts.Values(), b.Example, b.Requests)
	}
}

// The points the cut does not pick are kept up to MaxFixPoints in all,
// most witnesses first, and the rest are counted.
func TestPlanFixesBoundsPointsTheCutDoesNotPick(t *testing.T) {
	m := &ModelRun{FixGroups: map[string]*FixGroup{}}
	n := MaxFixPoints + 6
	for i := 0; i < n; i++ {
		k := fmt.Sprintf("k%03d", i)
		m.FixGroups[sigOf("a", k)] = groupOf(uint64(1+i%3), -1, "a", k)
	}
	plan := PlanFixes(&PathRun{Models: []*ModelRun{m}})
	if len(plan.Points) != MaxFixPoints || plan.Omitted != n-(MaxFixPoints-1) {
		t.Fatalf("points %d omitted %d", len(plan.Points), plan.Omitted)
	}
	if plan.Points[0].CutOrder != 1 {
		t.Fatalf("first point is not the cut")
	}
	for i := 2; i < len(plan.Points); i++ {
		p, q := plan.Points[i-1], plan.Points[i]
		if q.CoversTotal > p.CoversTotal || (q.CoversTotal == p.CoversTotal && q.Alternatives[0].Key < p.Alternatives[0].Key) {
			t.Fatalf("order at %d: %s %d before %s %d", i, p.Alternatives[0].Key, p.CoversTotal, q.Alternatives[0].Key, q.CoversTotal)
		}
	}
}

// A witness is one lineage of attacker choices: the plan counts it once
// although the general and the vulnerable model both found it (a model
// that reuses another's run holds the very same groups), and the untraced
// witnesses of a reused run are those of its source.
func TestPlanFixesCountsAWitnessOnce(t *testing.T) {
	e := &pathEval{}
	pick := func(name string) map[string]any {
		return map[string]any{"s01": map[string]any{"kind": "Pod", "namespace": "lab", "name": name}}
	}
	crb := []*evaluate.Result{leafWith(evaluate.True, "crb")}
	gen := &ModelRun{UntracedWitnesses: 2}
	e.noteFix(gen, pick("a"), crb)
	e.noteFix(gen, pick("b"), crb)
	e.noteFix(gen, pick("b"), crb) // the same lineage traced twice
	vul := &ModelRun{UntracedWitnesses: 1}
	e.noteFix(vul, pick("b"), crb)
	e.noteFix(vul, pick("c"), crb)
	reused := &ModelRun{FixGroups: gen.FixGroups, UntracedWitnesses: gen.UntracedWitnesses, ReusedFrom: "general"}
	plan := PlanFixes(&PathRun{Models: []*ModelRun{gen, vul, reused}})
	if plan == nil || plan.Witnesses != 3 || plan.Untraced != 3 {
		t.Fatalf("totals: %+v", plan)
	}
	if len(plan.Points) != 1 || plan.Points[0].Covers != 3 || plan.Points[0].Choices["s01"].Count() != 3 {
		t.Fatalf("points: %+v", plan.Points)
	}
}

// KubeSeek-019 on the privileged fixture: every witness rests on the
// RoleBinding that lets the foothold's ServiceAccount create Pods in lab, so
// the plan is that one binding, whatever the attacker picks.
func TestFixPlanOfPrivilegedWorkloadPath(t *testing.T) {
	pr := runBuiltin(t, privilegedCluster(t, nil), "KubeSeek-019", "p001")
	if pr.Result.Value != evaluate.True {
		t.Fatalf("path %s", pr.Result.Value.Letter())
	}
	// the path's end plans it and releases the models' groups (a run keeps
	// every finished path until the report is written)
	plan := pr.Fixes
	for _, mr := range pr.Models {
		if mr.FixGroups != nil {
			t.Fatalf("model %s keeps its fix groups after the plan", mr.Profile.ID)
		}
	}
	if plan == nil || plan.Witnesses == 0 || len(plan.Points) != 1 {
		t.Fatalf("plan: %+v", plan)
	}
	p := plan.Points[0]
	if len(p.Alternatives) != 1 || p.Alternatives[0].Key != "RBAC_GRANT|RoleBinding/lab/pod-create" {
		t.Fatalf("alternatives: %v", p.Alternatives)
	}
	var unexplained uint64
	if plan.Unexplained != nil {
		unexplained = plan.Unexplained.Covers
	}
	if p.Covers+unexplained != plan.Witnesses || p.Covers == 0 {
		t.Fatalf("covers %d + %d of %d", p.Covers, unexplained, plan.Witnesses)
	}
	if reqs := p.Requests[p.Alternatives[0].Key]; len(reqs) == 0 {
		t.Fatal("no request recorded")
	}
	if p.Starts.Count() == 0 || p.Example.Model < 0 {
		t.Fatalf("starts %v example %+v", p.Starts.Values(), p.Example)
	}
}

// KubeSeek-019 again, the foothold's token now mounted by the ServiceAccount
// admission plugin (kube-api-access-<random>, automount left unset): every
// witness also rests on that token, so the point gains two alternatives,
// automount off in the foothold Pod or in its ServiceAccount, and the
// verdict does not change.
func TestFixPlanOfAutomountedTokenPath(t *testing.T) {
	oc := privilegedCluster(t, nil)
	for _, r := range oc.Snapshot.Resources {
		if r.Ref.Kind != "Pod" || r.Ref.Name != "builder-pod" {
			continue
		}
		spec := r.Properties["spec"].(map[string]any)
		delete(spec, "automountServiceAccountToken")
		for _, v := range spec["volumes"].([]any) {
			v.(map[string]any)["name"] = "kube-api-access-x7k2p"
		}
		for _, c := range spec["containers"].([]any) {
			for _, m := range c.(map[string]any)["volumeMounts"].([]any) {
				m.(map[string]any)["name"] = "kube-api-access-x7k2p"
			}
		}
	}
	pr := runBuiltin(t, oc, "KubeSeek-019", "p001")
	if pr.Result.Value != evaluate.True {
		t.Fatalf("path %s", pr.Result.Value.Letter())
	}
	plan := pr.Fixes
	if plan == nil || len(plan.Points) != 1 {
		t.Fatalf("plan: %+v", plan)
	}
	p := plan.Points[0]
	var keys []string
	for _, a := range p.Alternatives {
		keys = append(keys, a.Key)
	}
	want := []string{"RBAC_GRANT|RoleBinding/lab/pod-create", "TOKEN_EXPOSURE|Pod/lab/builder-pod", "TOKEN_EXPOSURE|ServiceAccount/lab/builder"}
	if !reflect.DeepEqual(keys, want) || p.CutOrder != 1 || p.Covers != p.CoversTotal {
		t.Fatalf("alternatives %v order %d covers %d/%d", keys, p.CutOrder, p.Covers, p.CoversTotal)
	}
	for _, a := range p.Alternatives[1:] {
		if a.Fix != "disable_automount" || a.Detail["governed_by"] != "default" || len(p.Requests[a.Key]) != 1 {
			t.Fatalf("%s: %+v requests %v", a.Key, a, p.Requests[a.Key])
		}
	}
}

func TestDimSetBound(t *testing.T) {
	var d DimSet
	for i := 0; i < maxDimValues+10; i++ {
		d.add(string(rune('a'+i%26)) + string(rune('0'+i/26)))
	}
	if d.Count() != maxDimValues || !d.More {
		t.Fatalf("bound: %d %v", d.Count(), d.More)
	}
}

// A planned path keeps only the count and the first values of a dimension.
func TestDimSetCompact(t *testing.T) {
	var d DimSet
	for _, v := range []string{"d", "b", "e", "a", "c"} {
		d.add(v)
	}
	d.compact()
	if d.Count() != 5 || !reflect.DeepEqual(d.Values(), []string{"a", "b", "c"}) || d.vals != nil {
		t.Fatalf("compact: %d %v %v", d.Count(), d.Values(), d.vals)
	}
}
