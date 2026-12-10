package engine

import (
	"testing"

	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
)

// tnode is a true lineage group with the given choices, calcs and steps.
func tnode(choices map[string]any, calcs []string, steps []string) *gnode {
	c := &candidateRun{choices: choices}
	for _, x := range calcs {
		c.calcs = append(c.calcs, Calc{Operation: x})
	}
	for _, x := range steps {
		c.steps = append(c.steps, StepTrace{Step: x})
	}
	return &gnode{c: c, val: evaluate.True, nT: 1, results: []*evaluate.Result{evaluate.Decided(true, "s01", nil)}}
}

func ops(cs []Calc) []string {
	var out []string
	for _, c := range cs {
		out = append(out, c.Operation)
	}
	return out
}

func same(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// True lineages merged into one state each keep a trace: their own
// prefix, then what the representative did after the merge.
func TestWitnessTracesAfterMerge(t *testing.T) {
	a := tnode(map[string]any{"entry": "A"}, []string{"a1"}, []string{"s01"})
	b := tnode(map[string]any{"entry": "B"}, []string{"b1"}, []string{"s01"})
	c := tnode(map[string]any{"entry": "C"}, []string{"c1"}, []string{"s01"})
	merge(b, c) // c is held by b
	merge(a, b) // b (with c) is held by a
	if a.nT != 3 || a.nRep != 2 || a.tDropped != 0 {
		t.Fatalf("nT=%d nRep=%d dropped=%d, want 3 2 0", a.nT, a.nRep, a.tDropped)
	}
	// the representative goes on with a second step that binds x
	run := a.c.forkOn(map[string]any{"entry": "A", "x": 1})
	run.calcs = append(run.calcs, Calc{Operation: "s2"})
	run.steps = append(run.steps, StepTrace{Step: "s02"})
	next := a.child(run, evaluate.Decided(true, "s02", nil))
	trs := next.witnessTraces()
	if len(trs) != 3 {
		t.Fatalf("want one trace per true lineage, got %d", len(trs))
	}
	want := []struct {
		entry string
		calcs []string
	}{{"A", []string{"a1", "s2"}}, {"B", []string{"b1", "s2"}}, {"C", []string{"c1", "s2"}}}
	for i, w := range want {
		tr := trs[i]
		if tr.choices["entry"] != w.entry || tr.choices["x"] != 1 || !same(ops(tr.calcs), w.calcs) || len(tr.steps) != 2 || len(tr.results) != 2 {
			t.Fatalf("trace %d: entry=%v x=%v calcs=%v steps=%d results=%d", i, tr.choices["entry"], tr.choices["x"], ops(tr.calcs), len(tr.steps), len(tr.results))
		}
	}
	// a child of the same state is not changed by a later merge into another
	other := a.child(a.c.forkOn(map[string]any{"entry": "A", "x": 2}), evaluate.Decided(true, "s02", nil))
	merge(next, tnode(map[string]any{"entry": "D"}, []string{"d1", "d2"}, []string{"s01", "s02"}))
	if len(other.witnessTraces()) != 3 || len(next.witnessTraces()) != 4 {
		t.Fatal("reps are shared copy-on-write")
	}
}

// Past maxWitnessReps the true lineages are counted, not traced, and a
// state that turns U drops them.
func TestWitnessRepsBound(t *testing.T) {
	a := tnode(map[string]any{"entry": 0}, nil, nil)
	for i := 1; i <= maxWitnessReps+5; i++ {
		merge(a, tnode(map[string]any{"entry": i}, nil, nil))
	}
	if a.nT != uint64(maxWitnessReps+6) || a.nRep != maxWitnessReps || a.tDropped != 5 {
		t.Fatalf("nT=%d nRep=%d dropped=%d", a.nT, a.nRep, a.tDropped)
	}
	if uint64(1+a.nRep)+a.tDropped != a.nT {
		t.Fatal("every true lineage is a trace or counted")
	}
	a.apply(evaluate.Unresolved(evaluate.StatusInputMissing, "x", nil))
	if a.reps != nil || a.nRep != 0 || a.tDropped != 0 {
		t.Fatal("a U state holds no witnesses")
	}
}

// DISTINCT_RELATIONS: after the first witness the search goes on; every
// true lineage is a retained witness or counted as not retained.
func TestWitnessesAllReported(t *testing.T) {
	pr := runBuiltin(t, restrictedCluster(t), "KubeSeek-045", "p001")
	if pr.StoppedOnWitness {
		t.Fatal("the search must not stop at the first witness")
	}
	for _, mr := range pr.Models {
		if mr.Result.Value != evaluate.True {
			continue
		}
		retained := 0
		for _, c := range mr.Candidates {
			if c.Witness() {
				retained++
			}
		}
		if uint64(retained+mr.DroppedWitnesses+mr.DuplicateWitnesses) != mr.WitnessLineages {
			t.Fatalf("%s: %d retained + %d dropped + %d duplicates != %d witness lineages", mr.Profile.ID, retained,
				mr.DroppedWitnesses, mr.DuplicateWitnesses, mr.WitnessLineages)
		}
		// every connection of a witness is counted, and a retained
		// witness shows each connection a not-retained duplicate has
		total := 0
		for _, n := range mr.Connections {
			total += n
		}
		if mr.DroppedWitnesses == 0 && mr.ShownConnections() != len(mr.Connections) {
			t.Fatalf("%s: nothing dropped, yet the report shows %d of %d connections", mr.Profile.ID, mr.ShownConnections(), len(mr.Connections))
		}
		t.Logf("%s: %d witness lineages, %d retained, %d duplicates, %d connections (%d witness-connections), phase %s",
			mr.Profile.ID, mr.WitnessLineages, retained, mr.DuplicateWitnesses, len(mr.Connections), total, mr.Phase)
	}
}

// The retention budget goes to connections not shown yet; a witness whose
// connections are all shown is a duplicate.
func TestWitnessConnectionRetention(t *testing.T) {
	mr := &ModelRun{}
	a := witnessConn{ids: []string{"C1"}}
	if !mr.noteWitness(a) {
		t.Fatal("a first connection is new")
	}
	mr.retainedWitness(a)
	if mr.noteWitness(witnessConn{ids: []string{"C1"}}) {
		t.Fatal("a shown connection is a duplicate")
	}
	if !mr.noteWitness(witnessConn{ids: []string{"C1", "C2"}}) {
		t.Fatal("a witness with one connection not shown is new")
	}
	if !mr.noteWitness(witnessConn{unverifiable: 1}) {
		t.Fatal("an unverifiable witness cannot be shown to duplicate")
	}
	if mr.Connections["C1"] != 3 || mr.Connections["C2"] != 1 || mr.UnverifiableWitnesses != 1 || mr.ShownConnections() != 1 {
		t.Fatalf("counts %v unverifiable %d shown %d", mr.Connections, mr.UnverifiableWitnesses, mr.ShownConnections())
	}
}
