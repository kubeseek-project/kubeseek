package engine

import (
	"context"
	"testing"
	"time"

	"github.com/kubeseek-project/kubeseek/engine/internal/catalog"
)

// A run is reused for the next model only when nothing it read
// differs between the two models.
func TestModelReuseConditions(t *testing.T) {
	plan, err := LoadModelPlan()
	if err != nil {
		t.Fatal(err)
	}
	cat, err := catalog.Load(nil)
	if err != nil {
		t.Fatal(err)
	}
	gen, vul := ModelProfile{ID: "general-v1", Kind: "GENERAL"}, ModelProfile{ID: "vulnerable-v1", Kind: "VULNERABLE"}
	// a builtin path whose vulnerable model approves a core assumption the
	// general model does not
	var def *catalog.Definition
	var pathID, extra string
	paths, _ := plan.Doc["paths"].([]any)
	for _, x := range paths {
		m, _ := x.(map[string]any)
		a := plan.CoreDefaults(m["id"].(string), m["path_id"].(string), "GENERAL")
		b := plan.CoreDefaults(m["id"].(string), m["path_id"].(string), "VULNERABLE")
		for k := range b {
			if !a[k] {
				def, pathID, extra = cat.ByRef["builtin:"+m["id"].(string)], m["path_id"].(string), k
			}
		}
		if def != nil {
			break
		}
	}
	if def == nil {
		t.Skip("model plan has no vulnerable-only core default")
	}
	decl, _ := def.Path(pathID)
	pe := func() *pathEval {
		return &pathEval{ctx: context.Background(), def: def, path: decl, model: gen, opt: Options{ModelPlan: plan}}
	}
	mr := &ModelRun{Profile: gen}

	if e := pe(); !e.reusableFor(vul, mr) {
		t.Fatal("no model-dependent read: the run is the next model's")
	}
	e := pe()
	e.ModelActive()
	if !e.reusableFor(vul, mr) {
		t.Fatal("ModelActive answers alike for GENERAL and VULNERABLE")
	}
	e = pe()
	e.ModelKind()
	if e.reusableFor(vul, mr) {
		t.Fatal("a run that read the model kind is not reused")
	}
	e = pe()
	e.CoreDefault(extra)
	if e.reusableFor(vul, mr) {
		t.Fatalf("core assumption %s is approved only under VULNERABLE: not reused", extra)
	}
	e = pe()
	e.CoreDefault("NO_SUCH_ASSUMPTION")
	if !e.reusableFor(vul, mr) {
		t.Fatal("a core assumption answered alike does not prevent reuse")
	}
	e = pe()
	e.opt.NoModelReuse = true
	if e.reusableFor(vul, mr) {
		t.Fatal("--model-reuse=false")
	}
	if e := pe(); e.reusableFor(ModelProfile{ID: "none", Kind: "NONE"}, mr) {
		t.Fatal("the NONE model sees different gates and facts")
	}
	// reads of a shared prefix are the consulting path's
	sf := &sharedFrontier{reads: &modelReads{}}
	sf.reads.merge(&modelReads{kind: true})
	e = pe()
	e.reads = &modelReads{}
	e.reads.merge(sf.reads)
	if e.reusableFor(vul, mr) {
		t.Fatal("a prefix computed with the model kind makes the path model-dependent")
	}
}

// Extending a cached shorter prefix that another member computed
// attributes the next step's model-dependent reads to the extending path,
// and leaves the cached states as they were.
func TestSharedPrefixRehome(t *testing.T) {
	other, mine := &pathEval{}, &pathEval{}
	base := []*gnode{{c: &candidateRun{e: other, choices: map[string]any{"a": 1}, stepOut: map[string]map[string]any{}}}}
	got := rehome(base, mine)
	if len(got) != 1 || got[0] == base[0] || got[0].c == base[0].c {
		t.Fatal("rehome must copy the node and its lineage")
	}
	if got[0].c.e != mine || base[0].c.e != other {
		t.Fatal("the copy belongs to the extending path; the cached node keeps its owner")
	}
	if got[0].c.choices["a"] != 1 {
		t.Fatal("choices are kept")
	}
	// reads noted through the copy land on the extending path
	got[0].c.e.noteKind()
	if mine.reads == nil || !mine.reads.kind || other.reads != nil {
		t.Fatal("model-dependent reads must reach the extending path only")
	}
}

// A reused run equals the evaluated one apart from the model and the
// lineage ids.
func TestModelReuseSameAsEvaluated(t *testing.T) {
	oc, cat, sel := setup(t, map[string]string{"CUSTOM-920": objTrue, "CUSTOM-911": objFalse, "CUSTOM-912": objMissing})
	models := []ModelProfile{{ID: "general-v1", Kind: "GENERAL"}, {ID: "vulnerable-v1", Kind: "VULNERABLE"}}
	exec := func(noReuse bool) *Run {
		r, err := Execute(context.Background(), oc, cat, sel, Options{Models: models, MaxCandidates: 4, Started: time.Now(), NoModelReuse: noReuse})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	on, off := byID(exec(false)), byID(exec(true))
	for id, p := range off {
		q := on[id]
		// the vulnerable model is evaluated first (model bound): the
		// general model reuses its run
		if q.Models[0].ReusedFrom != "vulnerable-v1" {
			t.Fatalf("%s: expected the general run to be reused", id)
		}
		for i := range p.Models {
			a, b := p.Models[i], q.Models[i]
			// without reuse the general model may skip its T-only search
			// (T_IMPOSSIBLE_BY_MODEL): the same values without its counts
			counted := a.Phase != "T_IMPOSSIBLE_BY_MODEL"
			if a.Result.Value != b.Result.Value || a.Result.Status != b.Result.Status || (counted && a.Attempts != b.Attempts) || len(a.Candidates) != len(b.Candidates) {
				t.Fatalf("%s model %d: reused run differs", id, i)
			}
			for j := range a.Candidates {
				if a.Candidates[j].LineageID != b.Candidates[j].LineageID || a.Candidates[j].Model.ID != b.Candidates[j].Model.ID ||
					a.Candidates[j].RelationshipID != b.Candidates[j].RelationshipID {
					t.Fatalf("%s model %d candidate %d: ids differ", id, i, j)
				}
			}
		}
	}
}
