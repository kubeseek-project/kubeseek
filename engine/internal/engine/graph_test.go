package engine

import (
	"context"
	"testing"
	"time"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/engine/internal/catalog"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
	"github.com/kubeseek-project/kubeseek/engine/internal/operators"
)

// graphEval prepares the graph search of one built-in path (white-box).
func graphEval(t *testing.T, oc *observation.Context, def, path string) *graphRun {
	t.Helper()
	cat, err := catalog.Load(nil)
	if err != nil {
		t.Fatal(err)
	}
	d := cat.ByRef["builtin:"+def]
	decl, ok := d.Path(path)
	if !ok {
		t.Fatalf("no path %s/%s", def, path)
	}
	plan, err := LoadModelPlan()
	if err != nil {
		t.Fatal(err)
	}
	models, _ := ResolveModels("AUTO", plan)
	pe := &pathEval{ctx: context.Background(), oc: oc, def: d, path: decl, model: models[0],
		opt: Options{ModelPlan: plan, MaxCandidates: 256}}
	return &graphRun{e: pe, p: pe.graphPlan(), mr: &ModelRun{}, refuted: map[string]bool{}}
}

// lineage builds a node whose steps 1..done ran with the given outputs.
func lineage(g *graphRun, done int, entry any, outs map[string]map[string]any) *gnode {
	c := &candidateRun{e: g.e, choices: map[string]any{"entry": entry}, stepOut: map[string]map[string]any{},
		stepIn: map[string]map[string]any{}}
	for id, o := range outs {
		c.stepOut[id] = map[string]any{"outputs": o, "requests": map[string]any{}}
		c.stepIn[id] = map[string]any{}
	}
	n := &gnode{c: c, val: evaluate.True, nT: 1, tClass: map[string]uint64{"": 1},
		pending: make([]bool, len(g.p.conj)), links: make([]*evaluate.Result, len(g.p.links))}
	for i := range n.pending {
		n.pending[i] = true
	}
	_ = done
	return n
}

func execRow(node string, labels map[string]any) map[string]any {
	return map[string]any{"kind": "Execution", "node_ref": map[string]any{"kind": "Node", "name": node},
		"pod_ref": map[string]any{"kind": "Pod", "namespace": "app", "name": "x"}, "labels": labels}
}

// A later step reads the created execution and the state,
// so lineages that differ only in the node, only in the new Pod's labels or
// only in the hypothetical state are separate states; once nothing later
// reads them they are one state.
func TestGraphKeyKeepsWhatLaterStepsRead(t *testing.T) {
	oc := daemonsetCluster(t, "n1", "n2")
	g := graphEval(t, oc, "KubeSeek-016", "p007")
	st := facts.Observed(oc)
	s1 := st.Derive("a", []map[string]any{{"verb": "create", "resource": "pods", "name": "x"}})
	s2 := st.Derive("a", []map[string]any{{"verb": "create", "resource": "pods", "name": "y"}})
	entry := map[string]any{"execution": map[string]any{"kind": "Execution", "name": "foothold"}}
	out := func(node string, labels map[string]any, s StateRef) map[string]map[string]any {
		return map[string]map[string]any{"s03": {"execution": execRow(node, labels), "state": s,
			"identity": "op", "source": "pod"}}
	}
	web := map[string]any{"app": "web"}
	a := lineage(g, 3, entry, out("n1", web, s1))
	cases := map[string]*gnode{
		"node":   lineage(g, 3, entry, out("n2", web, s1)),
		"labels": lineage(g, 3, entry, out("n1", map[string]any{"app": "db"}, s1)),
		"state":  lineage(g, 3, entry, out("n1", web, s2)),
	}
	ka := g.key(3, a)
	if ka2 := g.key(3, lineage(g, 3, entry, out("n1", web, s1))); ka2 != ka {
		t.Fatal("identical lineages must share a key")
	}
	for name, b := range cases {
		if g.key(3, b) == ka {
			t.Errorf("(%s) lineages that differ in a value s04 reads must not merge", name)
		}
	}
	// after the last step only the undecided requirement reads anything:
	// with every conjunct and link decided the lineages are one state
	for _, n := range append([]*gnode{a}, cases["node"], cases["labels"], cases["state"]) {
		for i := range n.pending {
			n.pending[i] = false
		}
		for i := range n.links {
			n.links[i] = linkHolds
		}
	}
	last := len(g.p.steps)
	for name, b := range cases {
		if g.key(last, b) != g.key(last, a) {
			t.Errorf("(%s) after the last step nothing reads the execution: one state", name)
		}
	}
}

// A condition that requires the path's own declared links (KubeSeek-049 c03:
// declared_links: $links) does not keep the links' references in the merge
// key: each link is settled inside the lineage and its result is keyed, the
// unsettled ones stay keyed through the links themselves.
func TestGraphOwnLinksNotKeyedTwice(t *testing.T) {
	g := graphEval(t, daemonsetCluster(t, "n1", "n2"), "KubeSeek-049", "p017")
	linkRefs := map[string]bool{}
	for _, l := range g.p.links {
		for _, r := range l.refs {
			linkRefs[r.raw] = true
		}
	}
	found := false
	for ci, cj := range g.p.conj {
		if ci == g.p.linkConj {
			continue
		}
		g.e.linkCover = nil // the references the conjunct reads without the cover
		all := map[string]liveRef{}
		g.e.conjRefs(cj.expr, g.p.pos, all, map[string]bool{})
		kept := map[string]bool{}
		for _, r := range cj.refs {
			kept[r.raw] = true
		}
		for raw := range all {
			if !kept[raw] {
				found = true
				if !linkRefs[raw] {
					t.Errorf("c%d: %s dropped but it is not a declared link reference", ci, raw)
				}
			}
		}
	}
	if !found {
		t.Fatal("KubeSeek-049/p017: no conjunct reads the declared links")
	}
	// KubeSeek-053 c05 evaluates the links in each target member's context
	// (set_scope per_member_context): its references stay in the key
	g = graphEval(t, daemonsetCluster(t, "n1", "n2"), "KubeSeek-053", "p019")
	for _, cj := range g.p.conj {
		m, _ := cj.expr.(map[string]any)
		if m["condition"] != "c05" {
			continue
		}
		kept := map[string]bool{}
		for _, r := range cj.refs {
			kept[r.raw] = true
		}
		for _, l := range g.p.links {
			for _, r := range l.refs {
				if !kept[r.raw] {
					t.Errorf("053 c05: link reference %s dropped from a per-member condition", r.raw)
				}
			}
		}
		return
	}
	t.Fatal("KubeSeek-053/p019: no c05 conjunct")
}

// A value with an unresolved part never merges.
func TestGraphUnresolvedNeverMerges(t *testing.T) {
	oc := daemonsetCluster(t, "n1", "n2")
	g := graphEval(t, oc, "KubeSeek-016", "p007")
	entry := map[string]any{"execution": map[string]any{"kind": "Execution", "name": "foothold"}}
	miss := operators.Missing{Ref: "$x", Status: evaluate.StatusInputMissing, Reason: "r"}
	out := map[string]map[string]any{"s03": {"execution": map[string]any{"node_ref": miss}, "state": facts.Observed(oc)}}
	if g.key(3, lineage(g, 3, entry, out)) == g.key(3, lineage(g, 3, entry, out)) {
		t.Fatal("an unresolved referenced value must give a unique key")
	}
}

// Requirement parts are decided inside each lineage before it is
// merged. Lineage A holds the declared links but its entry domain is empty
// (input_available F); lineage B has an entry but a broken link. Each is F
// on its own; no state may combine A's links with B's entry.
func TestGraphRequirementStaysInOneLineage(t *testing.T) {
	oc := daemonsetCluster(t, "n1", "n2")
	g := graphEval(t, oc, "KubeSeek-016", "p007")
	last := len(g.p.steps)
	st := facts.Observed(oc)
	outs := map[string]map[string]any{}
	for _, id := range []string{"s01", "s02", "s03", "s04", "s05", "s06"} {
		outs[id] = map[string]any{"state": st, "credential": "c", "credential_origin": "o", "identity": "i", "source": "o", "execution": "e"}
	}
	a := lineage(g, last, emptyDomain{Key: "entry", Source: facts.StartModel}, outs)
	b := lineage(g, last, map[string]any{"execution": map[string]any{"kind": "Execution", "name": "foothold"}}, outs)
	for _, n := range []*gnode{a, b} {
		for _, step := range g.p.steps {
			id := str(step["id"])
			in := map[string]any{}
			with, _ := step["with"].(map[string]any)
			for k, v := range with {
				in[k] = n.c.resolvePathValue(v)
			}
			n.c.stepIn[id] = in
		}
	}
	b.c.stepIn["s02"]["credential"] = "another credential" // the s01 -> s02 link breaks
	for _, n := range []*gnode{a, b} {
		g.settle(last, n)
	}
	if !a.dead || !b.dead {
		t.Fatalf("each lineage must be refuted by its own requirement part: a=%s b=%s", a.val.Letter(), b.val.Letter())
	}
}

// The differential: on the synthetic clusters every path that
// the enumeration finishes has the same value per model under the graph
// search, including target sets of two and three nodes.
func TestGraphMatchesEnumeration(t *testing.T) {
	if testing.Short() {
		t.Skip("differential over all default paths")
	}
	clusters := map[string]func() *observation.Context{
		"daemonset-2": func() *observation.Context { return daemonsetCluster(t, "n1", "n2") },
		"daemonset-1": func() *observation.Context { return daemonsetCluster(t, "n1") },
		"privileged":  func() *observation.Context { return privilegedCluster(t, nil) },
		"pv":          func() *observation.Context { return pvCluster(t, true) },
		"aggregation": func() *observation.Context { return aggregationCluster(t, true) },
		"capture":     func() *observation.Context { return captureCluster(t, true) },
		"cleanup":     func() *observation.Context { return cleanupCluster(t, true) },
		"token":       func() *observation.Context { return tokenSecretCluster(t, "") },
	}
	cat, err := catalog.Load(nil)
	if err != nil {
		t.Fatal(err)
	}
	sel, err := cat.ResolveSelection("")
	if err != nil {
		t.Fatal(err)
	}
	plan, err := LoadModelPlan()
	if err != nil {
		t.Fatal(err)
	}
	models, _ := ResolveModels("AUTO", plan)
	for name, mk := range clusters {
		oc := mk()
		run := func(mode string) *Run {
			r, err := Execute(context.Background(), oc, cat, sel, Options{Models: models, MaxCandidates: 1024, Started: time.Now(),
				ModelPlan: plan, Search: mode})
			if err != nil {
				t.Fatal(err)
			}
			return r
		}
		en, gr := run(SearchEnumerate), run(SearchGraph)
		compared, differ := 0, 0
		for di, d := range en.Definitions {
			for pi, p := range d.Paths {
				q := gr.Definitions[di].Paths[pi]
				for mi, m := range p.Models {
					if m.BudgetExhausted || m.Canceled {
						continue
					}
					compared++
					if gm := q.Models[mi]; gm.Result.Value != m.Result.Value {
						differ++
						t.Errorf("%s %s/%s %s: enumeration %s, graph %s (%s)", name, d.Selected.Definition.ID, p.Decl.ID,
							m.Profile.ID, m.Result.Value.Letter(), gm.Result.Value.Letter(), gm.Result.Reason)
					}
				}
			}
		}
		t.Logf("%s: %d model runs compared, %d differ", name, compared, differ)
	}
}
