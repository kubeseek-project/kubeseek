package engine

import (
	"strings"
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
)

// A T-only search stops ALL at the first non-T operand, which turns
// a false ALL into UNKNOWN; under NOT that would hide a T, so ALL keeps its
// full meaning there.
func TestTOnlyAllUnderNegation(t *testing.T) {
	oc := daemonsetCluster(t, "n1")
	g := graphEval(t, oc, "KubeSeek-016", "p007")
	c := &candidateRun{e: g.e, choices: map[string]any{"entry": map[string]any{"b": emptyDomain{Key: "entry", Source: "x"}}},
		stepOut: map[string]map[string]any{}, tOnly: true}
	u := map[string]any{"input_available": []any{"$entry.a"}} // U: no such input
	f := map[string]any{"input_available": []any{"$entry.b"}} // F: empty domain
	all := map[string]any{"all": []any{u, f}}
	s := &actionScope{c: c, checks: map[string]*evaluate.Result{}}
	if r := s.evalExpr(all); r.Value != evaluate.Unknown {
		t.Fatalf("T-only ALL stops at the unresolved operand: %s", r.Value.Letter())
	}
	if r := s.evalExpr(map[string]any{"not": all}); r.Value != evaluate.True {
		t.Fatalf("NOT(ALL(U, F)) is T and must stay T in a T-only search: %s", r.Value.Letter())
	}
	c.tOnly = false
	if r := s.evalExpr(all); r.Value != evaluate.False {
		t.Fatalf("full ALL(U, F) is F: %s", r.Value.Letter())
	}
}

// pathEvalFor builds the evaluation of one built-in path under one model.
func pathEvalFor(t *testing.T, oc *observation.Context, def, path, model string) *pathEval {
	t.Helper()
	g := graphEval(t, oc, def, path)
	models, _ := ResolveModels("AUTO", g.e.opt.ModelPlan)
	for _, m := range models {
		if m.ID == model {
			g.e.model = m
			return g.e
		}
	}
	t.Fatalf("no model %s", model)
	return nil
}

// A host file step none of whose files is observed to exist is
// never T under a model that does not approve HOST_FILE_EXISTS
// (facts.host_files rows are the same in every state). The T-only search is
// skipped and the values are those of the search without a T-first phase.
func TestStaticTImpossibleUnobservedHostFile(t *testing.T) {
	unobserved := pvCluster(t, true)
	items := unobserved.Snapshot.Doc["datasets"].(map[string]any)["host.files"].(map[string]any)["items"].([]any)
	it := items[0].(map[string]any)
	it["path"] = "<not-collected>"
	for _, k := range []string{"exists", "mode", "owner"} {
		delete(it, k)
	}
	// the running Pods' kubelet token files are observed host files: this
	// cluster's Pods mount no token
	for _, r := range unobserved.Snapshot.Resources {
		if r.Ref.Kind != "Pod" {
			continue
		}
		spec := facts.PodSpec(r)
		spec["automountServiceAccountToken"] = false
		spec["volumes"] = []any{}
		for _, c := range spec["containers"].([]any) {
			c.(map[string]any)["volumeMounts"] = []any{}
		}
	}
	for _, c := range []struct {
		name  string
		oc    *observation.Context
		model string
		want  bool
	}{
		{"unobserved general", unobserved, "general-v1", true},
		{"unobserved vulnerable (HOST_FILE_EXISTS approved)", unobserved, "vulnerable-v1", false},
		{"observed general", pvCluster(t, true), "general-v1", false},
	} {
		imp, why := pathEvalFor(t, c.oc, "KubeSeek-014", "p006", c.model).staticTImpossible()
		if imp != c.want || (imp && !strings.Contains(why, "(host.file_exists):no_row_can_be_true:facts.host_files")) {
			t.Fatalf("%s: T impossible %v (%s), want %v", c.name, imp, why, c.want)
		}
	}
	fast := runBuiltin(t, unobserved, "KubeSeek-014", "p006")
	full := runBuiltinOpt(t, unobserved, "KubeSeek-014", "p006", Options{NoTFirst: true})
	if fast.Result.Value != full.Result.Value || len(fast.Models) != len(full.Models) {
		t.Fatalf("path %s, without T-first %s", fast.Result.Value.Letter(), full.Result.Value.Letter())
	}
	for i, mr := range fast.Models {
		f := full.Models[i]
		if mr.Result.Value != f.Result.Value || mr.Result.Status != f.Result.Status {
			t.Fatalf("%s: %s %s, without T-first %s %s", mr.Profile.ID, mr.Result.Value.Letter(), mr.Result.Status, f.Result.Value.Letter(), f.Result.Status)
		}
		if mr.Profile.ID == "general-v1" && mr.Phase != "T_IMPOSSIBLE_STATIC" {
			t.Fatalf("general phase %s", mr.Phase)
		}
	}
}

// In the search that decides U against F, a resource limit decides
// nothing and saturates nothing; a lineage that finishes U on the input
// decides U, and the limits are then not reported.
func TestStopOnULimitDoesNotDecide(t *testing.T) {
	oc := daemonsetCluster(t, "n1")
	lineage := func(r *evaluate.Result) *gnode {
		return &gnode{c: &candidateRun{choices: map[string]any{}}, results: []*evaluate.Result{r}, val: evaluate.Unknown, nU: 1}
	}
	rl := evaluate.Unresolved(evaluate.StatusResourceLimit, "state_expansion_budget_exhausted", nil)
	missing := evaluate.Unresolved(evaluate.StatusInputMissing, "x", nil)

	g := graphEval(t, oc, "KubeSeek-016", "p007")
	g.mr.EnumerationComplete = true
	g.stopOnU = true
	g.limitU()
	g.addResult(rl)
	g.leaf(lineage(rl), nil)
	if g.uSeen || g.stopped || g.uDecided {
		t.Fatalf("a resource limit must not saturate or decide: seen=%v stopped=%v decided=%v", g.uSeen, g.stopped, g.uDecided)
	}
	if r := g.result().Result; r.Value != evaluate.Unknown || r.Status != evaluate.StatusResourceLimit {
		t.Fatalf("limits only: U (RESOURCE_LIMIT), got %s %s", r.Value.Letter(), r.Status)
	}

	g = graphEval(t, oc, "KubeSeek-016", "p007")
	g.mr.EnumerationComplete = true
	g.stopOnU = true
	g.addResult(rl)
	g.leaf(lineage(missing), nil)
	if !g.uDecided || !g.stopped {
		t.Fatal("a lineage finishing U on the input decides U")
	}
	if r := g.result().Result; r.Value != evaluate.Unknown || r.Status != evaluate.StatusInputMissing {
		t.Fatalf("decided U keeps its own status: got %s %s", r.Value.Letter(), r.Status)
	}

	g = graphEval(t, oc, "KubeSeek-016", "p007")
	g.limitU()
	if !g.uSeen {
		t.Fatal("outside stopOnU a limit saturates U-prefix states")
	}
}
