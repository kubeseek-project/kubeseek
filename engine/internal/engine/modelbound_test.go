package engine

import (
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
)

// The vulnerable model is evaluated first when both models run; the
// report keeps the given order.
func TestBoundModelsOrder(t *testing.T) {
	gen, vul := ModelProfile{ID: "general-v1", Kind: "GENERAL"}, ModelProfile{ID: "vulnerable-v1", Kind: "VULNERABLE"}
	for _, c := range []struct {
		name   string
		models []ModelProfile
		opt    Options
		want   []int
	}{
		{"both", []ModelProfile{gen, vul}, Options{}, []int{1, 0}},
		{"without T-first", []ModelProfile{gen, vul}, Options{NoTFirst: true}, []int{0, 1}},
		{"enumeration", []ModelProfile{gen, vul}, Options{Search: SearchEnumerate}, []int{0, 1}},
		{"general only", []ModelProfile{gen}, Options{}, []int{0}},
		{"vulnerable only", []ModelProfile{vul}, Options{}, []int{0}},
	} {
		if got := boundModels(c.models, c.opt); !slices.Equal(got, c.want) {
			t.Fatalf("%s: order %v, want %v", c.name, got, c.want)
		}
	}
}

// A finished vulnerable search without a witness bounds the general model
// only when nothing in it could answer lower under the vulnerable model.
func TestGeneralBoundConditions(t *testing.T) {
	oc := pvCluster(t, true)
	gen := ModelProfile{ID: "general-v1", Kind: "GENERAL"}
	noT := func() *ModelRun {
		return &ModelRun{Profile: ModelProfile{ID: "vulnerable-v1", Kind: "VULNERABLE"}, Phase: "T_IMPOSSIBLE",
			Result: evaluate.Unresolved(evaluate.StatusInputMissing, "x", nil)}
	}
	v := pathEvalFor(t, oc, "KubeSeek-014", "p006", "vulnerable-v1")
	if why := generalBound(v, noT(), gen, false); !strings.HasPrefix(why, "no_true_lineage_under:vulnerable-v1") {
		t.Fatalf("finished vulnerable search without a witness: %q", why)
	}
	vr := noT()
	vr.Phase = "T_IMPOSSIBLE_STATIC"
	if generalBound(v, vr, gen, false) == "" {
		t.Fatal("a static proof under the vulnerable model bounds the general model")
	}
	for _, c := range []struct {
		name string
		edit func(*ModelRun)
	}{
		{"witness", func(r *ModelRun) { r.Result = evaluate.Decided(true, "x", nil) }},
		{"unfinished T search", func(r *ModelRun) { r.Phase = "T_SEARCH_UNFINISHED_FULL" }},
		{"canceled", func(r *ModelRun) { r.Canceled = true }},
		{"memory limited", func(r *ModelRun) { r.MemoryLimited = true }},
	} {
		r := noT()
		c.edit(r)
		if why := generalBound(v, r, gen, false); why != "" {
			t.Fatalf("%s: bound %q", c.name, why)
		}
	}
	if generalBound(v, noT(), gen, true) != "" {
		t.Fatal("a definition with a negation is not bounded")
	}
	if generalBound(v, noT(), ModelProfile{ID: "vulnerable-v1", Kind: "VULNERABLE"}, false) != "" {
		t.Fatal("only the general model is bounded")
	}
	v.noteKind()
	if generalBound(v, noT(), gen, false) != "" {
		t.Fatal("a vulnerable run that read the model kind does not bound the general model")
	}
}

// The model bound relies on model-dependent answers being at most as true
// under the general model as under the vulnerable one: an approved core
// assumption only turns an undecided answer true (operators.assumed), and
// an answer by model kind is recorded (noteKind). The direct readers of
// core assumption approval and of the model kind are pinned here: a new one
// must be checked for that before it is added to this list.
func TestModelDependentReaders(t *testing.T) {
	want := map[string]int{
		// assumed; coreAssumptionsInUse (definition, call and its
		// CoreKeyCount and CoreDefault reads); modelKind (definition, the
		// ModelKind call, the modelActive fallback, the PSA exemption)
		"../operators/admission.go": 9,
		// the policy extension plane: a true answer stays true, else U
		"../operators/operators.go": 1,
	}
	re := regexp.MustCompile(`\.CoreDefault\(|modelKind\(|\.ModelKind\(\)|\.ModelID\(\)|\.CoreKeyCount\(\)|coreAssumptionsInUse\(`)
	got := map[string]int{}
	for _, dir := range []string{"../operators", "../facts", "../evaluate"} {
		files, err := filepath.Glob(filepath.Join(dir, "*.go"))
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range files {
			if strings.HasSuffix(f, "_test.go") {
				continue
			}
			b, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			if n := len(re.FindAll(b, -1)); n > 0 {
				got[filepath.ToSlash(f)] = n
			}
		}
	}
	if !maps.Equal(got, want) {
		t.Fatalf("model-dependent readers %v, want %v", got, want)
	}
}

func TestHasNegation(t *testing.T) {
	if !hasNegation(map[string]any{"requires": map[string]any{"all": []any{map[string]any{"not": map[string]any{"result": "a"}}}}}) {
		t.Fatal("nested not")
	}
	if hasNegation(map[string]any{"requires": map[string]any{"all": []any{map[string]any{"result": "not"}}}}) {
		t.Fatal("a value named not is no negation")
	}
	oc := pvCluster(t, true)
	if hasNegation(pathEvalFor(t, oc, "KubeSeek-014", "p006", "general-v1").def.Doc) {
		t.Fatal("KubeSeek-014 declares no negation")
	}
	if !hasNegation(pathEvalFor(t, oc, "KubeSeek-038", "p001", "general-v1").def.Doc) {
		t.Fatal("KubeSeek-038 declares negations")
	}
}

// With the bound the path values are those without T-first, and the
// models are reported in the given order.
func TestModelBoundValues(t *testing.T) {
	oc := pvCluster(t, true)
	for _, p := range []string{"p001", "p004", "p006"} {
		fast := runBuiltin(t, oc, "KubeSeek-014", p)
		full := runBuiltinOpt(t, oc, "KubeSeek-014", p, Options{NoTFirst: true})
		if fast.Result.Value != full.Result.Value || len(fast.Models) != 2 || len(full.Models) != 2 {
			t.Fatalf("%s: path %s, without T-first %s", p, fast.Result.Value.Letter(), full.Result.Value.Letter())
		}
		for i, mr := range fast.Models {
			f := full.Models[i]
			if mr.Profile.ID != f.Profile.ID || mr.Result.Value != f.Result.Value || mr.Result.Status != f.Result.Status {
				t.Fatalf("%s %s: %s %s, without T-first %s %s %s", p, mr.Profile.ID, mr.Result.Value.Letter(), mr.Result.Status,
					f.Profile.ID, f.Result.Value.Letter(), f.Result.Status)
			}
		}
		if fast.Models[0].Profile.ID != "general-v1" {
			t.Fatalf("%s: models reported as %s first", p, fast.Models[0].Profile.ID)
		}
		if f := full.Models[0]; f.Result.Value != evaluate.True {
			// a bounded general search decides U against F alone, with the
			// value of the search without T-first
			g := pathEvalFor(t, oc, "KubeSeek-014", p, "general-v1")
			g.tImpossibleBy = "no_true_lineage_under:vulnerable-v1"
			mr := g.evaluate()
			if mr.Phase != "T_IMPOSSIBLE_BY_MODEL" || mr.TOnlyAttempts != 0 || mr.Result.Value != f.Result.Value || mr.Result.Status != f.Result.Status {
				t.Fatalf("%s bounded general: %s %s %s, without T-first %s %s", p, mr.Phase, mr.Result.Value.Letter(), mr.Result.Status,
					f.Result.Value.Letter(), f.Result.Status)
			}
		}
	}
}
