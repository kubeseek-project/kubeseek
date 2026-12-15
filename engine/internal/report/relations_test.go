package report

import (
	"fmt"
	"strings"
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/schema"
	"github.com/kubeseek-project/kubeseek/engine/internal/engine"
)

func relPlan(n int) *engine.RelationPlan {
	p := &engine.RelationPlan{}
	for i := 0; i < n; i++ {
		p.Items = append(p.Items, &engine.Relation{
			Source: engine.RelEnd{Label: "Deployment app/web", Kind: "Deployment", UID: "u-d"},
			Target: &engine.RelEnd{Label: fmt.Sprintf("Secret app/s%04d", i), Kind: "Secret", UID: fmt.Sprintf("u-s%d", i)},
			Basis:  engine.BasisConnection, Models: []string{"general-v1"}, Witnesses: 1, Points: []int{0, 70},
			Example: engine.FixExample{Model: -1},
		})
	}
	return p
}

func relRun(plans ...*engine.RelationPlan) *engine.Run {
	dr := &engine.DefinitionRun{}
	for _, p := range plans {
		dr.Paths = append(dr.Paths, &engine.PathRun{Relations: p})
	}
	return &engine.Run{Definitions: []*engine.DefinitionRun{dr}}
}

func wideBudget() *relBudget { return &relBudget{limit: maxRelationItems} }

// A path lists at most maxRelationItems relations and counts the rest; a
// point past the listed fix points is counted as omitted.
func TestRelationsWireBounds(t *testing.T) {
	p := relPlan(maxRelationItems + 5)
	run := relRun(p)
	w := relationsWire(p, run.Definitions[0].Paths[0], newRelBudget(run, maxRelationBytes))
	if err := schema.Validate(schema.SchemaRelations, w); err != nil {
		t.Fatal(err)
	}
	items := w["items"].([]any)
	if len(items) != maxRelationItems || w["total"] != maxRelationItems+5 || w["listed"] != maxRelationItems || w["complete"] != true {
		t.Fatalf("listed %v of %v, complete %v", w["listed"], w["total"], w["complete"])
	}
	it := items[0].(map[string]any)
	if fmt.Sprint(it["points"]) != "[0]" || it["points_omitted"] != 1 {
		t.Fatalf("points %v omitted %v", it["points"], it["points_omitted"])
	}
}

// Past the report's byte bound every path lists at most the same number of
// relations: a large path early in the report does not empty the later
// small ones.
func TestRelationsWireReportBudget(t *testing.T) {
	big, small, tiny := relPlan(40), relPlan(6), relPlan(2)
	run := relRun(big, small, tiny)
	one := wireSize(relationWire(big.Items[0], run.Definitions[0].Paths[0]))
	b := newRelBudget(run, one*14) // room for 6+6+2 relations, not 7+6+2
	if b.limit != 6 {
		t.Fatalf("limit %d", b.limit)
	}
	for i, want := range []int{6, 6, 2} {
		pr := run.Definitions[0].Paths[i]
		w := relationsWire(pr.Relations, pr, b)
		if w["listed"] != want || w["total"] != len(pr.Relations.Items) {
			t.Fatalf("path %d listed %v of %v", i, w["listed"], w["total"])
		}
	}
	if got := newRelBudget(run, maxRelationBytes).limit; got != maxRelationItems {
		t.Fatalf("roomy report limit %d", got)
	}
}

// Incomplete lists name every reason in order; a relation without a target
// says NONE, and one without a start has a null source.
func TestRelationsWireIncomplete(t *testing.T) {
	p := &engine.RelationPlan{Untraced: 4, Unseeded: 1, TargetUnresolved: 2, Bound: 3, SearchLimited: true, Items: []*engine.Relation{
		{Source: engine.RelEnd{Label: "ServiceAccount app/web", Kind: "ServiceAccount", UID: "u-sa"}, Basis: engine.BasisNone,
			Models: []string{"general-v1"}, Witnesses: 2, Example: engine.FixExample{Model: -1}},
		{Basis: engine.BasisLastStep, Target: &engine.RelEnd{Label: "Node n1", Kind: "Node"}, Models: []string{"general-v1"},
			Untraced: 3, Example: engine.FixExample{Model: -1}},
	}}
	w := relationsWire(p, &engine.PathRun{}, wideBudget())
	if err := schema.Validate(schema.SchemaRelations, w); err != nil {
		t.Fatal(err)
	}
	if w["complete"] != false || fmt.Sprint(w["incomplete_reasons"]) != "[untraced_lineages target_unresolved relation_bound search_limited]" {
		t.Fatalf("complete %v reasons %v", w["complete"], w["incomplete_reasons"])
	}
	items := w["items"].([]any)
	if items[0].(map[string]any)["target"] != nil || items[1].(map[string]any)["source"] != nil {
		t.Fatalf("items %v", items)
	}
	if items[1].(map[string]any)["target"].(map[string]any)["uid"] != nil {
		t.Fatal("a target without a uid says one")
	}
}

// A node infrastructure end carries its kind; any other end has no
// infrastructure field.
func TestRelationsWireInfrastructure(t *testing.T) {
	p := relPlan(1)
	p.Items[0].Source.Infra = "daemonset_host_access"
	w := relationsWire(p, &engine.PathRun{}, wideBudget())
	if err := schema.Validate(schema.SchemaRelations, w); err != nil {
		t.Fatal(err)
	}
	it := w["items"].([]any)[0].(map[string]any)
	if it["source"].(map[string]any)["infrastructure"] != "daemonset_host_access" {
		t.Fatalf("source %v", it["source"])
	}
	if _, ok := it["target"].(map[string]any)["infrastructure"]; ok {
		t.Fatalf("target %v", it["target"])
	}
}

// A folded target carries the number of concrete targets it stands for;
// any other target has no variants field.
func TestRelationsWireFoldedTarget(t *testing.T) {
	p := relPlan(2)
	p.Items[0].Target = &engine.RelEnd{Label: "Pod app/kubeseek-cronjob-web-*", Kind: "Pod"}
	p.Items[0].Variants = 3
	w := relationsWire(p, &engine.PathRun{}, wideBudget())
	if err := schema.Validate(schema.SchemaRelations, w); err != nil {
		t.Fatal(err)
	}
	items := w["items"].([]any)
	folded := items[0].(map[string]any)["target"].(map[string]any)
	if folded["variants"] != 3 || folded["uid"] != nil {
		t.Fatalf("folded target %v", folded)
	}
	if _, ok := items[1].(map[string]any)["target"].(map[string]any)["variants"]; ok {
		t.Fatalf("target %v", items[1])
	}
}

func examplePathOf(src string) *engine.ExamplePath {
	return &engine.ExamplePath{Model: "general-v1", Omitted: 1, Steps: []engine.ExampleStep{
		{Step: "entry", Objects: []engine.ExampleObject{{Role: "pod", Label: src, Kind: "Pod", UID: "u-p"}}},
		{Step: "s01", Action: "create_pod", Request: "create pods", Objects: []engine.ExampleObject{
			{Role: "result_execution", Label: "Pod app/evil", Kind: "Pod"}}},
	}}
}

// Listed relations take their example paths in path and list order within
// their own bound, without changing what is listed; a path the engine let go
// and one past the report's bound are counted.
func TestRelationsWireExamplePaths(t *testing.T) {
	a, b := relPlan(3), relPlan(2)
	for _, p := range []*engine.RelationPlan{a, b} {
		for _, r := range p.Items {
			r.Path = examplePathOf("Pod app/web-1")
		}
	}
	a.Items[1].Path, a.Items[1].PathOmitted = nil, true // the engine's bound
	run := relRun(a, b)
	one := wireSize(examplePathWire(a.Items[0].Path))
	listed := newRelBudget(run, maxRelationBytes).limit
	bud := newRelBudgetWith(run, maxRelationBytes, one*3) // a0, a2, b0; not b1
	if bud.limit != listed {
		t.Fatalf("limit %d, without paths %d", bud.limit, listed)
	}
	var got []string
	for i, pr := range run.Definitions[0].Paths {
		w := relationsWire(pr.Relations, pr, bud)
		if err := schema.Validate(schema.SchemaRelations, w); err != nil {
			t.Fatal(err)
		}
		for _, it := range w["items"].([]any) {
			got = append(got, fmt.Sprint(it.(map[string]any)["example_path"] != nil))
		}
		if want := []int{1, 1}[i]; w["example_paths_omitted"] != want {
			t.Fatalf("path %d omitted %v", i, w["example_paths_omitted"])
		}
	}
	if strings.Join(got, " ") != "true false true true false" {
		t.Fatalf("example paths %v", got)
	}
	ep := relationsWire(a, run.Definitions[0].Paths[0], bud)["items"].([]any)[0].(map[string]any)["example_path"].(map[string]any)
	s1 := ep["steps"].([]any)[1].(map[string]any)
	if ep["model"] != "general-v1" || s1["request"] != "create pods" || s1["objects"].([]any)[0].(map[string]any)["uid"] != nil {
		t.Fatalf("example path %v", ep)
	}
	if _, ok := ep["steps"].([]any)[0].(map[string]any)["action"]; ok {
		t.Fatal("an entry without an action says one")
	}
}

// The contract refuses what the engine never writes.
func TestRelationsContractIsClosed(t *testing.T) {
	cases := map[string]func(map[string]any){
		"complete with a reason": func(w map[string]any) { w["incomplete_reasons"] = []any{"search_limited"} },
		"unknown reason": func(w map[string]any) {
			w["complete"], w["incomplete_reasons"] = false, []any{"too_many"}
		},
		"unknown basis":       func(w map[string]any) { w["items"].([]any)[0].(map[string]any)["target_basis"] = "GUESS" },
		"target with NONE":    func(w map[string]any) { w["items"].([]any)[0].(map[string]any)["target_basis"] = "NONE" },
		"no models":           func(w map[string]any) { w["items"].([]any)[0].(map[string]any)["models"] = []any{} },
		"point past the list": func(w map[string]any) { w["items"].([]any)[0].(map[string]any)["points"] = []any{64} },
		"extra field":         func(w map[string]any) { w["verified"] = true },
		"unknown infrastructure": func(w map[string]any) {
			w["items"].([]any)[0].(map[string]any)["source"].(map[string]any)["infrastructure"] = "monitoring"
		},
		"no example path": func(w map[string]any) { delete(w["items"].([]any)[0].(map[string]any), "example_path") },
		"no variants": func(w map[string]any) {
			w["items"].([]any)[0].(map[string]any)["target"].(map[string]any)["variants"] = 0
		},
		"a step with a body": func(w map[string]any) {
			step := w["items"].([]any)[0].(map[string]any)["example_path"].(map[string]any)["steps"].([]any)[1].(map[string]any)
			step["body"] = map[string]any{"spec": map[string]any{}}
		},
		"an object with labels": func(w map[string]any) {
			step := w["items"].([]any)[0].(map[string]any)["example_path"].(map[string]any)["steps"].([]any)[0].(map[string]any)
			step["objects"].([]any)[0].(map[string]any)["labels"] = map[string]any{"app": "web"}
		},
	}
	for name, mutate := range cases {
		p := relPlan(2)
		p.Items[0].Path = examplePathOf("Pod app/web-1")
		run := relRun(p)
		w := relationsWire(p, run.Definitions[0].Paths[0], newRelBudget(run, maxRelationBytes))
		if err := schema.Validate(schema.SchemaRelations, w); err != nil {
			t.Fatalf("%s: before the change: %v", name, err)
		}
		mutate(w)
		err := schema.Validate(schema.SchemaRelations, w)
		if err == nil || !strings.Contains(err.Error(), "schema_validation_failed") {
			t.Errorf("%s: accepted (%v)", name, err)
		}
	}
}
