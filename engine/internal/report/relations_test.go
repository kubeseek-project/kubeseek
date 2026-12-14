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
	}
	for name, mutate := range cases {
		w := relationsWire(relPlan(2), &engine.PathRun{}, wideBudget())
		mutate(w)
		err := schema.Validate(schema.SchemaRelations, w)
		if err == nil || !strings.Contains(err.Error(), "schema_validation_failed") {
			t.Errorf("%s: accepted (%v)", name, err)
		}
	}
}
