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

// A path lists at most maxRelationItems relations and counts the rest; a
// point past the listed fix points is counted as omitted.
func TestRelationsWireBounds(t *testing.T) {
	w := relationsWire(relPlan(maxRelationItems+5), &engine.PathRun{}, newRelBudget())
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

// Past the report's byte budget later paths list no relations and keep
// their counts.
func TestRelationsWireReportBudget(t *testing.T) {
	b := &relBudget{left: 1000}
	first := relationsWire(relPlan(10), &engine.PathRun{}, b)
	n := first["listed"].(int)
	if n == 0 || n == 10 || b.left != 0 {
		t.Fatalf("first path listed %d, left %d", n, b.left)
	}
	second := relationsWire(relPlan(3), &engine.PathRun{}, b)
	if second["listed"] != 0 || second["total"] != 3 {
		t.Fatalf("second path listed %v of %v", second["listed"], second["total"])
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
	w := relationsWire(p, &engine.PathRun{}, newRelBudget())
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
	}
	for name, mutate := range cases {
		w := relationsWire(relPlan(2), &engine.PathRun{}, newRelBudget())
		mutate(w)
		err := schema.Validate(schema.SchemaRelations, w)
		if err == nil || !strings.Contains(err.Error(), "schema_validation_failed") {
			t.Errorf("%s: accepted (%v)", name, err)
		}
	}
}
