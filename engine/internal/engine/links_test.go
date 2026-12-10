package engine

import (
	"testing"

	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
	"github.com/kubeseek-project/kubeseek/engine/internal/operators"
)

// Declared links are an ALL in Kleene logic. A broken link decides F
// even when an earlier link is undecided; with no broken link the first
// undecided one is the result.
func TestLinksKleeneAll(t *testing.T) {
	u := evaluate.Unresolved(evaluate.StatusInputMissing, "declared_link_source_unresolved:x", nil)
	f := evaluate.Decided(false, "declared_link_broken:y", nil)
	if r := combineLinks([]*evaluate.Result{linkHolds, u, f}); r.Value != evaluate.False || r != f {
		t.Fatalf("U then F: got %s %s", r.Value.Letter(), r.Reason)
	}
	if r := combineLinks([]*evaluate.Result{u, linkHolds}); r != u {
		t.Fatalf("U only: got %s %s", r.Value.Letter(), r.Reason)
	}
	if r := combineLinks([]*evaluate.Result{linkHolds, linkHolds}); r.Value != evaluate.True {
		t.Fatal("all hold")
	}

	// request links: an unresolved field does not hide a differing one
	var fields []string
	fields = append(fields, requestSemanticFields...)
	if len(fields) < 2 {
		t.Skip("fewer than two semantic request fields")
	}
	want, got := map[string]any{}, map[string]any{}
	for _, f := range fields {
		want[f], got[f] = "same", "same"
	}
	got[fields[0]] = operators.Missing{}
	got[fields[len(fields)-1]] = "other"
	if r := compareLinkedRequest(want, got, "a", "b"); r == nil || r.Value != evaluate.False {
		t.Fatalf("a differing field after an unresolved one must decide F: %v", r)
	}
	got[fields[len(fields)-1]] = "same"
	if r := compareLinkedRequest(want, got, "a", "b"); r == nil || r.Value != evaluate.Unknown {
		t.Fatalf("only an unresolved field: U, got %v", r)
	}
}
