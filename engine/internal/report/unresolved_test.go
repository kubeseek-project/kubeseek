package report

import (
	"testing"

	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
)

// An F aggregate names the check that decided it (the first
// false operand, to its leaf) with its scalar details.
func TestDecidingLeaf(t *testing.T) {
	denied := evaluate.Decided(false, "binding_effect_rbac_denied", map[string]any{"subject": "system:serviceaccount:a:b", "verb": "get",
		"nested": map[string]any{"x": 1}})
	agg := evaluate.Combine([]*evaluate.Result{evaluate.Decided(true, "ok", nil),
		evaluate.Combine([]*evaluate.Result{denied, evaluate.Decided(false, "later", nil)}, true, nil)}, true, nil)
	got := decidingLeaf(agg)
	d, _ := got["details"].(map[string]any)
	if got["reason"] != "binding_effect_rbac_denied" || got["value"] != false || d["subject"] != "system:serviceaccount:a:b" || d["nested"] != nil {
		t.Fatalf("deciding leaf: %v", got)
	}
	u := evaluate.Unresolved(evaluate.StatusInputMissing, "field_missing", nil)
	if got := decidingLeaf(evaluate.Combine([]*evaluate.Result{evaluate.Decided(true, "ok", nil), u}, true, nil)); got["reason"] != "field_missing" {
		t.Fatalf("U aggregate: %v", got)
	}
}
