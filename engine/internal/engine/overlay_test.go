package engine

import (
	"fmt"
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/wire"
	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
)

// A binding over a hypothetical state narrows the observed rows of a
// source with an overlay through the shared equality index and adds the
// rows the state changed or created; filtered, they are exactly the rows a
// scan of the state's full row set keeps, in the same order — including a
// changed row only its new value matches and a created row.
func TestOverlayRowsMatchFullScan(t *testing.T) {
	rule := func(res string) []any {
		return []any{map[string]any{"apiGroups": []any{""}, "resources": []any{res}, "verbs": []any{"get"}}}
	}
	var items []any
	for i := 0; i < 80; i++ {
		items = append(items, synObj("rbac.authorization.k8s.io/v1", "Role", "app", fmt.Sprintf("r%02d", i), map[string]any{"rules": rule("configmaps")}, nil))
	}
	oc := synSnapshot(t, synKinds, items...)
	pe := &pathEval{oc: oc, model: ModelProfile{ID: "none"}}
	req := func(verb, name string, body map[string]any) map[string]any {
		r := map[string]any{"verb": verb, "api_group": "rbac.authorization.k8s.io", "resource": "roles", "namespace": "app", "name": name}
		if body != nil {
			r["body"] = body
		}
		return r
	}
	st := pe.currentState().Derive("s1", []map[string]any{
		req("patch", "r07", map[string]any{"rules": rule("secrets")}),
		req("delete", "r11", nil),
		req("create", "new", map[string]any{"metadata": map[string]any{"name": "new", "namespace": "app"}, "rules": rule("secrets")}),
	})
	ref := func(name string) map[string]any {
		return map[string]any{"kind": "Role", "namespace": "app", "name": name}
	}
	wheres := [][]any{
		{map[string]any{"field": "resource_ref", "eq": ref("r07")}},
		{map[string]any{"field": "resource_ref", "eq": ref("r11")}},
		{map[string]any{"field": "resource_ref", "eq": ref("r20")}},
		{map[string]any{"field": "resource_ref", "eq": ref("new")}},
		{map[string]any{"field": "hypothetical", "eq": true}},
		{map[string]any{"field": "resource", "eq": "roles"}, map[string]any{"field": "resource_ref", "ne": ref("r03")}},
		nil,
	}
	keep := func(rows []map[string]any, where []any) []any {
		var out []any
		for _, r := range rows {
			if ok, _ := matchWhere(r, where, nil); ok {
				out = append(out, r)
			}
		}
		return out
	}
	full := pe.produce(st, nil, "facts.rbac_roles", map[string]any{})
	for i, w := range wheres {
		got, ok := pe.overlayRows(st, nil, "facts.rbac_roles", map[string]any{}, w, nil)
		if !ok {
			t.Fatal("facts.rbac_roles offers an overlay")
		}
		if got.Complete != full.Complete || got.Reason != full.Reason {
			t.Fatalf("where %d: completeness %v %q, full %v %q", i, got.Complete, got.Reason, full.Complete, full.Reason)
		}
		a, b := keep(got.Rows, w), keep(full.Rows, w)
		if len(b) == 0 && i < 5 && i != 1 {
			t.Fatalf("where %d keeps no row of the full set", i)
		}
		if !wire.Equal(toWire(a), toWire(b)) {
			t.Fatalf("where %d: overlay %v\nfull %v", i, a, b)
		}
		// the matching observed row (at most one), the changed r07 and the
		// created row; the deleted r11 is dropped
		if w != nil && i < 5 && len(got.Rows) > 3 {
			t.Fatalf("where %d: the equality filter did not narrow the observed rows (%d)", i, len(got.Rows))
		}
	}
	if _, ok := pe.overlayRows(pe.currentState(), nil, "facts.rbac_roles", map[string]any{}, nil, nil); ok {
		t.Fatal("the observed state is not overlaid")
	}
	if facts.HasOverlay("context.controlled_identities") {
		t.Fatal("only sources that offer an overlay are overlaid")
	}
	// a hint-free source keeps one cached row set per state whatever the
	// binding's hints (not one full copy per changed subject)
	obs := pe.currentState()
	before := len(pe.cache)
	a := pe.produce(obs, nil, "facts.rbac_memberships", map[string]any{"subject.resource_ref": ref("a")})
	b := pe.produce(obs, nil, "facts.rbac_memberships", map[string]any{"subject.resource_ref": ref("b")})
	if len(pe.cache) != before+1 || len(a.Rows) != len(b.Rows) || (len(a.Rows) > 0 && &a.Rows[0] != &b.Rows[0]) {
		t.Fatalf("hint-free rows are cached per hint: %d entries", len(pe.cache))
	}
}
