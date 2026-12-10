package facts

import "testing"

// Parallel definition evaluation: the cached footholds are shared by every
// goroutine of a run. EntryFootholds and controlledIdentities append their
// own footholds to them; the shared slice must have no spare capacity, so
// that they append to a new array instead of the cached one's free slots.
func TestFootholdsHaveNoSpareCapacity(t *testing.T) {
	var items []any
	for _, n := range []string{"a", "b", "c", "d", "e"} {
		items = append(items, obj("ServiceAccount", "app", n, map[string]any{}),
			obj("Pod", "app", "p-"+n, map[string]any{"spec": map[string]any{"serviceAccountName": n, "nodeName": "n1",
				"containers": []any{map[string]any{"name": "c", "image": "i"}}}, "status": running()}))
	}
	env := roleContext(t, items...)
	if feet, _, _ := Footholds(env); len(feet) < 3 {
		t.Fatalf("footholds: %d", len(feet))
	}
	for i := 0; i < 2; i++ { // computed, then cached
		feet, _, _ := Footholds(env)
		if cap(feet) != len(feet) {
			t.Fatalf("call %d: footholds len %d cap %d", i, len(feet), cap(feet))
		}
	}
	before, _, _ := Footholds(env)
	snapshot := append([]Foothold(nil), before...)
	_, _, _ = EntryFootholds(env)
	after, _, _ := Footholds(env)
	if len(after) != len(snapshot) {
		t.Fatalf("cached footholds changed: %d -> %d", len(snapshot), len(after))
	}
}
