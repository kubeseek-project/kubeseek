package wire

import (
	"math"
	"math/big"
	"testing"
)

// Equal's structural fast path answers exactly as comparing canonical forms.
func TestEqualMatchesCanonical(t *testing.T) {
	bad := string([]byte{0xff, 'x'})
	vals := []any{nil, true, false, "", "a", "a\"b", bad, 1, int64(1), Int{big.NewInt(1)}, Float(1), 1.0, math.NaN(),
		[]any{}, []any{"a"}, []any{"a", 1}, []any{bad}, []string{"a"},
		map[string]any{}, map[string]any{"a": "b"}, map[string]any{"a": "c"}, map[string]any{bad: "b"},
		map[string]any{"a": map[string]any{"b": []any{1, "x"}}}, map[string]any{"a": map[string]any{"b": []any{int64(1), "x"}}},
		map[string]any{"a": 1.5}, map[string]any{"a": nil}, map[string]any{"b": nil}}
	for _, a := range vals {
		for _, b := range vals {
			ca, e1 := Canonical(a)
			cb, e2 := Canonical(b)
			want := e1 == nil && e2 == nil && string(ca) == string(cb)
			if got := Equal(a, b); got != want {
				t.Errorf("Equal(%#v, %#v) = %v, canonical %v", a, b, got, want)
			}
		}
	}
}
