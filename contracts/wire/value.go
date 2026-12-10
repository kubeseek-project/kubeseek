// Package wire implements the JSON value model shared by every reader and
// writer of the engine: a number-preserving decoder, Python-compatible
// canonical serialization, indented rendering and document seals.
//
// Values are plain Go values:
//
//	nil, bool, string, Int, Float, []any, map[string]any
//
// Go int/int64/uint64/float64 are accepted by the encoders for convenience.
package wire

import (
	"fmt"
	"math/big"
	"sort"
	"unicode/utf8"
)

// Int is an arbitrary precision JSON integer. It is kept distinct from Float
// so that 1 and 1.0 never collapse.
type Int struct{ v *big.Int }

// Float is a JSON number that was written with a fraction or exponent.
type Float float64

// NewInt returns an Int with the given value.
func NewInt(v int64) Int { return Int{v: big.NewInt(v)} }

// Big returns a copy of the underlying value.
func (i Int) Big() *big.Int {
	if i.v == nil {
		return new(big.Int)
	}
	return new(big.Int).Set(i.v)
}

// Int64 returns the value and whether it fits in int64.
func (i Int) Int64() (int64, bool) {
	if i.v == nil {
		return 0, true
	}
	if !i.v.IsInt64() {
		return 0, false
	}
	return i.v.Int64(), true
}

func (i Int) String() string {
	if i.v == nil {
		return "0"
	}
	return i.v.String()
}

// MarshalJSON writes the integer as the same JSON number, so a decoded
// document written with encoding/json keeps its integers (without it the
// unexported field makes every one {}).
func (i Int) MarshalJSON() ([]byte, error) {
	return []byte(i.String()), nil
}

// Object is an alias used for readability.
type Object = map[string]any

// SortedKeys returns the keys of m in canonical (code point) order.
func SortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys) // byte order of UTF-8 == code point order
	return keys
}

// AsInt64 converts integer-like values (Int, int, int64) to int64.
func AsInt64(v any) (int64, bool) {
	switch x := v.(type) {
	case Int:
		return x.Int64()
	case int:
		return int64(x), true
	case int64:
		return x, true
	case int32:
		return int64(x), true
	case uint32:
		return int64(x), true
	}
	return 0, false
}

// Equal reports deep semantic equality of two wire values. Int and Float are
// never equal to each other, matching canonical serialization.
func Equal(a, b any) bool {
	if eq, decided := sameValue(a, b); decided {
		return eq
	}
	ca, err1 := Canonical(a)
	cb, err2 := Canonical(b)
	return err1 == nil && err2 == nil && string(ca) == string(cb)
}

// sameValue compares two wire values without rendering them. It decides
// only where the answer is the canonical comparison's: values of the same
// plain kind (null, bool, valid UTF-8 string, int64/int of one Go type,
// maps, lists) compared structurally — the canonical form is unambiguous
// JSON, so it differs exactly when they do. Anything else (floats, mixed
// numeric types, invalid strings, other types) is left to Canonical.
func sameValue(a, b any) (eq, decided bool) {
	switch x := a.(type) {
	case nil:
		if b == nil {
			return true, true
		}
	case bool:
		if y, ok := b.(bool); ok {
			return x == y, true
		}
	case string:
		if y, ok := b.(string); ok && utf8.ValidString(x) && utf8.ValidString(y) {
			return x == y, true
		}
	case int:
		if y, ok := b.(int); ok {
			return x == y, true
		}
	case int64:
		if y, ok := b.(int64); ok {
			return x == y, true
		}
	case map[string]any:
		y, ok := b.(map[string]any)
		if !ok {
			return false, false
		}
		if len(x) != len(y) {
			return false, false
		}
		for k, xv := range x {
			yv, has := y[k]
			if !has || !utf8.ValidString(k) {
				return false, false
			}
			if e, d := sameValue(xv, yv); !d || !e {
				return false, false
			}
		}
		return true, true
	case []any:
		y, ok := b.([]any)
		if !ok || len(x) != len(y) {
			return false, false
		}
		for i := range x {
			if e, d := sameValue(x[i], y[i]); !d || !e {
				return false, false
			}
		}
		return true, true
	}
	return false, false
}

// Clone deep-copies a wire value.
func Clone(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, e := range x {
			out[k] = Clone(e)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = Clone(e)
		}
		return out
	default:
		return v
	}
}

// TypeName returns the JSON type name of a value.
func TypeName(v any) string {
	switch v.(type) {
	case nil:
		return "null"
	case bool:
		return "boolean"
	case string:
		return "string"
	case Int, int, int64, int32, uint32, uint64:
		return "integer"
	case Float, float64, float32:
		return "number"
	case []any:
		return "array"
	case map[string]any:
		return "object"
	}
	return fmt.Sprintf("unsupported(%T)", v)
}
