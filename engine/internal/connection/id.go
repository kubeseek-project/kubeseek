// Package connection projects positive witnesses onto semantic connection
// objects and computes their connection IDs.
//
// A semantic object keeps only the meaning fields below. Keys that are
// absent, empty arrays and JSON null are distinct values: the projection
// never fills or drops a field to make two objects equal.
package connection

import (
	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

// Fields are the meaning fields, in contract order.
var Fields = []string{
	"source", "identity_chain", "intermediate_assets", "target",
	"effect", "generation_roles", "data_asset", "effect_details",
}

var fieldSet = func() map[string]bool {
	m := map[string]bool{}
	for _, f := range Fields {
		m[f] = true
	}
	return m
}()

// Meaning keeps only the meaning fields that are present in obj (tracking,
// path, model and graph IDs and other bookkeeping fields are dropped).
func Meaning(obj map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range obj {
		if fieldSet[k] {
			out[k] = v
		}
	}
	return out
}

// Canonical returns the canonical UTF-8 bytes of the meaning object.
func Canonical(obj map[string]any) ([]byte, error) {
	return wire.Canonical(Meaning(obj))
}

// ID returns "C" followed by the first 16 lowercase hex digits of the
// SHA-256 of the canonical bytes.
func ID(obj map[string]any) (string, error) {
	b, err := Canonical(obj)
	if err != nil {
		return "", err
	}
	return "C" + wire.SHA256Hex(b)[:16], nil
}

// FieldDigests returns the SHA-256 of each present meaning field's
// canonical bytes (used to locate which field differs when scoring).
func FieldDigests(obj map[string]any) (map[string]string, error) {
	out := map[string]string{}
	for _, f := range Fields {
		v, ok := obj[f]
		if !ok {
			continue
		}
		d, err := wire.Digest(v)
		if err != nil {
			return nil, err
		}
		out[f] = d
	}
	return out, nil
}
