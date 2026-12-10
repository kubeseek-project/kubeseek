package wire

import (
	"errors"
	"fmt"
	"regexp"
)

var hexDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)

// IsDigest reports whether s is a lowercase SHA-256 hex digest.
func IsDigest(s string) bool { return hexDigest.MatchString(s) }

// SealValue computes the integrity value of a document: SHA-256 of the
// canonical bytes of the document without its top-level "integrity" member.
func SealValue(doc map[string]any) (string, error) {
	body := make(map[string]any, len(doc))
	for k, v := range doc {
		if k != "integrity" {
			body[k] = v
		}
	}
	return Digest(body)
}

// Seal sets doc["integrity"] and returns the value.
func Seal(doc map[string]any) (string, error) {
	v, err := SealValue(doc)
	if err != nil {
		return "", err
	}
	doc["integrity"] = map[string]any{"algorithm": "sha256", "value": v}
	return v, nil
}

// ErrSeal marks integrity failures.
var ErrSeal = errors.New("integrity_mismatch")

// VerifySeal checks the "integrity" member of doc.
func VerifySeal(doc map[string]any) error {
	raw, ok := doc["integrity"].(map[string]any)
	if !ok {
		return fmt.Errorf("%w: integrity missing", ErrSeal)
	}
	if len(raw) != 2 || raw["algorithm"] != "sha256" {
		return fmt.Errorf("%w: unsupported integrity algorithm", ErrSeal)
	}
	val, ok := raw["value"].(string)
	if !ok || !IsDigest(val) {
		return fmt.Errorf("%w: malformed integrity value", ErrSeal)
	}
	got, err := SealValue(doc)
	if err != nil {
		return err
	}
	if got != val {
		return fmt.Errorf("%w: expected %s, computed %s", ErrSeal, val, got)
	}
	return nil
}
