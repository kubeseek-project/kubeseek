package wire

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"math/big"
	"strconv"
	"strings"
	"unicode/utf8"
)

// ErrUnsupported is returned for values that have no JSON encoding.
var ErrUnsupported = errors.New("wire: unsupported value")

// Canonical returns the canonical UTF-8 bytes of v: object keys sorted by
// code point, arrays in order, no insignificant whitespace, non-ASCII text
// written raw, and Python-compatible shortest float representation.
func Canonical(v any) ([]byte, error) {
	var b bytes.Buffer
	if err := writeValue(&b, v, "", "", 0); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// MustCanonical panics on unsupported values. Only use it for values built
// by the engine itself.
func MustCanonical(v any) []byte {
	b, err := Canonical(v)
	if err != nil {
		panic(err)
	}
	return b
}

// Indented renders v with two-space indentation, ": " key separators and
// sorted keys, followed by a newline. Empty containers stay on one line.
func Indented(v any) ([]byte, error) {
	var b bytes.Buffer
	if err := writeValue(&b, v, "\n", "  ", 0); err != nil {
		return nil, err
	}
	b.WriteByte('\n')
	return b.Bytes(), nil
}

// SHA256Hex hashes raw bytes.
func SHA256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// Digest returns the SHA-256 of the canonical encoding of v.
func Digest(v any) (string, error) {
	b, err := Canonical(v)
	if err != nil {
		return "", err
	}
	return SHA256Hex(b), nil
}

// MustDigest is Digest for engine-built values.
func MustDigest(v any) string {
	d, err := Digest(v)
	if err != nil {
		panic(err)
	}
	return d
}

func writeValue(b *bytes.Buffer, v any, nl, ind string, depth int) error {
	switch x := v.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		if x {
			b.WriteString("true")
		} else {
			b.WriteString("false")
		}
	case string:
		return writeString(b, x)
	case Int:
		b.WriteString(x.String())
	case int:
		b.WriteString(strconv.FormatInt(int64(x), 10))
	case int64:
		b.WriteString(strconv.FormatInt(x, 10))
	case int32:
		b.WriteString(strconv.FormatInt(int64(x), 10))
	case uint32:
		b.WriteString(strconv.FormatUint(uint64(x), 10))
	case uint64:
		b.WriteString(strconv.FormatUint(x, 10))
	case Float:
		s, err := FormatFloat(float64(x))
		if err != nil {
			return err
		}
		b.WriteString(s)
	case float64:
		s, err := FormatFloat(x)
		if err != nil {
			return err
		}
		b.WriteString(s)
	case []any:
		if len(x) == 0 {
			b.WriteString("[]")
			return nil
		}
		b.WriteByte('[')
		for i, e := range x {
			if i > 0 {
				b.WriteByte(',')
			}
			newline(b, nl, ind, depth+1)
			if err := writeValue(b, e, nl, ind, depth+1); err != nil {
				return err
			}
		}
		newline(b, nl, ind, depth)
		b.WriteByte(']')
	case []string:
		arr := make([]any, len(x))
		for i, s := range x {
			arr[i] = s
		}
		return writeValue(b, arr, nl, ind, depth)
	case map[string]any:
		if len(x) == 0 {
			b.WriteString("{}")
			return nil
		}
		b.WriteByte('{')
		for i, k := range SortedKeys(x) {
			if i > 0 {
				b.WriteByte(',')
			}
			newline(b, nl, ind, depth+1)
			if err := writeString(b, k); err != nil {
				return err
			}
			b.WriteByte(':')
			if nl != "" {
				b.WriteByte(' ')
			}
			if err := writeValue(b, x[k], nl, ind, depth+1); err != nil {
				return err
			}
		}
		newline(b, nl, ind, depth)
		b.WriteByte('}')
	default:
		return fmt.Errorf("%w: %T", ErrUnsupported, v)
	}
	return nil
}

func newline(b *bytes.Buffer, nl, ind string, depth int) {
	if nl == "" {
		return
	}
	b.WriteString(nl)
	for i := 0; i < depth; i++ {
		b.WriteString(ind)
	}
}

const hexDigits = "0123456789abcdef"

func writeString(b *bytes.Buffer, s string) error {
	if !utf8.ValidString(s) {
		return fmt.Errorf("%w: invalid UTF-8 string", ErrUnsupported)
	}
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		default:
			if c < 0x20 {
				b.WriteString(`\u00`)
				b.WriteByte(hexDigits[c>>4])
				b.WriteByte(hexDigits[c&0xf])
			} else {
				b.WriteByte(c)
			}
		}
	}
	b.WriteByte('"')
	return nil
}

// FormatFloat renders a finite float like Python's repr(): the shortest
// round-trip digits, fixed notation for decimal exponents in [-4, 16) and
// exponent notation with a sign and at least two exponent digits otherwise.
func FormatFloat(f float64) (string, error) {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return "", fmt.Errorf("%w: non-finite number", ErrUnsupported)
	}
	if f == 0 {
		if math.Signbit(f) {
			return "-0.0", nil
		}
		return "0.0", nil
	}
	e := strconv.FormatFloat(f, 'e', -1, 64) // d.ddddde±XX
	neg := false
	if e[0] == '-' {
		neg = true
		e = e[1:]
	}
	mant, expStr, _ := strings.Cut(e, "e")
	exp, err := strconv.Atoi(expStr)
	if err != nil {
		return "", err
	}
	digits := strings.Replace(mant, ".", "", 1)
	var out string
	if exp >= -4 && exp < 16 {
		if exp >= 0 {
			if len(digits) <= exp+1 {
				out = digits + strings.Repeat("0", exp+1-len(digits)) + ".0"
			} else {
				out = digits[:exp+1] + "." + digits[exp+1:]
			}
		} else {
			out = "0." + strings.Repeat("0", -exp-1) + digits
		}
	} else {
		m := digits[:1]
		if len(digits) > 1 {
			m += "." + digits[1:]
		}
		sign := "+"
		if exp < 0 {
			sign = "-"
			exp = -exp
		}
		es := strconv.Itoa(exp)
		if len(es) < 2 {
			es = "0" + es
		}
		out = m + "e" + sign + es
	}
	if neg {
		out = "-" + out
	}
	return out, nil
}

// ParseNumber converts a JSON number literal into Int or Float following
// Python json semantics (integers are exact; other literals are float64).
func ParseNumber(lit string) (any, error) {
	if strings.ContainsAny(lit, ".eE") {
		f, err := strconv.ParseFloat(lit, 64)
		if err != nil || math.IsInf(f, 0) {
			return nil, fmt.Errorf("wire: number out of range: %s", lit)
		}
		return Float(f), nil
	}
	n, ok := new(big.Int).SetString(lit, 10)
	if !ok {
		return nil, fmt.Errorf("wire: invalid integer: %s", lit)
	}
	return Int{v: n}, nil
}
