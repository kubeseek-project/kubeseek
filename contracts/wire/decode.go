package wire

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
)

// Limits bound the work spent decoding an input document.
type Limits struct {
	MaxBytes  int64 // 0 means DefaultMaxBytes
	MaxDepth  int   // 0 means DefaultMaxDepth
	MaxVisits int   // 0 means DefaultMaxVisits
}

const (
	DefaultMaxBytes  = 128 << 20
	DefaultMaxDepth  = 128
	DefaultMaxVisits = 2_000_000
)

func (l Limits) norm() Limits {
	if l.MaxBytes <= 0 {
		l.MaxBytes = DefaultMaxBytes
	}
	if l.MaxDepth <= 0 {
		l.MaxDepth = DefaultMaxDepth
	}
	if l.MaxVisits <= 0 {
		l.MaxVisits = DefaultMaxVisits
	}
	return l
}

// ReadFile reads and decodes a JSON file within limits. It returns the raw
// bytes too, so callers can hash exactly what they read.
func ReadFile(path string, lim Limits) (any, []byte, error) {
	lim = lim.norm()
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, lim.MaxBytes+1))
	if err != nil {
		return nil, nil, err
	}
	if int64(len(raw)) > lim.MaxBytes {
		return nil, nil, fmt.Errorf("input_too_large: %s exceeds %d bytes", path, lim.MaxBytes)
	}
	v, err := Decode(raw, lim)
	if err != nil {
		return nil, raw, fmt.Errorf("%s: %w", path, err)
	}
	return v, raw, nil
}

// Decode parses one JSON document. Duplicate object keys are rejected,
// numbers keep their integer/float distinction and trailing data is an error.
func Decode(raw []byte, lim Limits) (any, error) {
	lim = lim.norm()
	if int64(len(raw)) > lim.MaxBytes {
		return nil, fmt.Errorf("input_too_large: %d bytes", len(raw))
	}
	d := &decoder{dec: json.NewDecoder(bytes.NewReader(raw)), lim: lim}
	d.dec.UseNumber()
	v, err := d.value(0)
	if err != nil {
		return nil, err
	}
	if _, err := d.dec.Token(); err != io.EOF {
		return nil, errors.New("invalid_json: trailing data")
	}
	return v, nil
}

type decoder struct {
	dec    *json.Decoder
	lim    Limits
	visits int
}

func (d *decoder) visit(depth int) error {
	d.visits++
	if d.visits > d.lim.MaxVisits {
		return fmt.Errorf("input_too_complex: more than %d values", d.lim.MaxVisits)
	}
	if depth > d.lim.MaxDepth {
		return fmt.Errorf("input_too_deep: nesting exceeds %d", d.lim.MaxDepth)
	}
	return nil
}

func (d *decoder) value(depth int) (any, error) {
	if err := d.visit(depth); err != nil {
		return nil, err
	}
	tok, err := d.dec.Token()
	if err != nil {
		return nil, fmt.Errorf("invalid_json: %w", err)
	}
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			obj := map[string]any{}
			for d.dec.More() {
				kt, err := d.dec.Token()
				if err != nil {
					return nil, fmt.Errorf("invalid_json: %w", err)
				}
				k, ok := kt.(string)
				if !ok {
					return nil, errors.New("invalid_json: object key")
				}
				if _, dup := obj[k]; dup {
					return nil, fmt.Errorf("invalid_json: duplicate key %q", k)
				}
				v, err := d.value(depth + 1)
				if err != nil {
					return nil, err
				}
				obj[k] = v
			}
			if _, err := d.dec.Token(); err != nil {
				return nil, fmt.Errorf("invalid_json: %w", err)
			}
			return obj, nil
		case '[':
			arr := []any{}
			for d.dec.More() {
				v, err := d.value(depth + 1)
				if err != nil {
					return nil, err
				}
				arr = append(arr, v)
			}
			if _, err := d.dec.Token(); err != nil {
				return nil, fmt.Errorf("invalid_json: %w", err)
			}
			return arr, nil
		}
		return nil, errors.New("invalid_json: unexpected delimiter")
	case json.Number:
		return ParseNumber(string(t))
	case string, bool, nil:
		return t, nil
	}
	return nil, fmt.Errorf("invalid_json: unexpected token %v", tok)
}
