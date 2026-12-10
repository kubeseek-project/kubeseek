package yamlx

import (
	"strconv"
	"strings"
)

// Writer emits deterministic YAML: two-space indent, LF, keys in the order
// they are written, scalars quoted only when YAML would misread them.
type Writer struct {
	b strings.Builder
}

// String returns the document with exactly one trailing newline.
func (w *Writer) String() string {
	s := strings.TrimRight(w.b.String(), "\n")
	return s + "\n"
}

func pad(indent int) string { return strings.Repeat("  ", indent) }

// Scalar writes "key: value".
func (w *Writer) Scalar(indent int, key, value string) {
	w.b.WriteString(pad(indent) + Key(key) + ": " + Quote(value) + "\n")
}

// Raw writes "key: value" where value is already YAML (int, bool).
func (w *Writer) Raw(indent int, key, value string) {
	w.b.WriteString(pad(indent) + Key(key) + ": " + value + "\n")
}

// Open writes "key:" and returns nothing; children follow at indent+1.
func (w *Writer) Open(indent int, key string) {
	w.b.WriteString(pad(indent) + Key(key) + ":\n")
}

// Item writes "- value" at indent (sequence items are indented under their key).
func (w *Writer) Item(indent int, value string) {
	w.b.WriteString(pad(indent) + "- " + Quote(value) + "\n")
}

// RawItem writes "- value" without quoting.
func (w *Writer) RawItem(indent int, value string) {
	w.b.WriteString(pad(indent) + "- " + value + "\n")
}

// Folded writes a folded block scalar (>-) wrapped at about 100 columns.
func (w *Writer) Folded(indent int, key, value string) {
	if !strings.Contains(value, "\n") && len(value) < 90 && !needsQuote(value) {
		w.Scalar(indent, key, value)
		return
	}
	w.b.WriteString(pad(indent) + Key(key) + ": >-\n")
	for _, para := range strings.Split(value, "\n") {
		words := strings.Fields(para)
		lineLen := 0
		w.b.WriteString(pad(indent + 1))
		for i, wd := range words {
			if i > 0 && lineLen+1+len(wd) > 100 {
				w.b.WriteString("\n" + pad(indent+1))
				lineLen = 0
			} else if i > 0 {
				w.b.WriteString(" ")
				lineLen++
			}
			w.b.WriteString(wd)
			lineLen += len(wd)
		}
		w.b.WriteString("\n")
	}
}

// Key quotes a mapping key when needed.
func Key(k string) string {
	if k == "" || needsQuote(k) || strings.Contains(k, ":") {
		return Quote(k)
	}
	return k
}

// Quote returns v as a YAML scalar that parses back to the same string.
func Quote(v string) string {
	if !needsQuote(v) {
		return v
	}
	if strings.ContainsAny(v, "\n\r\t\\\x00") || !isPrintable(v) {
		return strconv.Quote(v)
	}
	return "'" + strings.ReplaceAll(v, "'", "''") + "'"
}

func isPrintable(s string) bool {
	for _, r := range s {
		if r < 0x20 {
			return false
		}
	}
	return true
}

func needsQuote(v string) bool {
	if v == "" {
		return true
	}
	if v != strings.TrimSpace(v) {
		return true
	}
	switch v {
	case "true", "false", "True", "False", "TRUE", "FALSE", "null", "Null", "NULL", "~",
		"yes", "no", "Yes", "No", "YES", "NO", "on", "off", "On", "Off", "ON", "OFF", "y", "n", "Y", "N":
		return true
	}
	if _, err := strconv.ParseFloat(v, 64); err == nil {
		return true
	}
	if strings.HasPrefix(v, "0x") || strings.HasPrefix(v, "0o") {
		return true
	}
	if strings.ContainsAny(v[:1], "-?:,[]{}#&*!|>'\"%@`") {
		return true
	}
	if strings.Contains(v, ": ") || strings.Contains(v, " #") || strings.HasSuffix(v, ":") {
		return true
	}
	if strings.ContainsAny(v, "\n\r\t\\\x00") {
		return true
	}
	return false
}

// Literal writes a literal block scalar (|-) so multi-line text such as
// queries keeps its line breaks exactly.
func (w *Writer) Literal(indent int, key, value string) {
	if !strings.Contains(value, "\n") && !needsQuote(value) {
		w.Scalar(indent, key, value)
		return
	}
	w.b.WriteString(pad(indent) + Key(key) + ": |-\n")
	for _, l := range strings.Split(strings.TrimRight(value, "\n"), "\n") {
		if l == "" {
			w.b.WriteString("\n")
			continue
		}
		w.b.WriteString(pad(indent+1) + l + "\n")
	}
}
