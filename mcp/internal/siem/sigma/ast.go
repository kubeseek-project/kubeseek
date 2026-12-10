// Package sigma holds the KubeSeek Sigma subset: AST, parser, condition
// grammar, deterministic emitter and rule IDs.
package sigma

import (
	"sort"
	"strconv"
	"strings"
)

// ValueKind is the type of a detection value.
type ValueKind int

const (
	VString ValueKind = iota
	VInt
	VBool
)

// Value is one detection value.
type Value struct {
	Kind ValueKind
	S    string
	I    int64
	B    bool
}

// Str returns a string form (used for messages and comparisons).
func (v Value) Str() string {
	switch v.Kind {
	case VInt:
		return strconv.FormatInt(v.I, 10)
	case VBool:
		return strconv.FormatBool(v.B)
	}
	return v.S
}

// S builds a string value.
func S(s string) Value { return Value{Kind: VString, S: s} }

// I builds an int value.
func I(i int64) Value { return Value{Kind: VInt, I: i} }

// B builds a bool value.
func B(b bool) Value { return Value{Kind: VBool, B: b} }

// Supported modifiers.
var SupportedModifiers = map[string]bool{
	"contains": true, "startswith": true, "endswith": true,
	"exists": true, "cidr": true, "all": true,
}

// FieldMatch is "field|mod1|mod2: values" — values are ORed unless "all".
type FieldMatch struct {
	Field     string
	Modifiers []string
	Values    []Value
}

// Key is the YAML key ("field|mod").
func (f FieldMatch) Key() string {
	if len(f.Modifiers) == 0 {
		return f.Field
	}
	return f.Field + "|" + strings.Join(f.Modifiers, "|")
}

// Has reports whether modifier m is present.
func (f FieldMatch) Has(m string) bool {
	for _, x := range f.Modifiers {
		if x == m {
			return true
		}
	}
	return false
}

// Op returns the comparison modifier ("" for equality).
func (f FieldMatch) Op() string {
	for _, m := range f.Modifiers {
		if m != "all" {
			return m
		}
	}
	return ""
}

// Item is a named detection map; its field matches are ANDed.
type Item struct {
	Name    string
	Matches []FieldMatch
}

// Detection is the detection section.
type Detection struct {
	Items     []Item
	Condition string
}

// Item returns the named item.
func (d *Detection) Item(name string) *Item {
	for i := range d.Items {
		if d.Items[i].Name == name {
			return &d.Items[i]
		}
	}
	return nil
}

// Names returns item names in order.
func (d *Detection) Names() []string {
	out := make([]string, len(d.Items))
	for i, it := range d.Items {
		out[i] = it.Name
	}
	return out
}

// Logsource is the logsource section.
type Logsource struct {
	Category   string
	Product    string
	Service    string
	Definition string
}

// Lineage is the custom top-level "kubeseek:" block.
type Lineage struct {
	DefinitionRef     string
	ScenarioID        string
	PathID            string
	SignalIDs         []string
	EvaluationStatus  string
	ExecutionVerified bool
	GeneratorVersion  string
	Grouping          string
	Scoped            bool
	IncludeDenied     bool
	MappingSource     string
	Subjects          []string
}

// Correlation is a Sigma v2 correlation section (subset: temporal_ordered).
type Correlation struct {
	Type     string
	Rules    []string
	GroupBy  []string
	Timespan string
	// Aliases maps a group-by alias to the field it reads in each referenced
	// rule (Sigma v2 correlation aliases): alias -> rule id -> field.
	Aliases map[string]map[string]string
}

// Rule is a KubeSeek-subset Sigma detection or correlation rule.
type Rule struct {
	Title          string
	ID             string
	Status         string
	Description    string
	References     []string
	Author         string
	Date           string
	Modified       string
	Tags           []string
	Logsource      Logsource
	Detection      Detection
	Fields         []string
	FalsePositives []string
	Level          string
	KubeSeek       *Lineage
	Correlation    *Correlation
	ExtraKeys      []string // unknown top-level keys, reported as warnings
}

// IsCorrelation reports whether the rule is a correlation rule.
func (r *Rule) IsCorrelation() bool { return r.Correlation != nil }

// Clone returns a deep copy.
func (r *Rule) Clone() *Rule {
	c := *r
	c.References = append([]string(nil), r.References...)
	c.Tags = append([]string(nil), r.Tags...)
	c.Fields = append([]string(nil), r.Fields...)
	c.FalsePositives = append([]string(nil), r.FalsePositives...)
	c.ExtraKeys = append([]string(nil), r.ExtraKeys...)
	c.Detection.Items = make([]Item, len(r.Detection.Items))
	for i, it := range r.Detection.Items {
		ni := Item{Name: it.Name}
		for _, m := range it.Matches {
			ni.Matches = append(ni.Matches, FieldMatch{
				Field:     m.Field,
				Modifiers: append([]string(nil), m.Modifiers...),
				Values:    append([]Value(nil), m.Values...),
			})
		}
		c.Detection.Items[i] = ni
	}
	if r.Correlation != nil {
		cc := *r.Correlation
		cc.Rules = append([]string(nil), r.Correlation.Rules...)
		cc.GroupBy = append([]string(nil), r.Correlation.GroupBy...)
		if r.Correlation.Aliases != nil {
			cc.Aliases = map[string]map[string]string{}
			for a, m := range r.Correlation.Aliases {
				cc.Aliases[a] = map[string]string{}
				for k, v := range m {
					cc.Aliases[a][k] = v
				}
			}
		}
		c.Correlation = &cc
	}
	if r.KubeSeek != nil {
		k := *r.KubeSeek
		k.SignalIDs = append([]string(nil), r.KubeSeek.SignalIDs...)
		k.Subjects = append([]string(nil), r.KubeSeek.Subjects...)
		c.KubeSeek = &k
	}
	return &c
}

// HasControl reports whether s holds a control character (C0, DEL, C1, or
// the Unicode line and paragraph separators). With multiline, line feeds
// and tabs are allowed; carriage returns never are.
func HasControl(s string, multiline bool) bool {
	for _, c := range s {
		switch {
		case multiline && (c == '\n' || c == '\t'):
		case c < 0x20, c == 0x7f, c >= 0x80 && c <= 0x9f, c == 0x2028, c == 0x2029:
			return true
		}
	}
	return false
}

// LevelRank orders Sigma levels.
func LevelRank(l string) int {
	switch l {
	case "informational":
		return 1
	case "low":
		return 2
	case "medium":
		return 3
	case "high":
		return 4
	case "critical":
		return 5
	}
	return 0
}

// MinLevel returns the lower of two levels.
func MinLevel(a, b string) string {
	if LevelRank(a) <= LevelRank(b) {
		return a
	}
	return b
}

// SortedUnique sorts and de-duplicates strings.
func SortedUnique(in []string) []string {
	m := map[string]bool{}
	var out []string
	for _, s := range in {
		if !m[s] {
			m[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}
