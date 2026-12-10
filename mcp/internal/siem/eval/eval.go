// Package eval evaluates KubeSeek-subset Sigma rules against Kubernetes audit
// events. It defines the reference semantics the compilers must
// reproduce.
package eval

import (
	"encoding/json"
	"fmt"
	"math"
	"net"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/fields"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/sigma"
)

// Compiled is a rule ready for evaluation.
type Compiled struct {
	Rule *sigma.Rule
	Expr sigma.Expr
}

// Compile parses and expands the rule's condition.
func Compile(r *sigma.Rule) (*Compiled, error) {
	e, err := sigma.ParseCondition(r.Detection.Condition)
	if err != nil {
		return nil, err
	}
	x, err := sigma.Expand(e, r.Detection.Names())
	if err != nil {
		return nil, err
	}
	return &Compiled{Rule: r, Expr: x}, nil
}

// Result explains a match.
type Result struct {
	Matched      bool     `json:"matched"`
	MatchedItems []string `json:"matched_items"`
}

// Match evaluates the rule on one event.
func (c *Compiled) Match(event map[string]any) Result {
	hit := map[string]bool{}
	for _, it := range c.Rule.Detection.Items {
		hit[it.Name] = matchItem(it, event)
	}
	res := Result{Matched: evalExpr(c.Expr, hit), MatchedItems: []string{}}
	for _, it := range c.Rule.Detection.Items {
		if hit[it.Name] {
			res.MatchedItems = append(res.MatchedItems, it.Name)
		}
	}
	return res
}

// DecodeEvent decodes a JSON audit event preserving numbers.
func DecodeEvent(b []byte) (map[string]any, error) {
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("event: %w", err)
	}
	return m, nil
}

func evalExpr(e sigma.Expr, hit map[string]bool) bool {
	switch x := e.(type) {
	case sigma.And:
		for _, c := range x.X {
			if !evalExpr(c, hit) {
				return false
			}
		}
		return true
	case sigma.Or:
		for _, c := range x.X {
			if evalExpr(c, hit) {
				return true
			}
		}
		return false
	case sigma.Not:
		return !evalExpr(x.X, hit)
	case sigma.Ref:
		return hit[x.Name]
	}
	return false
}

func matchItem(it sigma.Item, ev map[string]any) bool {
	for _, m := range it.Matches {
		if !matchField(m, ev) {
			return false
		}
	}
	return true
}

// Values returns all values found at a field's path (arrays are flattened).
func Values(ev map[string]any, field string) []any {
	path := field
	if f, ok := fields.Lookup(field); ok {
		path = strings.ReplaceAll(f.Path, "[]", "")
	}
	cur := []any{ev}
	for _, seg := range strings.Split(path, ".") {
		var next []any
		for _, c := range cur {
			collect(c, seg, &next)
		}
		cur = next
		if len(cur) == 0 {
			return nil
		}
	}
	var out []any
	for _, c := range cur {
		if arr, ok := c.([]any); ok {
			out = append(out, arr...)
		} else if c != nil {
			out = append(out, c)
		}
	}
	return out
}

func collect(c any, seg string, out *[]any) {
	switch x := c.(type) {
	case map[string]any:
		if v, ok := x[seg]; ok {
			*out = append(*out, v)
		}
	case []any:
		for _, e := range x {
			collect(e, seg, out)
		}
	}
}

func matchField(m sigma.FieldMatch, ev map[string]any) bool {
	vals := Values(ev, m.Field)
	op := m.Op()
	if op == "exists" {
		want := len(m.Values) > 0 && m.Values[0].Kind == sigma.VBool && m.Values[0].B
		return (len(vals) > 0) == want
	}
	if len(vals) == 0 {
		return false
	}
	one := func(want sigma.Value) bool {
		for _, got := range vals {
			if matchValue(op, want, got) {
				return true
			}
		}
		return false
	}
	if m.Has("all") {
		for _, w := range m.Values {
			if !one(w) {
				return false
			}
		}
		return true
	}
	for _, w := range m.Values {
		if one(w) {
			return true
		}
	}
	return false
}

func matchValue(op string, want sigma.Value, got any) bool {
	switch want.Kind {
	case sigma.VInt:
		switch g := got.(type) {
		case json.Number:
			f, err := g.Float64()
			return err == nil && f == float64(want.I)
		case float64:
			return g == float64(want.I) && g == math.Trunc(g)
		case int:
			return int64(g) == want.I
		case int64:
			return g == want.I
		case string:
			return g == want.Str()
		}
		return false
	case sigma.VBool:
		switch g := got.(type) {
		case bool:
			return g == want.B
		case string:
			return strings.EqualFold(g, want.Str())
		}
		return false
	}
	gs, ok := got.(string)
	if !ok {
		if n, isNum := got.(json.Number); isNum {
			gs = n.String()
		} else if b, isB := got.(bool); isB {
			gs = fmt.Sprint(b)
		} else {
			return false
		}
	}
	switch op {
	case "cidr":
		_, nw, err := net.ParseCIDR(want.S)
		ip := net.ParseIP(gs)
		return err == nil && ip != nil && nw.Contains(ip)
	case "contains":
		return wildcard("*"+want.S+"*", gs)
	case "startswith":
		return wildcard(want.S+"*", gs)
	case "endswith":
		return wildcard("*"+want.S, gs)
	}
	return wildcard(want.S, gs)
}

// Pattern is a parsed Sigma string value: literal runs and wildcards.
type Pattern struct {
	Parts []PatternPart
}

// PatternPart is one piece of a pattern.
type PatternPart struct {
	Lit  string
	Star bool // *
	One  bool // ?
}

// ParsePattern splits a Sigma value into literals and wildcards (\* \? \\ escapes).
func ParsePattern(s string) Pattern {
	var p Pattern
	var lit strings.Builder
	flush := func() {
		if lit.Len() > 0 {
			p.Parts = append(p.Parts, PatternPart{Lit: lit.String()})
			lit.Reset()
		}
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\\' && i+1 < len(s) && (s[i+1] == '*' || s[i+1] == '?' || s[i+1] == '\\'):
			lit.WriteByte(s[i+1])
			i++
		case c == '*':
			flush()
			p.Parts = append(p.Parts, PatternPart{Star: true})
		case c == '?':
			flush()
			p.Parts = append(p.Parts, PatternPart{One: true})
		default:
			lit.WriteByte(c)
		}
	}
	flush()
	return p
}

// HasWildcard reports whether the pattern contains * or ?.
func (p Pattern) HasWildcard() bool {
	for _, x := range p.Parts {
		if x.Star || x.One {
			return true
		}
	}
	return false
}

// Literal returns the literal text (only meaningful without wildcards).
func (p Pattern) Literal() string {
	var b strings.Builder
	for _, x := range p.Parts {
		b.WriteString(x.Lit)
	}
	return b.String()
}

// wildcard matches case-insensitively (Sigma default). Parsed patterns are
// cached: replay scoring matches the same few hundred rule values against
// tens of thousands of events.
func wildcard(pattern, s string) bool {
	cp := compiledPattern(pattern)
	if cp.literal {
		return cp.lit == strings.ToLower(s)
	}
	return matchCParts(cp.parts, []rune(strings.ToLower(s)))
}

type cpart struct {
	star, one bool
	lit       []rune
}

type cpattern struct {
	literal bool   // no wildcard: compare lit with the lowered value
	lit     string // lowered literal text when literal
	parts   []cpart
}

const maxCachedPatterns = 1 << 16

var (
	patCache sync.Map // raw pattern -> *cpattern
	patCount atomic.Int64
)

func compiledPattern(pattern string) *cpattern {
	if v, ok := patCache.Load(pattern); ok {
		return v.(*cpattern)
	}
	p := ParsePattern(strings.ToLower(pattern))
	cp := &cpattern{}
	if !p.HasWildcard() {
		cp.literal, cp.lit = true, p.Literal()
	} else {
		cp.parts = make([]cpart, len(p.Parts))
		for i, x := range p.Parts {
			cp.parts[i] = cpart{star: x.Star, one: x.One, lit: []rune(x.Lit)}
		}
	}
	if patCount.Load() < maxCachedPatterns {
		if _, loaded := patCache.LoadOrStore(pattern, cp); !loaded {
			patCount.Add(1)
		}
	}
	return cp
}

func matchCParts(parts []cpart, s []rune) bool {
	if len(parts) == 0 {
		return len(s) == 0
	}
	h := parts[0]
	switch {
	case h.star:
		if len(parts) == 1 {
			return true
		}
		for i := 0; i <= len(s); i++ {
			if matchCParts(parts[1:], s[i:]) {
				return true
			}
		}
		return false
	case h.one:
		return len(s) > 0 && matchCParts(parts[1:], s[1:])
	}
	if len(s) < len(h.lit) {
		return false
	}
	for i, r := range h.lit {
		if s[i] != r {
			return false
		}
	}
	return matchCParts(parts[1:], s[len(h.lit):])
}
