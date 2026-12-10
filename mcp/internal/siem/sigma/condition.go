package sigma

import (
	"fmt"
	"path"
	"strings"
)

// Expr is a condition expression.
type Expr interface{ isExpr() }

// And is a conjunction.
type And struct{ X []Expr }

// Or is a disjunction.
type Or struct{ X []Expr }

// Not is a negation.
type Not struct{ X Expr }

// Ref names a detection item.
type Ref struct{ Name string }

// Of is "1 of pattern" / "all of pattern".
type Of struct {
	All     bool
	Pattern string
}

func (And) isExpr() {}
func (Or) isExpr()  {}
func (Not) isExpr() {}
func (Ref) isExpr() {}
func (Of) isExpr()  {}

const maxCondDepth = 32

// ParseCondition parses the condition grammar of the subset.
func ParseCondition(s string) (Expr, error) {
	if strings.Contains(s, "|") {
		return nil, fmt.Errorf("aggregation pipes are not supported")
	}
	toks := tokenize(s)
	if len(toks) == 0 {
		return nil, fmt.Errorf("empty condition")
	}
	p := &condParser{toks: toks}
	e, err := p.or(0)
	if err != nil {
		return nil, err
	}
	if p.pos != len(p.toks) {
		return nil, fmt.Errorf("unexpected token %q", p.toks[p.pos])
	}
	return e, nil
}

func tokenize(s string) []string {
	var out []string
	cur := strings.Builder{}
	flush := func() {
		if cur.Len() > 0 {
			out = append(out, cur.String())
			cur.Reset()
		}
	}
	for _, r := range s {
		switch {
		case r == '(' || r == ')':
			flush()
			out = append(out, string(r))
		case r == ' ' || r == '\t' || r == '\n':
			flush()
		default:
			cur.WriteRune(r)
		}
	}
	flush()
	return out
}

type condParser struct {
	toks []string
	pos  int
}

func (p *condParser) peek() string {
	if p.pos < len(p.toks) {
		return p.toks[p.pos]
	}
	return ""
}

func (p *condParser) or(d int) (Expr, error) {
	if d > maxCondDepth {
		return nil, fmt.Errorf("condition nested too deeply")
	}
	x, err := p.and(d)
	if err != nil {
		return nil, err
	}
	xs := []Expr{x}
	for strings.EqualFold(p.peek(), "or") {
		p.pos++
		y, err := p.and(d)
		if err != nil {
			return nil, err
		}
		xs = append(xs, y)
	}
	if len(xs) == 1 {
		return x, nil
	}
	return Or{X: xs}, nil
}

func (p *condParser) and(d int) (Expr, error) {
	x, err := p.not(d)
	if err != nil {
		return nil, err
	}
	xs := []Expr{x}
	for strings.EqualFold(p.peek(), "and") {
		p.pos++
		y, err := p.not(d)
		if err != nil {
			return nil, err
		}
		xs = append(xs, y)
	}
	if len(xs) == 1 {
		return x, nil
	}
	return And{X: xs}, nil
}

func (p *condParser) not(d int) (Expr, error) {
	if strings.EqualFold(p.peek(), "not") {
		p.pos++
		x, err := p.not(d + 1)
		if err != nil {
			return nil, err
		}
		return Not{X: x}, nil
	}
	return p.primary(d)
}

func (p *condParser) primary(d int) (Expr, error) {
	t := p.peek()
	switch {
	case t == "":
		return nil, fmt.Errorf("unexpected end of condition")
	case t == "(":
		p.pos++
		x, err := p.or(d + 1)
		if err != nil {
			return nil, err
		}
		if p.peek() != ")" {
			return nil, fmt.Errorf("missing ')'")
		}
		p.pos++
		return x, nil
	case t == ")":
		return nil, fmt.Errorf("unexpected ')'")
	case t == "1" || strings.EqualFold(t, "all"):
		if p.pos+2 >= len(p.toks) || !strings.EqualFold(p.toks[p.pos+1], "of") {
			return nil, fmt.Errorf("expected '%s of <pattern>'", t)
		}
		pat := p.toks[p.pos+2]
		p.pos += 3
		return Of{All: t != "1", Pattern: pat}, nil
	case strings.EqualFold(t, "and") || strings.EqualFold(t, "or") || strings.EqualFold(t, "of"):
		return nil, fmt.Errorf("unexpected keyword %q", t)
	}
	if !validName(t) {
		return nil, fmt.Errorf("invalid identifier %q", t)
	}
	p.pos++
	return Ref{Name: t}, nil
}

func validName(s string) bool {
	for _, r := range s {
		if !(r == '_' || r == '-' || r == '.' || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')) {
			return false
		}
	}
	return s != ""
}

// Expand replaces Of nodes with Refs. Unknown refs are returned as an error.
func Expand(e Expr, names []string) (Expr, error) {
	known := map[string]bool{}
	for _, n := range names {
		known[n] = true
	}
	var walk func(Expr) (Expr, error)
	walk = func(e Expr) (Expr, error) {
		switch x := e.(type) {
		case And:
			out := And{}
			for _, c := range x.X {
				y, err := walk(c)
				if err != nil {
					return nil, err
				}
				out.X = append(out.X, y)
			}
			return out, nil
		case Or:
			out := Or{}
			for _, c := range x.X {
				y, err := walk(c)
				if err != nil {
					return nil, err
				}
				out.X = append(out.X, y)
			}
			return out, nil
		case Not:
			y, err := walk(x.X)
			if err != nil {
				return nil, err
			}
			return Not{X: y}, nil
		case Ref:
			if !known[x.Name] {
				return nil, fmt.Errorf("condition references undefined item %q", x.Name)
			}
			return x, nil
		case Of:
			var refs []Expr
			for _, n := range names {
				if x.Pattern == "them" {
					if strings.HasPrefix(n, "_") {
						continue
					}
					refs = append(refs, Ref{Name: n})
					continue
				}
				if ok, _ := path.Match(x.Pattern, n); ok {
					refs = append(refs, Ref{Name: n})
				}
			}
			if len(refs) == 0 {
				return nil, fmt.Errorf("pattern %q matches no detection item", x.Pattern)
			}
			if len(refs) == 1 {
				return refs[0], nil
			}
			if x.All {
				return And{X: refs}, nil
			}
			return Or{X: refs}, nil
		}
		return nil, fmt.Errorf("unknown expression")
	}
	return walk(e)
}

// Refs lists referenced item names (after expansion).
func Refs(e Expr) []string {
	var out []string
	var walk func(Expr)
	walk = func(e Expr) {
		switch x := e.(type) {
		case And:
			for _, c := range x.X {
				walk(c)
			}
		case Or:
			for _, c := range x.X {
				walk(c)
			}
		case Not:
			walk(x.X)
		case Ref:
			out = append(out, x.Name)
		}
	}
	walk(e)
	return out
}

// NegatedRefs lists item names that appear under an odd number of NOTs.
func NegatedRefs(e Expr) map[string]bool {
	out := map[string]bool{}
	var walk func(Expr, bool)
	walk = func(e Expr, neg bool) {
		switch x := e.(type) {
		case And:
			for _, c := range x.X {
				walk(c, neg)
			}
		case Or:
			for _, c := range x.X {
				walk(c, neg)
			}
		case Not:
			walk(x.X, !neg)
		case Ref:
			if neg {
				out[x.Name] = true
			}
		}
	}
	walk(e, false)
	return out
}
