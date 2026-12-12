// Package cel implements a small, dependency-free three-valued CEL subset
// evaluator for custom posture checks (docs/posture-checks-design.md).
//
// Values follow three-valued logic (bool true/false or Unknown):
//   - Collector redaction markers ($kubeseek_unknown, $kubeseek_partial)
//     always evaluate to Unknown so withheld data can never produce a false
//     PASS or FAIL.
//   - has(m.field) returns true when field is present and not withheld, false
//     when absent on a concrete map, and Unknown when m or the field value is
//     withheld/Unknown.
//   - Direct access to a missing field (m.field without has) returns Unknown,
//     matching CEL's no-such-key error without silently turning missing data
//     into false.
//   - Commutative logical operators (&&, ||) and quantifiers (all, exists,
//     exists_one) short-circuit on decisive operands while preserving Unknown
//     otherwise.
package cel

import (
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

const (
	// MaxExprLen bounds expression length for custom check definitions.
	MaxExprLen = 4096
	// MaxSteps bounds evaluation steps per object to prevent runaway rules.
	MaxSteps = 10000
	// MaxDepth bounds parser/evaluator recursion depth.
	MaxDepth = 64
)

// UnknownValue represents an undecided CEL value (missing/withheld field or
// unsupported operation).
type UnknownValue struct{}

// Unknown is the singleton undecided value.
var Unknown = UnknownValue{}

// IsUnknown reports whether v is Unknown.
func IsUnknown(v any) bool { _, ok := v.(UnknownValue); return ok }

// Program is a parsed CEL expression ready to evaluate against objects.
type Program struct {
	src  string
	root *node
}

// Parse parses a CEL expression and validates its syntax and macros.
func Parse(src string) (*Program, error) {
	if strings.TrimSpace(src) == "" {
		return nil, errors.New("empty CEL expression")
	}
	if len(src) > MaxExprLen {
		return nil, fmt.Errorf("CEL expression exceeds %d bytes", MaxExprLen)
	}
	toks, err := lex(src)
	if err != nil {
		return nil, err
	}
	p := &parser{toks: toks}
	var root *node
	func() {
		defer func() {
			if r := recover(); r != nil {
				err = fmt.Errorf("%v", r)
			}
		}()
		root = p.expr()
		if p.pos != len(p.toks) {
			panic("unexpected trailing token " + p.toks[p.pos].text)
		}
	}()
	if err != nil {
		return nil, err
	}
	if err := validateNode(root, 0); err != nil {
		return nil, err
	}
	return &Program{src: src, root: root}, nil
}

// Source returns the original CEL expression text.
func (p *Program) Source() string { return p.src }

// Outcome is the three-valued result of evaluating a boolean CEL expression.
type Outcome struct {
	Decided  bool
	Value    bool
	Withheld bool // true if a $kubeseek_unknown/$kubeseek_partial marker was hit
}

// EvalBool evaluates a parsed boolean expression with the given root bindings.
func (p *Program) EvalBool(roots map[string]any) Outcome {
	st := &evalState{roots: roots, steps: MaxSteps}
	v := st.eval(p.root, nil, 0)
	if b, ok := v.(bool); ok {
		return Outcome{Decided: true, Value: b, Withheld: st.withheld}
	}
	return Outcome{Decided: false, Withheld: st.withheld}
}

// Eval evaluates a parsed expression and returns its value (or Unknown).
func (p *Program) Eval(roots map[string]any) any {
	st := &evalState{roots: roots, steps: MaxSteps}
	return st.eval(p.root, nil, 0)
}

type node struct {
	op   string // lit ident member index call not neg bin cond list
	val  any
	name string
	args []*node
	re   *regexp.Regexp // compiled regex for literal .matches("...")
}

type tok struct {
	kind string // num str ident op
	text string
	val  any
}

func lex(src string) ([]tok, error) {
	var out []tok
	i := 0
	for i < len(src) {
		c := src[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			i++
		case c == '/' && i+1 < len(src) && src[i+1] == '/':
			for i < len(src) && src[i] != '\n' {
				i++
			}
		case c == '"' || c == '\'':
			j := i + 1
			var sb strings.Builder
			for j < len(src) && src[j] != c {
				if src[j] == '\\' && j+1 < len(src) {
					j++
					switch src[j] {
					case 'n':
						sb.WriteByte('\n')
					case 't':
						sb.WriteByte('\t')
					case 'r':
						sb.WriteByte('\r')
					default:
						sb.WriteByte(src[j])
					}
				} else {
					sb.WriteByte(src[j])
				}
				j++
			}
			if j >= len(src) {
				return nil, errors.New("unterminated string literal")
			}
			out = append(out, tok{kind: "str", text: src[i : j+1], val: sb.String()})
			i = j + 1
		case c >= '0' && c <= '9':
			j := i
			for j < len(src) && (src[j] >= '0' && src[j] <= '9' || src[j] == '.') {
				j++
			}
			t := src[i:j]
			if strings.Contains(t, ".") {
				f, err := strconv.ParseFloat(t, 64)
				if err != nil {
					return nil, err
				}
				out = append(out, tok{kind: "num", text: t, val: f})
			} else {
				n, err := strconv.ParseInt(t, 10, 64)
				if err != nil {
					return nil, err
				}
				if j < len(src) && (src[j] == 'u' || src[j] == 'U') {
					j++
				}
				out = append(out, tok{kind: "num", text: t, val: n})
			}
			i = j
		case c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z':
			j := i
			for j < len(src) && (src[j] == '_' || src[j] >= 'a' && src[j] <= 'z' || src[j] >= 'A' && src[j] <= 'Z' || src[j] >= '0' && src[j] <= '9') {
				j++
			}
			out = append(out, tok{kind: "ident", text: src[i:j]})
			i = j
		default:
			two := ""
			if i+1 < len(src) {
				two = src[i : i+2]
			}
			switch two {
			case "&&", "||", "==", "!=", "<=", ">=":
				out = append(out, tok{kind: "op", text: two})
				i += 2
				continue
			}
			if strings.ContainsRune("!<>+-*/%.()[]{},?:", rune(c)) {
				out = append(out, tok{kind: "op", text: string(c)})
				i++
				continue
			}
			return nil, fmt.Errorf("unexpected character %q", c)
		}
	}
	return out, nil
}

type parser struct {
	toks  []tok
	pos   int
	depth int
}

func (p *parser) enter() {
	p.depth++
	if p.depth > MaxDepth {
		panic("CEL expression nesting too deep")
	}
}

func (p *parser) leave() { p.depth-- }

func (p *parser) peek(text string) bool {
	return p.pos < len(p.toks) && p.toks[p.pos].kind == "op" && p.toks[p.pos].text == text
}

func (p *parser) eat(text string) bool {
	if p.peek(text) {
		p.pos++
		return true
	}
	return false
}

func (p *parser) want(text string) {
	if !p.eat(text) {
		panic("expected " + text)
	}
}

func (p *parser) expr() *node {
	p.enter()
	defer p.leave()
	c := p.or()
	if p.eat("?") {
		a := p.expr()
		p.want(":")
		b := p.expr()
		return &node{op: "cond", args: []*node{c, a, b}}
	}
	return c
}

func (p *parser) or() *node {
	n := p.and()
	for p.eat("||") {
		n = &node{op: "bin", name: "||", args: []*node{n, p.and()}}
	}
	return n
}

func (p *parser) and() *node {
	n := p.rel()
	for p.eat("&&") {
		n = &node{op: "bin", name: "&&", args: []*node{n, p.rel()}}
	}
	return n
}

func (p *parser) rel() *node {
	n := p.add()
	for {
		matched := false
		for _, o := range []string{"==", "!=", "<=", ">=", "<", ">"} {
			if p.eat(o) {
				n = &node{op: "bin", name: o, args: []*node{n, p.add()}}
				matched = true
				break
			}
		}
		if !matched && p.pos < len(p.toks) && p.toks[p.pos].kind == "ident" && p.toks[p.pos].text == "in" {
			p.pos++
			n = &node{op: "bin", name: "in", args: []*node{n, p.add()}}
			matched = true
		}
		if !matched {
			return n
		}
	}
}

func (p *parser) add() *node {
	n := p.mul()
	for {
		switch {
		case p.eat("+"):
			n = &node{op: "bin", name: "+", args: []*node{n, p.mul()}}
		case p.eat("-"):
			n = &node{op: "bin", name: "-", args: []*node{n, p.mul()}}
		default:
			return n
		}
	}
}

func (p *parser) mul() *node {
	n := p.unary()
	for {
		switch {
		case p.eat("*"):
			n = &node{op: "bin", name: "*", args: []*node{n, p.unary()}}
		case p.eat("/"):
			n = &node{op: "bin", name: "/", args: []*node{n, p.unary()}}
		case p.eat("%"):
			n = &node{op: "bin", name: "%", args: []*node{n, p.unary()}}
		default:
			return n
		}
	}
}

func (p *parser) unary() *node {
	if p.eat("!") {
		return &node{op: "not", args: []*node{p.unary()}}
	}
	if p.eat("-") {
		return &node{op: "neg", args: []*node{p.unary()}}
	}
	return p.member()
}

func (p *parser) member() *node {
	n := p.primary()
	for {
		switch {
		case p.eat("."):
			if p.pos >= len(p.toks) || p.toks[p.pos].kind != "ident" {
				panic("expected field or method name after '.'")
			}
			name := p.toks[p.pos].text
			p.pos++
			if p.eat("(") {
				args := append([]*node{n}, p.args(")")...)
				n = &node{op: "call", name: "." + name, args: args}
			} else {
				n = &node{op: "member", name: name, args: []*node{n}}
			}
		case p.eat("["):
			i := p.expr()
			p.want("]")
			n = &node{op: "index", args: []*node{n, i}}
		default:
			return n
		}
	}
}

func (p *parser) args(close string) []*node {
	var out []*node
	if p.eat(close) {
		return out
	}
	for {
		out = append(out, p.expr())
		if p.eat(close) {
			return out
		}
		p.want(",")
	}
}

func (p *parser) primary() *node {
	if p.pos >= len(p.toks) {
		panic("unexpected end of expression")
	}
	t := p.toks[p.pos]
	p.pos++
	switch t.kind {
	case "num", "str":
		return &node{op: "lit", val: t.val}
	case "ident":
		switch t.text {
		case "true":
			return &node{op: "lit", val: true}
		case "false":
			return &node{op: "lit", val: false}
		case "null":
			return &node{op: "lit", val: nil}
		}
		if p.eat("(") {
			return &node{op: "call", name: t.text, args: p.args(")")}
		}
		return &node{op: "ident", name: t.text}
	case "op":
		switch t.text {
		case "(":
			n := p.expr()
			p.want(")")
			return n
		case "[":
			return &node{op: "list", args: p.args("]")}
		}
	}
	panic("unsupported token " + t.text)
}

// validateNode validates supported functions, macro argument shapes, and
// compiles literal regular expressions up front.
func validateNode(n *node, depth int) error {
	if depth > MaxDepth {
		return errors.New("CEL expression nesting too deep")
	}
	if n.op == "call" {
		switch n.name {
		case "has":
			if len(n.args) != 1 || n.args[0].op != "member" {
				return errors.New("has() requires a single field selection argument")
			}
		case "size", ".size":
			if len(n.args) != 1 {
				return fmt.Errorf("%s() requires 1 argument", n.name)
			}
		case ".startsWith", ".endsWith", ".contains":
			if len(n.args) != 2 {
				return fmt.Errorf("%s() requires 1 string argument", n.name)
			}
		case ".matches":
			if len(n.args) != 2 {
				return errors.New(".matches() requires 1 pattern argument")
			}
			if n.args[1].op == "lit" {
				pat, ok := n.args[1].val.(string)
				if !ok {
					return errors.New(".matches() pattern must be a string")
				}
				re, err := regexp.Compile(pat)
				if err != nil {
					return fmt.Errorf(".matches() invalid regex %q: %w", pat, err)
				}
				n.re = re
			}
		case ".all", ".exists", ".exists_one", ".filter":
			if len(n.args) != 3 || n.args[1].op != "ident" {
				return fmt.Errorf("%s() requires (ident, expr)", n.name)
			}
		default:
			return fmt.Errorf("unsupported CEL function %q", n.name)
		}
	}
	for _, a := range n.args {
		if err := validateNode(a, depth+1); err != nil {
			return err
		}
	}
	return nil
}

type scope struct {
	name   string
	val    any
	parent *scope
}

func (s *scope) lookup(name string) (any, bool) {
	for cur := s; cur != nil; cur = cur.parent {
		if cur.name == name {
			return cur.val, true
		}
	}
	return nil, false
}

type evalState struct {
	roots    map[string]any
	steps    int
	withheld bool
}

func (s *evalState) step() bool {
	if s.steps <= 0 {
		return false
	}
	s.steps--
	return true
}

func (s *evalState) isWithheld(v any) bool {
	m, ok := v.(map[string]any)
	if ok && (m["$kubeseek_unknown"] == true || m["$kubeseek_partial"] == true) {
		s.withheld = true
		return true
	}
	return false
}

func (s *evalState) field(base any, name string) any {
	if IsUnknown(base) || s.isWithheld(base) {
		return Unknown
	}
	m, ok := base.(map[string]any)
	if !ok {
		return Unknown
	}
	v, exists := m[name]
	if !exists || s.isWithheld(v) {
		return Unknown
	}
	return norm(v)
}

func norm(v any) any {
	switch x := v.(type) {
	case wire.Int:
		if n, ok := x.Int64(); ok {
			return n
		}
		return Unknown
	case wire.Float:
		return float64(x)
	case int:
		return int64(x)
	}
	return v
}

func (s *evalState) eval(n *node, sc *scope, depth int) any {
	if !s.step() || depth > MaxDepth {
		return Unknown
	}
	switch n.op {
	case "lit":
		return n.val
	case "ident":
		if v, ok := sc.lookup(n.name); ok {
			return v
		}
		if v, ok := s.roots[n.name]; ok {
			if s.isWithheld(v) {
				return Unknown
			}
			return norm(v)
		}
		return Unknown
	case "member":
		return s.field(s.eval(n.args[0], sc, depth+1), n.name)
	case "index":
		base := s.eval(n.args[0], sc, depth+1)
		idx := s.eval(n.args[1], sc, depth+1)
		if IsUnknown(base) || IsUnknown(idx) || s.isWithheld(base) {
			return Unknown
		}
		switch b := base.(type) {
		case map[string]any:
			if key, ok := idx.(string); ok {
				return s.field(b, key)
			}
		case []any:
			if i, ok := idx.(int64); ok && i >= 0 && int(i) < len(b) {
				if s.isWithheld(b[i]) {
					return Unknown
				}
				return norm(b[i])
			}
		}
		return Unknown
	case "not":
		if b, ok := s.eval(n.args[0], sc, depth+1).(bool); ok {
			return !b
		}
		return Unknown
	case "neg":
		switch v := s.eval(n.args[0], sc, depth+1).(type) {
		case int64:
			return -v
		case float64:
			return -v
		}
		return Unknown
	case "cond":
		c := s.eval(n.args[0], sc, depth+1)
		if b, ok := c.(bool); ok {
			if b {
				return s.eval(n.args[1], sc, depth+1)
			}
			return s.eval(n.args[2], sc, depth+1)
		}
		a := s.eval(n.args[1], sc, depth+1)
		b := s.eval(n.args[2], sc, depth+1)
		if eq, ok := equal(a, b); ok && eq {
			return a
		}
		return Unknown
	case "list":
		out := make([]any, 0, len(n.args))
		for _, a := range n.args {
			v := s.eval(a, sc, depth+1)
			if IsUnknown(v) {
				return Unknown
			}
			out = append(out, v)
		}
		return out
	case "bin":
		return s.binary(n, sc, depth+1)
	case "call":
		return s.call(n, sc, depth+1)
	}
	return Unknown
}

func (s *evalState) binary(n *node, sc *scope, depth int) any {
	switch n.name {
	case "&&", "||":
		short := n.name == "||"
		a := s.eval(n.args[0], sc, depth)
		if b, ok := a.(bool); ok && b == short {
			return short
		}
		c := s.eval(n.args[1], sc, depth)
		if b, ok := c.(bool); ok && b == short {
			return short
		}
		ab, aok := a.(bool)
		cb, cok := c.(bool)
		if aok && cok {
			if short {
				return ab || cb
			}
			return ab && cb
		}
		return Unknown
	}
	a := s.eval(n.args[0], sc, depth)
	b := s.eval(n.args[1], sc, depth)
	if IsUnknown(a) || IsUnknown(b) {
		return Unknown
	}
	switch n.name {
	case "==", "!=":
		eq, ok := equal(a, b)
		if !ok {
			return Unknown
		}
		return eq == (n.name == "==")
	case "<", "<=", ">", ">=":
		x, xok := asNum(a)
		y, yok := asNum(b)
		if xok && yok {
			switch n.name {
			case "<":
				return x < y
			case "<=":
				return x <= y
			case ">":
				return x > y
			case ">=":
				return x >= y
			}
		}
		xs, xsok := a.(string)
		ys, ysok := b.(string)
		if xsok && ysok {
			switch n.name {
			case "<":
				return xs < ys
			case "<=":
				return xs <= ys
			case ">":
				return xs > ys
			case ">=":
				return xs >= ys
			}
		}
		return Unknown
	case "in":
		switch c := b.(type) {
		case []any:
			sawUnknown := false
			for _, x := range c {
				if s.isWithheld(x) {
					sawUnknown = true
					continue
				}
				if eq, ok := equal(a, norm(x)); !ok {
					sawUnknown = true
				} else if eq {
					return true
				}
			}
			if sawUnknown {
				return Unknown
			}
			return false
		case map[string]any:
			if s.isWithheld(c) {
				return Unknown
			}
			if key, ok := a.(string); ok {
				v, found := c[key]
				if found && s.isWithheld(v) {
					return Unknown
				}
				return found
			}
		}
		return Unknown
	case "+":
		if x, ok := a.(string); ok {
			if y, ok := b.(string); ok {
				return x + y
			}
		}
		if x, ok := a.(int64); ok {
			if y, ok := b.(int64); ok {
				return x + y
			}
		}
		if x, ok := a.(float64); ok {
			if y, ok := b.(float64); ok {
				return x + y
			}
		}
		return Unknown
	case "-":
		if x, ok := a.(int64); ok {
			if y, ok := b.(int64); ok {
				return x - y
			}
		}
		if x, ok := a.(float64); ok {
			if y, ok := b.(float64); ok {
				return x - y
			}
		}
		return Unknown
	case "*":
		if x, ok := a.(int64); ok {
			if y, ok := b.(int64); ok {
				return x * y
			}
		}
		if x, ok := a.(float64); ok {
			if y, ok := b.(float64); ok {
				return x * y
			}
		}
		return Unknown
	case "/":
		if x, ok := a.(int64); ok {
			if y, ok := b.(int64); ok {
				if y == 0 || (x == -1<<63 && y == -1) {
					return Unknown
				}
				return x / y
			}
		}
		if x, ok := a.(float64); ok {
			if y, ok := b.(float64); ok {
				if y == 0 {
					return Unknown
				}
				return x / y
			}
		}
		return Unknown
	case "%":
		if x, ok := a.(int64); ok {
			if y, ok := b.(int64); ok {
				if y == 0 || (x == -1<<63 && y == -1) {
					return Unknown
				}
				return x % y
			}
		}
		return Unknown
	}
	return Unknown
}

func (s *evalState) call(n *node, sc *scope, depth int) any {
	switch n.name {
	case "has":
		base := s.eval(n.args[0].args[0], sc, depth)
		if IsUnknown(base) || s.isWithheld(base) {
			return Unknown
		}
		m, ok := base.(map[string]any)
		if !ok {
			return false
		}
		v, present := m[n.args[0].name]
		if !present {
			return false
		}
		if s.isWithheld(v) {
			return Unknown
		}
		return true
	case "size", ".size":
		v := s.eval(n.args[0], sc, depth)
		if IsUnknown(v) || s.isWithheld(v) {
			return Unknown
		}
		switch x := v.(type) {
		case string:
			return int64(len([]rune(x)))
		case []any:
			return int64(len(x))
		case map[string]any:
			return int64(len(x))
		}
		return Unknown
	case ".startsWith", ".endsWith", ".contains":
		strVal, ok1 := s.eval(n.args[0], sc, depth).(string)
		argVal, ok2 := s.eval(n.args[1], sc, depth).(string)
		if !ok1 || !ok2 {
			return Unknown
		}
		switch n.name {
		case ".startsWith":
			return strings.HasPrefix(strVal, argVal)
		case ".endsWith":
			return strings.HasSuffix(strVal, argVal)
		default:
			return strings.Contains(strVal, argVal)
		}
	case ".matches":
		strVal, ok1 := s.eval(n.args[0], sc, depth).(string)
		if !ok1 {
			return Unknown
		}
		if n.re != nil {
			return n.re.MatchString(strVal)
		}
		pat, ok2 := s.eval(n.args[1], sc, depth).(string)
		if !ok2 {
			return Unknown
		}
		re, err := regexp.Compile(pat)
		if err != nil {
			return Unknown
		}
		return re.MatchString(strVal)
	case ".all", ".exists", ".exists_one", ".filter":
		return s.evalMacro(n, sc, depth)
	}
	return Unknown
}

func (s *evalState) evalMacro(n *node, sc *scope, depth int) any {
	target := s.eval(n.args[0], sc, depth)
	if IsUnknown(target) || s.isWithheld(target) {
		return Unknown
	}
	varName := n.args[1].name
	body := n.args[2]

	var items []any
	switch t := target.(type) {
	case []any:
		items = t
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		items = make([]any, len(keys))
		for i, k := range keys {
			items[i] = k
		}
	default:
		return Unknown
	}

	switch n.name {
	case ".all":
		sawUnknown := false
		for _, it := range items {
			if s.isWithheld(it) {
				sawUnknown = true
				continue
			}
			v := s.eval(body, &scope{name: varName, val: norm(it), parent: sc}, depth)
			if b, ok := v.(bool); ok {
				if !b {
					return false
				}
			} else {
				sawUnknown = true
			}
		}
		if sawUnknown {
			return Unknown
		}
		return true
	case ".exists":
		sawUnknown := false
		for _, it := range items {
			if s.isWithheld(it) {
				sawUnknown = true
				continue
			}
			v := s.eval(body, &scope{name: varName, val: norm(it), parent: sc}, depth)
			if b, ok := v.(bool); ok {
				if b {
					return true
				}
			} else {
				sawUnknown = true
			}
		}
		if sawUnknown {
			return Unknown
		}
		return false
	case ".exists_one":
		trues := 0
		sawUnknown := false
		for _, it := range items {
			if s.isWithheld(it) {
				sawUnknown = true
				continue
			}
			v := s.eval(body, &scope{name: varName, val: norm(it), parent: sc}, depth)
			if b, ok := v.(bool); ok {
				if b {
					trues++
					if trues > 1 {
						return false
					}
				}
			} else {
				sawUnknown = true
			}
		}
		if sawUnknown {
			return Unknown
		}
		return trues == 1
	case ".filter":
		out := make([]any, 0, len(items))
		for _, it := range items {
			if s.isWithheld(it) {
				return Unknown
			}
			v := s.eval(body, &scope{name: varName, val: norm(it), parent: sc}, depth)
			b, ok := v.(bool)
			if !ok {
				return Unknown
			}
			if b {
				out = append(out, norm(it))
			}
		}
		return out
	}
	return Unknown
}

func asNum(v any) (float64, bool) {
	switch x := norm(v).(type) {
	case int64:
		return float64(x), true
	case float64:
		return x, true
	case int:
		return float64(x), true
	}
	return 0, false
}

func equal(a, b any) (bool, bool) {
	if a == nil || b == nil {
		return a == nil && b == nil, true
	}
	if isComposite(a) || isComposite(b) {
		return false, false
	}
	if x, ok := asNum(a); ok {
		if y, ok := asNum(b); ok {
			return x == y, true
		}
		return false, true
	}
	if _, ok := asNum(b); ok {
		return false, true
	}
	switch x := a.(type) {
	case string:
		y, ok := b.(string)
		return ok && x == y, true
	case bool:
		y, ok := b.(bool)
		return ok && x == y, true
	}
	return false, false
}

func isComposite(v any) bool {
	switch v.(type) {
	case map[string]any, []any:
		return true
	}
	return false
}
