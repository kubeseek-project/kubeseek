package operators

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

// A small three-valued interpreter for the CEL subset that admission
// policies publish in collected public fields. Anything it cannot
// decide — unsupported syntax, functions and macros, fields absent from the
// modeled object (the API server may default them), hidden variables —
// evaluates to celUnknown, so a decided value is always one real CEL would
// produce for the same object.

type celUnknown struct{}

var unknownValue = celUnknown{}

func isUnknown(v any) bool { _, ok := v.(celUnknown); return ok }

type celNode struct {
	op   string // lit ident member index call not neg bin cond list
	val  any
	name string
	args []*celNode
}

type celParser struct {
	toks []celTok
	pos  int
}

type celTok struct {
	kind string // num str ident op
	text string
	val  any
}

func celLex(src string) ([]celTok, error) {
	var out []celTok
	i := 0
	for i < len(src) {
		c := src[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			i++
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
					default:
						sb.WriteByte(src[j])
					}
				} else {
					sb.WriteByte(src[j])
				}
				j++
			}
			if j >= len(src) {
				return nil, fmt.Errorf("unterminated string")
			}
			out = append(out, celTok{kind: "str", val: sb.String()})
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
				out = append(out, celTok{kind: "num", val: f})
			} else {
				n, err := strconv.ParseInt(t, 10, 64)
				if err != nil {
					return nil, err
				}
				out = append(out, celTok{kind: "num", val: n})
			}
			if j < len(src) && (src[j] == 'u' || src[j] == 'U') {
				j++
			}
			i = j
		case c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z':
			j := i
			for j < len(src) && (src[j] == '_' || src[j] >= 'a' && src[j] <= 'z' || src[j] >= 'A' && src[j] <= 'Z' || src[j] >= '0' && src[j] <= '9') {
				j++
			}
			out = append(out, celTok{kind: "ident", text: src[i:j]})
			i = j
		default:
			two := ""
			if i+1 < len(src) {
				two = src[i : i+2]
			}
			switch two {
			case "&&", "||", "==", "!=", "<=", ">=":
				out = append(out, celTok{kind: "op", text: two})
				i += 2
				continue
			}
			if strings.ContainsRune("!<>+-*/%.()[]{},?:", rune(c)) {
				out = append(out, celTok{kind: "op", text: string(c)})
				i++
				continue
			}
			return nil, fmt.Errorf("unexpected character %q", c)
		}
	}
	return out, nil
}

// celParse parses an expression; an error means the expression is outside
// the supported subset.
func celParse(src string) (n *celNode, err error) {
	toks, err := celLex(src)
	if err != nil {
		return nil, err
	}
	p := &celParser{toks: toks}
	defer func() {
		if r := recover(); r != nil {
			n, err = nil, fmt.Errorf("%v", r)
		}
	}()
	n = p.expr()
	if p.pos != len(p.toks) {
		panic("trailing tokens")
	}
	return n, nil
}

func (p *celParser) peek(text string) bool {
	return p.pos < len(p.toks) && p.toks[p.pos].kind == "op" && p.toks[p.pos].text == text
}

func (p *celParser) eat(text string) bool {
	if p.peek(text) {
		p.pos++
		return true
	}
	return false
}

func (p *celParser) want(text string) {
	if !p.eat(text) {
		panic("expected " + text)
	}
}

func (p *celParser) expr() *celNode {
	c := p.or()
	if p.eat("?") {
		a := p.expr()
		p.want(":")
		b := p.expr()
		return &celNode{op: "cond", args: []*celNode{c, a, b}}
	}
	return c
}

func (p *celParser) or() *celNode {
	n := p.and()
	for p.eat("||") {
		n = &celNode{op: "bin", name: "||", args: []*celNode{n, p.and()}}
	}
	return n
}

func (p *celParser) and() *celNode {
	n := p.rel()
	for p.eat("&&") {
		n = &celNode{op: "bin", name: "&&", args: []*celNode{n, p.rel()}}
	}
	return n
}

func (p *celParser) rel() *celNode {
	n := p.add()
	for {
		matched := false
		for _, o := range []string{"==", "!=", "<=", ">=", "<", ">"} {
			if p.eat(o) {
				n = &celNode{op: "bin", name: o, args: []*celNode{n, p.add()}}
				matched = true
				break
			}
		}
		if !matched && p.pos < len(p.toks) && p.toks[p.pos].kind == "ident" && p.toks[p.pos].text == "in" {
			p.pos++
			n = &celNode{op: "bin", name: "in", args: []*celNode{n, p.add()}}
			matched = true
		}
		if !matched {
			return n
		}
	}
}

func (p *celParser) add() *celNode {
	n := p.mul()
	for {
		switch {
		case p.eat("+"):
			n = &celNode{op: "bin", name: "+", args: []*celNode{n, p.mul()}}
		case p.eat("-"):
			n = &celNode{op: "bin", name: "-", args: []*celNode{n, p.mul()}}
		default:
			return n
		}
	}
}

func (p *celParser) mul() *celNode {
	n := p.unary()
	for {
		switch {
		case p.eat("*"):
			n = &celNode{op: "bin", name: "*", args: []*celNode{n, p.unary()}}
		case p.eat("/"):
			n = &celNode{op: "bin", name: "/", args: []*celNode{n, p.unary()}}
		case p.eat("%"):
			n = &celNode{op: "bin", name: "%", args: []*celNode{n, p.unary()}}
		default:
			return n
		}
	}
}

func (p *celParser) unary() *celNode {
	if p.eat("!") {
		return &celNode{op: "not", args: []*celNode{p.unary()}}
	}
	if p.eat("-") {
		return &celNode{op: "neg", args: []*celNode{p.unary()}}
	}
	return p.member()
}

func (p *celParser) member() *celNode {
	n := p.primary()
	for {
		switch {
		case p.eat("."):
			if p.pos >= len(p.toks) || p.toks[p.pos].kind != "ident" {
				panic("expected field name")
			}
			name := p.toks[p.pos].text
			p.pos++
			if p.eat("(") {
				args := append([]*celNode{n}, p.args(")")...)
				n = &celNode{op: "call", name: "." + name, args: args}
			} else {
				n = &celNode{op: "member", name: name, args: []*celNode{n}}
			}
		case p.eat("["):
			i := p.expr()
			p.want("]")
			n = &celNode{op: "index", args: []*celNode{n, i}}
		default:
			return n
		}
	}
}

func (p *celParser) args(close string) []*celNode {
	var out []*celNode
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

func (p *celParser) primary() *celNode {
	if p.pos >= len(p.toks) {
		panic("unexpected end")
	}
	t := p.toks[p.pos]
	p.pos++
	switch t.kind {
	case "num", "str":
		return &celNode{op: "lit", val: t.val}
	case "ident":
		switch t.text {
		case "true":
			return &celNode{op: "lit", val: true}
		case "false":
			return &celNode{op: "lit", val: false}
		case "null":
			return &celNode{op: "lit", val: nil}
		}
		if p.eat("(") {
			return &celNode{op: "call", name: t.text, args: p.args(")")}
		}
		return &celNode{op: "ident", name: t.text}
	case "op":
		switch t.text {
		case "(":
			n := p.expr()
			p.want(")")
			return n
		case "[":
			return &celNode{op: "list", args: p.args("]")}
		}
	}
	panic("unsupported token " + t.text)
}

// celEnv resolves top-level identifiers; variables are evaluated lazily.
type celEnv struct {
	roots     map[string]any
	variables map[string]*celNode // nil node: the variable is not observed
	cache     map[string]any
	active    map[string]bool
	// reads records the root field paths an evaluation selected (for
	// example "object.spec.securityContext.runAsUser"); varReads keeps the
	// paths each variable read so a cached variable still reports them
	reads    map[string]bool
	varReads map[string]map[string]bool
	navDepth int // > 0 while walking a selection prefix
}

// noteRead records the path of a field selection rooted at a top-level
// identifier.
func (e *celEnv) noteRead(n *celNode) {
	if e.reads == nil || e.navDepth > 0 {
		return
	}
	if p, ok := e.pathOf(n); ok {
		e.reads[p] = true
	}
}

// pathOf is celPath through variables that are plain field paths: a
// selection variables.p.serviceAccountName with p = object.spec.template.spec
// reads object.spec.template.spec.serviceAccountName
// (KubeSeek-010: the read set decides whether a denial reads a field the
// attacker chooses, so a whole template is too coarse).
func (e *celEnv) pathOf(n *celNode) (string, bool) {
	switch n.op {
	case "ident":
		return n.name, n.name != "variables"
	case "member":
		if b := n.args[0]; b.op == "ident" && b.name == "variables" {
			return e.varPath(n.name)
		}
		b, ok := e.pathOf(n.args[0])
		return b + "." + n.name, ok
	case "index":
		b, ok := e.pathOf(n.args[0])
		return b + "[]", ok
	}
	return "", false
}

// varPath: the field path a variable is, when its expression is a plain
// selection from a root (not another variable, not a computation).
func (e *celEnv) varPath(name string) (string, bool) {
	n := e.variables[name]
	if n == nil {
		return "", false
	}
	return celPath(n)
}

// celPath renders a member/index chain rooted at an identifier.
func celPath(n *celNode) (string, bool) {
	switch n.op {
	case "ident":
		return n.name, n.name != "variables"
	case "member":
		b, ok := celPath(n.args[0])
		return b + "." + n.name, ok
	case "index":
		b, ok := celPath(n.args[0])
		return b + "[]", ok
	}
	return "", false
}

func (e *celEnv) variable(name string) any {
	return e.variableUse(name, true)
}

// variableUse evaluates a variable. whole is false when the variable is
// the base of a field selection: a plain field path variable then reads
// only the selected field (noteRead records it through pathOf), not the
// whole value.
func (e *celEnv) variableUse(name string, whole bool) any {
	_, plain := e.varPath(name)
	report := whole || !plain
	if v, ok := e.cache[name]; ok {
		for p := range e.varReads[name] {
			if e.reads != nil && report { // a variable's own reads are real reads
				e.reads[p] = true
			}
		}
		return v
	}
	n, ok := e.variables[name]
	if !ok || n == nil || e.active[name] {
		return unknownValue
	}
	e.active[name] = true
	outer, depth := e.reads, e.navDepth
	e.reads, e.navDepth = map[string]bool{}, 0
	v := e.eval(n)
	if e.varReads == nil {
		e.varReads = map[string]map[string]bool{}
	}
	e.varReads[name] = e.reads
	if outer != nil && report {
		for p := range e.reads {
			outer[p] = true
		}
	}
	e.reads, e.navDepth = outer, depth
	delete(e.active, name)
	e.cache[name] = v
	return v
}

func (e *celEnv) eval(n *celNode) any {
	switch n.op {
	case "lit":
		return n.val
	case "ident":
		if n.name == "variables" {
			return celVariables{}
		}
		if v, ok := e.roots[n.name]; ok {
			return v
		}
		return unknownValue
	case "member":
		base := e.nav(n.args[0])
		if _, ok := base.(celVariables); ok {
			return e.variable(n.name)
		}
		e.noteRead(n)
		return celField(base, n.name)
	case "index":
		e.noteRead(n)
		base, idx := e.nav(n.args[0]), e.eval(n.args[1])
		if isUnknown(base) || isUnknown(idx) {
			return unknownValue
		}
		switch b := base.(type) {
		case map[string]any:
			if s, ok := idx.(string); ok {
				return celField(b, s)
			}
		case []any:
			if i, ok := idx.(int64); ok && i >= 0 && int(i) < len(b) {
				return celNorm(b[i])
			}
		}
		return unknownValue
	case "not":
		v := e.eval(n.args[0])
		if b, ok := v.(bool); ok {
			return !b
		}
		return unknownValue
	case "neg":
		switch v := e.eval(n.args[0]).(type) {
		case int64:
			return -v
		case float64:
			return -v
		}
		return unknownValue
	case "cond":
		c := e.eval(n.args[0])
		if b, ok := c.(bool); ok {
			if b {
				return e.eval(n.args[1])
			}
			return e.eval(n.args[2])
		}
		a, b := e.eval(n.args[1]), e.eval(n.args[2])
		if eq, ok := celEqual(a, b); ok && eq {
			return a
		}
		return unknownValue
	case "list":
		out := make([]any, 0, len(n.args))
		for _, a := range n.args {
			v := e.eval(a)
			if isUnknown(v) {
				return unknownValue
			}
			out = append(out, v)
		}
		return out
	case "bin":
		return e.binary(n)
	case "call":
		return e.call(n)
	}
	return unknownValue
}

type celVariables struct{}

// nav evaluates the base of a field selection: walking through a prefix is
// not a read of that prefix (only the selected field is). Index arguments
// and variables are real reads.
func (e *celEnv) nav(n *celNode) any {
	switch n.op {
	case "member":
		e.navDepth++
		base := e.nav(n.args[0])
		e.navDepth--
		if _, ok := base.(celVariables); ok {
			return e.variableUse(n.name, false)
		}
		return celField(base, n.name)
	case "index":
		e.navDepth++
		base := e.nav(n.args[0])
		e.navDepth--
		idx := e.eval(n.args[1])
		if isUnknown(base) || isUnknown(idx) {
			return unknownValue
		}
		switch b := base.(type) {
		case map[string]any:
			if s, ok := idx.(string); ok {
				return celField(b, s)
			}
		case []any:
			if i, ok := idx.(int64); ok && i >= 0 && int(i) < len(b) {
				return celNorm(b[i])
			}
		}
		return unknownValue
	}
	return e.eval(n)
}

// celField selects a field. An absent field is unknown rather than an
// error: the admitted object may carry server defaults the model omits.
func celField(base any, name string) any {
	m, ok := base.(map[string]any)
	if !ok {
		return unknownValue
	}
	v, ok := m[name]
	if !ok || isUnknownMarker(v) {
		return unknownValue
	}
	return celNorm(v)
}

// celNorm maps decoded wire numbers onto the interpreter's int64/float64.
func celNorm(v any) any {
	switch x := v.(type) {
	case wire.Int:
		if n, ok := x.Int64(); ok {
			return n
		}
		return unknownValue
	case wire.Float:
		return float64(x)
	case int:
		return int64(x)
	}
	return v
}

func isUnknownMarker(v any) bool {
	m, ok := v.(map[string]any)
	return ok && (m["$kubeseek_unknown"] == true || m["$kubeseek_partial"] == true)
}

func (e *celEnv) binary(n *celNode) any {
	switch n.name {
	case "&&", "||":
		// commutative CEL logic: a decisive operand wins over unknown
		short := n.name == "||"
		a := e.eval(n.args[0])
		if b, ok := a.(bool); ok && b == short {
			return short
		}
		c := e.eval(n.args[1])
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
		return unknownValue
	}
	a, b := e.eval(n.args[0]), e.eval(n.args[1])
	if isUnknown(a) || isUnknown(b) {
		return unknownValue
	}
	switch n.name {
	case "==", "!=":
		eq, ok := celEqual(a, b)
		if !ok {
			return unknownValue
		}
		return eq == (n.name == "==")
	case "<", "<=", ">", ">=":
		x, xok := celNum(a)
		y, yok := celNum(b)
		if xok && yok {
			return map[string]bool{"<": x < y, "<=": x <= y, ">": x > y, ">=": x >= y}[n.name]
		}
		xs, xsok := a.(string)
		ys, ysok := b.(string)
		if xsok && ysok {
			return map[string]bool{"<": xs < ys, "<=": xs <= ys, ">": xs > ys, ">=": xs >= ys}[n.name]
		}
		return unknownValue
	case "in":
		switch c := b.(type) {
		case []any:
			for _, x := range c {
				if eq, ok := celEqual(a, celNorm(x)); !ok {
					return unknownValue
				} else if eq {
					return true
				}
			}
			return false
		case map[string]any:
			if s, ok := a.(string); ok {
				_, found := c[s]
				return found
			}
		}
		return unknownValue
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
		return unknownValue
	}
	return unknownValue
}

func celNum(v any) (float64, bool) {
	switch x := celNorm(v).(type) {
	case int64:
		return float64(x), true
	case float64:
		return x, true
	case int:
		return float64(x), true
	}
	return 0, false
}

// celEqual compares scalars; composite values are left undecided.
func celEqual(a, b any) (bool, bool) {
	if x, ok := celNum(a); ok {
		if y, ok := celNum(b); ok {
			return x == y, true
		}
	}
	switch x := a.(type) {
	case string:
		y, ok := b.(string)
		if !ok {
			return false, b != nil && !isComposite(b)
		}
		return x == y, true
	case bool:
		y, ok := b.(bool)
		if !ok {
			return false, b != nil && !isComposite(b)
		}
		return x == y, true
	case nil:
		return b == nil, true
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

func (e *celEnv) call(n *celNode) any {
	switch n.name {
	case "has":
		if len(n.args) != 1 || n.args[0].op != "member" {
			return unknownValue
		}
		var base any
		if n.args[0].args[0].op == "ident" && n.args[0].args[0].name == "variables" {
			return unknownValue
		}
		base = e.nav(n.args[0].args[0])
		e.noteRead(n.args[0])
		m, ok := base.(map[string]any)
		if !ok {
			return unknownValue
		}
		if v, present := m[n.args[0].name]; present && !isUnknownMarker(v) {
			return true
		}
		return unknownValue // absent here, but defaulting may add it
	case "size", ".size":
		if len(n.args) != 1 {
			return unknownValue
		}
		switch v := e.eval(n.args[0]).(type) {
		case string:
			return int64(len([]rune(v)))
		case []any:
			return int64(len(v))
		case map[string]any:
			return int64(len(v))
		}
		return unknownValue
	case ".startsWith", ".endsWith", ".contains":
		if len(n.args) != 2 {
			return unknownValue
		}
		s, ok1 := e.eval(n.args[0]).(string)
		t, ok2 := e.eval(n.args[1]).(string)
		if !ok1 || !ok2 {
			return unknownValue
		}
		switch n.name {
		case ".startsWith":
			return strings.HasPrefix(s, t)
		case ".endsWith":
			return strings.HasSuffix(s, t)
		}
		return strings.Contains(s, t)
	}
	return unknownValue
}

// celEval parses and evaluates one expression; it returns unknownValue for
// anything outside the supported subset.
func celEval(src string, env *celEnv) any {
	n, err := celParse(src)
	if err != nil {
		return unknownValue
	}
	return env.eval(n)
}
