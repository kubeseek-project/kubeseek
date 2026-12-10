// Package yamlx implements the small, safe YAML subset that KubeSeek needs for
// Sigma rules, scenario definitions and the mapping catalog.
//
// Supported: block mappings, block sequences, plain / single-quoted /
// double-quoted scalars, flow sequences of scalars ([a, "b"]), literal and
// folded block scalars (|, |-, >, >-), comments and a single leading "---".
//
// Rejected on purpose: anchors (&), aliases (*), tags (!), flow mappings,
// multiple documents. Rejecting aliases removes the "billion laughs" class of
// resource exhaustion entirely.
package yamlx

import (
	"fmt"
	"strconv"
	"strings"
)

// Kind is the node kind.
type Kind int

const (
	ScalarNode Kind = iota
	MapNode
	SeqNode
	NullNode
)

// Node is a parsed YAML node.
type Node struct {
	Kind   Kind
	Value  string // scalar text
	Quoted bool   // scalar was quoted or a block scalar (never resolved to bool/int/null)
	Keys   []string
	Map    map[string]*Node
	Seq    []*Node
	Line   int
}

// Error is a parse error with a 1-based line number.
type Error struct {
	Line int
	Msg  string
}

func (e *Error) Error() string { return fmt.Sprintf("yaml line %d: %s", e.Line, e.Msg) }

// Limits bound the work done for untrusted input.
const (
	MaxBytes    = 1 << 20
	maxDepth    = 64
	maxChildren = 10000
)

type line struct {
	num    int
	indent int
	text   string // content without indent and without trailing comment
	raw    string // full raw line (for block scalars)
}

type parser struct {
	lines []line
	pos   int
	depth int
}

// Parse parses a single YAML document.
func Parse(src []byte) (*Node, error) {
	if len(src) > MaxBytes {
		return nil, &Error{Line: 0, Msg: fmt.Sprintf("document larger than %d bytes", MaxBytes)}
	}
	s := strings.ReplaceAll(string(src), "\r\n", "\n")
	s = strings.TrimPrefix(s, "\uFEFF")
	raw := strings.Split(s, "\n")
	p := &parser{}
	seenDoc := false
	for i, r := range raw {
		if strings.Contains(r, "\t") && strings.TrimLeft(r, " ") != strings.TrimLeft(r, " \t") {
			return nil, &Error{Line: i + 1, Msg: "tab characters are not allowed for indentation"}
		}
		trimmed := strings.TrimLeft(r, " ")
		indent := len(r) - len(trimmed)
		text, err := stripComment(trimmed)
		if err != nil {
			return nil, &Error{Line: i + 1, Msg: err.Error()}
		}
		text = strings.TrimRight(text, " ")
		if text == "---" && indent == 0 {
			if seenDoc || len(p.lines) > 0 {
				return nil, &Error{Line: i + 1, Msg: "multiple YAML documents are not supported"}
			}
			seenDoc = true
			continue
		}
		if text == "..." && indent == 0 {
			continue
		}
		p.lines = append(p.lines, line{num: i + 1, indent: indent, text: text, raw: r})
	}
	p.skipBlank()
	if p.pos >= len(p.lines) {
		return &Node{Kind: NullNode}, nil
	}
	first := p.lines[p.pos]
	n, err := p.parseNode(first.indent)
	if err != nil {
		return nil, err
	}
	p.skipBlank()
	if p.pos < len(p.lines) {
		l := p.lines[p.pos]
		return nil, &Error{Line: l.num, Msg: "unexpected content (bad indentation?)"}
	}
	return n, nil
}

func (p *parser) skipBlank() {
	for p.pos < len(p.lines) && p.lines[p.pos].text == "" {
		p.pos++
	}
}

func (p *parser) cur() *line {
	p.skipBlank()
	if p.pos >= len(p.lines) {
		return nil
	}
	return &p.lines[p.pos]
}

func isSeqItem(t string) bool { return t == "-" || strings.HasPrefix(t, "- ") }

func (p *parser) parseNode(indent int) (*Node, error) {
	p.depth++
	defer func() { p.depth-- }()
	if p.depth > maxDepth {
		l := p.cur()
		return nil, &Error{Line: l.num, Msg: "nesting too deep"}
	}
	l := p.cur()
	if l == nil {
		return &Node{Kind: NullNode}, nil
	}
	if isSeqItem(l.text) {
		return p.parseSeq(l.indent)
	}
	if _, _, ok := splitKey(l.text); ok {
		return p.parseMap(l.indent)
	}
	// single scalar document / value on its own line
	p.pos++
	return parseInline(l.text, l.num)
}

func (p *parser) parseMap(indent int) (*Node, error) {
	n := &Node{Kind: MapNode, Map: map[string]*Node{}}
	for {
		l := p.cur()
		if l == nil || l.indent < indent {
			break
		}
		if l.indent > indent {
			return nil, &Error{Line: l.num, Msg: "unexpected indentation"}
		}
		if isSeqItem(l.text) {
			break
		}
		key, rest, ok := splitKey(l.text)
		if !ok {
			return nil, &Error{Line: l.num, Msg: "expected 'key: value'"}
		}
		if n.Line == 0 {
			n.Line = l.num
		}
		k, err := unquoteKey(key, l.num)
		if err != nil {
			return nil, err
		}
		if _, dup := n.Map[k]; dup {
			return nil, &Error{Line: l.num, Msg: fmt.Sprintf("duplicate key %q", k)}
		}
		if len(n.Keys) >= maxChildren {
			return nil, &Error{Line: l.num, Msg: "too many keys"}
		}
		lineNum := l.num
		p.pos++
		var v *Node
		switch {
		case rest == "":
			nx := p.cur()
			switch {
			case nx != nil && nx.indent > indent:
				v, err = p.parseNode(nx.indent)
			case nx != nil && nx.indent == indent && isSeqItem(nx.text):
				v, err = p.parseSeq(indent)
			default:
				v = &Node{Kind: NullNode, Line: lineNum}
			}
		case rest[0] == '|' || rest[0] == '>':
			v, err = p.blockScalar(rest, indent, lineNum)
		default:
			v, err = parseInline(rest, lineNum)
		}
		if err != nil {
			return nil, err
		}
		n.Keys = append(n.Keys, k)
		n.Map[k] = v
	}
	return n, nil
}

func (p *parser) parseSeq(indent int) (*Node, error) {
	n := &Node{Kind: SeqNode}
	for {
		l := p.cur()
		if l == nil || l.indent < indent {
			break
		}
		if l.indent > indent {
			return nil, &Error{Line: l.num, Msg: "unexpected indentation in sequence"}
		}
		if !isSeqItem(l.text) {
			break
		}
		if n.Line == 0 {
			n.Line = l.num
		}
		if len(n.Seq) >= maxChildren {
			return nil, &Error{Line: l.num, Msg: "too many sequence items"}
		}
		rest := strings.TrimLeft(strings.TrimPrefix(l.text, "-"), " ")
		var v *Node
		var err error
		switch {
		case rest == "":
			p.pos++
			nx := p.cur()
			if nx != nil && nx.indent > indent {
				v, err = p.parseNode(nx.indent)
			} else {
				v = &Node{Kind: NullNode, Line: l.num}
			}
		case isSeqItem(rest):
			// "- - x" starts a nested sequence whose indent is the column of the inner dash.
			off := len(l.text) - len(rest)
			l.indent = indent + off
			l.text = rest
			p.depth++
			if p.depth > maxDepth {
				return nil, &Error{Line: l.num, Msg: "nesting too deep"}
			}
			v, err = p.parseSeq(l.indent)
			p.depth--
		default:
			if _, _, ok := splitKey(rest); ok {
				// "- key: value" starts a mapping whose indent is the column of key.
				off := len(l.text) - len(rest)
				l.indent = indent + off
				l.text = rest
				v, err = p.parseMap(l.indent)
			} else if rest[0] == '|' || rest[0] == '>' {
				p.pos++
				v, err = p.blockScalar(rest, indent, l.num)
			} else {
				p.pos++
				v, err = parseInline(rest, l.num)
			}
		}
		if err != nil {
			return nil, err
		}
		n.Seq = append(n.Seq, v)
	}
	return n, nil
}

func (p *parser) blockScalar(header string, parentIndent, lineNum int) (*Node, error) {
	style := header[0]
	chomp := strings.TrimSpace(header[1:])
	if chomp != "" && chomp != "-" && chomp != "+" {
		return nil, &Error{Line: lineNum, Msg: "unsupported block scalar header " + header}
	}
	var body []string
	blockIndent := -1
	for p.pos < len(p.lines) {
		l := p.lines[p.pos]
		rawTrim := strings.TrimLeft(l.raw, " ")
		rawIndent := len(l.raw) - len(rawTrim)
		if strings.TrimSpace(l.raw) == "" {
			body = append(body, "")
			p.pos++
			continue
		}
		if rawIndent <= parentIndent {
			break
		}
		if blockIndent < 0 {
			blockIndent = rawIndent
		}
		if rawIndent < blockIndent {
			break
		}
		body = append(body, l.raw[blockIndent:])
		p.pos++
	}
	// drop trailing blank lines (they belong to chomping)
	for len(body) > 0 && body[len(body)-1] == "" {
		body = body[:len(body)-1]
	}
	var text string
	if style == '|' {
		text = strings.Join(body, "\n")
	} else {
		var b strings.Builder
		for i, s := range body {
			if i > 0 {
				if s == "" || body[i-1] == "" {
					b.WriteString("\n")
				} else {
					b.WriteString(" ")
				}
			}
			b.WriteString(s)
		}
		text = b.String()
	}
	if chomp != "-" && text != "" {
		text += "\n"
	}
	return &Node{Kind: ScalarNode, Value: text, Quoted: true, Line: lineNum}, nil
}

// stripComment removes a trailing comment outside quotes and rejects tabs inside.
func stripComment(s string) (string, error) {
	inS, inD := false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case inD:
			if c == '\\' {
				i++
			} else if c == '"' {
				inD = false
			}
		case inS:
			if c == '\'' {
				if i+1 < len(s) && s[i+1] == '\'' {
					i++
				} else {
					inS = false
				}
			}
		case c == '"' && (i == 0 || startsValue(s, i)):
			inD = true
		case c == '\'' && (i == 0 || startsValue(s, i)):
			inS = true
		case c == '#' && (i == 0 || s[i-1] == ' '):
			return s[:i], nil
		}
	}
	return s, nil
}

// startsValue reports whether a quote at i begins a quoted scalar
// (after "- ", ": ", "[", ", " or at start).
func startsValue(s string, i int) bool {
	j := i - 1
	for j >= 0 && s[j] == ' ' {
		j--
	}
	if j < 0 {
		return true
	}
	return s[j] == ':' || s[j] == '-' || s[j] == '[' || s[j] == ','
}

// splitKey splits "key: rest" (or "key:") outside quotes and brackets.
func splitKey(t string) (key, rest string, ok bool) {
	if t == "" || t[0] == '[' || t[0] == '{' {
		return "", "", false
	}
	inS, inD := false, false
	start := 0
	if t[0] == '"' || t[0] == '\'' {
		q := t[0]
		i := 1
		for ; i < len(t); i++ {
			if q == '"' && t[i] == '\\' {
				i++
				continue
			}
			if t[i] == q {
				if q == '\'' && i+1 < len(t) && t[i+1] == '\'' {
					i++
					continue
				}
				break
			}
		}
		if i >= len(t) {
			return "", "", false
		}
		start = i + 1
		if start < len(t) && t[start] == ':' && (start+1 == len(t) || t[start+1] == ' ') {
			return t[:start], strings.TrimSpace(t[start+1:]), true
		}
		return "", "", false
	}
	for i := start; i < len(t); i++ {
		c := t[i]
		if c == '"' && !inS {
			inD = !inD
		} else if c == '\'' && !inD {
			inS = !inS
		}
		if inS || inD {
			continue
		}
		if c == ':' && (i+1 == len(t) || t[i+1] == ' ') {
			return strings.TrimSpace(t[:i]), strings.TrimSpace(t[i+1:]), true
		}
	}
	return "", "", false
}

func unquoteKey(k string, ln int) (string, error) {
	if k == "" {
		return "", &Error{Line: ln, Msg: "empty key"}
	}
	if k[0] == '"' || k[0] == '\'' {
		n, err := parseInline(k, ln)
		if err != nil {
			return "", err
		}
		return n.Value, nil
	}
	if strings.ContainsAny(k[:1], "&*!?|>%@`") {
		return "", &Error{Line: ln, Msg: fmt.Sprintf("unsupported key syntax %q", k)}
	}
	return k, nil
}

func parseInline(t string, ln int) (*Node, error) {
	t = strings.TrimSpace(t)
	if t == "" {
		return &Node{Kind: NullNode, Line: ln}, nil
	}
	switch t[0] {
	case '&':
		return nil, &Error{Line: ln, Msg: "anchors are not allowed"}
	case '*':
		return nil, &Error{Line: ln, Msg: "aliases are not allowed (quote values that start with '*')"}
	case '!':
		return nil, &Error{Line: ln, Msg: "tags are not allowed"}
	case '{':
		if t == "{}" {
			return &Node{Kind: MapNode, Map: map[string]*Node{}, Line: ln}, nil
		}
		return nil, &Error{Line: ln, Msg: "flow mappings are not supported; use block style"}
	case '[':
		return parseFlowSeq(t, ln)
	case '"':
		v, rest, err := parseDouble(t)
		if err != nil {
			return nil, &Error{Line: ln, Msg: err.Error()}
		}
		if strings.TrimSpace(rest) != "" {
			return nil, &Error{Line: ln, Msg: "unexpected text after quoted scalar"}
		}
		return &Node{Kind: ScalarNode, Value: v, Quoted: true, Line: ln}, nil
	case '\'':
		v, rest, err := parseSingle(t)
		if err != nil {
			return nil, &Error{Line: ln, Msg: err.Error()}
		}
		if strings.TrimSpace(rest) != "" {
			return nil, &Error{Line: ln, Msg: "unexpected text after quoted scalar"}
		}
		return &Node{Kind: ScalarNode, Value: v, Quoted: true, Line: ln}, nil
	case '|', '>':
		return nil, &Error{Line: ln, Msg: "block scalar not allowed here"}
	}
	if t == "~" || t == "null" || t == "Null" || t == "NULL" {
		return &Node{Kind: NullNode, Line: ln}, nil
	}
	return &Node{Kind: ScalarNode, Value: t, Line: ln}, nil
}

func parseFlowSeq(t string, ln int) (*Node, error) {
	if !strings.HasSuffix(t, "]") {
		return nil, &Error{Line: ln, Msg: "unterminated flow sequence"}
	}
	body := strings.TrimSpace(t[1 : len(t)-1])
	n := &Node{Kind: SeqNode, Line: ln, Seq: []*Node{}}
	if body == "" {
		return n, nil
	}
	var parts []string
	inS, inD := false, false
	last := 0
	for i := 0; i < len(body); i++ {
		c := body[i]
		switch {
		case inD:
			if c == '\\' {
				i++
			} else if c == '"' {
				inD = false
			}
		case inS:
			if c == '\'' {
				inS = false
			}
		case c == '"':
			inD = true
		case c == '\'':
			inS = true
		case c == '[' || c == ']' || c == '{' || c == '}':
			return nil, &Error{Line: ln, Msg: "nested flow collections are not supported"}
		case c == ',':
			parts = append(parts, body[last:i])
			last = i + 1
		}
	}
	parts = append(parts, body[last:])
	for _, part := range parts {
		item, err := parseInline(part, ln)
		if err != nil {
			return nil, err
		}
		if item.Kind == NullNode && strings.TrimSpace(part) == "" {
			continue // trailing comma
		}
		n.Seq = append(n.Seq, item)
	}
	return n, nil
}

func parseDouble(t string) (string, string, error) {
	var b strings.Builder
	for i := 1; i < len(t); i++ {
		c := t[i]
		if c == '"' {
			return b.String(), t[i+1:], nil
		}
		if c != '\\' {
			b.WriteByte(c)
			continue
		}
		i++
		if i >= len(t) {
			break
		}
		switch t[i] {
		case 'n':
			b.WriteByte('\n')
		case 't':
			b.WriteByte('\t')
		case 'r':
			b.WriteByte('\r')
		case '0':
			b.WriteByte(0)
		case '"', '\\', '/':
			b.WriteByte(t[i])
		case 'u':
			if i+4 >= len(t) {
				return "", "", fmt.Errorf("bad \\u escape")
			}
			r, err := strconv.ParseUint(t[i+1:i+5], 16, 32)
			if err != nil {
				return "", "", fmt.Errorf("bad \\u escape")
			}
			b.WriteRune(rune(r))
			i += 4
		default:
			return "", "", fmt.Errorf("unsupported escape \\%c", t[i])
		}
	}
	return "", "", fmt.Errorf("unterminated double-quoted string")
}

func parseSingle(t string) (string, string, error) {
	var b strings.Builder
	for i := 1; i < len(t); i++ {
		if t[i] == '\'' {
			if i+1 < len(t) && t[i+1] == '\'' {
				b.WriteByte('\'')
				i++
				continue
			}
			return b.String(), t[i+1:], nil
		}
		b.WriteByte(t[i])
	}
	return "", "", fmt.Errorf("unterminated single-quoted string")
}

// ---- typed accessors ----

// Get returns the child for key, or nil.
func (n *Node) Get(key string) *Node {
	if n == nil || n.Kind != MapNode {
		return nil
	}
	return n.Map[key]
}

// Str returns the scalar text ("" for null / non-scalars).
func (n *Node) Str() string {
	if n == nil || n.Kind != ScalarNode {
		return ""
	}
	return n.Value
}

// IsScalar reports whether n is a scalar.
func (n *Node) IsScalar() bool { return n != nil && n.Kind == ScalarNode }

// Int resolves an unquoted integer scalar.
func (n *Node) Int() (int64, bool) {
	if n == nil || n.Kind != ScalarNode || n.Quoted {
		return 0, false
	}
	v, err := strconv.ParseInt(n.Value, 10, 64)
	return v, err == nil
}

// Bool resolves an unquoted boolean scalar.
func (n *Node) Bool() (bool, bool) {
	if n == nil || n.Kind != ScalarNode || n.Quoted {
		return false, false
	}
	switch n.Value {
	case "true", "True", "TRUE":
		return true, true
	case "false", "False", "FALSE":
		return false, true
	}
	return false, false
}

// Strings returns a scalar or a sequence of scalars as strings.
func (n *Node) Strings() ([]string, bool) {
	if n == nil {
		return nil, true
	}
	switch n.Kind {
	case NullNode:
		return nil, true
	case ScalarNode:
		return []string{n.Value}, true
	case SeqNode:
		out := make([]string, 0, len(n.Seq))
		for _, c := range n.Seq {
			if c.Kind != ScalarNode {
				return nil, false
			}
			out = append(out, c.Value)
		}
		return out, true
	}
	return nil, false
}
