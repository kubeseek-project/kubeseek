package compile

import (
	"strconv"
	"strings"

	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/diag"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/eval"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/fields"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/profiles"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/sigma"
)

type warnings struct{ w []diag.Issue }

func (w *warnings) add(path, msg string) {
	for _, x := range w.w {
		if x.Message == msg {
			return
		}
	}
	w.w = append(w.w, diag.Issue{Code: "W-CMP-002", Path: path, Message: msg})
}
func (w *warnings) warn() []diag.Issue { return w.w }

func dq(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}

// ---------------- Splunk SPL ----------------

type splunk struct{ warnings }

func splunkWrap(p *profiles.Profile, body string, out []string) string {
	head := []string{}
	if v := p.Source["index"]; v != "" {
		head = append(head, "index="+v)
	}
	if v := p.Source["sourcetype"]; v != "" {
		head = append(head, "sourcetype="+dq(v))
	}
	q := strings.Join(append(head, body), " ")
	if len(out) > 0 {
		q += "\n| table _time " + strings.Join(out, " ")
	}
	return q
}

// SPL search values: quote, and wildcards are only "*".
func (s *splunk) val(v sigma.Value, op string) string {
	switch v.Kind {
	case sigma.VInt:
		return strconv.FormatInt(v.I, 10)
	case sigma.VBool:
		return dq(strconv.FormatBool(v.B))
	}
	pat := eval.ParsePattern(v.S)
	var b strings.Builder
	for _, part := range pat.Parts {
		switch {
		case part.Star:
			b.WriteString("*")
		case part.One:
			b.WriteString("*")
			s.add("", "SPL search has no single-character wildcard; '?' was widened to '*'")
		default:
			if strings.Contains(part.Lit, "*") {
				s.add("", "SPL search cannot match a literal '*'; the value is matched as a wildcard")
			}
			b.WriteString(part.Lit)
		}
	}
	lit := b.String()
	switch op {
	case "contains":
		lit = "*" + lit + "*"
	case "startswith":
		lit = lit + "*"
	case "endswith":
		lit = "*" + lit
	}
	return dq(lit)
}

func (s *splunk) pred(p pred) string {
	switch p.op {
	case "exists":
		if p.v.B {
			return p.expr + "=*"
		}
		return "NOT " + p.expr + "=*"
	case "in":
		var vs []string
		for _, v := range p.values {
			vs = append(vs, s.val(v, "eq"))
		}
		return p.expr + " IN (" + strings.Join(vs, ",") + ")"
	case "cidr":
		return p.expr + "=" + dq(p.v.S)
	}
	return p.expr + "=" + s.val(p.v, p.op)
}
func (s *splunk) and(xs []string) string { return group(xs, " ") }
func (s *splunk) or(xs []string) string  { return group(xs, " OR ") }
func (s *splunk) not(x string) string    { return "NOT " + paren(x) }

func paren(x string) string {
	if strings.HasPrefix(x, "(") && strings.HasSuffix(x, ")") {
		return x
	}
	return "(" + x + ")"
}

// ---------------- Elastic ES|QL ----------------

type esql struct{ warnings }

func (e *esql) lit(v sigma.Value) string {
	switch v.Kind {
	case sigma.VInt:
		return strconv.FormatInt(v.I, 10)
	case sigma.VBool:
		return strconv.FormatBool(v.B)
	}
	return dq(v.S)
}

func (e *esql) likePattern(s string) string {
	pat := eval.ParsePattern(s)
	var b strings.Builder
	for _, part := range pat.Parts {
		switch {
		case part.Star:
			b.WriteString("*")
		case part.One:
			b.WriteString("?")
		default:
			b.WriteString(strings.NewReplacer(`*`, `\*`, `?`, `\?`).Replace(part.Lit))
		}
	}
	return b.String()
}

// mvSep joins multi-valued fields for any-element matching. ES|QL comparison
// operators return null on multi-valued fields, so "any element equals x" is
// written as a LIKE over the joined values.
const mvSep = "|"

func (e *esql) mvPred(p pred) string {
	ins := p.f.Case == fields.Insensitive
	joined := "CONCAT(" + dq(mvSep) + ", MV_CONCAT(TO_STRING(" + p.expr + "), " + dq(mvSep) + "), " + dq(mvSep) + ")"
	if ins {
		joined = "TO_LOWER(" + joined + ")"
	}
	low := func(s string) string {
		if ins {
			return strings.ToLower(s)
		}
		return s
	}
	like := func(v sigma.Value, op string) string {
		lit := v.Str()
		pat := e.likePattern(low(lit))
		switch op {
		case "contains":
			return joined + " LIKE " + dq("*"+pat+"*")
		case "startswith":
			return joined + " LIKE " + dq("*"+mvSep+pat+"*")
		case "endswith":
			return joined + " LIKE " + dq("*"+pat+mvSep+"*")
		}
		return joined + " LIKE " + dq("*"+mvSep+pat+mvSep+"*")
	}
	var out string
	switch {
	case p.op == "in":
		var xs []string
		for _, v := range p.values {
			xs = append(xs, like(v, "eq"))
		}
		out = group(xs, " OR ")
	case p.v.Kind == sigma.VBool && p.op == "eq":
		if p.v.B {
			out = "MV_MAX(" + p.expr + ") == true"
		} else {
			out = "MV_MIN(" + p.expr + ") == false"
		}
	default:
		out = like(p.v, p.op)
	}
	if p.neg {
		return "(" + p.expr + " IS NOT NULL AND " + out + ")"
	}
	return out
}

func (e *esql) pred(p pred) string {
	if (p.f.Type == fields.StringArray || p.f.HasArrayOfObjects()) && p.op != "exists" {
		if p.op == "cidr" {
			e.add(p.f.Name, "ES|QL CIDR_MATCH on a multi-valued field returns null; use the lucene output for cidr on sourceIPs")
		} else {
			e.add(p.f.Name, "multi-valued field matched as any element via MV_CONCAT/LIKE (values containing '|' can over-match); checked by esql-check in CI")
			return e.mvPred(p)
		}
	}
	ins := p.f.Case == fields.Insensitive
	f := p.expr
	if ins && p.op != "exists" && p.op != "cidr" && p.v.Kind == sigma.VString {
		f = "TO_LOWER(" + p.expr + ")"
	}
	low := func(s string) string {
		if ins {
			return strings.ToLower(s)
		}
		return s
	}
	var out string
	switch p.op {
	case "exists":
		if p.v.B {
			return p.expr + " IS NOT NULL"
		}
		return p.expr + " IS NULL"
	case "in":
		vals := p.values
		if ins {
			vals = lowerVals(vals)
			f = "TO_LOWER(" + p.expr + ")"
		}
		var vs []string
		for _, v := range vals {
			vs = append(vs, e.lit(v))
		}
		out = f + " IN (" + strings.Join(vs, ", ") + ")"
	case "cidr":
		if p.f.Type == fields.String {
			// keyword-mapped addresses (Falco's fd.sip) need an ip value
			out = "CIDR_MATCH(TO_IP(" + p.expr + "), " + dq(p.v.S) + ")"
		} else {
			out = "CIDR_MATCH(" + p.expr + ", " + dq(p.v.S) + ")"
		}
	case "contains":
		out = f + " LIKE " + dq("*"+e.likePattern(low(p.v.S))+"*")
	case "startswith":
		if eval.ParsePattern(p.v.S).HasWildcard() {
			out = f + " LIKE " + dq(e.likePattern(low(p.v.S))+"*")
		} else {
			out = "STARTS_WITH(" + f + ", " + dq(low(p.v.S)) + ")"
		}
	case "endswith":
		if eval.ParsePattern(p.v.S).HasWildcard() {
			out = f + " LIKE " + dq("*"+e.likePattern(low(p.v.S)))
		} else {
			out = "ENDS_WITH(" + f + ", " + dq(low(p.v.S)) + ")"
		}
	default: // eq
		if p.v.Kind == sigma.VString && eval.ParsePattern(p.v.S).HasWildcard() {
			out = f + " LIKE " + dq(e.likePattern(low(p.v.S)))
		} else if p.v.Kind == sigma.VString {
			out = f + " == " + dq(low(eval.ParsePattern(p.v.S).Literal()))
		} else {
			out = f + " == " + e.lit(p.v)
		}
	}
	if p.neg {
		// ES|QL WHERE drops rows whose predicate is null; Sigma treats a
		// missing field as "no match", so negated predicates must be null-safe.
		return "(" + p.expr + " IS NOT NULL AND " + out + ")"
	}
	return out
}
func (e *esql) and(xs []string) string { return group(xs, " AND ") }
func (e *esql) or(xs []string) string  { return group(xs, " OR ") }
func (e *esql) not(x string) string    { return "NOT " + paren(x) }

// ---------------- Elastic Lucene ----------------

type lucene struct{ warnings }

const luceneSpecial = `+-=&|><!(){}[]^"~*?:\/ `

func luceneEscape(s string) string {
	var b strings.Builder
	for _, r := range s {
		if strings.ContainsRune(luceneSpecial, r) {
			b.WriteRune('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}

func (l *lucene) val(p pred, v sigma.Value, op string) string {
	switch v.Kind {
	case sigma.VInt:
		return strconv.FormatInt(v.I, 10)
	case sigma.VBool:
		return strconv.FormatBool(v.B)
	}
	if p.f.Case == fields.Insensitive && strings.ToLower(v.S) != v.S {
		l.add(p.f.Name, "Lucene matches keyword fields case-sensitively; values with upper-case letters only match exactly")
	}
	pat := eval.ParsePattern(v.S)
	var b strings.Builder
	for _, part := range pat.Parts {
		switch {
		case part.Star:
			b.WriteString("*")
		case part.One:
			b.WriteString("?")
		default:
			b.WriteString(luceneEscape(part.Lit))
		}
	}
	s := b.String()
	switch op {
	case "contains":
		s = "*" + s + "*"
	case "startswith":
		s = s + "*"
	case "endswith":
		s = "*" + s
	}
	return s
}

func (l *lucene) pred(p pred) string {
	switch p.op {
	case "exists":
		if p.v.B {
			return "_exists_:" + p.expr
		}
		return "NOT _exists_:" + p.expr
	case "in":
		var vs []string
		for _, v := range p.values {
			vs = append(vs, l.val(p, v, "eq"))
		}
		return p.expr + ":(" + strings.Join(vs, " OR ") + ")"
	case "cidr":
		return p.expr + ":" + dq(p.v.S)
	}
	return p.expr + ":" + l.val(p, p.v, p.op)
}
func (l *lucene) and(xs []string) string { return group(xs, " AND ") }
func (l *lucene) or(xs []string) string  { return group(xs, " OR ") }
func (l *lucene) not(x string) string    { return "NOT " + paren(x) }

// ---------------- Sentinel KQL ----------------

type kql struct{ warnings }

func kqlWrap(p *profiles.Profile, body string, sigmaFields []string) string {
	var b strings.Builder
	b.WriteString(p.Source["table"])
	if f := p.Source["filter"]; f != "" {
		b.WriteString("\n| where " + f)
	}
	b.WriteString("\n| where " + body)
	var proj []string
	for _, n := range sigmaFields {
		f, ok := fields.Lookup(n)
		if !ok {
			continue
		}
		proj = append(proj, kqlAlias(f)+" = "+p.Field(f))
	}
	if len(proj) > 0 {
		b.WriteString("\n| project TimeGenerated, " + strings.Join(proj, ", "))
	}
	return b.String()
}

func kqlAlias(f fields.Field) string {
	parts := strings.Split(strings.ReplaceAll(f.Name, ".", "_"), "_")
	for i, p := range parts {
		if p != "" {
			parts[i] = strings.ToUpper(p[:1]) + p[1:]
		}
	}
	return strings.Join(parts, "")
}

func (k *kql) lit(v sigma.Value) string {
	switch v.Kind {
	case sigma.VInt:
		return strconv.FormatInt(v.I, 10)
	case sigma.VBool:
		return strconv.FormatBool(v.B)
	}
	return dq(v.S)
}

func regexFromPattern(s string) string {
	pat := eval.ParsePattern(s)
	var b strings.Builder
	for _, part := range pat.Parts {
		switch {
		case part.Star:
			b.WriteString(".*")
		case part.One:
			b.WriteString(".")
		default:
			for _, r := range part.Lit {
				if strings.ContainsRune(`\.+*?()|[]{}^$`, r) {
					b.WriteRune('\\')
				}
				b.WriteRune(r)
			}
		}
	}
	return b.String()
}

// arrayOfObjects approximates a match inside an array of objects (KQL has no
// any-element operator usable inside a single where clause).
func (k *kql) arrayOfObjects(p pred) string {
	path := strings.SplitN(p.f.Path, "[]", 2)
	arr := k.columnPath(path[0])
	leaf := p.f.Path[strings.LastIndex(p.f.Path, ".")+1:]
	k.add(p.f.Name, "KQL cannot test one element of a JSON array inside a where clause; the array is matched as text, which can over-match")
	switch p.op {
	case "exists":
		if p.v.B {
			return "tostring(" + arr + ") contains " + dq(`"`+leaf+`":`)
		}
		return "not(tostring(" + arr + ") contains " + dq(`"`+leaf+`":`) + ")"
	}
	want := `"` + leaf + `":` + strings.Trim(k.lit(p.v), "")
	if p.v.Kind == sigma.VString {
		want = `"` + leaf + `":"` + p.v.S + `"`
	}
	return "tostring(" + arr + ") contains " + dq(want)
}

var kqlColumns = map[string]string{"requestObject": "RequestObject"}

func (k *kql) columnPath(p string) string {
	parts := strings.Split(p, ".")
	if c, ok := kqlColumns[parts[0]]; ok {
		parts[0] = c
	}
	return strings.Join(parts, ".")
}

func (k *kql) pred(p pred) string {
	if p.f.HasArrayOfObjects() {
		return k.arrayOfObjects(p)
	}
	ins := p.f.Case == fields.Insensitive
	isArr := p.f.Type == fields.StringArray
	switch p.op {
	case "exists":
		if p.v.B {
			return "isnotempty(" + p.expr + ")"
		}
		return "isempty(" + p.expr + ")"
	case "cidr":
		if isArr {
			k.add(p.f.Name, "KQL checks only the first sourceIP (the original client) for cidr matches")
			return "ipv4_is_in_range(tostring(" + p.expr + "[0]), " + dq(p.v.S) + ")"
		}
		return "ipv4_is_in_range(" + p.expr + ", " + dq(p.v.S) + ")"
	case "in":
		var vs []string
		for _, v := range p.values {
			vs = append(vs, k.lit(v))
		}
		op := " in "
		if ins {
			op = " in~ "
		}
		return p.expr + op + "(" + strings.Join(vs, ", ") + ")"
	}
	if isArr {
		if p.op == "eq" && !eval.ParsePattern(p.v.S).HasWildcard() {
			return "set_has_element(" + p.expr + ", " + dq(p.v.S) + ")"
		}
		k.add(p.f.Name, "KQL matches array fields as text for contains/startswith/endswith/wildcards")
		return "tostring(" + p.expr + ") contains " + dq(eval.ParsePattern(p.v.S).Literal())
	}
	cs := "_cs"
	if ins {
		cs = ""
	}
	switch p.op {
	case "contains":
		return p.expr + " contains" + cs + " " + dq(p.v.S)
	case "startswith":
		return p.expr + " startswith" + cs + " " + dq(p.v.S)
	case "endswith":
		return p.expr + " endswith" + cs + " " + dq(p.v.S)
	}
	if p.v.Kind == sigma.VString && eval.ParsePattern(p.v.S).HasWildcard() {
		re := "^" + regexFromPattern(p.v.S) + "$"
		if ins {
			re = "(?i)" + re
		}
		return p.expr + " matches regex " + dq(re)
	}
	if p.v.Kind == sigma.VString {
		lit := eval.ParsePattern(p.v.S).Literal()
		if ins {
			return p.expr + " =~ " + dq(lit)
		}
		return p.expr + " == " + dq(lit)
	}
	return p.expr + " == " + k.lit(p.v)
}
func (k *kql) and(xs []string) string { return group(xs, " and ") }
func (k *kql) or(xs []string) string  { return group(xs, " or ") }
func (k *kql) not(x string) string    { return "not" + paren(x) }
