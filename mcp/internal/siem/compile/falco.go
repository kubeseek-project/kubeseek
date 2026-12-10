package compile

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/diag"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/eval"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/fields"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/profiles"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/sigma"
)

// FalcoCondition compiles a runtime detection rule to a Falco rule condition.
// Falco compares strings case-sensitively, which is what runtime fields
// (paths, process names) need.
func FalcoCondition(r *sigma.Rule) (string, []diag.Issue, error) {
	if RuleTelemetry(r) != fields.Runtime {
		return "", nil, fmt.Errorf("E-CMP-004: only runtime rules (product linux, service falco) compile to Falco")
	}
	em := &falco{}
	prof := &profiles.Profile{SIEM: "falco", Name: "falco", Telemetry: fields.Runtime, Field: func(f fields.Field) string { return f.Name }}
	body, err := Body(r, em, prof)
	if err != nil {
		return "", nil, err
	}
	if em.err != nil {
		return "", nil, em.err
	}
	return body, em.warn(), nil
}

type falco struct {
	warnings
	err error
}

// falcoString quotes a string literal for a Falco condition.
func falcoString(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}

func (e *falco) lit(v sigma.Value) string {
	switch v.Kind {
	case sigma.VInt:
		return strconv.FormatInt(v.I, 10)
	case sigma.VBool:
		return strconv.FormatBool(v.B)
	}
	return falcoString(eval.ParsePattern(v.S).Literal())
}

// glob turns a Sigma pattern into a Falco glob pattern.
func falcoGlob(s string) string {
	var b strings.Builder
	for _, p := range eval.ParsePattern(s).Parts {
		switch {
		case p.Star:
			b.WriteString("*")
		case p.One:
			b.WriteString("?")
		default:
			// escape glob metacharacters in literal runs
			b.WriteString(strings.NewReplacer(`*`, `\*`, `?`, `\?`, `[`, `\[`).Replace(p.Lit))
		}
	}
	return b.String()
}

func (e *falco) pred(p pred) string {
	f := p.expr
	switch p.op {
	case "exists":
		if p.v.B {
			return f + " exists"
		}
		return "not " + f + " exists"
	case "in":
		var vs []string
		for _, v := range p.values {
			vs = append(vs, e.lit(v))
		}
		return f + " in (" + strings.Join(vs, ", ") + ")"
	case "cidr":
		if p.f.CIDRExpr == "" {
			e.err = fmt.Errorf("E-CMP-004: Falco has no CIDR form for %s", p.f.Name)
			return "false"
		}
		return p.f.CIDRExpr + " in (" + falcoString(p.v.S) + ")"
	}
	if p.v.Kind != sigma.VString {
		return f + "=" + e.lit(p.v)
	}
	wild := eval.ParsePattern(p.v.S).HasWildcard()
	switch p.op {
	case "contains":
		if wild {
			return f + " glob " + falcoString("*"+falcoGlob(p.v.S)+"*")
		}
		return f + " contains " + e.lit(p.v)
	case "startswith":
		if wild {
			return f + " glob " + falcoString(falcoGlob(p.v.S)+"*")
		}
		return f + " startswith " + e.lit(p.v)
	case "endswith":
		if wild {
			return f + " glob " + falcoString("*"+falcoGlob(p.v.S))
		}
		return f + " endswith " + e.lit(p.v)
	}
	if wild {
		return f + " glob " + falcoString(falcoGlob(p.v.S))
	}
	return f + "=" + e.lit(p.v)
}

func (e *falco) and(xs []string) string { return group(xs, " and ") }
func (e *falco) or(xs []string) string  { return group(xs, " or ") }
func (e *falco) not(x string) string    { return "not " + x }
