// Package compile turns validated KubeSeek-subset Sigma rules into Splunk SPL,
// Elastic ES|QL and Lucene, and Microsoft Sentinel KQL.
package compile

import (
	"fmt"
	"strings"

	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/diag"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/eval"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/fields"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/profiles"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/sigma"
)

// Query is one compiled query.
type Query struct {
	Target   string            `json:"target"`
	Profile  string            `json:"profile"`
	Language string            `json:"language"`
	Query    string            `json:"query"`
	Source   map[string]string `json:"source"`
	Verified bool              `json:"profile_verified"`
	Warnings []diag.Issue      `json:"warnings"`
}

// Languages per target.
var Languages = map[string][]string{
	"splunk":   {"spl"},
	"elastic":  {"esql", "lucene"},
	"sentinel": {"kql"},
}

// pred is one field/value comparison.
type pred struct {
	f      fields.Field
	expr   string
	op     string // eq | contains | startswith | endswith | exists | cidr
	v      sigma.Value
	values []sigma.Value // for IN lists (eq only, no wildcards)
	neg    bool          // under an odd number of NOTs
}

type emitter interface {
	pred(p pred) string
	and(xs []string) string
	or(xs []string) string
	not(x string) string
	warn() []diag.Issue
}

// Compile compiles one rule for one target. The rule must already be valid.
func Compile(r *sigma.Rule, target, profileName, lang string, sourceOverride map[string]string) (*Query, error) {
	prof, err := profiles.GetFor(target, profileName, RuleTelemetry(r))
	if err != nil {
		return nil, err
	}
	if len(sourceOverride) > 0 {
		prof = prof.WithSource(sourceOverride)
	}
	if lang == "" {
		lang = Languages[target][0]
	}
	ok := false
	for _, l := range Languages[target] {
		if l == lang {
			ok = true
		}
	}
	if !ok {
		return nil, fmt.Errorf("%s does not support language %q (supported: %s)", target, lang, strings.Join(Languages[target], ", "))
	}
	em := newEmitter(lang)
	body, err := Body(r, em, prof)
	if err != nil {
		return nil, err
	}
	q := &Query{Target: target, Profile: prof.Name, Language: lang, Source: prof.Source, Verified: prof.Verified, Warnings: []diag.Issue{}}
	outFields := mapFields(prof, r.Fields)
	switch lang {
	case "spl":
		q.Query = splunkWrap(prof, body, outFields)
	case "esql":
		q.Query = "FROM " + prof.Source["index"] + "\n| WHERE " + body + "\n| KEEP @timestamp" + prefixJoin(", ", outFields)
	case "lucene":
		q.Query = body
	case "kql":
		q.Query = kqlWrap(prof, body, r.Fields)
	}
	q.Warnings = append(q.Warnings, em.warn()...)
	if !prof.Verified {
		q.Warnings = append(q.Warnings, diag.Issue{Code: "W-CMP-003", Message: "profile " + prof.SIEM + "/" + prof.Name + " is not verified against a live index yet: " + prof.Note})
	}
	for i := range q.Warnings {
		q.Warnings[i].RuleID = r.ID
	}
	return q, nil
}

func newEmitter(lang string) emitter {
	switch lang {
	case "spl":
		return &splunk{}
	case "esql":
		return &esql{}
	case "lucene":
		return &lucene{}
	}
	return &kql{}
}

// Body compiles a detection rule's condition to a target boolean expression.
func Body(r *sigma.Rule, em emitter, prof *profiles.Profile) (string, error) {
	c, err := eval.Compile(r)
	if err != nil {
		return "", err
	}
	items := map[string]sigma.Item{}
	for _, it := range r.Detection.Items {
		items[it.Name] = it
	}
	var walk func(e sigma.Expr, neg bool) (string, error)
	walk = func(e sigma.Expr, neg bool) (string, error) {
		switch x := e.(type) {
		case sigma.And:
			var parts []string
			for _, c := range x.X {
				s, err := walk(c, neg)
				if err != nil {
					return "", err
				}
				parts = append(parts, s)
			}
			return em.and(parts), nil
		case sigma.Or:
			var parts []string
			for _, c := range x.X {
				s, err := walk(c, neg)
				if err != nil {
					return "", err
				}
				parts = append(parts, s)
			}
			return em.or(parts), nil
		case sigma.Not:
			s, err := walk(x.X, !neg)
			if err != nil {
				return "", err
			}
			return em.not(s), nil
		case sigma.Ref:
			return item(em, prof, items[x.Name], neg)
		}
		return "", fmt.Errorf("unexpected expression")
	}
	return walk(c.Expr, false)
}

func item(em emitter, prof *profiles.Profile, it sigma.Item, neg bool) (string, error) {
	var parts []string
	for _, m := range it.Matches {
		f, ok := fields.Lookup(m.Field)
		if !ok {
			return "", fmt.Errorf("E-CMP-001: field %s has no mapping", m.Field)
		}
		expr := prof.Field(f)
		op := m.Op()
		if op == "" {
			op = "eq"
		}
		if op == "exists" {
			parts = append(parts, em.pred(pred{f: f, expr: expr, op: "exists", v: m.Values[0], neg: neg}))
			continue
		}
		var preds []string
		// equality without wildcards on a single-valued field becomes an IN list
		var plain []sigma.Value
		for _, v := range m.Values {
			if op == "eq" && !m.Has("all") && f.Type != fields.StringArray && !f.HasArrayOfObjects() && (v.Kind != sigma.VString || !eval.ParsePattern(v.S).HasWildcard()) {
				plain = append(plain, v)
				continue
			}
			preds = append(preds, em.pred(pred{f: f, expr: expr, op: op, v: v, neg: neg}))
		}
		if len(plain) == 1 {
			preds = append([]string{em.pred(pred{f: f, expr: expr, op: "eq", v: plain[0], neg: neg})}, preds...)
		} else if len(plain) > 1 {
			preds = append([]string{em.pred(pred{f: f, expr: expr, op: "in", values: plain, neg: neg})}, preds...)
		}
		if m.Has("all") {
			parts = append(parts, em.and(preds))
		} else {
			parts = append(parts, em.or(preds))
		}
	}
	return em.and(parts), nil
}

func mapFields(prof *profiles.Profile, in []string) []string {
	var out []string
	for _, n := range in {
		if f, ok := fields.Lookup(n); ok {
			out = append(out, prof.Field(f))
		}
	}
	return out
}

func prefixJoin(sep string, xs []string) string {
	if len(xs) == 0 {
		return ""
	}
	return sep + strings.Join(xs, sep)
}

func group(xs []string, sep string) string {
	if len(xs) == 1 {
		return xs[0]
	}
	return "(" + strings.Join(xs, sep) + ")"
}

func lowerVals(vs []sigma.Value) []sigma.Value {
	out := make([]sigma.Value, len(vs))
	for i, v := range vs {
		out[i] = v
		if v.Kind == sigma.VString {
			out[i].S = strings.ToLower(v.S)
		}
	}
	return out
}

// RuleTelemetry returns the telemetry a detection rule reads.
func RuleTelemetry(r *sigma.Rule) string {
	t, _ := fields.LogsourceTelemetry(r.Logsource.Category, r.Logsource.Product, r.Logsource.Service)
	return t
}
