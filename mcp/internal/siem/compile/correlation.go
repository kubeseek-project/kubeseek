package compile

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/diag"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/fields"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/profiles"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/sigma"
)

// Correlation compiles a temporal_ordered correlation rule. bases maps the
// referenced rule ids to their (validated) detection rules.
//
// Every target uses the same plan: select events matching any step, take the
// first time each step matched per group key (one event may satisfy several
// steps, e.g. an impersonated exec), then require all steps present, in
// order, inside the timespan.
func Correlation(r *sigma.Rule, bases map[string]*sigma.Rule, target, profileName, lang string, spanSeconds int64, sourceOverride map[string]string) (*Query, error) {
	c := r.Correlation
	if c == nil {
		return nil, fmt.Errorf("not a correlation rule")
	}
	prof, err := profiles.Get(target, profileName)
	if err != nil {
		return nil, err
	}
	if len(sourceOverride) > 0 {
		prof = prof.WithSource(sourceOverride)
	}
	if lang == "" {
		lang = Languages[target][0]
	}
	if lang == "lucene" {
		return nil, fmt.Errorf("lucene cannot express ordered sequences; use esql")
	}
	em := newEmitter(lang)
	var steps []string
	for _, id := range c.Rules {
		b, ok := bases[id]
		if !ok {
			return nil, fmt.Errorf("E-COR-002: referenced rule %s is not available", id)
		}
		body, err := Body(b, em, prof)
		if err != nil {
			return nil, err
		}
		steps = append(steps, body)
	}
	var keys []string
	for _, g := range c.GroupBy {
		f, ok := fields.Lookup(g)
		if !ok {
			return nil, fmt.Errorf("E-COR-003: cannot group by %s", g)
		}
		keys = append(keys, prof.Field(f))
	}
	q := &Query{Target: target, Profile: prof.Name, Language: lang, Source: prof.Source, Verified: prof.Verified, Warnings: []diag.Issue{}}
	n := len(steps)
	span := strconv.FormatInt(spanSeconds, 10)
	switch lang {
	case "spl":
		var b strings.Builder
		head := []string{}
		if v := prof.Source["index"]; v != "" {
			head = append(head, "index="+v)
		}
		if v := prof.Source["sourcetype"]; v != "" {
			head = append(head, "sourcetype="+dq(v))
		}
		var ors []string
		for _, s := range steps {
			ors = append(ors, paren(s))
		}
		b.WriteString(strings.Join(append(head, strings.Join(ors, " OR ")), " "))
		var ev, st, wh []string
		for i := 1; i <= n; i++ {
			ev = append(ev, fmt.Sprintf("ks_t%d=if(searchmatch(%s),_time,null())", i, dq(steps[i-1])))
			st = append(st, fmt.Sprintf("min(ks_t%d) as ks_first%d", i, i))
			wh = append(wh, fmt.Sprintf("isnotnull(ks_first%d)", i))
		}
		for i := 1; i < n; i++ {
			wh = append(wh, fmt.Sprintf("ks_first%d<=ks_first%d", i, i+1))
		}
		wh = append(wh, fmt.Sprintf("ks_first%d-ks_first1<=%s", n, span))
		b.WriteString("\n| eval " + strings.Join(ev, ", "))
		b.WriteString("\n| stats " + strings.Join(st, " ") + " by " + strings.Join(keys, " "))
		b.WriteString("\n| where " + strings.Join(wh, " AND "))
		q.Query = b.String()
	case "esql":
		var b strings.Builder
		b.WriteString("FROM " + prof.Source["index"])
		var ors, ev, st, wh []string
		for _, s := range steps {
			ors = append(ors, paren(s))
		}
		b.WriteString("\n| WHERE " + strings.Join(ors, " OR "))
		for i := 1; i <= n; i++ {
			ev = append(ev, fmt.Sprintf("ks_t%d = CASE(%s, @timestamp, null)", i, steps[i-1]))
			st = append(st, fmt.Sprintf("ks_first%d = MIN(ks_t%d)", i, i))
			wh = append(wh, fmt.Sprintf("ks_first%d IS NOT NULL", i))
		}
		for i := 1; i < n; i++ {
			wh = append(wh, fmt.Sprintf("ks_first%d <= ks_first%d", i, i+1))
		}
		wh = append(wh, fmt.Sprintf("DATE_DIFF(\"second\", ks_first1, ks_first%d) <= %s", n, span))
		b.WriteString("\n| EVAL " + strings.Join(ev, ", "))
		b.WriteString("\n| STATS " + strings.Join(st, ", ") + " BY " + strings.Join(keys, ", "))
		b.WriteString("\n| WHERE " + strings.Join(wh, " AND "))
		q.Query = b.String()
	case "kql":
		var b strings.Builder
		b.WriteString(prof.Source["table"])
		if f := prof.Source["filter"]; f != "" {
			b.WriteString("\n| where " + f)
		}
		var ors, sm, wh, by []string
		for _, s := range steps {
			ors = append(ors, paren(s))
		}
		b.WriteString("\n| where " + strings.Join(ors, " or "))
		for i := 1; i <= n; i++ {
			sm = append(sm, fmt.Sprintf("ks_first%d = minif(TimeGenerated, %s)", i, steps[i-1]))
			wh = append(wh, fmt.Sprintf("isnotnull(ks_first%d)", i))
		}
		for i := 1; i < n; i++ {
			wh = append(wh, fmt.Sprintf("ks_first%d <= ks_first%d", i, i+1))
		}
		wh = append(wh, fmt.Sprintf("ks_first%d - ks_first1 <= %ss", n, span))
		for i, k := range keys {
			by = append(by, fmt.Sprintf("ks_key%d = %s", i+1, k))
		}
		b.WriteString("\n| summarize " + strings.Join(sm, ", ") + " by " + strings.Join(by, ", "))
		b.WriteString("\n| where " + strings.Join(wh, " and "))
		q.Query = b.String()
	}
	q.Warnings = append(q.Warnings, em.warn()...)
	q.Warnings = append(q.Warnings, diag.Issue{Code: "W-CMP-004", Message: "the sequence uses the first occurrence of each step per group inside the query window; schedule the search with a window of at least the timespan"})
	if !prof.Verified {
		q.Warnings = append(q.Warnings, diag.Issue{Code: "W-CMP-003", Message: "profile " + prof.SIEM + "/" + prof.Name + " is not verified against a live index yet: " + prof.Note})
	}
	for i := range q.Warnings {
		q.Warnings[i].RuleID = r.ID
	}
	return q, nil
}
