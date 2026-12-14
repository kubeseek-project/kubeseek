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

// ChainEntityColumn is the column a chain query groups by.
const ChainEntityColumn = "ks_entity"

// ChainSources overrides where a chain query reads audit and runtime events
// (one or more comma-separated indices for Elastic). AuditProfile names the
// audit field profile ("" = the SIEM's default), for audit data that is not
// in the default layout (EKS audit events in a custom Sentinel table).
type ChainSources struct {
	Audit        map[string]string
	Runtime      map[string]string
	AuditProfile string
}

// Chain compiles a cross-telemetry chain: a temporal_ordered correlation
// whose referenced rules read Kubernetes audit events and Falco alerts, joined
// per workload through the group-by alias (see fields.Entity*).
//
// The plan matches the one for identity sequences (first time each step
// matched per group, all steps present, in order, inside the span). Every
// entity key a chain uses is computed once per event and the event is expanded
// into one row per key; step i counts on a row only when the row's key is
// step i's key, so an event that matches several steps (a DaemonSet created
// with a stolen token also matches "create a controller") joins each step
// under that step's key. The reference evaluator (chain.Evaluate) does the
// same.
func Chain(r *sigma.Rule, bases map[string]*sigma.Rule, target, lang string, spanSeconds int64, src ChainSources) (*Query, error) {
	c := r.Correlation
	if c == nil || len(c.GroupBy) != 1 || c.Aliases[c.GroupBy[0]] == nil {
		return nil, fmt.Errorf("E-COR-005: a chain groups by exactly one alias")
	}
	alias := c.Aliases[c.GroupBy[0]]
	if lang == "" {
		lang = Languages[target][0]
	}
	if lang == "lucene" {
		return nil, fmt.Errorf("lucene cannot express ordered sequences; use esql")
	}
	audit, err := profiles.GetFor(target, src.AuditProfile, fields.Audit)
	if err != nil {
		return nil, err
	}
	runtime, err := profiles.GetFor(target, "", fields.Runtime)
	if err != nil {
		return nil, err
	}
	if len(src.Audit) > 0 {
		audit = audit.WithSource(src.Audit)
	}
	if len(src.Runtime) > 0 {
		runtime = runtime.WithSource(src.Runtime)
	}
	em := newEmitter(lang)
	// steps[i] is step i's condition; kinds holds one expression per distinct
	// entity key (ks_k1, ks_k2, ...); kindOf[i] is step i's kind column.
	var steps, kinds, kindOf []string
	kindCol := map[string]string{}
	for _, id := range c.Rules {
		b, ok := bases[id]
		if !ok {
			return nil, fmt.Errorf("E-COR-002: referenced rule %s is not available", id)
		}
		tel := RuleTelemetry(b)
		key := alias[id]
		if fields.EntityTelemetry[key] != tel {
			return nil, fmt.Errorf("E-COR-005: rule %s reads %s events but is keyed by %q", id, tel, key)
		}
		prof := audit
		if tel == fields.Runtime {
			prof = runtime
		}
		body, err := Body(b, em, prof)
		if err != nil {
			return nil, err
		}
		steps = append(steps, body)
		col, ok := kindCol[key]
		if !ok {
			k, err := entityExpr(lang, key, prof)
			if err != nil {
				return nil, err
			}
			kinds = append(kinds, k)
			col = fmt.Sprintf("ks_k%d", len(kinds))
			kindCol[key] = col
		}
		kindOf = append(kindOf, col)
	}
	var kcols []string
	for i := range kinds {
		kcols = append(kcols, fmt.Sprintf("ks_k%d", i+1))
	}
	q := &Query{Target: target, Profile: audit.Name + "+" + runtime.Name, Language: lang, Verified: audit.Verified && runtime.Verified, Warnings: []diag.Issue{},
		Source: map[string]string{}}
	for k, v := range audit.Source {
		q.Source["audit."+k] = v
	}
	for k, v := range runtime.Source {
		q.Source["runtime."+k] = v
	}
	n := len(steps)
	span := strconv.FormatInt(spanSeconds, 10)
	E := ChainEntityColumn
	switch lang {
	case "spl":
		var b strings.Builder
		b.WriteString(paren(splunkHead(audit)) + " OR " + paren(splunkHead(runtime)))
		var ors, kv, ev, st, wh []string
		for i, k := range kinds {
			kv = append(kv, kcols[i]+"="+k)
		}
		for i, s := range steps {
			ors = append(ors, paren(s))
			ev = append(ev, fmt.Sprintf("ks_t%d=if(searchmatch(%s) AND %s==%s,_time,null())", i+1, dq(s), kindOf[i], E))
			st = append(st, fmt.Sprintf("min(ks_t%d) as ks_first%d", i+1, i+1))
			wh = append(wh, fmt.Sprintf("isnotnull(ks_first%d)", i+1))
		}
		for i := 1; i < n; i++ {
			wh = append(wh, fmt.Sprintf("ks_first%d<=ks_first%d", i, i+1))
		}
		wh = append(wh, fmt.Sprintf("ks_first%d-ks_first1<=%s", n, span))
		b.WriteString("\n| search " + strings.Join(ors, " OR "))
		b.WriteString("\n| eval " + strings.Join(kv, ", "))
		b.WriteString("\n| eval " + E + "=mvappend(" + strings.Join(kcols, ", ") + ")")
		b.WriteString("\n| mvexpand " + E)
		b.WriteString("\n| where isnotnull(" + E + ")")
		b.WriteString("\n| eval " + strings.Join(ev, ", "))
		b.WriteString("\n| stats " + strings.Join(st, " ") + " by " + E)
		b.WriteString("\n| where " + strings.Join(wh, " AND "))
		q.Query = b.String()
	case "esql":
		var b strings.Builder
		b.WriteString("FROM " + audit.Source["index"] + ", " + runtime.Source["index"])
		var ors, kv, ev, st, wh []string
		for i, k := range kinds {
			kv = append(kv, kcols[i]+" = "+k)
		}
		for i, s := range steps {
			ors = append(ors, paren(s))
			ev = append(ev, fmt.Sprintf("ks_t%d = CASE((%s) AND %s == %s, @timestamp, null)", i+1, s, kindOf[i], E))
			st = append(st, fmt.Sprintf("ks_first%d = MIN(ks_t%d)", i+1, i+1))
			wh = append(wh, fmt.Sprintf("ks_first%d IS NOT NULL", i+1))
		}
		for i := 1; i < n; i++ {
			wh = append(wh, fmt.Sprintf("ks_first%d <= ks_first%d", i, i+1))
		}
		wh = append(wh, fmt.Sprintf("DATE_DIFF(\"second\", ks_first1, ks_first%d) <= %s", n, span))
		// One row per entity key the event carries. Keys never contain "|"
		// (Kubernetes names), so a joined string split on it is safe and
		// does not depend on how MV functions treat nulls.
		ent := kcols[0]
		if len(kcols) > 1 {
			var parts []string
			for _, k := range kcols {
				parts = append(parts, "COALESCE("+k+", \"\")")
			}
			ent = "SPLIT(CONCAT(" + strings.Join(parts, ", \"|\", ") + "), \"|\")"
		}
		b.WriteString("\n| WHERE " + strings.Join(ors, " OR "))
		b.WriteString("\n| EVAL " + strings.Join(kv, ", "))
		b.WriteString("\n| EVAL " + E + " = " + ent)
		b.WriteString("\n| MV_EXPAND " + E)
		b.WriteString("\n| WHERE " + E + " IS NOT NULL AND " + E + " != \"\"")
		b.WriteString("\n| EVAL " + strings.Join(ev, ", "))
		b.WriteString("\n| STATS " + strings.Join(st, ", ") + " BY " + E)
		b.WriteString("\n| WHERE " + strings.Join(wh, " AND "))
		q.Query = b.String()
	case "kql":
		var b strings.Builder
		b.WriteString("union " + paren(kqlSource(audit)) + ", " + paren(kqlSource(runtime)))
		var ors, kv, sm, wh []string
		for i, k := range kinds {
			kv = append(kv, kcols[i]+" = "+k)
		}
		for i, s := range steps {
			ors = append(ors, paren(s))
			sm = append(sm, fmt.Sprintf("ks_first%d = minif(TimeGenerated, (%s) and %s == %s)", i+1, s, kindOf[i], E))
			wh = append(wh, fmt.Sprintf("isnotnull(ks_first%d)", i+1))
		}
		for i := 1; i < n; i++ {
			wh = append(wh, fmt.Sprintf("ks_first%d <= ks_first%d", i, i+1))
		}
		wh = append(wh, fmt.Sprintf("ks_first%d - ks_first1 <= %ss", n, span))
		b.WriteString("\n| where " + strings.Join(ors, " or "))
		b.WriteString("\n| extend " + strings.Join(kv, ", "))
		b.WriteString("\n| extend " + E + " = pack_array(" + strings.Join(kcols, ", ") + ")")
		b.WriteString("\n| mv-expand " + E + " to typeof(string)")
		b.WriteString("\n| where isnotempty(" + E + ")")
		b.WriteString("\n| summarize " + strings.Join(sm, ", ") + " by " + E)
		b.WriteString("\n| where " + strings.Join(wh, " and "))
		q.Query = b.String()
	default:
		return nil, fmt.Errorf("%s does not support language %q", target, lang)
	}
	q.Warnings = append(q.Warnings, em.warn()...)
	q.Warnings = append(q.Warnings,
		diag.Issue{Code: "W-CMP-004", Message: "the sequence uses the first occurrence of each step per workload inside the query window; schedule the search with a window of at least the timespan"},
		diag.Issue{Code: "W-CMP-005", Message: "audit and runtime events are joined on <namespace>/<workload>; workload names that differ only by a generated suffix are treated as one workload, and requests with legacy (secret-based) or TokenRequest tokens carry no pod name, so they cannot join"})
	for _, p := range []*profiles.Profile{audit, runtime} {
		if !p.Verified {
			q.Warnings = append(q.Warnings, diag.Issue{Code: "W-CMP-003", Message: "profile " + p.SIEM + "/" + p.Name + " is not verified against a live index yet: " + p.Note})
		}
	}
	for i := range q.Warnings {
		q.Warnings[i].RuleID = r.ID
	}
	return q, nil
}

func splunkHead(p *profiles.Profile) string {
	var head []string
	if v := p.Source["index"]; v != "" {
		head = append(head, "index="+v)
	}
	if v := p.Source["sourcetype"]; v != "" {
		head = append(head, "sourcetype="+dq(v))
	}
	return strings.Join(head, " ")
}

func kqlSource(p *profiles.Profile) string {
	s := p.Source["table"]
	if f := p.Source["filter"]; f != "" {
		s += " | where " + f
	}
	return s
}

// entityExpr returns the expression that computes one entity key in a target
// language; it is null (SPL, ES|QL) or "" (KQL) when a part is missing.
func entityExpr(lang, key string, prof *profiles.Profile) (string, error) {
	f := func(name string) (string, error) {
		fl, ok := fields.Lookup(name)
		if !ok {
			return "", fmt.Errorf("entity key %s: unknown field %s", key, name)
		}
		return prof.Field(fl), nil
	}
	var ns, name, user string
	var err error
	switch key {
	case fields.EntityObjectRef:
		if ns, err = f("objectRef.namespace"); err != nil {
			return "", err
		}
		if name, err = f("objectRef.name"); err != nil {
			return "", err
		}
	case fields.EntityRuntime:
		if ns, err = f("k8s.ns.name"); err != nil {
			return "", err
		}
		if name, err = f("k8s.pod.name"); err != nil {
			return "", err
		}
	case fields.EntityToken:
		if user, err = f("user.username"); err != nil {
			return "", err
		}
		name = podNameExpr(lang, prof)
	default:
		return "", fmt.Errorf("unknown entity key %s", key)
	}
	re1, re2 := dq(fields.GeneratedSuffix), dq(fields.OrdinalSuffix)
	pre, tail := dq(fields.SAPrefix), dq(fields.SATail)
	switch lang {
	case "spl":
		q := func(x string) string {
			if strings.HasPrefix(x, "mvindex(") {
				return x
			}
			return "'" + x + "'"
		}
		norm := "replace(replace(" + q(name) + ", " + re1 + ", \"\"), " + re2 + ", \"\")"
		if key == fields.EntityToken {
			u := q(user)
			return "if(match(" + u + ", " + pre + "), replace(replace(" + u + ", " + pre + ", \"\"), " + tail + ", \"\").\"/\"." + norm + ", null())", nil
		}
		return q(ns) + ".\"/\"." + norm, nil
	case "esql":
		norm := "REPLACE(REPLACE(" + name + ", " + re1 + ", \"\"), " + re2 + ", \"\")"
		if key == fields.EntityToken {
			return "CASE(STARTS_WITH(" + user + ", \"system:serviceaccount:\"), CONCAT(REPLACE(REPLACE(" + user + ", " + pre + ", \"\"), " + tail + ", \"\"), \"/\", " + norm + "), null)", nil
		}
		return "CONCAT(" + ns + ", \"/\", " + norm + ")", nil
	case "kql":
		norm := func(x string) string {
			return "replace_regex(replace_regex(" + x + ", " + re1 + ", \"\"), " + re2 + ", \"\")"
		}
		if key == fields.EntityToken {
			nsx := "replace_regex(replace_regex(" + user + ", " + pre + ", \"\"), " + tail + ", \"\")"
			return "iff(" + user + " startswith \"system:serviceaccount:\" and isnotempty(" + name + "), strcat(" + nsx + ", \"/\", " + norm(name) + "), \"\")", nil
		}
		return "iff(isnotempty(" + ns + ") and isnotempty(" + name + "), strcat(" + ns + ", \"/\", " + norm(name) + "), \"\")", nil
	}
	return "", fmt.Errorf("unsupported language %s", lang)
}

// podNameExpr reads the first user.extra pod-name value. The key holds dots
// and a slash, so each SIEM needs its own quoting. KQL tables that keep the
// whole event as JSON (AzureDiagnostics, a custom EKS table) read it below
// the profile's raw event; AKSAudit has a dynamic User column.
func podNameExpr(lang string, prof *profiles.Profile) string {
	switch lang {
	case "spl":
		return "mvindex('user.extra." + fields.PodNameExtra + "{}', 0)"
	case "esql":
		return "MV_FIRST(`kubernetes.audit.user.extra." + fields.PodNameExtra + "`)"
	}
	base := "User"
	if prof.RawEvent != "" {
		base = prof.RawEvent + ".user"
	}
	return "tostring(" + base + ".extra[" + dq(fields.PodNameExtra) + "][0])"
}
