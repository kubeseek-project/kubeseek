// Package validate is the gate every rule passes before compilation.
package validate

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/catalog"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/definition"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/diag"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/eval"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/fields"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/generate"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/ir"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/profiles"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/sigma"
)

// Context gives the validator what it needs to rebuild the base rule.
type Context struct {
	Definitions definition.Source
	Catalog     *catalog.Catalog
	Report      *definition.Report
	Targets     map[string]*profiles.Profile
	Strict      bool
	// Bundle holds the other rules of the bundle by id, so correlation rules
	// can be checked against the detections they reference.
	Bundle map[string]*sigma.Rule
}

// Result is the validation outcome for one rule.
type Result struct {
	RuleID             string       `json:"rule_id,omitempty"`
	Valid              bool         `json:"valid"`
	Errors             []diag.Issue `json:"errors"`
	Warnings           []diag.Issue `json:"warnings"`
	RequiredAuditLevel string       `json:"required_audit_level"`
}

var validStatus = map[string]bool{"experimental": true, "test": true, "stable": true, "deprecated": true, "unsupported": true}
var validLevel = map[string]bool{"informational": true, "low": true, "medium": true, "high": true, "critical": true}

var overclaim = []string{"compromised", "compromise confirmed", "confirmed attack", "attack detected", "breach", "침해", "공격 확인", "공격이 발생", "탈취됨"}

var (
	reJWT    = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}`)
	reB64    = regexp.MustCompile(`^[A-Za-z0-9+/=_-]{40,}$`)
	rePEM    = regexp.MustCompile(`-----BEGIN [A-Z ]+-----`)
	scopeSfx = "_scope"
)

// YAML validates a rule document.
func YAML(src string, ctx Context) (*sigma.Rule, Result) {
	r, issues := sigma.Parse([]byte(src))
	if r == nil {
		return nil, finish("", issues, ctx.Strict, "")
	}
	more, level := Rule(r, ctx)
	return r, finish(r.ID, append(issues, more...), ctx.Strict, level)
}

func finish(id string, issues []diag.Issue, strict bool, level string) Result {
	for i := range issues {
		if issues[i].RuleID == "" {
			issues[i].RuleID = id
		}
		if strict && strings.HasPrefix(issues[i].Code, "W-SEM-") {
			issues[i].Code = "E-" + strings.TrimPrefix(issues[i].Code, "W-")
		}
	}
	errs, warns := diag.Split(issues)
	if level == "" {
		level = "Metadata"
	}
	return Result{RuleID: id, Valid: len(errs) == 0, Errors: errs, Warnings: warns, RequiredAuditLevel: level}
}

// Rule runs every semantic check on a parsed rule and returns the issues plus
// the minimum audit level the rule needs.
func Rule(r *sigma.Rule, ctx Context) ([]diag.Issue, string) {
	var out []diag.Issue
	add := func(code, path, msg, sugg string) {
		out = append(out, diag.Issue{Code: code, Path: path, Message: msg, Suggestion: sugg})
	}
	if r.ID != "" && !sigma.IsUUID(r.ID) {
		add("E-STR-005", "id", "id must be a UUID", "")
	}
	if r.Date != "" && !dateOK(r.Date) {
		add("E-STR-006", "date", "date must be YYYY-MM-DD", strings.ReplaceAll(r.Date, "/", "-"))
	}
	if r.Modified != "" && !dateOK(r.Modified) {
		add("E-STR-006", "modified", "modified must be YYYY-MM-DD", "")
	}
	if r.Status != "" && !validStatus[r.Status] {
		add("E-STR-002", "status", "unknown status "+r.Status, "experimental")
	}
	if r.Level != "" && !validLevel[r.Level] {
		add("E-STR-002", "level", "unknown level "+r.Level, "")
	}
	for _, k := range r.ExtraKeys {
		add("W-STR-007", k, "unknown top-level key is ignored by KubeSeek", "")
	}
	// SIEM packages write the title on one line (a Splunk stanza header);
	// a line break there would inject settings into the package.
	if sigma.HasControl(r.Title, false) {
		add("E-STR-008", "title", "title must be one line without control characters", "")
	}
	if sigma.HasControl(r.Description, true) {
		add("E-STR-008", "description", "description must not contain control characters other than line breaks and tabs", "")
	}
	if r.IsCorrelation() {
		return append(out, correlation(r, ctx)...), "Metadata"
	}
	tel, okLS := fields.LogsourceTelemetry(r.Logsource.Category, r.Logsource.Product, r.Logsource.Service)
	if !okLS {
		add("E-SUB-004", "logsource", "supported logsources: product=kubernetes service=audit (category application), or product=linux service=falco (category "+strings.Join(fields.RuntimeCategories, ", ")+")", "")
	}

	// condition
	var expr sigma.Expr
	if r.Detection.Condition != "" {
		e, err := sigma.ParseCondition(r.Detection.Condition)
		if err != nil {
			code := "E-STR-003"
			if strings.Contains(err.Error(), "aggregation") {
				code = "E-SUB-003"
			}
			add(code, "detection.condition", err.Error(), "")
		} else if x, err := sigma.Expand(e, r.Detection.Names()); err != nil {
			add("E-STR-003", "detection.condition", err.Error(), strings.Join(r.Detection.Names(), ", "))
		} else {
			expr = x
			used := map[string]bool{}
			for _, n := range sigma.Refs(x) {
				used[n] = true
			}
			for _, n := range r.Detection.Names() {
				if !used[n] {
					add("W-STR-004", "detection."+n, "detection item is not used by the condition", "")
				}
			}
		}
	}

	// fields
	level := "Metadata"
	for _, it := range r.Detection.Items {
		if len(it.Matches) == 0 {
			add("E-SUB-002", "detection."+it.Name, "empty detection item", "")
		}
		for _, m := range it.Matches {
			p := "detection." + it.Name + "." + m.Key()
			f, ok := fields.Lookup(m.Field)
			if !ok || f.Tel() != tel {
				add("E-FLD-001", p, "field is not in the "+fields.ProfileName(tel)+" profile", fields.SuggestFor(m.Field, tel))
				continue
			}
			if fields.LevelRank(f.AuditLevel) > fields.LevelRank(level) {
				level = f.AuditLevel
			}
			if f.AuditLevel == "Request" {
				add("W-FLD-003", p, "field is only recorded at Request audit level or higher", "")
			}
			checkTypes(m, f, p, add)
		}
	}

	// semantics
	if r.Status == "stable" || r.Status == "test" {
		add("W-SEM-002", "status", "automatically generated rules stay experimental; promote with 'kubeseek siem promote'", "experimental")
	}
	if r.Level == "critical" {
		add("W-SEM-002", "level", "KubeSeek never assigns critical automatically", "high")
	}
	text := strings.ToLower(r.Title + " " + r.Description)
	for _, w := range overclaim {
		if strings.Contains(text, strings.ToLower(w)) {
			add("W-SEM-003", "description", fmt.Sprintf("wording %q claims a confirmed compromise; KubeSeek paths are configuration inferences (execution_verified=false)", w), "use 'observes'")
			break
		}
	}
	for _, it := range r.Detection.Items {
		for _, m := range it.Matches {
			for _, v := range m.Values {
				if v.Kind != sigma.VString {
					continue
				}
				if reJWT.MatchString(v.S) || rePEM.MatchString(v.S) || reB64.MatchString(v.S) {
					add("E-SEM-008", "detection."+it.Name+"."+m.Key(), "value looks like a token, key or encoded secret; rules may only carry metadata", "")
				}
				if (strings.HasPrefix(it.Name, "filter") || negated(expr, it.Name)) && v.S == "*" && m.Op() == "" {
					add("E-SEM-006", "detection."+it.Name+"."+m.Key(), "a filter matching '*' disables the rule", "")
				}
			}
		}
	}

	if k := r.KubeSeek; k != nil {
		if k.ExecutionVerified {
			add("E-SEM-010", "kubeseek.execution_verified", "execution_verified must stay false", "false")
		}
		if len(k.SignalIDs) > 0 {
			want := sigma.RuleID("detection", k.ScenarioID, k.PathID, k.SignalIDs)
			if r.ID != want {
				add("E-SEM-001", "id", "rule id does not match its lineage; ids must not change during tuning", want)
			}
		}
		cap := generate.LevelCap(k.EvaluationStatus, k.MappingSource)
		if r.Level != "" && validLevel[r.Level] && sigma.LevelRank(r.Level) > sigma.LevelRank(cap) {
			add("E-SEM-004", "level", fmt.Sprintf("level %s exceeds the cap %s for a %s path", r.Level, cap, k.EvaluationStatus), cap)
		}
		if expr != nil {
			for _, it := range r.Detection.Items {
				if !negated(expr, it.Name) {
					continue
				}
				for _, m := range it.Matches {
					if m.Field != "user.username" {
						continue
					}
					for _, v := range m.Values {
						for _, s := range k.Subjects {
							if fieldValueMatches(m, v, s) {
								add("W-SEM-007", "detection."+it.Name, fmt.Sprintf("filter excludes %s, an identity on the attack path; the rule cannot fire for this path", s), "narrow the filter")
							}
						}
					}
				}
			}
		}
		if expr != nil && ctx.Definitions != nil && ctx.Catalog != nil && tel == fields.Audit {
			out = append(out, checkWeakening(r, expr, ctx)...)
		}
	}

	if expr != nil && len(ctx.Targets) > 0 {
		verbs := map[string]bool{}
		for _, it := range r.Detection.Items {
			for _, m := range it.Matches {
				if m.Field == "verb" && !negated(expr, it.Name) {
					for _, v := range m.Values {
						verbs[v.Str()] = true
					}
				}
			}
		}
		names := make([]string, 0, len(ctx.Targets))
		for n := range ctx.Targets {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			p := ctx.Targets[n]
			for _, ex := range p.ExcludedVerbs {
				if verbs[ex] {
					add("W-OBS-001", "detection", fmt.Sprintf("%s/%s does not contain %s events; that part of the rule can never match there", p.SIEM, p.Name, ex), "use the AKSAudit profile")
				}
			}
		}
	}
	return out, level
}

func checkTypes(m sigma.FieldMatch, f fields.Field, p string, add func(code, path, msg, sugg string)) {
	op := m.Op()
	switch op {
	case "exists":
		if len(m.Values) != 1 || m.Values[0].Kind != sigma.VBool {
			add("E-FLD-002", p, "exists takes a single true/false", "")
		}
		return
	case "cidr":
		if f.Name != "sourceIPs" && f.CIDRExpr == "" {
			add("E-FLD-002", p, "cidr only applies to address fields (sourceIPs, fd.sip)", "")
		}
		return
	case "contains", "startswith", "endswith":
		if f.Type == fields.Int || f.Type == fields.Bool {
			add("E-FLD-002", p, op+" only applies to string fields", "")
		}
		for _, v := range m.Values {
			if v.Kind != sigma.VString {
				add("E-FLD-002", p, op+" needs string values", "")
			}
		}
		return
	}
	for _, v := range m.Values {
		switch f.Type {
		case fields.Int:
			if v.Kind != sigma.VInt {
				add("E-FLD-002", p, "value must be an integer", strings.Trim(v.Str(), "'\""))
			}
		case fields.Bool:
			if v.Kind != sigma.VBool {
				add("E-FLD-002", p, "value must be true or false", "")
			}
		default:
			if v.Kind == sigma.VBool {
				add("E-FLD-002", p, "value must be a string", "")
			}
		}
	}
}

func fieldValueMatches(m sigma.FieldMatch, v sigma.Value, subject string) bool {
	ev := map[string]any{"user": map[string]any{"username": subject}}
	fm := sigma.FieldMatch{Field: m.Field, Modifiers: m.Modifiers, Values: []sigma.Value{v}}
	r := &sigma.Rule{Detection: sigma.Detection{Items: []sigma.Item{{Name: "x", Matches: []sigma.FieldMatch{fm}}}, Condition: "x"}}
	c, err := eval.Compile(r)
	if err != nil {
		return false
	}
	return c.Match(ev).Matched
}

func negated(expr sigma.Expr, name string) bool {
	if expr == nil {
		return false
	}
	return sigma.NegatedRefs(expr)[name]
}

// checkWeakening rebuilds the base rule from lineage and proves that the
// tuned rule only narrows it (E-SEM-005): every base item survives unchanged
// and, for every truth assignment, tuned => base.
func checkWeakening(r *sigma.Rule, expr sigma.Expr, ctx Context) []diag.Issue {
	k := r.KubeSeek
	issue := func(code, msg string) []diag.Issue {
		return []diag.Issue{{Code: code, Path: "detection", Message: msg}}
	}
	def, err := ctx.Definitions.Get(k.ScenarioID)
	if err != nil {
		return issue("W-SEM-009", "cannot rebuild the base rule: "+err.Error())
	}
	x, err := ir.Extract(ctx.Catalog, def, k.PathID, ir.Options{Report: reportFor(ctx.Report, k)})
	if err != nil {
		return issue("W-SEM-009", "cannot rebuild the base rule: "+err.Error())
	}
	var sigs []*ir.Signal
	for _, id := range k.SignalIDs {
		s, ok := x.Signal(id)
		if !ok {
			for _, g := range x.CoverageGaps {
				if strings.HasSuffix(id, "-"+g.Action) && strings.Contains(id, "-"+g.StepID+"-") {
					return issue("E-OBS-002", fmt.Sprintf("signal %s is %s: %s", id, g.Observability, g.Reason))
				}
			}
			return issue("E-SEM-001", "lineage names unknown signal "+id)
		}
		sigs = append(sigs, s)
	}
	base := generate.BuildRule(x, sigs, generate.Request{ScopeToClusterContext: k.Scoped, IncludeDenied: k.IncludeDenied}, k.Grouping, r.Date)
	bc, err := eval.Compile(base)
	if err != nil {
		return issue("W-SEM-009", "base rule does not compile: "+err.Error())
	}
	tuned := map[string]string{}
	for _, it := range r.Detection.Items {
		tuned[it.Name] = itemKey(it)
	}
	var out []diag.Issue
	for _, it := range base.Detection.Items {
		if strings.HasSuffix(it.Name, scopeSfx) {
			continue
		}
		got, ok := tuned[it.Name]
		if !ok {
			out = append(out, diag.Issue{Code: "E-SEM-005", Path: "detection." + it.Name, Message: "a detection item of the generated rule was removed"})
			continue
		}
		if got != itemKey(it) {
			out = append(out, diag.Issue{Code: "E-SEM-005", Path: "detection." + it.Name, Message: "a detection item of the generated rule was changed; add filters instead of editing selections"})
		}
	}
	if len(out) > 0 {
		return out
	}
	names := r.Detection.Names()
	if len(names) > 16 {
		return issue("W-SEM-009", "too many detection items to prove the condition only narrows the base rule")
	}
	for mask := 0; mask < 1<<len(names); mask++ {
		hit := map[string]bool{}
		for i, n := range names {
			hit[n] = mask&(1<<i) != 0
		}
		if !evalExpr(expr, hit) {
			continue
		}
		bh := map[string]bool{}
		for _, it := range base.Detection.Items {
			if strings.HasSuffix(it.Name, scopeSfx) {
				bh[it.Name] = true
				continue
			}
			bh[it.Name] = hit[it.Name]
		}
		if !evalExpr(bc.Expr, bh) {
			return issue("E-SEM-005", "the condition matches events the generated rule would not; filters may only narrow it (keep the base condition and add 'and not 1 of filter_*')")
		}
	}
	return nil
}

func reportFor(r *definition.Report, k *sigma.Lineage) *definition.Report {
	if r == nil {
		return nil
	}
	if _, ok := r.Find(k.ScenarioID, k.PathID); !ok {
		return nil
	}
	return r
}

func itemKey(it sigma.Item) string {
	var parts []string
	for _, m := range it.Matches {
		var vs []string
		for _, v := range m.Values {
			vs = append(vs, fmt.Sprintf("%d:%s", v.Kind, v.Str()))
		}
		parts = append(parts, m.Key()+"="+strings.Join(vs, ","))
	}
	sort.Strings(parts)
	return strings.Join(parts, ";")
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

func dateOK(s string) bool {
	if len(s) != 10 || s[4] != '-' || s[7] != '-' {
		return false
	}
	for i, c := range s {
		if i != 4 && i != 7 && (c < '0' || c > '9') {
			return false
		}
	}
	return true
}

var corrGroupBy = map[string]bool{"user.username": true, "sourceIPs": true, "objectRef.namespace": true, "userAgent": true}

func correlation(r *sigma.Rule, ctx Context) []diag.Issue {
	var out []diag.Issue
	add := func(code, path, msg, sugg string) {
		out = append(out, diag.Issue{Code: code, Path: path, Message: msg, Suggestion: sugg})
	}
	c := r.Correlation
	if c.Type != "temporal_ordered" {
		add("E-COR-001", "correlation.type", "only temporal_ordered correlations are supported", "temporal_ordered")
	}
	if len(c.Rules) < 2 {
		add("E-COR-002", "correlation.rules", "a sequence needs at least two rules", "")
	}
	for i, id := range c.Rules {
		if !sigma.IsUUID(id) {
			add("E-COR-002", fmt.Sprintf("correlation.rules[%d]", i), "rules are referenced by id", "")
			continue
		}
		if ctx.Bundle != nil {
			if br, ok := ctx.Bundle[id]; !ok || br.IsCorrelation() {
				add("E-COR-002", fmt.Sprintf("correlation.rules[%d]", i), "referenced detection rule "+id+" is not in the bundle", "")
			}
		}
	}
	if len(c.GroupBy) == 0 {
		add("E-COR-003", "correlation.group-by", "group-by is required so steps are joined per identity", "user.username")
	}
	for _, g := range c.GroupBy {
		if al, ok := c.Aliases[g]; ok {
			out = append(out, aliasIssues(c, g, al, ctx)...)
			continue
		}
		if !corrGroupBy[g] {
			add("E-COR-003", "correlation.group-by", "cannot group by "+g, "user.username")
		}
	}
	for a := range c.Aliases {
		used := false
		for _, g := range c.GroupBy {
			used = used || g == a
		}
		if !used {
			add("W-COR-006", "correlation.aliases."+a, "alias is not used in group-by", "")
		}
	}
	if _, ok := generate.SpanSeconds(c.Timespan); !ok {
		add("E-COR-004", "correlation.timespan", "timespan must look like 30m, 2h or 1d (max 7d)", "30m")
	}
	if r.Status == "stable" || r.Status == "test" {
		add("W-SEM-002", "status", "automatically generated rules stay experimental", "experimental")
	}
	if r.Level == "critical" {
		add("W-SEM-002", "level", "KubeSeek never assigns critical automatically", "high")
	}
	text := strings.ToLower(r.Title + " " + r.Description)
	for _, w := range overclaim {
		if strings.Contains(text, strings.ToLower(w)) {
			add("W-SEM-003", "description", fmt.Sprintf("wording %q claims a confirmed compromise", w), "use 'observes'")
			break
		}
	}
	if k := r.KubeSeek; k != nil {
		if k.ExecutionVerified {
			add("E-SEM-010", "kubeseek.execution_verified", "execution_verified must stay false", "false")
		}
		// Workload chains derive their id from steps and referenced rules
		// (chain.RuleID); identity sequences from their signals.
		if want := sigma.RuleID("correlation", k.ScenarioID, k.PathID, k.SignalIDs); k.Grouping != "chain" && len(k.SignalIDs) > 0 && r.ID != want {
			add("E-SEM-001", "id", "rule id does not match its lineage", want)
		}
		cap := generate.LevelCap(k.EvaluationStatus, k.MappingSource)
		if validLevel[r.Level] && sigma.LevelRank(r.Level) > sigma.LevelRank(cap) {
			add("E-SEM-004", "level", "level exceeds the cap "+cap, cap)
		}
	}
	return out
}

// aliasIssues checks a group-by alias of a chain rule: every referenced rule
// must name a workload entity key that is defined on that rule's telemetry.
func aliasIssues(c *sigma.Correlation, alias string, al map[string]string, ctx Context) []diag.Issue {
	var out []diag.Issue
	add := func(code, path, msg, sugg string) {
		out = append(out, diag.Issue{Code: code, Path: path, Message: msg, Suggestion: sugg})
	}
	base := "correlation.aliases." + alias
	for _, id := range c.Rules {
		f, ok := al[id]
		if !ok {
			add("E-COR-005", base, "alias has no field for referenced rule "+id, fields.EntityRuntime)
			continue
		}
		tel, isEntity := fields.EntityTelemetry[f]
		if !isEntity {
			add("E-COR-005", base+"."+id, "alias fields must be KubeSeek workload entity keys ("+fields.EntityObjectRef+", "+fields.EntityToken+", "+fields.EntityRuntime+"), got "+f, fields.EntityRuntime)
			continue
		}
		if ctx.Bundle == nil {
			continue
		}
		br, ok := ctx.Bundle[id]
		if !ok || br.IsCorrelation() {
			continue // reported as E-COR-002
		}
		rt, okLS := fields.LogsourceTelemetry(br.Logsource.Category, br.Logsource.Product, br.Logsource.Service)
		if okLS && rt != tel {
			add("E-COR-005", base+"."+id, "entity key "+f+" is defined on "+tel+" events, but rule "+id+" reads "+rt+" events", "")
		}
	}
	for id := range al {
		found := false
		for _, r := range c.Rules {
			found = found || r == id
		}
		if !found {
			add("E-COR-005", base+"."+id, "alias names a rule the correlation does not reference", "")
		}
	}
	return out
}
