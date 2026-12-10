// Package generate turns Detection IR signals into deterministic Sigma
// drafts and rule bundles.
package generate

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/catalog"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/ir"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/sigma"
	"github.com/kubeseek-project/kubeseek/mcp/internal/version"
)

// BundleFormat is the rule bundle format id.
const BundleFormat = "kubeseek.rule-bundle.v1"

// Request asks for a draft.
type Request struct {
	SignalIDs             []string `json:"signal_ids,omitempty"`
	Grouping              string   `json:"grouping,omitempty"` // per_signal | any_step | sequence
	Timespan              string   `json:"timespan,omitempty"` // sequence window, default 30m
	ScopeToClusterContext bool     `json:"scope_to_cluster_context,omitempty"`
	IncludeDenied         bool     `json:"include_denied,omitempty"`
	AllowNonTrue          bool     `json:"allow_non_true,omitempty"`
	RuleDate              string   `json:"rule_date,omitempty"`
}

// HintOut is a tuning hint attached to a rule.
type HintOut struct {
	RuleID string `json:"rule_id"`
	catalog.Hint
}

// BundleRule is one rule in a bundle.
type BundleRule struct {
	RuleID          string              `json:"rule_id"`
	Kind            string              `json:"kind"`
	SignalIDs       []string            `json:"signal_ids"`
	SigmaYAML       string              `json:"sigma_yaml"`
	SHA256          string              `json:"sha256"`
	BaseSHA256      string              `json:"base_sha256"`
	Tuned           bool                `json:"tuned"`
	LevelCap        string              `json:"level_cap"`
	ScopeCandidates map[string][]string `json:"scope_candidates,omitempty"`
	Patches         []string            `json:"patch_sha256,omitempty"`
}

// Lineage is the bundle-level provenance.
type Lineage struct {
	ScenarioID         string  `json:"scenario_id"`
	DefinitionRef      string  `json:"definition_ref,omitempty"`
	DefinitionFile     string  `json:"definition_file"`
	ScenarioFileSHA256 string  `json:"scenario_file_sha256"`
	PathID             string  `json:"path_id"`
	EvaluationStatus   string  `json:"evaluation_status"`
	ExecutionVerified  bool    `json:"execution_verified"`
	ReportSHA256       *string `json:"report_sha256"`
	GeneratorVersion   string  `json:"generator_version"`
	CatalogVersion     string  `json:"catalog_version"`
}

// Bundle is the unit tools exchange (stateless: always returned whole).
type Bundle struct {
	Format       string       `json:"format"`
	BundleID     string       `json:"bundle_id"`
	Grouping     string       `json:"grouping"`
	Rules        []BundleRule `json:"rules"`
	CoverageGaps []ir.Gap     `json:"coverage_gaps"`
	Lineage      Lineage      `json:"lineage"`
	TuningHints  []HintOut    `json:"tuning_hints"`
	Baseline     []Baseline   `json:"baseline_filters,omitempty"`
	Notes        []string     `json:"notes,omitempty"`
}

// Baseline records how an organisation baseline filter was handled.
type Baseline struct {
	Name    string `json:"name"`
	Applied bool   `json:"applied"`
	Reason  string `json:"reason,omitempty"`
}

// LevelCap returns the highest level allowed for a verdict.
func LevelCap(status, mappingSource string) string {
	c := "medium"
	switch status {
	case "TRUE":
		c = "high"
	case "UNKNOWN", "NONE":
		c = "medium"
	case "FALSE":
		c = "low"
	}
	if mappingSource == "ai" {
		c = sigma.MinLevel(c, "medium")
	}
	return c
}

// Draft builds a bundle from IR.
func Draft(x *ir.IR, req Request) (*Bundle, error) {
	grouping := req.Grouping
	if grouping == "" {
		grouping = "per_signal"
	}
	if grouping != "per_signal" && grouping != "any_step" && grouping != "sequence" {
		return nil, fmt.Errorf("grouping must be per_signal, any_step or sequence")
	}
	if req.Timespan == "" {
		req.Timespan = "30m"
	}
	if !validSpan(req.Timespan) {
		return nil, fmt.Errorf("timespan must look like 30m, 2h or 1d (max 7d)")
	}
	st := x.Evaluation.Status
	if (st == "FALSE" || st == "UNKNOWN") && !req.AllowNonTrue {
		return nil, fmt.Errorf("path %s/%s is %s; set allow_non_true to draft a low-severity hunting rule anyway", x.Source.ScenarioID, x.Source.PathID, st)
	}
	date := req.RuleDate
	if date == "" {
		return nil, fmt.Errorf("rule_date (YYYY-MM-DD) is required: engine definitions carry no update date and the generator never uses the current time")
	}
	if !validDate(date) {
		return nil, fmt.Errorf("rule_date must be YYYY-MM-DD")
	}
	var sigs []*ir.Signal
	if len(req.SignalIDs) == 0 {
		sigs = x.Signals
	} else {
		for _, id := range req.SignalIDs {
			s, ok := x.Signal(id)
			if !ok {
				return nil, fmt.Errorf("unknown signal %q", id)
			}
			sigs = append(sigs, s)
		}
	}
	if len(sigs) == 0 {
		return nil, fmt.Errorf("path %s/%s has no observable step; see coverage_gaps", x.Source.ScenarioID, x.Source.PathID)
	}
	b := &Bundle{
		Format: BundleFormat, Grouping: grouping, Rules: []BundleRule{}, CoverageGaps: x.CoverageGaps,
		TuningHints: []HintOut{},
		Lineage: Lineage{
			ScenarioID: x.Source.ScenarioID, DefinitionRef: x.Source.DefinitionRef, DefinitionFile: x.Source.DefinitionFile,
			ScenarioFileSHA256: x.Source.ScenarioFileSHA256, PathID: x.Source.PathID,
			EvaluationStatus: st, ExecutionVerified: false, ReportSHA256: x.Source.ReportSHA256,
			GeneratorVersion: version.Generator, CatalogVersion: x.CatalogVersion,
		},
	}
	cap := LevelCap(st, "")
	var groups [][]*ir.Signal
	if grouping == "per_signal" || grouping == "sequence" {
		for _, s := range sigs {
			groups = append(groups, []*ir.Signal{s})
		}
	} else {
		groups = [][]*ir.Signal{sigs}
	}
	for _, g := range groups {
		r := BuildRule(x, g, req, grouping, date)
		y := sigma.Emit(r)
		sha := sigma.SHA256(y)
		br := BundleRule{
			RuleID: r.ID, Kind: "detection", SigmaYAML: y, SHA256: sha, BaseSHA256: sha, LevelCap: cap,
			ScopeCandidates: map[string][]string{},
		}
		for _, s := range g {
			br.SignalIDs = append(br.SignalIDs, s.SignalID)
			for k, v := range s.ScopeCandidates {
				br.ScopeCandidates[k] = sigma.SortedUnique(append(br.ScopeCandidates[k], v...))
			}
			for _, h := range s.TuningHints {
				b.TuningHints = append(b.TuningHints, HintOut{RuleID: r.ID, Hint: h})
			}
		}
		b.Rules = append(b.Rules, br)
	}
	if grouping == "sequence" {
		segs, notes := Segments(x, sigs, ChangesIdentity(x))
		byID := map[string]string{}
		for _, r := range b.Rules {
			byID[r.SignalIDs[0]] = r.RuleID
		}
		for _, seg := range segs {
			cr := BuildCorrelation(x, seg, byID, req, date)
			y := sigma.Emit(cr)
			sha := sigma.SHA256(y)
			var sids []string
			for _, s := range seg {
				sids = append(sids, s.SignalID)
			}
			b.Rules = append(b.Rules, BundleRule{RuleID: cr.ID, Kind: "correlation", SignalIDs: sids, SigmaYAML: y, SHA256: sha, BaseSHA256: sha, LevelCap: cap})
		}
		b.Notes = append(b.Notes, notes...)
	}
	var ids []string
	for _, r := range b.Rules {
		ids = append(ids, r.RuleID)
	}
	sort.Strings(ids)
	b.BundleID = sigma.UUIDv5(sigma.NamespaceKubeSeek, "bundle|"+x.Source.ScenarioID+"|"+x.Source.PathID+"|"+grouping+"|"+strings.Join(ids, ","))
	return b, nil
}

func itemPrefix(s *ir.Signal) string { return "sel_" + s.StepID + "_" + s.Action }

// signalItems returns detection items and the condition fragment for one signal.
func signalItems(s *ir.Signal, req Request) ([]sigma.Item, string) {
	p := itemPrefix(s)
	items := []sigma.Item{{Name: p, Matches: cloneMatches(s.Match)}}
	cond := []string{p}
	if len(s.AltM) > 0 {
		items = append(items, sigma.Item{Name: p + "_apply", Matches: cloneMatches(s.AltM)})
		cond = []string{"(" + p + " or " + p + "_apply)"}
	}
	if len(s.OutcomeM) > 0 && !req.IncludeDenied {
		items = append(items, sigma.Item{Name: p + "_ok", Matches: cloneMatches(s.OutcomeM)})
		cond = append(cond, p+"_ok")
	}
	if len(s.AnyOfM) > 0 {
		for _, a := range s.AnyOfM {
			items = append(items, sigma.Item{Name: p + "_any_" + a.Name, Matches: cloneMatches(a.Matches)})
		}
		cond = append(cond, "1 of "+p+"_any_*")
	}
	if req.ScopeToClusterContext {
		if ns := s.ScopeCandidates["objectRef.namespace"]; len(ns) > 0 {
			var vals []sigma.Value
			for _, n := range ns {
				vals = append(vals, sigma.S(n))
			}
			items = append(items, sigma.Item{Name: p + "_scope", Matches: []sigma.FieldMatch{{Field: "objectRef.namespace", Values: vals}}})
			cond = append(cond, p+"_scope")
		}
	}
	return items, strings.Join(cond, " and ")
}

func cloneMatches(ms []sigma.FieldMatch) []sigma.FieldMatch {
	out := make([]sigma.FieldMatch, len(ms))
	for i, m := range ms {
		out[i] = sigma.FieldMatch{Field: m.Field, Modifiers: append([]string(nil), m.Modifiers...), Values: append([]sigma.Value(nil), m.Values...)}
	}
	return out
}

// BuildRule builds the (untuned) rule for a group of signals. It is exported so
// the validator can rebuild the base rule from lineage (E-SEM-005).
func BuildRule(x *ir.IR, g []*ir.Signal, req Request, grouping, date string) *sigma.Rule {
	var ids []string
	for _, s := range g {
		ids = append(ids, s.SignalID)
	}
	cap := LevelCap(x.Evaluation.Status, "")
	r := &sigma.Rule{
		ID:         sigma.RuleID("detection", x.Source.ScenarioID, x.Source.PathID, ids),
		Status:     "experimental",
		References: []string{"kubeseek://scenarios/" + x.Source.ScenarioID + "/paths/" + x.Source.PathID},
		Author:     "KubeSeek sigma generator " + version.Generator,
		Date:       date,
		Logsource:  sigma.Logsource{Category: "application", Product: "kubernetes", Service: "audit"},
		Fields:     []string{"user.username", "sourceIPs", "verb", "objectRef.resource", "objectRef.namespace", "objectRef.name", "userAgent"},
	}
	where := x.Source.ScenarioID + "/" + x.Source.PathID
	var conds []string
	level := ""
	var tags, fps []string
	for _, s := range g {
		items, c := signalItems(s, req)
		r.Detection.Items = append(r.Detection.Items, items...)
		conds = append(conds, c)
		if sigma.LevelRank(s.DefaultLevel) > sigma.LevelRank(level) {
			level = s.DefaultLevel
		}
		tags = append(tags, s.AttackTags...)
		fps = append(fps, s.FalsePositives...)
	}
	if len(g) == 1 {
		s := g[0]
		r.Title = s.Title + " on KubeSeek Attack Path (" + where + ")"
		r.Description = fmt.Sprintf("Observes step %s (%s) of KubeSeek scenario %s path %s (%s). "+
			"The scenario engine found this path reachable from cluster configuration; this rule watches for the runtime behaviour and does not confirm a compromise.",
			s.StepID, s.Action, x.Source.ScenarioID, x.Source.PathID, x.ScenarioTitle)
		r.Detection.Condition = conds[0]
	} else {
		r.Title = "KubeSeek Attack Path Activity (" + where + ")"
		var steps []string
		for _, s := range g {
			steps = append(steps, s.StepID+" "+s.Action)
		}
		r.Description = fmt.Sprintf("Observes any audited step (%s) of KubeSeek scenario %s path %s (%s). "+
			"The scenario engine found this path reachable from cluster configuration; this rule watches for the runtime behaviour and does not confirm a compromise.",
			strings.Join(steps, ", "), x.Source.ScenarioID, x.Source.PathID, x.ScenarioTitle)
		for i := range conds {
			conds[i] = "(" + conds[i] + ")"
		}
		r.Detection.Condition = strings.Join(conds, " or ")
	}
	r.Level = sigma.MinLevel(level, cap)
	if len(g) > 1 {
		tags = append(tags, x.ScenarioAttackTags...)
	}
	r.Tags = uniqueKeepOrder(tags)
	r.FalsePositives = uniqueKeepOrder(fps)
	var subjects []string
	for _, s := range x.ClusterContext.Subjects {
		subjects = append(subjects, s.Username)
	}
	r.KubeSeek = &sigma.Lineage{
		DefinitionRef:     x.Source.DefinitionRef,
		ScenarioID:        x.Source.ScenarioID,
		PathID:            x.Source.PathID,
		SignalIDs:         ids,
		EvaluationStatus:  x.Evaluation.Status,
		ExecutionVerified: false,
		GeneratorVersion:  version.Generator,
		Grouping:          grouping,
		Scoped:            req.ScopeToClusterContext,
		IncludeDenied:     req.IncludeDenied,
		MappingSource:     "catalog",
		Subjects:          sigma.SortedUnique(subjects),
	}
	if r.KubeSeek.DefinitionRef == "" {
		r.KubeSeek.DefinitionRef = x.Source.DefinitionFile
	}
	return r
}

func uniqueKeepOrder(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func validDate(s string) bool {
	if len(s) != 10 || s[4] != '-' || s[7] != '-' {
		return false
	}
	for i, c := range s {
		if i == 4 || i == 7 {
			continue
		}
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// ChangesIdentityFunc reports whether the step with this id switches the
// identity that later API requests use.
type ChangesIdentityFunc func(stepID string) bool

// ChangesIdentity derives the identity-switch steps from the IR's gaps and
// signals (use_token_for_api and friends are coverage gaps, so they are
// recorded there).
func ChangesIdentity(x *ir.IR) ChangesIdentityFunc {
	m := map[string]bool{}
	for _, s := range x.IdentitySwitches {
		m[s] = true
	}
	return func(id string) bool { return m[id] }
}

// Segments splits a path's signals into runs that share one identity.
// Only runs with two or more signals become correlation rules.
func Segments(x *ir.IR, sigs []*ir.Signal, switches ChangesIdentityFunc) ([][]*ir.Signal, []string) {
	inSigs := map[string]*ir.Signal{}
	for _, s := range sigs {
		inSigs[s.StepID] = s
	}
	var segs [][]*ir.Signal
	var cur []*ir.Signal
	var notes []string
	flush := func(reason string) {
		if len(cur) >= 2 {
			segs = append(segs, cur)
		} else if len(cur) == 1 && reason != "" {
			notes = append(notes, fmt.Sprintf("step %s (%s) stands alone in its identity segment (%s); it keeps its per-step rule but gets no sequence rule", cur[0].StepID, cur[0].Action, reason))
		}
		cur = nil
	}
	for _, st := range x.StepOrder {
		if switches(st) {
			flush("the identity changes at step " + st)
			continue
		}
		if s, ok := inSigs[st]; ok {
			if n := len(cur); n > 0 && SameSignature(cur[n-1], s) {
				// One audit event satisfies both steps, so the pair adds no
				// ordering evidence; keep the earlier step only.
				notes = append(notes, fmt.Sprintf("step %s (%s) has the same audit signature as step %s (%s); they are one step in the sequence rule", s.StepID, s.Action, cur[n-1].StepID, cur[n-1].Action))
				continue
			}
			cur = append(cur, s)
		}
	}
	flush("no further observable step with the same identity")
	if len(segs) == 0 {
		notes = append(notes, "no two observable steps share an identity, so no sequence rule was generated")
	}
	return segs, notes
}

// BuildCorrelation builds a temporal_ordered correlation over per-step rules.
func BuildCorrelation(x *ir.IR, seg []*ir.Signal, ruleBySignal map[string]string, req Request, date string) *sigma.Rule {
	var ids, refs, steps []string
	level := ""
	var tags []string
	for _, s := range seg {
		ids = append(ids, s.SignalID)
		refs = append(refs, ruleBySignal[s.SignalID])
		steps = append(steps, s.StepID+" "+s.Action)
		if sigma.LevelRank(s.DefaultLevel) > sigma.LevelRank(level) {
			level = s.DefaultLevel
		}
		tags = append(tags, s.AttackTags...)
	}
	tags = append(tags, x.ScenarioAttackTags...)
	where := x.Source.ScenarioID + "/" + x.Source.PathID
	r := &sigma.Rule{
		ID:     sigma.RuleID("correlation", x.Source.ScenarioID, x.Source.PathID, ids),
		Title:  "KubeSeek Attack Path Sequence (" + where + ", " + seg[0].StepID + "-" + seg[len(seg)-1].StepID + ")",
		Status: "experimental",
		Description: fmt.Sprintf("Observes the same identity performing %s in this order within %s, following KubeSeek scenario %s path %s (%s). "+
			"The scenario engine found this path reachable from cluster configuration; this rule watches for the runtime behaviour and does not confirm a compromise.",
			strings.Join(steps, " -> "), req.Timespan, x.Source.ScenarioID, x.Source.PathID, x.ScenarioTitle),
		References: []string{"kubeseek://scenarios/" + x.Source.ScenarioID + "/paths/" + x.Source.PathID},
		Author:     "KubeSeek sigma generator " + version.Generator,
		Date:       date,
		Tags:       uniqueKeepOrder(tags),
		Correlation: &sigma.Correlation{
			Type: "temporal_ordered", Rules: refs, GroupBy: []string{"user.username"}, Timespan: req.Timespan,
		},
		FalsePositives: []string{"An administrator legitimately performing these steps in sequence"},
		Level:          sigma.MinLevel(level, LevelCap(x.Evaluation.Status, "")),
	}
	var subjects []string
	for _, s := range x.ClusterContext.Subjects {
		subjects = append(subjects, s.Username)
	}
	r.KubeSeek = &sigma.Lineage{
		DefinitionRef: x.Source.DefinitionRef, ScenarioID: x.Source.ScenarioID, PathID: x.Source.PathID,
		SignalIDs: ids, EvaluationStatus: x.Evaluation.Status, GeneratorVersion: version.Generator,
		Grouping: "sequence", Scoped: req.ScopeToClusterContext, IncludeDenied: req.IncludeDenied,
		MappingSource: "catalog", Subjects: sigma.SortedUnique(subjects),
	}
	if r.KubeSeek.DefinitionRef == "" {
		r.KubeSeek.DefinitionRef = x.Source.DefinitionFile
	}
	return r
}

// SpanSeconds parses a Sigma timespan (30m, 2h, 1d).
func SpanSeconds(s string) (int64, bool) {
	if !validSpan(s) {
		return 0, false
	}
	n := int64(0)
	for _, c := range s[:len(s)-1] {
		n = n*10 + int64(c-'0')
	}
	switch s[len(s)-1] {
	case 's':
		return n, true
	case 'm':
		return n * 60, true
	case 'h':
		return n * 3600, true
	case 'd':
		return n * 86400, n <= 7
	}
	return 0, false
}

func validSpan(s string) bool {
	if len(s) < 2 || len(s) > 5 {
		return false
	}
	for _, c := range s[:len(s)-1] {
		if c < '0' || c > '9' {
			return false
		}
	}
	if s[0] == '0' {
		return false
	}
	switch s[len(s)-1] {
	case 's', 'm', 'h':
		return true
	case 'd':
		return s[:len(s)-1] <= "7" && len(s) == 2
	}
	return false
}

// SameSignature reports whether two signals match exactly the same audit events.
func SameSignature(a, b *ir.Signal) bool {
	key := func(s *ir.Signal) string {
		j, _ := json.Marshal([]any{s.Selection, s.Alternate, s.AnyOf, s.Outcome})
		return string(j)
	}
	return key(a) == key(b)
}
