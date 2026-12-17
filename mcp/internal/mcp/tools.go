package mcp

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/compile"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/config"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/definition"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/deploy"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/diag"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/eval"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/fixtures"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/generate"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/ir"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/policy"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/profiles"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/sigma"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/tune"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/validate"
)

type tool struct {
	Name        string
	Title       string
	Description string
	Input       map[string]any
	ReadOnly    bool
	Destructive bool
	handler     func(a *App, args json.RawMessage) (any, error)
	group       string // groupResults or groupSIEM (empty)
}

// Tool groups the server can offer (--tools).
const (
	groupResults = "results" // what a scan found: paths, checks, fixes
	groupSIEM    = "siem"    // detection rules from the paths
)

// ---- schema helpers ----

func obj(required []string, props map[string]any) map[string]any {
	m := map[string]any{"type": "object", "properties": props, "additionalProperties": false}
	if len(required) > 0 {
		m["required"] = required
	}
	return m
}
func str(desc string) map[string]any { return map[string]any{"type": "string", "description": desc} }
func boolean(desc string) map[string]any {
	return map[string]any{"type": "boolean", "description": desc}
}
func strList(desc string) map[string]any {
	return map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": desc}
}
func enum(desc string, vals ...string) map[string]any {
	return map[string]any{"type": "string", "enum": vals, "description": desc}
}

var bundleSchema = map[string]any{"type": "object", "description": "A kubeseek.rule-bundle.v1 object exactly as returned by kubeseek_draft_sigma_rule or kubeseek_apply_tuning_patch"}

var (
	pScenario = str("Engine scenario id, e.g. KubeSeek-022")
	pPath     = str("Path id inside the scenario, e.g. p001")
	pReport   = str("Optional workspace-relative path to an engine report (kubeseek.scenario-report.v1). Defaults to the server's --report, else the report of the newest evaluation the scan-result tools read (the KubeSeek server's newest succeeded one, or the newest results directory in the workspace)")
	pTargets  = map[string]any{"type": "array", "items": map[string]any{"type": "string", "enum": []string{"splunk", "elastic", "sentinel"}}}
	pProfiles = map[string]any{"type": "object", "description": "SIEM -> profile name, e.g. {\"sentinel\":\"aks-admin-only\"}", "additionalProperties": map[string]any{"type": "string"}}
)

var tools = []*tool{
	{
		Name: "kubeseek_list_scenarios", Title: "List KubeSeek scenarios", ReadOnly: true,
		Description: "List the scenario engine's attack scenarios with path counts, how many steps the Kubernetes audit log can observe, and (with a report) each path's TRUE/FALSE/UNKNOWN verdict.",
		Input:       obj(nil, map[string]any{"status": enum("Keep scenarios with at least one path in this state (needs a report)", "TRUE", "FALSE", "UNKNOWN", "ALL"), "report_path": pReport, "query": str("Substring filter on id or name")}),
		handler:     hListScenarios,
	},
	{
		Name: "kubeseek_get_scenario", Title: "Get a scenario's paths and steps", ReadOnly: true,
		Description: "Show a scenario's paths, each step's engine action, the API request it declares and whether the audit log can observe it. Large scenarios are paged with offset/limit.",
		Input:       obj([]string{"scenario_id"}, map[string]any{"scenario_id": pScenario, "path_id": str("Only this path"), "report_path": pReport, "offset": map[string]any{"type": "integer", "minimum": 0}, "limit": map[string]any{"type": "integer", "minimum": 1, "maximum": 200}}),
		handler:     hGetScenario,
	},
	{
		Name: "kubeseek_extract_detection_ir", Title: "Extract Detection IR", ReadOnly: true,
		Description: "Call this first. Converts one scenario path into the Detection IR: observable signals with their audit-log selections, coverage gaps for steps the audit log cannot see, and the audit policy those signals need.",
		Input:       obj([]string{"scenario_id", "path_id"}, map[string]any{"scenario_id": pScenario, "path_id": pPath, "report_path": pReport, "target_siems": pTargets, "profiles": pProfiles}),
		handler:     hExtractIR,
	},
	{
		Name: "kubeseek_draft_sigma_rule", Title: "Draft Sigma rules", ReadOnly: true,
		Description: "Generate deterministic Sigma drafts (status experimental) for a path's signals and return a rule bundle with tuning hints. Same input -> byte-identical output.",
		Input: obj([]string{"scenario_id", "path_id", "rule_date"}, map[string]any{
			"scenario_id": pScenario, "path_id": pPath, "report_path": pReport,
			"signal_ids":               strList("Signals to include; default all observable signals"),
			"grouping":                 enum("per_signal: one rule per step (default); any_step: one rule matching any step; sequence: per-step rules plus whole-path correlation rules (same identity, in order, within timespan)", "per_signal", "any_step", "sequence"),
			"timespan":                 str("Sequence window for grouping=sequence, e.g. 30m (default), 2h, 1d"),
			"scope_to_cluster_context": boolean("Restrict to namespaces from the report's witness candidates"),
			"include_denied":           boolean("Also match denied (4xx) requests, e.g. to catch permission probing"),
			"allow_non_true":           boolean("Allow drafting for FALSE/UNKNOWN paths (level is capped lower)"),
			"rule_date":                str("Sigma date, YYYY-MM-DD. Required so output is deterministic"),
		}),
		handler: hDraft,
	},
	{
		Name: "kubeseek_apply_tuning_patch", Title: "Apply a tuning patch", ReadOnly: true,
		Description: "Apply a kubeseek.tuning-patch.v1 to one rule of a bundle. Allowed ops: add_filter, apply_scope, set_text, add_falsepositives, add_tags, set_level. Selections, logsource and ids cannot change. Returns the new bundle and its validation.",
		Input:       obj([]string{"bundle", "patch"}, map[string]any{"bundle": bundleSchema, "patch": map[string]any{"type": "object", "description": "{format: kubeseek.tuning-patch.v1, base_rule_id, base_rule_sha256, ops:[...]}"}, "report_path": pReport}),
		handler:     hTune,
	},
	{
		Name: "kubeseek_validate_sigma_rule", Title: "Validate Sigma rules", ReadOnly: true,
		Description: "Validate a Sigma YAML or every rule in a bundle: structure, KubeSeek subset, field whitelist, level caps, overclaiming wording, secrets in values, and proof that tuning only narrowed the generated rule.",
		Input:       obj(nil, map[string]any{"sigma_yaml": str("One Sigma rule"), "bundle": bundleSchema, "strict": boolean("Treat W-SEM warnings as errors"), "target_siems": pTargets, "profiles": pProfiles, "report_path": pReport}),
		handler:     hValidate,
	},
	{
		Name: "kubeseek_test_sigma_rule", Title: "Test a rule on audit events", ReadOnly: true,
		Description: "Evaluate a rule against the built-in positive/negative audit fixtures of its actions and/or audit events you pass (max 200, 64 KiB each).",
		Input:       obj(nil, map[string]any{"sigma_yaml": str("One Sigma rule"), "bundle": bundleSchema, "rule_id": str("Rule in the bundle"), "use_builtin_fixtures": boolean("Default true"), "events": map[string]any{"type": "array", "items": map[string]any{"type": "object"}, "maxItems": 200}}),
		handler:     hTest,
	},
	{
		Name: "kubeseek_compile_siem_query", Title: "Compile to SIEM queries", ReadOnly: true,
		Description: "Compile validated rules to Splunk SPL, Elastic ES|QL and/or Lucene, and Microsoft Sentinel KQL using the SIEM field profiles. Invalid rules are not compiled.",
		Input: obj(nil, map[string]any{
			"sigma_yaml": str("One Sigma rule"), "bundle": bundleSchema, "targets": pTargets, "profiles": pProfiles,
			"elastic_language": enum("esql (default), lucene or both", "esql", "lucene", "both"),
			"sources":          map[string]any{"type": "object", "description": "Per-SIEM source overrides, e.g. {\"splunk\":{\"index\":\"k8s\",\"sourcetype\":\"_json\"}}"},
		}),
		handler: hCompile,
	},
	{
		Name: "kubeseek_generate_audit_policy", Title: "Generate an audit policy", ReadOnly: true,
		Description: "Render a Kubernetes audit.k8s.io/v1 Policy that records what the rules for the given paths need (Request level only where request bodies are inspected; Secrets always Metadata). Managed clusters (EKS/AKS/GKE) fix their own policy.",
		Input:       obj([]string{"scenario_id"}, map[string]any{"scenario_id": pScenario, "path_ids": strList("Paths; default all paths"), "report_path": pReport}),
		handler:     hPolicy,
	},
	{
		Name: "kubeseek_coverage_report", Title: "Detection coverage across all scenarios", ReadOnly: true,
		Description: "For every scenario and path: whether audit-log rules exist, whether a whole-path sequence rule is possible, which steps are blind and what telemetry they need. With a report, highlights TRUE paths that no rule can see.",
		Input:       obj(nil, map[string]any{"report_path": pReport, "query": str("Substring filter on scenario id or name")}),
		handler:     hCoverage,
	},
	{
		Name: "kubeseek_package_rules", Title: "Package rules for SIEM import", ReadOnly: true,
		Description: "Wrap validated rules into files each SIEM imports: Splunk savedsearches.conf, Elastic detection-rule NDJSON (ES|QL rules) and Sentinel scheduled analytics rules, with schedule, severity and ATT&CK mapping. Everything ships disabled for review.",
		Input:       obj([]string{"bundle"}, map[string]any{"bundle": bundleSchema, "targets": pTargets, "profiles": pProfiles, "sources": map[string]any{"type": "object"}, "interval": str("Schedule, e.g. 10m (default), 1h")}),
		handler:     hPackage,
	},
	{
		// Destructive: with overwrite it replaces existing files, so clients
		// should ask the user before calling it.
		Name: "kubeseek_export_rule_bundle", Title: "Export a rule bundle to files", ReadOnly: false, Destructive: true,
		Description: "Write a validated bundle into the workspace: Sigma YAML, lineage manifests, compiled queries, coverage gaps and the audit policy, under <output_dir>/<scenario>/<path>/. With overwrite it replaces existing files.",
		Input:       obj([]string{"bundle", "output_dir"}, map[string]any{"bundle": bundleSchema, "output_dir": str("Workspace-relative directory"), "overwrite": boolean("Replace existing files"), "targets": pTargets, "profiles": pProfiles, "report_path": pReport}),
		handler:     hExport,
	},
}

var toolsByName = func() map[string]*tool {
	m := map[string]*tool{}
	for _, t := range tools {
		m[t.Name] = t
	}
	return m
}()

// ---- shared helpers ----

func (a *App) definition(id string) (*definition.Definition, error) {
	if id == "" {
		return nil, &invalidParams{msg: "scenario_id is required"}
	}
	d, err := a.defs.Get(id)
	if err != nil {
		return nil, &toolError{Code: "E-NOT-FOUND", Message: err.Error(), Hint: "call kubeseek_list_scenarios"}
	}
	return d, nil
}

func targetProfiles(targets []string, names map[string]string) (map[string]*profiles.Profile, error) {
	out := map[string]*profiles.Profile{}
	for _, t := range targets {
		p, err := profiles.Get(t, names[t])
		if err != nil {
			return nil, &toolError{Code: "E-PROFILE", Message: err.Error()}
		}
		out[t] = p
	}
	return out, nil
}

func (a *App) extract(scenarioID, pathID, reportPath string, targets map[string]*profiles.Profile) (*ir.IR, *definition.Report, error) {
	d, err := a.definition(scenarioID)
	if err != nil {
		return nil, nil, err
	}
	rep, err := a.report(reportPath)
	if err != nil {
		return nil, nil, err
	}
	x, err := ir.Extract(a.cat, d, pathID, ir.Options{Report: rep, Targets: targets})
	if err != nil {
		return nil, nil, &toolError{Code: "E-IR", Message: err.Error()}
	}
	return x, rep, nil
}

func (a *App) vctx(rep *definition.Report, targets map[string]*profiles.Profile, strict bool) validate.Context {
	return validate.Context{Definitions: a.defs, Catalog: a.cat, Report: rep, Targets: targets, Strict: strict}
}

type ruleIn struct {
	id   string
	yaml string
	br   *generate.BundleRule
}

func rulesFrom(yaml string, b *generate.Bundle) ([]ruleIn, error) {
	switch {
	case yaml != "" && b != nil:
		return nil, &invalidParams{msg: "pass either sigma_yaml or bundle, not both"}
	case yaml != "":
		return []ruleIn{{yaml: yaml}}, nil
	case b != nil:
		if b.Format != generate.BundleFormat {
			return nil, &invalidParams{msg: "bundle.format must be " + generate.BundleFormat}
		}
		var out []ruleIn
		for i := range b.Rules {
			out = append(out, ruleIn{id: b.Rules[i].RuleID, yaml: b.Rules[i].SigmaYAML, br: &b.Rules[i]})
		}
		return out, nil
	}
	return nil, &invalidParams{msg: "sigma_yaml or bundle is required"}
}

// ---- handlers ----

func hListScenarios(a *App, args json.RawMessage) (any, error) {
	var in struct {
		Status     string `json:"status"`
		ReportPath string `json:"report_path"`
		Query      string `json:"query"`
	}
	if err := decode(args, &in); err != nil {
		return nil, err
	}
	defs, err := a.defs.List()
	if err != nil {
		return nil, &toolError{Code: "E-DEFINITIONS", Message: err.Error()}
	}
	rep, err := a.report(in.ReportPath)
	if err != nil {
		return nil, err
	}
	if in.Status != "" && in.Status != "ALL" && rep == nil {
		return nil, &toolError{Code: "E-REPORT", Message: "status filtering needs a report", Hint: "pass report_path"}
	}
	type row struct {
		ScenarioID      string         `json:"scenario_id"`
		Name            string         `json:"name"`
		NameEN          string         `json:"name_en"`
		PathCount       int            `json:"path_count"`
		Actions         int            `json:"distinct_actions"`
		ObservableRatio string         `json:"observable_actions"`
		PathStatus      map[string]int `json:"path_status,omitempty"`
		ReportMismatch  string         `json:"report_mismatch,omitempty"`
	}
	out := []row{}
	q := strings.ToLower(in.Query)
	for _, d := range defs {
		if q != "" && !strings.Contains(strings.ToLower(d.ID+" "+d.Name+" "+d.NameEN), q) {
			continue
		}
		r := row{ScenarioID: d.ID, Name: d.Name, NameEN: d.NameEN, PathCount: len(d.Paths)}
		used := map[string]bool{}
		for _, p := range d.Paths {
			for _, s := range p.Steps {
				used[s.Use] = true
			}
		}
		obs := 0
		for act := range used {
			if observable(a, d.Actions[act]) {
				obs++
			}
		}
		r.Actions = len(used)
		r.ObservableRatio = fmt.Sprintf("%d/%d", obs, len(used))
		if rep != nil {
			r.PathStatus = map[string]int{}
			if err := rep.CheckDefinition(d); err != nil {
				r.ReportMismatch = err.Error()
			} else {
				for _, st := range rep.Statuses(d.ID) {
					r.PathStatus[st]++
				}
			}
			if in.Status != "" && in.Status != "ALL" && r.PathStatus[in.Status] == 0 {
				continue
			}
		}
		out = append(out, r)
	}
	return map[string]any{"scenarios": out, "count": len(out)}, nil
}

func observable(a *App, act *definition.Action) bool {
	d := &definition.Definition{ID: "x", Actions: map[string]*definition.Action{act.Name: act}, Paths: []definition.Path{{ID: "p", Steps: []definition.Step{{ID: "s", Use: act.Name}}}}}
	x, err := ir.Extract(a.cat, d, "p", ir.Options{})
	return err == nil && len(x.Signals) == 1
}

func hGetScenario(a *App, args json.RawMessage) (any, error) {
	var in struct {
		ScenarioID string `json:"scenario_id"`
		PathID     string `json:"path_id"`
		ReportPath string `json:"report_path"`
		Offset     int    `json:"offset"`
		Limit      int    `json:"limit"`
	}
	if err := decode(args, &in); err != nil {
		return nil, err
	}
	d, err := a.definition(in.ScenarioID)
	if err != nil {
		return nil, err
	}
	rep, err := a.report(in.ReportPath)
	if err != nil {
		return nil, err
	}
	if err := rep.CheckDefinition(d); err != nil {
		return nil, &toolError{Code: "E-REPORT", Message: err.Error()}
	}
	if in.Limit == 0 {
		in.Limit = 50
	}
	type step struct {
		StepID        string              `json:"step_id"`
		Action        string              `json:"action"`
		ActionName    string              `json:"action_name"`
		Request       *definition.Request `json:"request,omitempty"`
		Observability string              `json:"observability"`
	}
	type path struct {
		PathID string `json:"path_id"`
		Status string `json:"status,omitempty"`
		Steps  []step `json:"steps"`
	}
	var paths []path
	for i, p := range d.Paths {
		if in.PathID != "" && p.ID != in.PathID {
			continue
		}
		if in.PathID == "" && (i < in.Offset || len(paths) >= in.Limit) {
			continue
		}
		x, err := ir.Extract(a.cat, d, p.ID, ir.Options{})
		if err != nil {
			return nil, &toolError{Code: "E-IR", Message: err.Error()}
		}
		obs := map[string]string{}
		for _, s := range x.Signals {
			obs[s.StepID] = s.Observability
		}
		for _, g := range x.CoverageGaps {
			obs[g.StepID] = g.Observability
		}
		pa := path{PathID: p.ID}
		if r, ok := rep.Find(d.ID, p.ID); ok {
			pa.Status = r.Status
		}
		for _, s := range p.Steps {
			act := d.Actions[s.Use]
			pa.Steps = append(pa.Steps, step{StepID: s.ID, Action: s.Use, ActionName: act.Title, Request: act.Selected, Observability: obs[s.ID]})
		}
		paths = append(paths, pa)
	}
	if in.PathID != "" && len(paths) == 0 {
		return nil, &toolError{Code: "E-NOT-FOUND", Message: "no path " + in.PathID}
	}
	res := map[string]any{
		"scenario_id": d.ID, "name": d.Name, "name_en": d.NameEN, "schema_version": d.SchemaVersion,
		"mitre": d.Mitre, "path_count": len(d.Paths), "paths": paths,
	}
	if in.PathID == "" && in.Offset+in.Limit < len(d.Paths) {
		res["next_offset"] = in.Offset + in.Limit
	}
	return res, nil
}

func hExtractIR(a *App, args json.RawMessage) (any, error) {
	var in struct {
		ScenarioID  string            `json:"scenario_id"`
		PathID      string            `json:"path_id"`
		ReportPath  string            `json:"report_path"`
		TargetSIEMs []string          `json:"target_siems"`
		Profiles    map[string]string `json:"profiles"`
	}
	if err := decode(args, &in); err != nil {
		return nil, err
	}
	tp, err := targetProfiles(in.TargetSIEMs, in.Profiles)
	if err != nil {
		return nil, err
	}
	x, _, err := a.extract(in.ScenarioID, in.PathID, in.ReportPath, tp)
	if err != nil {
		return nil, err
	}
	return x, nil
}

type draftIn struct {
	ScenarioID string `json:"scenario_id"`
	PathID     string `json:"path_id"`
	ReportPath string `json:"report_path"`
	generate.Request
}

func hDraft(a *App, args json.RawMessage) (any, error) {
	var in draftIn
	if err := decode(args, &in); err != nil {
		return nil, err
	}
	x, _, err := a.extract(in.ScenarioID, in.PathID, in.ReportPath, nil)
	if err != nil {
		return nil, err
	}
	if in.Grouping == "" {
		in.Grouping = a.Conf().Grouping
	}
	b, err := generate.Draft(x, in.Request)
	if err != nil {
		return nil, &toolError{Code: "E-DRAFT", Message: err.Error()}
	}
	return applyBaseline(a, b, x)
}

// applyBaseline adds the workspace's organisation filters to every detection
// rule, except filters that would hide an identity on the attack path.
func applyBaseline(a *App, b *generate.Bundle, x *ir.IR) (*generate.Bundle, error) {
	for _, f := range a.Conf().Filters {
		if who := hidesSubject(f, x); who != "" {
			b.Baseline = append(b.Baseline, generate.Baseline{Name: f.Name, Applied: false, Reason: "would exclude " + who + ", an identity on the attack path"})
			continue
		}
		applied := false
		for _, r := range b.Rules {
			if r.Kind != "detection" {
				continue
			}
			nb, err := tune.Apply(b, tune.Patch{Format: tune.PatchFormat, BaseRuleID: r.RuleID, BaseRuleSHA256: r.SHA256, Ops: []tune.Op{
				{Op: "add_filter", Name: f.Name, Field: f.Field, Modifier: f.Modifier, Values: f.Values, Reason: "organisation baseline: " + f.Reason},
			}})
			if err != nil {
				return nil, &toolError{Code: "E-BASELINE", Message: f.Name + ": " + err.Error()}
			}
			for i := range nb.Rules {
				if nb.Rules[i].RuleID == r.RuleID {
					nb.Rules[i].BaseSHA256 = nb.Rules[i].SHA256 // the baseline is part of the base
				}
			}
			b = nb
			applied = true
		}
		b.Baseline = append(b.Baseline, generate.Baseline{Name: f.Name, Applied: applied})
	}
	return b, nil
}

func hidesSubject(f config.Filter, x *ir.IR) string {
	if f.Field != "user.username" {
		return ""
	}
	for _, s := range x.ClusterContext.Subjects {
		ev := map[string]any{"user": map[string]any{"username": s.Username}}
		var vals []sigma.Value
		for _, v := range f.Values {
			vals = append(vals, sigma.S(v))
		}
		fm := sigma.FieldMatch{Field: f.Field, Values: vals}
		if f.Modifier != "" {
			fm.Modifiers = []string{f.Modifier}
		}
		r := &sigma.Rule{Detection: sigma.Detection{Items: []sigma.Item{{Name: "f", Matches: []sigma.FieldMatch{fm}}}, Condition: "f"}}
		if c, err := eval.Compile(r); err == nil && c.Match(ev).Matched {
			return s.Username
		}
	}
	return ""
}

func hTune(a *App, args json.RawMessage) (any, error) {
	var in struct {
		Bundle     *generate.Bundle `json:"bundle"`
		Patch      tune.Patch       `json:"patch"`
		ReportPath string           `json:"report_path"`
	}
	if err := decode(args, &in); err != nil {
		return nil, err
	}
	if in.Bundle == nil {
		return nil, &invalidParams{msg: "bundle is required"}
	}
	nb, err := tune.Apply(in.Bundle, in.Patch)
	if err != nil {
		if pe, ok := err.(*tune.Error); ok {
			return nil, &toolError{Code: pe.Code, Message: fmt.Sprintf("op %d: %s", pe.OpIndex, pe.Message)}
		}
		return nil, err
	}
	rep, err := a.report(in.ReportPath)
	if err != nil {
		return nil, err
	}
	v := validateBundle(a, nb, rep, nil, false)
	return map[string]any{"bundle": nb, "validation": v}, nil
}

type bundleValidation struct {
	Valid              bool              `json:"valid"`
	Rules              []validate.Result `json:"rules"`
	RequiredAuditLevel string            `json:"required_audit_level"`
}

func validateBundle(a *App, b *generate.Bundle, rep *definition.Report, tp map[string]*profiles.Profile, strict bool) bundleValidation {
	rs, _ := rulesFrom("", b)
	return validateRules(a, rs, rep, tp, strict)
}

func validateRules(a *App, rs []ruleIn, rep *definition.Report, tp map[string]*profiles.Profile, strict bool) bundleValidation {
	out := bundleValidation{Valid: true, Rules: []validate.Result{}, RequiredAuditLevel: "Metadata"}
	ctx := a.vctx(rep, tp, strict)
	if len(rs) > 1 || (len(rs) == 1 && rs[0].br != nil) {
		ctx.Bundle = map[string]*sigma.Rule{}
		for _, r := range rs {
			if pr, _ := sigma.Parse([]byte(r.yaml)); pr != nil {
				ctx.Bundle[pr.ID] = pr
			}
		}
	}
	for _, r := range rs {
		_, res := validate.YAML(r.yaml, ctx)
		if r.br != nil && res.RuleID != "" && res.RuleID != r.br.RuleID {
			res.Errors = append(res.Errors, diag.Issue{Code: "E-SEM-001", RuleID: res.RuleID, Path: "id", Message: "rule id differs from the bundle entry " + r.br.RuleID})
			res.Valid = false
		}
		if r.br != nil && sigma.SHA256(r.yaml) != r.br.SHA256 {
			res.Errors = append(res.Errors, diag.Issue{Code: "E-PATCH-STALE", RuleID: res.RuleID, Path: "sigma_yaml", Message: "sigma_yaml was edited outside kubeseek_apply_tuning_patch (sha256 mismatch)"})
			res.Valid = false
		}
		if !res.Valid {
			out.Valid = false
		}
		if res.RequiredAuditLevel == "Request" {
			out.RequiredAuditLevel = "Request"
		}
		out.Rules = append(out.Rules, res)
	}
	return out
}

func hValidate(a *App, args json.RawMessage) (any, error) {
	var in struct {
		SigmaYAML   string            `json:"sigma_yaml"`
		Bundle      *generate.Bundle  `json:"bundle"`
		Strict      bool              `json:"strict"`
		TargetSIEMs []string          `json:"target_siems"`
		Profiles    map[string]string `json:"profiles"`
		ReportPath  string            `json:"report_path"`
	}
	if err := decode(args, &in); err != nil {
		return nil, err
	}
	rs, err := rulesFrom(in.SigmaYAML, in.Bundle)
	if err != nil {
		return nil, err
	}
	tp, err := targetProfiles(in.TargetSIEMs, in.Profiles)
	if err != nil {
		return nil, err
	}
	rep, err := a.report(in.ReportPath)
	if err != nil {
		return nil, err
	}
	return validateRules(a, rs, rep, tp, in.Strict), nil
}

func hTest(a *App, args json.RawMessage) (any, error) {
	var in struct {
		SigmaYAML          string            `json:"sigma_yaml"`
		Bundle             *generate.Bundle  `json:"bundle"`
		RuleID             string            `json:"rule_id"`
		UseBuiltinFixtures *bool             `json:"use_builtin_fixtures"`
		Events             []json.RawMessage `json:"events"`
	}
	if err := decode(args, &in); err != nil {
		return nil, err
	}
	if len(in.Events) > 200 {
		return nil, &invalidParams{msg: "at most 200 events"}
	}
	rs, err := rulesFrom(in.SigmaYAML, in.Bundle)
	if err != nil {
		return nil, err
	}
	if in.RuleID != "" {
		var keep []ruleIn
		for _, r := range rs {
			if r.id == in.RuleID {
				keep = append(keep, r)
			}
		}
		rs = keep
	}
	useFix := in.UseBuiltinFixtures == nil || *in.UseBuiltinFixtures
	type ruleOut = testRule
	var outs []ruleOut
	for _, r := range rs {
		rule, issues := sigma.Parse([]byte(r.yaml))
		if rule == nil || hasErr(issues) {
			return nil, &toolError{Code: "E-STR-001", Message: "rule does not parse; run kubeseek_validate_sigma_rule"}
		}
		if rule.IsCorrelation() {
			ro, err := testSequence(rule, rs, useFix, in.Events)
			if err != nil {
				return nil, err
			}
			outs = append(outs, ruleOut{RuleID: ro.RuleID, Cases: ro.Cases, Passed: ro.Passed, Failed: ro.Failed, Unrated: ro.Unrated})
			continue
		}
		c, err := eval.Compile(rule)
		if err != nil {
			return nil, &toolError{Code: "E-STR-003", Message: err.Error()}
		}
		ro := ruleOut{RuleID: rule.ID, Cases: []caseOut{}}
		if useFix && rule.KubeSeek != nil {
			for _, sid := range rule.KubeSeek.SignalIDs {
				act := actionOf(sid)
				cases, err := fixtures.For(act)
				if err != nil {
					return nil, err
				}
				for _, fc := range cases {
					m := c.Match(fc.Event)
					exp := fc.Expect
					pass := m.Matched == exp
					ro.Cases = append(ro.Cases, caseOut{Source: "fixture:" + act, Name: fc.Name, Expect: &exp, Matched: m.Matched, Pass: &pass, MatchedItems: m.MatchedItems})
					if pass {
						ro.Passed++
					} else {
						ro.Failed++
					}
				}
			}
		}
		for i, raw := range in.Events {
			if len(raw) > 64<<10 {
				return nil, &invalidParams{msg: fmt.Sprintf("event %d is larger than 64 KiB", i)}
			}
			ev, err := eval.DecodeEvent(raw)
			if err != nil {
				return nil, &invalidParams{msg: fmt.Sprintf("event %d: %v", i, err)}
			}
			m := c.Match(ev)
			ro.Cases = append(ro.Cases, caseOut{Source: "input", Name: fmt.Sprintf("event[%d]", i), Matched: m.Matched, MatchedItems: m.MatchedItems})
			ro.Unrated++
		}
		outs = append(outs, ro)
	}
	return map[string]any{"rules": outs, "note": "Fixture expectations describe the untuned rule; a filter that drops a positive fixture is reported as a failure so you can confirm it was intended."}, nil
}

type compiledRule struct {
	RuleID   string           `json:"rule_id"`
	Compiled []*compile.Query `json:"compiled"`
	Skipped  string           `json:"skipped,omitempty"`
}

type caseOut struct {
	Source       string   `json:"source"`
	Name         string   `json:"name"`
	Expect       *bool    `json:"expect,omitempty"`
	Matched      bool     `json:"matched"`
	Pass         *bool    `json:"pass,omitempty"`
	MatchedItems []string `json:"matched_items"`
}

type testRule struct {
	RuleID  string    `json:"rule_id"`
	Cases   []caseOut `json:"cases"`
	Passed  int       `json:"passed"`
	Failed  int       `json:"failed"`
	Unrated int       `json:"unlabelled"`
}

// testSequence builds sequence fixtures from the steps' positive fixtures:
// in order with one identity must match; reversed order, split identities
// and a window longer than the timespan must not.
func testSequence(rule *sigma.Rule, rs []ruleIn, useFix bool, events []json.RawMessage) (*testRule, error) {
	byID := map[string]*sigma.Rule{}
	for _, r := range rs {
		if pr, _ := sigma.Parse([]byte(r.yaml)); pr != nil {
			byID[pr.ID] = pr
		}
	}
	var steps []*eval.Compiled
	var pos []map[string]any
	for _, id := range rule.Correlation.Rules {
		br, ok := byID[id]
		if !ok {
			return nil, &toolError{Code: "E-COR-002", Message: "pass the whole bundle: referenced rule " + id + " is missing"}
		}
		c, err := eval.Compile(br)
		if err != nil {
			return nil, &toolError{Code: "E-STR-003", Message: err.Error()}
		}
		steps = append(steps, c)
		if useFix && br.KubeSeek != nil && len(br.KubeSeek.SignalIDs) == 1 {
			cases, _ := fixtures.For(actionOf(br.KubeSeek.SignalIDs[0]))
			for _, fc := range cases {
				if fc.Expect && c.Match(fc.Event).Matched {
					pos = append(pos, fc.Event)
					break
				}
			}
		}
	}
	span, _ := generate.SpanSeconds(rule.Correlation.Timespan)
	tr := &testRule{RuleID: rule.ID, Cases: []caseOut{}}
	run := func(name string, evs []map[string]any, expect *bool, source string) {
		m := eval.Sequence(rule.Correlation, steps, span, evs)
		c := caseOut{Source: source, Name: name, Matched: len(m) > 0, Expect: expect, MatchedItems: []string{}}
		for _, x := range m {
			c.MatchedItems = append(c.MatchedItems, x.Key)
		}
		if expect != nil {
			p := c.Matched == *expect
			c.Pass = &p
			if p {
				tr.Passed++
			} else {
				tr.Failed++
			}
		} else {
			tr.Unrated++
		}
		tr.Cases = append(tr.Cases, c)
	}
	if useFix && len(pos) == len(steps) {
		user := "system:serviceaccount:kubeseek-test:attacker"
		for _, e := range pos {
			if u, ok := e["user"].(map[string]any); ok && u["username"] == "system:anonymous" {
				user = "system:anonymous"
			}
		}
		base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
		mk := func(order []int, users []string, gap time.Duration) []map[string]any {
			var out []map[string]any
			for i, idx := range order {
				e := cloneEvent(pos[idx])
				e["user"] = map[string]any{"username": users[i%len(users)]}
				e["requestReceivedTimestamp"] = base.Add(time.Duration(i) * gap).Format(time.RFC3339)
				out = append(out, e)
			}
			return out
		}
		inOrder := make([]int, len(steps))
		rev := make([]int, len(steps))
		for i := range steps {
			inOrder[i] = i
			rev[len(steps)-1-i] = i
		}
		t, f := true, false
		run("steps in order by one identity", mk(inOrder, []string{user}, time.Minute), &t, "fixture:sequence")
		run("steps in reverse order", mk(rev, []string{user}, time.Minute), &f, "fixture:sequence")
		run("steps split across identities", mk(inOrder, []string{user, user + "-other"}, time.Minute), &f, "fixture:sequence")
		run("steps slower than the timespan", mk(inOrder, []string{user}, time.Duration(span+60)*time.Second), &f, "fixture:sequence")
	}
	if len(events) > 0 {
		var evs []map[string]any
		for i, raw := range events {
			ev, err := eval.DecodeEvent(raw)
			if err != nil {
				return nil, &invalidParams{msg: fmt.Sprintf("event %d: %v", i, err)}
			}
			evs = append(evs, ev)
		}
		run("input events", evs, nil, "input")
	}
	return tr, nil
}

func cloneEvent(e map[string]any) map[string]any {
	b, _ := json.Marshal(e)
	out, _ := eval.DecodeEvent(b)
	return out
}

func actionOf(signalID string) string {
	// sig-<step>-<action>
	parts := strings.SplitN(signalID, "-", 3)
	if len(parts) == 3 {
		return parts[2]
	}
	return signalID
}

func hasErr(is []diag.Issue) bool {
	for _, i := range is {
		if i.IsError() {
			return true
		}
	}
	return false
}

type compileOpts struct {
	Targets         []string                     `json:"targets"`
	Profiles        map[string]string            `json:"profiles"`
	ElasticLanguage string                       `json:"elastic_language"`
	Sources         map[string]map[string]string `json:"sources"`
}

func (o compileOpts) withConfig(c *config.Config) compileOpts {
	if len(o.Targets) == 0 {
		o.Targets = c.Targets
	}
	if o.ElasticLanguage == "" {
		o.ElasticLanguage = c.ElasticLanguage
	}
	p := map[string]string{}
	for k, v := range c.Profiles {
		p[k] = v
	}
	for k, v := range o.Profiles {
		p[k] = v
	}
	o.Profiles = p
	src := map[string]map[string]string{}
	for k, v := range c.Sources {
		src[k] = v
	}
	for k, v := range o.Sources {
		src[k] = v
	}
	o.Sources = src
	return o
}

func (o compileOpts) plan() ([][3]string, error) {
	targets := o.Targets
	if len(targets) == 0 {
		targets = []string{"splunk", "elastic", "sentinel"}
	}
	var out [][3]string
	for _, t := range targets {
		switch t {
		case "splunk":
			out = append(out, [3]string{t, o.Profiles[t], "spl"})
		case "sentinel":
			out = append(out, [3]string{t, o.Profiles[t], "kql"})
		case "elastic":
			switch o.ElasticLanguage {
			case "", "esql":
				out = append(out, [3]string{t, o.Profiles[t], "esql"})
			case "lucene":
				out = append(out, [3]string{t, o.Profiles[t], "lucene"})
			case "both":
				out = append(out, [3]string{t, o.Profiles[t], "esql"}, [3]string{t, o.Profiles[t], "lucene"})
			default:
				return nil, &invalidParams{msg: "elastic_language must be esql, lucene or both"}
			}
		default:
			return nil, &invalidParams{msg: "unknown target " + t}
		}
	}
	return out, nil
}

func compileRules(a *App, rs []ruleIn, o compileOpts, rep *definition.Report) (map[string]any, error) {
	o = o.withConfig(a.Conf())
	plan, err := o.plan()
	if err != nil {
		return nil, err
	}
	var tnames []string
	for _, p := range plan {
		tnames = append(tnames, p[0])
	}
	tp, err := targetProfiles(sigma.SortedUnique(tnames), o.Profiles)
	if err != nil {
		return nil, err
	}
	val := validateRules(a, rs, rep, tp, false)
	type ruleOut = compiledRule
	bases := map[string]*sigma.Rule{}
	for _, r := range rs {
		if pr, _ := sigma.Parse([]byte(r.yaml)); pr != nil && !pr.IsCorrelation() {
			bases[pr.ID] = pr
		}
	}
	var outs []ruleOut
	for i, r := range rs {
		res := val.Rules[i]
		ro := ruleOut{RuleID: res.RuleID, Compiled: []*compile.Query{}}
		if !res.Valid {
			ro.Skipped = "E-CMP-000: rule failed validation"
			outs = append(outs, ro)
			continue
		}
		rule, _ := sigma.Parse([]byte(r.yaml))
		for _, p := range plan {
			var q *compile.Query
			var err error
			if rule.IsCorrelation() {
				if p[2] == "lucene" {
					continue // Lucene cannot express ordered sequences; ES|QL covers Elastic
				}
				span, _ := generate.SpanSeconds(rule.Correlation.Timespan)
				q, err = compile.Correlation(rule, bases, p[0], p[1], p[2], span, o.Sources[p[0]])
			} else {
				q, err = compile.Compile(rule, p[0], p[1], p[2], o.Sources[p[0]])
			}
			if err != nil {
				return nil, &toolError{Code: "E-CMP-001", Message: err.Error()}
			}
			ro.Compiled = append(ro.Compiled, q)
		}
		outs = append(outs, ro)
	}
	return map[string]any{"validation": val, "rules": outs}, nil
}

func hCompile(a *App, args json.RawMessage) (any, error) {
	var in struct {
		SigmaYAML string           `json:"sigma_yaml"`
		Bundle    *generate.Bundle `json:"bundle"`
		compileOpts
	}
	if err := decode(args, &in); err != nil {
		return nil, err
	}
	rs, err := rulesFrom(in.SigmaYAML, in.Bundle)
	if err != nil {
		return nil, err
	}
	rep, err := a.report("")
	if err != nil {
		return nil, err
	}
	return compileRules(a, rs, in.compileOpts, rep)
}

func hPolicy(a *App, args json.RawMessage) (any, error) {
	var in struct {
		ScenarioID string   `json:"scenario_id"`
		PathIDs    []string `json:"path_ids"`
		ReportPath string   `json:"report_path"`
	}
	if err := decode(args, &in); err != nil {
		return nil, err
	}
	d, err := a.definition(in.ScenarioID)
	if err != nil {
		return nil, err
	}
	ids := in.PathIDs
	if len(ids) == 0 {
		for _, p := range d.Paths {
			ids = append(ids, p.ID)
		}
	}
	var sigs []*ir.Signal
	for _, id := range ids {
		x, err := ir.Extract(a.cat, d, id, ir.Options{})
		if err != nil {
			return nil, &toolError{Code: "E-IR", Message: err.Error()}
		}
		sigs = append(sigs, x.Signals...)
	}
	reqs := ir.PolicyRequirements(sigs)
	return map[string]any{"policy_yaml": policy.Render(reqs), "requirements": reqs,
		"note": "Managed clusters (EKS, AKS, GKE) use a provider-fixed audit policy; compare it with these requirements instead of applying the file."}, nil
}

// reLineageID is one path segment: export puts the lineage ids into the
// output path, so they must not be "..", empty or hold a separator.
var reLineageID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// checkLineage makes sure the bundle lineage names a scenario and path that
// exist and that every rule of the bundle was drafted for. The validator
// checks the rules; the lineage is bundle-level and export builds the output
// path from it.
func checkLineage(a *App, b *generate.Bundle) error {
	l := b.Lineage
	for _, id := range []string{l.ScenarioID, l.PathID} {
		if !reLineageID.MatchString(id) || strings.Contains(id, "..") {
			return &toolError{Code: "E-LINEAGE", Message: fmt.Sprintf("lineage id %q is not a scenario or path id", id)}
		}
	}
	d, err := a.definition(l.ScenarioID)
	if err != nil {
		return &toolError{Code: "E-LINEAGE", Message: "lineage scenario_id: " + err.Error()}
	}
	if _, ok := d.Path(l.PathID); !ok {
		return &toolError{Code: "E-LINEAGE", Message: fmt.Sprintf("scenario %s has no path %s", l.ScenarioID, l.PathID)}
	}
	for _, br := range b.Rules {
		r, _ := sigma.Parse([]byte(br.SigmaYAML))
		if r == nil || r.KubeSeek == nil {
			continue
		}
		if r.KubeSeek.ScenarioID != l.ScenarioID || r.KubeSeek.PathID != l.PathID {
			return &toolError{Code: "E-LINEAGE", Message: fmt.Sprintf("rule %s belongs to %s/%s, the bundle lineage says %s/%s", br.RuleID, r.KubeSeek.ScenarioID, r.KubeSeek.PathID, l.ScenarioID, l.PathID)}
		}
	}
	return nil
}

func hExport(a *App, args json.RawMessage) (any, error) {
	var in struct {
		Bundle     *generate.Bundle  `json:"bundle"`
		OutputDir  string            `json:"output_dir"`
		Overwrite  bool              `json:"overwrite"`
		Targets    []string          `json:"targets"`
		Profiles   map[string]string `json:"profiles"`
		ReportPath string            `json:"report_path"`
	}
	if err := decode(args, &in); err != nil {
		return nil, err
	}
	if in.Bundle == nil {
		return nil, &invalidParams{msg: "bundle is required"}
	}
	rs, err := rulesFrom("", in.Bundle)
	if err != nil {
		return nil, err
	}
	rep, err := a.report(in.ReportPath)
	if err != nil {
		return nil, err
	}
	comp, err := compileRules(a, rs, compileOpts{Targets: in.Targets, Profiles: in.Profiles, ElasticLanguage: "both"}, rep)
	if err != nil {
		return nil, err
	}
	val := comp["validation"].(bundleValidation)
	if !val.Valid {
		return map[string]any{"written": []any{}, "validation": val}, &toolError{Code: "E-EXPORT", Message: "bundle has invalid rules; nothing was written", Hint: "fix the errors reported by kubeseek_validate_sigma_rule"}
	}
	if err := checkLineage(a, in.Bundle); err != nil {
		return nil, err
	}
	base := strings.TrimSuffix(in.OutputDir, "/") + "/" + in.Bundle.Lineage.ScenarioID + "/" + in.Bundle.Lineage.PathID
	type written struct {
		Path   string `json:"path"`
		SHA256 string `json:"sha256"`
	}
	var files []written
	put := func(rel string, data []byte) error {
		if err := a.writeFile(rel, data, in.Overwrite); err != nil {
			return err
		}
		files = append(files, written{Path: rel, SHA256: sigma.SHA256(string(data))})
		return nil
	}
	ext := map[string]string{"spl": "spl", "esql": "esql", "lucene": "lucene", "kql": "kql"}
	compiled := comp["rules"].([]compiledRule)
	for i, r := range in.Bundle.Rules {
		if err := put(base+"/"+r.RuleID+".yml", []byte(r.SigmaYAML)); err != nil {
			return nil, err
		}
		manifest := map[string]any{
			"rule_id": r.RuleID, "rule_sha256": r.SHA256, "base_sha256": r.BaseSHA256, "signal_ids": r.SignalIDs,
			"tuning": r.Patches, "lineage": in.Bundle.Lineage,
		}
		mb, _ := json.MarshalIndent(manifest, "", "  ")
		if err := put(base+"/"+r.RuleID+".lineage.json", append(mb, '\n')); err != nil {
			return nil, err
		}
		for _, q := range compiled[i].Compiled {
			name := fmt.Sprintf("%s/compiled/%s.%s.%s", base, r.RuleID, q.Target, ext[q.Language])
			if err := put(name, []byte(q.Query+"\n")); err != nil {
				return nil, err
			}
		}
	}
	pk, err := packageFiles(a, in.Bundle, compiled, a.Conf().Interval)
	if err != nil {
		return nil, err
	}
	for _, f := range pk {
		if err := put(base+"/packages/"+f.FileName, []byte(f.Content)); err != nil {
			return nil, err
		}
	}
	gb, _ := json.MarshalIndent(in.Bundle.CoverageGaps, "", "  ")
	if err := put(base+"/coverage-gaps.json", append(gb, '\n')); err != nil {
		return nil, err
	}
	d, err := a.definition(in.Bundle.Lineage.ScenarioID)
	if err == nil {
		if x, err := ir.Extract(a.cat, d, in.Bundle.Lineage.PathID, ir.Options{}); err == nil {
			if err := put(base+"/audit-policy.yaml", []byte(policy.Render(x.AuditPolicyRequirements))); err != nil {
				return nil, err
			}
		}
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	return map[string]any{"written": files, "validation": val}, nil
}

func packageFiles(a *App, b *generate.Bundle, compiled []compiledRule, interval string) ([]deploy.File, error) {
	byID := map[string]*sigma.Rule{}
	for _, r := range b.Rules {
		if pr, _ := sigma.Parse([]byte(r.SigmaYAML)); pr != nil {
			byID[pr.ID] = pr
		}
	}
	var items []deploy.Item
	for _, c := range compiled {
		for _, q := range c.Compiled {
			if q.Language == "lucene" {
				continue
			}
			items = append(items, deploy.Item{Rule: byID[c.RuleID], Query: q})
		}
	}
	files, err := deploy.Build(items, deploy.Options{Interval: interval})
	if err != nil {
		return nil, &toolError{Code: "E-PACKAGE", Message: err.Error()}
	}
	return files, nil
}

func hPackage(a *App, args json.RawMessage) (any, error) {
	var in struct {
		Bundle   *generate.Bundle             `json:"bundle"`
		Targets  []string                     `json:"targets"`
		Profiles map[string]string            `json:"profiles"`
		Sources  map[string]map[string]string `json:"sources"`
		Interval string                       `json:"interval"`
	}
	if err := decode(args, &in); err != nil {
		return nil, err
	}
	if in.Bundle == nil {
		return nil, &invalidParams{msg: "bundle is required"}
	}
	rs, err := rulesFrom("", in.Bundle)
	if err != nil {
		return nil, err
	}
	rep, err := a.report("")
	if err != nil {
		return nil, err
	}
	comp, err := compileRules(a, rs, compileOpts{Targets: in.Targets, Profiles: in.Profiles, Sources: in.Sources, ElasticLanguage: "esql"}, rep)
	if err != nil {
		return nil, err
	}
	val := comp["validation"].(bundleValidation)
	if !val.Valid {
		return nil, &toolError{Code: "E-PACKAGE", Message: "bundle has invalid rules; fix them first", Hint: "kubeseek_validate_sigma_rule"}
	}
	iv := in.Interval
	if iv == "" {
		iv = a.Conf().Interval
	}
	files, err := packageFiles(a, in.Bundle, comp["rules"].([]compiledRule), iv)
	if err != nil {
		return nil, err
	}
	return map[string]any{"packages": files, "note": "Every rule ships disabled. Review, then enable: Splunk disabled = 0, Elastic enabled: true, Sentinel enabled: true."}, nil
}
