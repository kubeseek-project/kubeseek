package mcp

import (
	"encoding/json"

	rt "github.com/kubeseek-project/kubeseek/mcp/internal/siem/runtime"
)

type runtimeIn struct {
	ScenarioID   string   `json:"scenario_id"`
	PathID       string   `json:"path_id"`
	ReportPath   string   `json:"report_path"`
	Targets      []string `json:"target_siems"`
	RuleDate     string   `json:"rule_date"`
	NoAutoTune   bool     `json:"no_autotune"`
	IncludeSigma bool     `json:"include_sigma"`
}

func hRuntime(a *App, args json.RawMessage) (any, error) {
	var in runtimeIn
	if err := decode(args, &in); err != nil {
		return nil, err
	}
	if in.PathID != "" && in.ScenarioID == "" {
		return nil, &invalidParams{msg: "path_id needs scenario_id"}
	}
	for _, t := range in.Targets {
		if t != "splunk" && t != "elastic" && t != "sentinel" {
			return nil, &invalidParams{msg: "target_siems: unknown target " + t}
		}
	}
	if in.RuleDate == "" {
		in.RuleDate = "2026-01-01"
	}
	defs, err := a.defs.List()
	if err != nil {
		return nil, err
	}
	var cov []rt.StepCoverage
	paths := 0
	for _, d := range defs {
		if in.ScenarioID != "" && d.ID != in.ScenarioID {
			continue
		}
		for _, p := range d.Paths {
			if in.PathID != "" && p.ID != in.PathID {
				continue
			}
			x, _, err := a.extract(d.ID, p.ID, in.ReportPath, nil)
			if err != nil {
				if in.PathID != "" {
					return nil, err
				}
				continue // the build reports skipped paths; here they add nothing
			}
			paths++
			cov = append(cov, rt.Cover(x, a.rt)...)
		}
	}
	if paths == 0 {
		return nil, &toolError{Code: "E-NOT-FOUND", Message: "no path matched scenario_id/path_id"}
	}
	res, err := rt.Run(a.rt, cov, rt.Options{BuildOptions: rt.BuildOptions{Date: in.RuleDate, Targets: in.Targets}, NoTuning: in.NoAutoTune})
	if err != nil {
		return nil, &toolError{Code: "E-RUNTIME", Message: err.Error()}
	}
	type ruleOut struct {
		Key        string           `json:"key"`
		RuleID     string           `json:"rule_id"`
		Title      string           `json:"title"`
		Level      string           `json:"level"`
		Actions    []string         `json:"actions"`
		Steps      int              `json:"covered_steps"`
		Valid      bool             `json:"valid"`
		Errors     []string         `json:"errors,omitempty"`
		Score      *rt.RuleScore    `json:"score,omitempty"`
		TunedScore *rt.RuleScore    `json:"score_after_tuning,omitempty"`
		Tuning     []rt.Suggestion  `json:"tuning,omitempty"`
		Falco      rt.FalcoRule     `json:"falco"`
		Queries    []rt.TargetQuery `json:"queries,omitempty"`
		SigmaYAML  string           `json:"sigma_yaml,omitempty"`
	}
	var rules []ruleOut
	for _, r := range res.Rules {
		o := ruleOut{Key: r.Key, RuleID: r.RuleID, Title: r.Title, Level: r.Level, Actions: r.Actions, Steps: r.Steps, Valid: r.Valid, Errors: r.Errors,
			Score: r.Score, TunedScore: r.TunedScore, Tuning: r.Tuning, Falco: r.Falco, Queries: r.Queries}
		if in.IncludeSigma {
			o.SigmaYAML = r.SigmaYAML
		}
		rules = append(rules, o)
	}
	var blind []rt.StepCoverage
	for _, s := range cov {
		if s.Telemetry == rt.CoveredNone {
			blind = append(blind, s)
		}
	}
	if len(blind) > 50 {
		blind = blind[:50]
	}
	return map[string]any{
		"paths": paths, "summary": res.Summary, "rules": rules,
		"falco_rules_yaml": rt.FalcoRules(res.Rules), "tetragon_policies": res.Policies,
		"blind_steps": blind, "catalog_version": a.rt.Version,
	}, nil
}

var runtimeTool = &tool{
	Name: "kubeseek_runtime_rules", Title: "Runtime rules for steps the audit log cannot see", ReadOnly: true,
	Description: "For one path, one scenario or every definition: classify each attack step as seen by the Kubernetes audit log, by runtime telemetry, or by nothing; generate a runtime Sigma rule per technique (service account token reads, host file access through mounts, nsenter/chroot escapes, kubelet API abuse, runtime socket use, miners, scanners, packet capture, kernel modules, ptrace, release_agent/core_pattern writes ...), compile it to a native Falco rule, to Tetragon TracingPolicies that switch on the needed kernel events, and to Splunk/Elastic/Sentinel queries over forwarded Falco alerts; then replay realistic attack variants against a benign runtime day and return recall, false positives per day and out-of-sample tuning filters.",
	Input: obj([]string{}, map[string]any{
		"scenario_id": pScenario, "path_id": pPath, "report_path": pReport,
		"target_siems":  pTargets,
		"rule_date":     str("Sigma date, YYYY-MM-DD"),
		"no_autotune":   boolean("Return the rules without tuning filters"),
		"include_sigma": boolean("Include each rule's Sigma YAML"),
	}),
	handler: hRuntime,
}

func init() {
	tools = append(tools, runtimeTool)
	toolsByName[runtimeTool.Name] = runtimeTool
}
