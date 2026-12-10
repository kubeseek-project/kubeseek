package mcp

import (
	"encoding/json"
	"sort"
	"strings"

	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/catalog"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/generate"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/ir"
)

type gapStat struct {
	Action             string   `json:"action"`
	Observability      string   `json:"observability"`
	Paths              int      `json:"paths"`
	Reason             string   `json:"reason"`
	SuggestedTelemetry []string `json:"suggested_telemetry,omitempty"`
}

type scenarioCoverage struct {
	ScenarioID     string         `json:"scenario_id"`
	Name           string         `json:"name"`
	Paths          int            `json:"paths"`
	WithRules      int            `json:"paths_with_rules"`
	WithSequence   int            `json:"paths_with_sequence_rule"`
	FullyAudited   int            `json:"paths_fully_audited"`
	Unmapped       []string       `json:"unmapped_actions,omitempty"`
	Status         map[string]int `json:"path_status,omitempty"`
	TrueWithRules  *int           `json:"true_paths_with_rules,omitempty"`
	TrueBlindPaths []string       `json:"true_paths_without_rules,omitempty"`
	// ReportMismatch: the report's result comes from another definition
	// file, so its verdicts are not linked to these paths.
	ReportMismatch string `json:"report_mismatch,omitempty"`
}

func hCoverage(a *App, args json.RawMessage) (any, error) {
	var in struct {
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
	gaps := map[string]*gapStat{}
	var rows []scenarioCoverage
	tot := map[string]int{}
	q := strings.ToLower(in.Query)
	for _, d := range defs {
		if q != "" && !strings.Contains(strings.ToLower(d.ID+" "+d.Name+" "+d.NameEN), q) {
			continue
		}
		row := scenarioCoverage{ScenarioID: d.ID, Name: d.NameEN, Paths: len(d.Paths)}
		if row.Name == "" {
			row.Name = d.Name
		}
		unm := map[string]bool{}
		trueWith := 0
		mismatch := false
		if rep != nil {
			row.Status = map[string]int{}
			if err := rep.CheckDefinition(d); err != nil {
				row.ReportMismatch, mismatch = err.Error(), true
				tot["report_mismatched_scenarios"]++
			}
		}
		for _, p := range d.Paths {
			x, err := ir.Extract(a.cat, d, p.ID, ir.Options{})
			if err != nil {
				return nil, &toolError{Code: "E-IR", Message: err.Error()}
			}
			has := len(x.Signals) > 0
			if has {
				row.WithRules++
			}
			if segs, _ := generate.Segments(x, x.Signals, generate.ChangesIdentity(x)); len(segs) > 0 {
				row.WithSequence++
			}
			blind := false
			seen := map[string]bool{}
			for _, g := range x.CoverageGaps {
				blind = true
				if g.Observability == catalog.Unmapped {
					unm[g.Action] = true
				}
				if seen[g.Action] {
					continue
				}
				seen[g.Action] = true
				gs := gaps[g.Action]
				if gs == nil {
					gs = &gapStat{Action: g.Action, Observability: g.Observability, Reason: g.Reason, SuggestedTelemetry: g.SuggestedTelemetry}
					gaps[g.Action] = gs
				}
				gs.Paths++
			}
			if !blind {
				row.FullyAudited++
			}
			if rep != nil {
				st := "NOT_IN_REPORT"
				if mismatch {
					st = "DEFINITION_MISMATCH"
				} else if r, ok := rep.Find(d.ID, p.ID); ok {
					st = r.Status
				}
				row.Status[st]++
				if st == "TRUE" {
					if has {
						trueWith++
					} else {
						row.TrueBlindPaths = append(row.TrueBlindPaths, p.ID)
					}
				}
			}
		}
		if rep != nil {
			row.TrueWithRules = &trueWith
			tot["true_paths"] += row.Status["TRUE"]
			tot["true_paths_with_rules"] += trueWith
		}
		for u := range unm {
			row.Unmapped = append(row.Unmapped, u)
		}
		sort.Strings(row.Unmapped)
		tot["scenarios"]++
		tot["paths"] += row.Paths
		tot["paths_with_rules"] += row.WithRules
		tot["paths_with_sequence_rule"] += row.WithSequence
		tot["paths_fully_audited"] += row.FullyAudited
		rows = append(rows, row)
	}
	var gl []*gapStat
	for _, g := range gaps {
		gl = append(gl, g)
	}
	sort.Slice(gl, func(i, j int) bool {
		if gl[i].Paths != gl[j].Paths {
			return gl[i].Paths > gl[j].Paths
		}
		return gl[i].Action < gl[j].Action
	})
	return map[string]any{
		"totals":    tot,
		"scenarios": rows,
		"gaps":      gl,
		"note":      "paths_with_rules: at least one step is visible in the Kubernetes audit log. Gaps list the steps that need other telemetry (runtime sensors, network flow logs).",
	}, nil
}
