package siem_test

import (
	"io/fs"
	"testing"

	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/catalog"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/definition"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/generate"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/ir"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/replay"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/runtime"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/validate"
	"github.com/kubeseek-project/kubeseek/scenarios"
)

// TestEngineDefinitions runs every product definition built into the
// scenarios module through the whole pipeline.
func TestEngineDefinitions(t *testing.T) {
	cat := catalog.Builtin()
	src := definition.Builtin()
	defs, err := src.List()
	if err != nil {
		t.Fatal(err)
	}
	files, err := fs.Glob(scenarios.Files(), "definitions/*.yaml")
	if err != nil || len(defs) != len(files) || len(defs) == 0 {
		t.Fatalf("built-in source lists %d definitions, the scenarios module embeds %d (%v)", len(defs), len(files), err)
	}
	paths, rules, gaps, unmapped := 0, 0, 0, map[string]bool{}
	rtc := runtime.Builtin()
	var cov []runtime.StepCoverage
	for _, d := range defs {
		for _, p := range d.Paths {
			paths++
			x, err := ir.Extract(cat, d, p.ID, ir.Options{})
			if err != nil {
				t.Fatalf("%s/%s: %v", d.ID, p.ID, err)
			}
			cov = append(cov, runtime.Cover(x, rtc)...)
			if _, err := replay.Synthesize(cat, d, p.ID, replay.Options{}); err != nil {
				t.Errorf("%s/%s replay: %v", d.ID, p.ID, err)
			}
			for _, g := range x.CoverageGaps {
				gaps++
				if g.Observability == catalog.Unmapped {
					unmapped[g.Action] = true
				}
			}
			if len(x.Signals) == 0 {
				continue
			}
			b, err := generate.Draft(x, generate.Request{RuleDate: "2026-11-30", Grouping: "any_step"})
			if err != nil {
				t.Fatalf("%s/%s: %v", d.ID, p.ID, err)
			}
			for _, r := range b.Rules {
				rules++
				if _, res := validate.YAML(r.SigmaYAML, validate.Context{Definitions: src, Catalog: cat}); !res.Valid {
					t.Errorf("%s/%s: %+v", d.ID, p.ID, res.Errors)
				}
			}
		}
	}
	t.Logf("%d definitions, %d paths, %d rules, %d coverage gaps, unmapped actions: %v", len(defs), paths, rules, gaps, unmapped)
	if len(unmapped) > 0 {
		t.Errorf("actions with binding variables but no catalog defaults: %v", unmapped)
	}
	res, err := runtime.Run(rtc, cov, runtime.Options{BuildOptions: runtime.BuildOptions{Date: "2026-11-30", Targets: []string{"splunk", "elastic", "sentinel"}}})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range res.Rules {
		if !r.Valid {
			t.Errorf("runtime rule %s: %v", r.Key, r.Errors)
		}
	}
	s := res.Summary
	t.Logf("steps: %d audit, %d runtime, %d blind (%v); %d runtime rules, recall %.3f", s.AuditSteps, s.RuntimeSteps, s.BlindSteps, s.BlindByAction, s.Rules, s.Recall)
}
