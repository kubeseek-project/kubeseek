package mcp

import (
	"bytes"
	"encoding/json"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/chain"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/compile"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/deploy"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/fields"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/generate"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/ir"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/replay"
	rtpkg "github.com/kubeseek-project/kubeseek/mcp/internal/siem/runtime"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/sigma"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/validate"
)

// Indices the CI check loads the replayed chains into; chain queries read
// them together with the audit and Falco corpora.
const (
	ChainAuditIndex   = "kubeseek-ci-chain-audit"
	ChainRuntimeIndex = "kubeseek-ci-chain-falco"
)

// ChainRuleEntry is one shipped workload chain.
type ChainRuleEntry struct {
	RuleID        string   `json:"rule_id"`
	ScenarioID    string   `json:"scenario_id"`
	PathID        string   `json:"path_id"`
	Title         string   `json:"title"`
	Level         string   `json:"level"`
	Steps         []string `json:"steps"`
	Cross         bool     `json:"cross_telemetry"`
	Valid         bool     `json:"valid"`
	Errors        []string `json:"errors,omitempty"`
	Instances     int      `json:"instances"`
	Detected      int      `json:"detected"`
	Recall        float64  `json:"recall"`
	Missed        []string `json:"missed_variants,omitempty"`
	DecoysFired   int      `json:"decoys_fired"`
	OtherAlerts   int      `json:"alerts_outside_replayed_chains"`
	OtherEntities []string `json:"other_entities,omitempty"`
	SHA256        string   `json:"sha256"`
}

// ChainSummary totals the chains of a build.
type ChainSummary struct {
	Rules          int     `json:"rules"`
	ValidRules     int     `json:"valid_rules"`
	CrossTelemetry int     `json:"cross_telemetry_rules"`
	RuntimeOnly    int     `json:"runtime_only_rules"`
	Paths          int     `json:"paths_with_chain"`
	MixedPaths     int     `json:"paths_with_audit_and_runtime_steps"`
	ChainedSteps   int     `json:"steps_in_chains"`
	TokenJoins     int     `json:"token_joined_steps"`
	Instances      int     `json:"instances"`
	Detected       int     `json:"detected"`
	Recall         float64 `json:"recall"`
	Decoys         int     `json:"decoys"`
	DecoysFired    int     `json:"decoys_fired"`
	OtherAlerts    int     `json:"alerts_outside_replayed_chains"`
	ChainEvents    int     `json:"replayed_events"`
}

// ChainManifest is the chain part of a build.
type ChainManifest struct {
	Summary ChainSummary     `json:"summary"`
	Rules   []ChainRuleEntry `json:"rules"`
	Notes   []string         `json:"notes,omitempty"`
}

// chainPath is what the build loop keeps per path for the chain stage.
type chainPath struct {
	x      *ir.IR
	cov    []rtpkg.StepCoverage
	bundle *generate.Bundle
	attack *replay.Attack
}

type chainOut struct {
	manifest  *ChainManifest
	cases     []ESQLCase
	items     []deploy.Item
	instances []chain.Instance
	yaml      map[string]string
}

// buildChains plans, replays, checks and compiles the workload chains.
func buildChains(a *App, o BuildOptions, paths []chainPath, rto *runtimeOut, auditRules map[string]*sigma.Rule, auditCorpus []*replay.Labelled, w *writer) (*chainOut, error) {
	out := &chainOut{manifest: &ChainManifest{Rules: []ChainRuleEntry{}}}
	sum := &out.manifest.Summary
	rtRules := map[string]chain.RuntimeRule{}
	tels := map[string]string{}
	bases := map[string]*sigma.Rule{}
	for id, r := range auditRules {
		if !r.IsCorrelation() {
			bases[id], tels[id] = r, fields.Audit
		}
	}
	for key, r := range rto.parsed {
		rtRules[key] = chain.RuntimeRule{ID: r.ID, Level: r.Level, Tags: r.Tags}
		bases[r.ID], tels[r.ID] = r, fields.Runtime
	}
	type planned struct {
		plan  chain.Plan
		rule  *sigma.Rule
		yaml  string
		valid bool
		errs  []string
	}
	var all []planned
	var insts []chain.Instance
	var chainEvents []*chain.Event
	slot := 0
	for _, p := range paths {
		hasA, hasR := false, false
		for _, c := range p.cov {
			hasA = hasA || c.Telemetry == rtpkg.CoveredAudit
			hasR = hasR || c.Telemetry == rtpkg.CoveredRuntime
		}
		if hasA && hasR {
			sum.MixedPaths++
		}
		auditIDs := map[string]string{}
		for _, br := range p.bundle.Rules {
			if br.Kind == "detection" && len(br.SignalIDs) == 1 {
				auditIDs[br.SignalIDs[0]] = br.RuleID
			}
		}
		plans, notes := chain.PlanPath(chain.Inputs{IR: p.x, Coverage: p.cov, AuditRules: auditIDs, RuntimeRules: rtRules})
		for _, n := range notes {
			out.manifest.Notes = append(out.manifest.Notes, p.x.Source.ScenarioID+"/"+p.x.Source.PathID+": "+n)
		}
		if len(plans) > 0 {
			sum.Paths++
		}
		for _, pl := range plans {
			r := chain.Rule(pl, chain.Request{Timespan: o.Timespan, Date: o.RuleDate, Status: p.x.Evaluation.Status, Title: p.x.ScenarioTitle, Tags: p.x.ScenarioAttackTags})
			y := sigma.Emit(r)
			parsed, res := validate.YAML(y, validate.Context{Bundle: bases})
			pp := planned{plan: pl, rule: r, yaml: y, valid: res.Valid}
			if parsed != nil {
				pp.rule = parsed
			}
			for _, e := range res.Errors {
				pp.errs = append(pp.errs, e.Code+" "+e.Path+": "+e.Message)
			}
			all = append(all, pp)
			var evs []*chain.Event
			var in []chain.Instance
			in, evs, slot = chain.Synthesize(pl, r.ID, p.attack, a.rt, slot)
			insts = append(insts, in...)
			chainEvents = append(chainEvents, evs...)
		}
	}
	sum.ChainEvents = len(chainEvents)

	// The mixed corpus: the audit replay corpus, the runtime corpus and the
	// replayed chains.
	var mixed []*chain.Event
	for _, e := range auditCorpus {
		mixed = append(mixed, &chain.Event{ID: e.ID, Telemetry: fields.Audit, Time: auditTime(e.Event), Data: e.Event})
	}
	for _, set := range [][]rtpkg.Event{rto.res.Attack, rto.res.Benign} {
		for i := range set {
			e := &set[i]
			t, _ := time.Parse(time.RFC3339, e.Time)
			mixed = append(mixed, &chain.Event{ID: e.ID, Telemetry: fields.Runtime, Time: t, Data: e.Nested()})
		}
	}
	mixed = append(mixed, chainEvents...)
	corpus := chain.NewCorpus(mixed)

	span, _ := generate.SpanSeconds(orDefault(o.Timespan, "30m"))
	src := compile.ChainSources{
		Audit:   map[string]string{"index": ESQLIndex + ", " + ChainAuditIndex},
		Runtime: map[string]string{"index": RuntimeESQLIndex + ", " + ChainRuntimeIndex},
	}
	for _, pp := range all {
		r := pp.rule
		e := ChainRuleEntry{RuleID: r.ID, ScenarioID: pp.plan.ScenarioID, PathID: pp.plan.PathID, Title: r.Title, Level: r.Level,
			Cross: pp.plan.CrossTelemetry(), Valid: pp.valid, Errors: pp.errs, SHA256: sigma.SHA256(pp.yaml)}
		for _, s := range pp.plan.Steps {
			e.Steps = append(e.Steps, s.StepID+" "+s.Action+" ("+s.Telemetry+", "+strings.TrimPrefix(s.Key, "kubeseek.workload.")+")")
			if s.Key == fields.EntityToken {
				sum.TokenJoins++
			}
		}
		sum.Rules++
		sum.ChainedSteps += len(pp.plan.Steps)
		if e.Cross {
			sum.CrossTelemetry++
		} else {
			sum.RuntimeOnly++
		}
		if w != nil {
			if err := w.file(filepath.Join("chains", "sigma", r.ID+".yml"), []byte(pp.yaml)); err != nil {
				return nil, err
			}
		}
		if !pp.valid {
			out.manifest.Rules = append(out.manifest.Rules, e)
			continue
		}
		sum.ValidRules++
		matches, err := chain.Evaluate(r, bases, tels, span, corpus)
		if err != nil {
			return nil, fmt.Errorf("chain %s: %w", r.ID, err)
		}
		s := chain.ScoreRule(r, insts, matches)
		e.Instances, e.Detected, e.Recall, e.Missed = s.Instances, s.Detected, round3(s.Recall), s.Missed
		e.DecoysFired, e.OtherAlerts, e.OtherEntities = s.DecoysFired, s.OtherAlerts, s.OtherEntities
		sum.Instances += s.Instances
		sum.Detected += s.Detected
		sum.Decoys += s.Decoys
		sum.DecoysFired += s.DecoysFired
		sum.OtherAlerts += s.OtherAlerts
		out.manifest.Rules = append(out.manifest.Rules, e)

		for _, t := range o.Targets {
			lang := compile.Languages[t][0]
			q, err := compile.Chain(r, bases, t, lang, span, compile.ChainSources{})
			if err != nil {
				return nil, fmt.Errorf("chain %s: %w", r.ID, err)
			}
			out.items = append(out.items, deploy.Item{Rule: r, Query: q})
		}
		q, err := compile.Chain(r, bases, "elastic", "esql", span, src)
		if err != nil {
			return nil, fmt.Errorf("chain %s: %w", r.ID, err)
		}
		ec := ESQLCase{RuleID: r.ID, Kind: "correlation", Telemetry: "chain", Query: q.Query, GroupBy: []string{compile.ChainEntityColumn}, Expect: []string{}}
		for _, m := range matches {
			ec.Expect = append(ec.Expect, m.Key)
		}
		for _, wn := range q.Warnings {
			if wn.Code != "W-CMP-003" && wn.Code != "W-CMP-004" && wn.Code != "W-CMP-005" {
				ec.Warnings = append(ec.Warnings, wn.Message)
			}
		}
		out.cases = append(out.cases, ec)
	}
	if sum.Instances > 0 {
		sum.Recall = round3(float64(sum.Detected) / float64(sum.Instances))
	}
	sort.Slice(out.manifest.Rules, func(i, j int) bool {
		a, b := out.manifest.Rules[i], out.manifest.Rules[j]
		if a.ScenarioID != b.ScenarioID {
			return a.ScenarioID < b.ScenarioID
		}
		if a.PathID != b.PathID {
			return a.PathID < b.PathID
		}
		return a.RuleID < b.RuleID
	})
	if len(out.manifest.Notes) > 200 {
		out.manifest.Notes = append(out.manifest.Notes[:200], fmt.Sprintf("… %d more", len(out.manifest.Notes)-200))
	}

	out.instances, out.yaml = insts, map[string]string{}
	for _, pp := range all {
		out.yaml[pp.rule.ID] = pp.yaml
	}
	if w == nil {
		return out, nil
	}
	// Files: plans, instances and the replayed corpus in esql-check's shape.
	if err := w.json(filepath.Join("chains", "chains.json"), map[string]any{"summary": sum, "rules": out.manifest.Rules, "instances": insts}); err != nil {
		return nil, err
	}
	var ab, rb bytes.Buffer
	ae, re := json.NewEncoder(&ab), json.NewEncoder(&rb)
	for _, e := range chainEvents {
		line := map[string]any{"id": e.ID, "kind": e.Kind, "instance": e.Instance, "timestamp": e.Time.UTC().Format(time.RFC3339), "event": e.Data}
		enc := ae
		if e.Telemetry == fields.Runtime {
			enc = re
		}
		if err := enc.Encode(line); err != nil {
			return nil, err
		}
	}
	if err := w.file(filepath.Join("chains", "corpus", "audit", "attack.ndjson"), ab.Bytes()); err != nil {
		return nil, err
	}
	if err := w.file(filepath.Join("chains", "corpus", "runtime", "attack.ndjson"), rb.Bytes()); err != nil {
		return nil, err
	}
	return out, nil
}

func auditTime(ev map[string]any) time.Time {
	for _, k := range []string{"requestReceivedTimestamp", "stageTimestamp"} {
		if s, ok := ev[k].(string); ok {
			if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
				return t
			}
		}
	}
	return time.Time{}
}

func orDefault(s, d string) string {
	if s == "" {
		return d
	}
	return s
}
