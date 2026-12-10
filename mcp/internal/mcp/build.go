package mcp

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/compile"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/deploy"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/eval"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/generate"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/replay"
	rtpkg "github.com/kubeseek-project/kubeseek/mcp/internal/siem/runtime"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/sigma"
	"github.com/kubeseek-project/kubeseek/mcp/internal/version"
)

// ManifestFormat is the detection-as-code build manifest format.
const ManifestFormat = "kubeseek.build-manifest.v1"

// ESQLIndex is the index the CI check loads the replay corpus into.
const ESQLIndex = "kubeseek-ci-audit"

// BuildOptions configure a full detection-as-code build.
type BuildOptions struct {
	Out          string
	RuleDate     string
	Report       string
	Baseline     string
	Targets      []string
	Scenarios    []string
	Timespan     string
	Interval     string
	AllowNonTrue bool
	NoAutoTune   bool
	Gates        Gates
}

// Gates fail the build.
type Gates struct {
	MinRecall      float64 `json:"min_recall,omitempty"`
	MaxNoisePerDay float64 `json:"max_noise_per_day,omitempty"`
	FailOnHigh     bool    `json:"fail_on_high_findings"`
}

// PathEntry is one path's build result.
type PathEntry struct {
	ScenarioID       string   `json:"scenario_id"`
	PathID           string   `json:"path_id"`
	Status           string   `json:"evaluation_status"`
	Skipped          string   `json:"skipped,omitempty"`
	Valid            bool     `json:"valid"`
	Tuned            bool     `json:"tuned"`
	Rules            int      `json:"rules"`
	Grade            string   `json:"grade"`
	TunedGrade       string   `json:"grade_after_tuning,omitempty"`
	Recall           float64  `json:"recall"`
	AttackEvents     int      `json:"attack_events"`
	Detected         int      `json:"attack_events_detected"`
	BlindSteps       int      `json:"blind_steps"`
	RuntimeSteps     int      `json:"runtime_covered_steps"`
	BlindAfter       int      `json:"blind_steps_after_runtime"`
	NoisePerDay      float64  `json:"fp_noise_per_day"`
	NoisePerDayTuned float64  `json:"fp_noise_per_day_after_tuning"`
	HasSequence      bool     `json:"has_sequence_rule"`
	SequenceDetected bool     `json:"sequence_detected"`
	Findings         []string `json:"findings"`
	High             int      `json:"high_findings"`
}

// RuleEntry is one shipped rule.
type RuleEntry struct {
	RuleID     string            `json:"rule_id"`
	ScenarioID string            `json:"scenario_id"`
	PathID     string            `json:"path_id"`
	Kind       string            `json:"kind"`
	Title      string            `json:"title"`
	Level      string            `json:"level"`
	SHA256     string            `json:"sha256"`
	Tuned      bool              `json:"tuned"`
	Queries    map[string]string `json:"query_sha256"`
	DeployedAs string            `json:"deployed_as,omitempty"`
}

// Totals are the headline numbers.
type Totals struct {
	Scenarios        int            `json:"scenarios"`
	Paths            int            `json:"paths"`
	PathsBuilt       int            `json:"paths_built"`
	PathsSkipped     int            `json:"paths_skipped"`
	Rules            int            `json:"rules"`
	DeployedRules    int            `json:"deployed_rules_per_target"`
	AttackEvents     int            `json:"attack_events"`
	Detected         int            `json:"attack_events_detected"`
	Recall           float64        `json:"recall"`
	NoisePerDay      float64        `json:"fp_noise_per_day"`
	NoisePerDayTuned float64        `json:"fp_noise_per_day_after_tuning"`
	Grades           map[string]int `json:"grades"`
	TunedGrades      map[string]int `json:"grades_after_tuning"`
	HighFindings     int            `json:"high_findings"`
	InvalidBundles   int            `json:"invalid_bundles"`
	// Step coverage across all built paths (audit, runtime, neither).
	Steps        int `json:"steps"`
	AuditSteps   int `json:"steps_audit"`
	RuntimeSteps int `json:"steps_runtime"`
	BlindSteps   int `json:"steps_blind"`
}

// DefinitionFile pins one definition file.
type DefinitionFile struct {
	ScenarioID string `json:"scenario_id"`
	File       string `json:"file"`
	SHA256     string `json:"sha256"`
}

// Manifest is the build's machine-readable result (diffed between builds).
type Manifest struct {
	Format      string           `json:"format"`
	Generator   string           `json:"generator_version"`
	Catalog     string           `json:"catalog_version"`
	RuleDate    string           `json:"rule_date"`
	Definitions []DefinitionFile `json:"definitions"`
	Totals      Totals           `json:"totals"`
	Paths       []PathEntry      `json:"paths"`
	Rules       []RuleEntry      `json:"rules"`
	Runtime     *RuntimeManifest `json:"runtime,omitempty"`
	Chains      *ChainManifest   `json:"chains,omitempty"`
	Gates       Gates            `json:"gates"`
	GateFailed  []string         `json:"gate_failures"`
}

// ESQLCase is one query the CI runs against Elasticsearch.
type ESQLCase struct {
	RuleID   string   `json:"rule_id"`
	Kind     string   `json:"kind"`
	Query    string   `json:"query"`
	GroupBy  []string `json:"group_by,omitempty"`
	Expect   []string `json:"expect"`
	Warnings []string `json:"warnings,omitempty"`
	// Telemetry is "runtime" for queries over Falco alerts (index
	// kubeseek-ci-falco, ids in kubeseek_event_id), "chain" for workload
	// chains over both (groups in ks_entity); empty for audit.
	Telemetry string `json:"telemetry,omitempty"`
}

// Build drafts, replays, tunes, validates, compiles and packages every path.
func Build(a *App, o BuildOptions) (*Manifest, error) {
	if o.Out == "" {
		return nil, fmt.Errorf("--out is required")
	}
	if o.RuleDate == "" {
		o.RuleDate = "2026-01-01"
	}
	if len(o.Targets) == 0 {
		o.Targets = []string{"splunk", "elastic", "sentinel"}
	}
	rep, err := a.report(o.Report)
	if err != nil {
		return nil, err
	}
	benign, tuneOn, err := a.benignCorpus(o.Baseline, 1)
	if err != nil {
		return nil, err
	}
	defs, err := a.defs.List()
	if err != nil {
		return nil, err
	}
	m := &Manifest{Format: ManifestFormat, Generator: version.Generator, Catalog: a.cat.Version, RuleDate: o.RuleDate,
		Definitions: []DefinitionFile{}, Paths: []PathEntry{}, Rules: []RuleEntry{}, Gates: o.Gates, GateFailed: []string{},
		Totals: Totals{Grades: map[string]int{}, TunedGrades: map[string]int{}}}
	keep := map[string]bool{}
	for _, s := range o.Scenarios {
		keep[s] = true
	}
	if err := os.MkdirAll(o.Out, 0o755); err != nil {
		return nil, err
	}
	w := &writer{root: o.Out}
	var allAttack []*replay.Labelled
	type shipped struct {
		rule *sigma.Rule
		qs   []*compile.Query
	}
	var ship []shipped
	allRules := map[string]*sigma.Rule{}
	var cov []rtpkg.StepCoverage
	var chainPaths []chainPath
	noise, noiseT := 0.0, 0.0
	for _, d := range defs {
		if len(keep) > 0 && !keep[d.ID] {
			continue
		}
		m.Totals.Scenarios++
		m.Definitions = append(m.Definitions, DefinitionFile{ScenarioID: d.ID, File: filepath.Base(d.File), SHA256: d.SHA256})
		for _, p := range d.Paths {
			m.Totals.Paths++
			pe := PathEntry{ScenarioID: d.ID, PathID: p.ID, Status: "NONE", Findings: []string{}}
			x, _, err := a.extract(d.ID, p.ID, o.Report, nil)
			if err != nil {
				pe.Skipped = err.Error()
				m.Paths = append(m.Paths, pe)
				m.Totals.PathsSkipped++
				continue
			}
			pe.Status = x.Evaluation.Status
			pc := rtpkg.Cover(x, a.rt)
			cov = append(cov, pc...)
			for _, sc := range pc {
				switch sc.Telemetry {
				case rtpkg.CoveredRuntime:
					pe.RuntimeSteps++
				case rtpkg.CoveredNone:
					pe.BlindAfter++
				}
			}
			b, err := generate.Draft(x, generate.Request{Grouping: "sequence", Timespan: o.Timespan, AllowNonTrue: o.AllowNonTrue, RuleDate: o.RuleDate})
			if err == nil {
				b, err = applyBaseline(a, b, x)
			}
			if err != nil {
				pe.Skipped = err.Error()
				m.Paths = append(m.Paths, pe)
				m.Totals.PathsSkipped++
				continue
			}
			at, err := replay.Synthesize(a.cat, d, p.ID, replay.Options{Report: rep})
			if err != nil {
				return nil, fmt.Errorf("%s/%s: %w", d.ID, p.ID, err)
			}
			allAttack = append(allAttack, at.Events...)
			s, err := replay.Evaluate(b, at, benign, replay.ScoreOptions{TuneOn: tuneOn})
			if err != nil {
				return nil, fmt.Errorf("%s/%s: %w", d.ID, p.ID, err)
			}
			final := b
			if !o.NoAutoTune && len(s.Suggestions) > 0 {
				if tb, err := replay.ApplySuggestions(b, s.Suggestions); err == nil && validateBundle(a, tb, rep, nil, false).Valid {
					final = tb
					pe.Tuned = true
				}
			}
			val := validateBundle(a, final, rep, nil, false)
			pe.Valid = val.Valid
			if !val.Valid {
				m.Totals.InvalidBundles++
			}
			pe.Rules = len(final.Rules)
			pe.Grade, pe.TunedGrade = s.Summary.Grade, s.Summary.TunedGrade
			if pe.TunedGrade == "" {
				pe.TunedGrade = pe.Grade
			}
			if !pe.Tuned {
				pe.TunedGrade = pe.Grade
			}
			pe.Recall, pe.AttackEvents, pe.Detected, pe.BlindSteps = s.Summary.Recall, s.Summary.AttackEvents, s.Summary.Detected, s.Summary.BlindSteps
			pe.NoisePerDay = s.Summary.FPNoisePerDay
			pe.NoisePerDayTuned = pe.NoisePerDay
			if pe.Tuned {
				pe.NoisePerDayTuned = s.Summary.TunedFPNoisePerDay
			}
			pe.HasSequence, pe.SequenceDetected = s.Path.HasSequenceRule, s.Path.SequenceDetected
			for _, f := range s.Findings {
				if f.Severity == "high" {
					pe.High++
				}
				if f.Severity != "info" {
					pe.Findings = append(pe.Findings, f.Severity+" "+f.Code+": "+f.Message)
				}
			}
			noise += pe.NoisePerDay
			noiseT += pe.NoisePerDayTuned

			// Compile every valid rule.
			rs, _ := rulesFrom("", final)
			comp, err := compileRules(a, rs, compileOpts{Targets: o.Targets, ElasticLanguage: "esql"}, rep)
			if err != nil {
				return nil, fmt.Errorf("%s/%s: %w", d.ID, p.ID, err)
			}
			crs := comp["rules"].([]compiledRule)
			dir := filepath.Join("rules", d.ID, p.ID)
			for i, br := range final.Rules {
				r, _ := sigma.Parse([]byte(br.SigmaYAML))
				allRules[r.ID] = r
				re := RuleEntry{RuleID: br.RuleID, ScenarioID: d.ID, PathID: p.ID, Kind: br.Kind, Title: r.Title, Level: r.Level, SHA256: br.SHA256, Tuned: br.Tuned, Queries: map[string]string{}}
				if i < len(crs) {
					for _, q := range crs[i].Compiled {
						re.Queries[q.Target+"/"+q.Language] = shaHex(q.Query)
					}
					if crs[i].Skipped == "" {
						ship = append(ship, shipped{rule: r, qs: crs[i].Compiled})
					}
				}
				m.Rules = append(m.Rules, re)
				if err := w.file(filepath.Join(dir, br.RuleID+".yml"), []byte(br.SigmaYAML)); err != nil {
					return nil, err
				}
			}
			chainPaths = append(chainPaths, chainPath{x: x, cov: pc, bundle: final, attack: at})
			if err := w.json(filepath.Join(dir, "bundle.json"), final); err != nil {
				return nil, err
			}
			if err := w.json(filepath.Join(dir, "queries.json"), comp); err != nil {
				return nil, err
			}
			if err := w.json(filepath.Join("replay", d.ID, p.ID+".json"), s); err != nil {
				return nil, err
			}
			m.Paths = append(m.Paths, pe)
			m.Totals.PathsBuilt++
			m.Totals.Rules += len(final.Rules)
			m.Totals.AttackEvents += pe.AttackEvents
			m.Totals.Detected += pe.Detected
			m.Totals.Grades[pe.Grade]++
			m.Totals.TunedGrades[pe.TunedGrade]++
			m.Totals.HighFindings += pe.High
		}
	}
	if m.Totals.AttackEvents > 0 {
		m.Totals.Recall = float64(int64(float64(m.Totals.Detected)/float64(m.Totals.AttackEvents)*1000+0.5)) / 1000
	}
	m.Totals.NoisePerDay = float64(int64(noise*10+0.5)) / 10
	m.Totals.NoisePerDayTuned = float64(int64(noiseT*10+0.5)) / 10

	// Runtime telemetry for the steps the audit log cannot see.
	rto, err := buildRuntime(a, o, cov, w)
	if err != nil {
		return nil, fmt.Errorf("runtime: %w", err)
	}
	m.Runtime = rto.manifest

	// Workload chains: audit and runtime steps joined per workload.
	cho, err := buildChains(a, o, chainPaths, rto, allRules, append(append([]*replay.Labelled{}, allAttack...), benign...), w)
	if err != nil {
		return nil, fmt.Errorf("chains: %w", err)
	}
	m.Chains = cho.manifest
	m.Totals.Steps, m.Totals.AuditSteps = rto.manifest.Summary.Steps, rto.manifest.Summary.AuditSteps
	m.Totals.RuntimeSteps, m.Totals.BlindSteps = rto.manifest.Summary.RuntimeSteps, rto.manifest.Summary.BlindSteps

	// Packages: identical compiled queries deploy once (many paths share a step).
	byTarget := map[string]map[string]string{} // target/lang -> query sha -> rule id
	var items []deploy.Item
	for _, s := range ship {
		for _, q := range s.qs {
			k := q.Target + "/" + q.Language
			if byTarget[k] == nil {
				byTarget[k] = map[string]string{}
			}
			h := shaHex(q.Query)
			if first, ok := byTarget[k][h]; ok {
				for i := range m.Rules {
					if m.Rules[i].RuleID == s.rule.ID && m.Rules[i].DeployedAs == "" {
						m.Rules[i].DeployedAs = first
					}
				}
				continue
			}
			byTarget[k][h] = s.rule.ID
			items = append(items, deploy.Item{Rule: s.rule, Query: q})
		}
	}
	for _, v := range byTarget {
		if len(v) > m.Totals.DeployedRules {
			m.Totals.DeployedRules = len(v)
		}
	}
	items = append(items, rto.items...)
	items = append(items, cho.items...)
	files, err := deploy.Build(items, deploy.Options{Interval: o.Interval})
	if err != nil {
		return nil, err
	}
	for _, f := range files {
		if err := w.file(filepath.Join("dist", f.FileName), []byte(f.Content)); err != nil {
			return nil, err
		}
	}

	// Replay corpus and the ES|QL differential test cases.
	replay.SortEvents(allAttack)
	if err := w.ndjson(filepath.Join("corpus", "attack.ndjson"), allAttack); err != nil {
		return nil, err
	}
	if err := w.ndjson(filepath.Join("corpus", "benign.ndjson"), benign); err != nil {
		return nil, err
	}
	cases, err := esqlCases(allRules, allAttack, benign)
	if err != nil {
		return nil, err
	}
	cases = append(cases, rto.cases...)
	cases = append(cases, cho.cases...)
	if err := w.json(filepath.Join("esql", "cases.json"), cases); err != nil {
		return nil, err
	}

	// Gates.
	if m.Totals.InvalidBundles > 0 {
		m.GateFailed = append(m.GateFailed, fmt.Sprintf("%d path bundle(s) failed validation", m.Totals.InvalidBundles))
	}
	for _, r := range m.Runtime.Rules {
		if !r.Valid {
			m.GateFailed = append(m.GateFailed, fmt.Sprintf("runtime rule %s failed validation: %s", r.Key, strings.Join(r.Errors, "; ")))
		}
		if o.Gates.MaxNoisePerDay > 0 && r.NoisePerDayTuned > o.Gates.MaxNoisePerDay {
			m.GateFailed = append(m.GateFailed, fmt.Sprintf("runtime rule %s fires %.1f benign alerts/day after tuning > %.1f", r.Key, r.NoisePerDayTuned, o.Gates.MaxNoisePerDay))
		}
	}
	for _, c := range m.Chains.Rules {
		if !c.Valid {
			m.GateFailed = append(m.GateFailed, fmt.Sprintf("chain %s (%s/%s) failed validation: %s", c.RuleID, c.ScenarioID, c.PathID, strings.Join(c.Errors, "; ")))
		}
		if c.DecoysFired > 0 {
			m.GateFailed = append(m.GateFailed, fmt.Sprintf("chain %s (%s/%s) fired on a decoy whose steps ran in two workloads: the workload join is broken", c.RuleID, c.ScenarioID, c.PathID))
		}
	}
	for _, pe := range m.Paths {
		if pe.Skipped != "" {
			continue
		}
		id := pe.ScenarioID + "/" + pe.PathID
		if o.Gates.FailOnHigh && pe.High > 0 {
			m.GateFailed = append(m.GateFailed, fmt.Sprintf("%s has %d high finding(s)", id, pe.High))
		}
		if o.Gates.MinRecall > 0 && pe.AttackEvents > 0 && pe.Recall < o.Gates.MinRecall {
			m.GateFailed = append(m.GateFailed, fmt.Sprintf("%s recall %.3f < %.3f", id, pe.Recall, o.Gates.MinRecall))
		}
		if o.Gates.MaxNoisePerDay > 0 && pe.NoisePerDayTuned > o.Gates.MaxNoisePerDay {
			m.GateFailed = append(m.GateFailed, fmt.Sprintf("%s fires %.1f benign alerts/day after tuning > %.1f", id, pe.NoisePerDayTuned, o.Gates.MaxNoisePerDay))
		}
	}
	if err := w.json("manifest.json", m); err != nil {
		return nil, err
	}
	if err := w.file("scorecard.md", []byte(Scorecard(m, nil))); err != nil {
		return nil, err
	}
	return m, nil
}

// esqlCases compiles every rule to ES|QL against the CI index and records the
// audit ids (or sequence groups) the reference evaluator matches on the corpus.
func esqlCases(rules map[string]*sigma.Rule, attack, benign []*replay.Labelled) ([]ESQLCase, error) {
	all := append(append([]*replay.Labelled{}, attack...), benign...)
	replay.SortEvents(all)
	var raw []map[string]any
	for _, e := range all {
		raw = append(raw, e.Event)
	}
	var ids []string
	for id := range rules {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	bases := map[string]*sigma.Rule{}
	compiled := map[string]*eval.Compiled{}
	for _, id := range ids {
		r := rules[id]
		if r.IsCorrelation() {
			continue
		}
		bases[id] = r
		c, err := eval.Compile(r)
		if err != nil {
			return nil, err
		}
		compiled[id] = c
	}
	src := map[string]string{"index": ESQLIndex}
	out := []ESQLCase{}
	for _, id := range ids {
		r := rules[id]
		var q *compile.Query
		var err error
		ec := ESQLCase{RuleID: id, Kind: "detection", Expect: []string{}}
		if r.IsCorrelation() {
			ec.Kind = "correlation"
			span, _ := generate.SpanSeconds(r.Correlation.Timespan)
			q, err = compile.Correlation(r, bases, "elastic", "", "esql", span, src)
			if err != nil {
				continue
			}
			var steps []*eval.Compiled
			for _, b := range r.Correlation.Rules {
				steps = append(steps, compiled[b])
			}
			for _, sm := range eval.Sequence(r.Correlation, steps, span, raw) {
				ec.Expect = append(ec.Expect, strings.ToLower(sm.Key))
			}
			ec.GroupBy = r.Correlation.GroupBy
			ec.Query = q.Query
		} else {
			q, err = compile.Compile(r, "elastic", "", "esql", src)
			if err != nil {
				return nil, err
			}
			body := q.Query
			if i := strings.LastIndex(body, "\n| KEEP "); i >= 0 {
				body = body[:i]
			}
			ec.Query = body + "\n| KEEP kubernetes.audit.auditID\n| LIMIT 10000"
			c := compiled[id]
			for _, e := range all {
				if c.Match(e.Event).Matched {
					ec.Expect = append(ec.Expect, e.ID)
				}
			}
		}
		for _, w := range q.Warnings {
			if w.Code != "W-CMP-003" && w.Code != "W-CMP-004" {
				ec.Warnings = append(ec.Warnings, w.Message)
			}
		}
		sort.Strings(ec.Expect)
		out = append(out, ec)
	}
	return out, nil
}

type writer struct{ root string }

func (w *writer) file(rel string, b []byte) error {
	p := filepath.Join(w.root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	return os.WriteFile(p, b, 0o644)
}

func (w *writer) json(rel string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return w.file(rel, append(b, '\n'))
}

func (w *writer) ndjson(rel string, evs []*replay.Labelled) error {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	for _, e := range evs {
		if err := enc.Encode(e); err != nil {
			return err
		}
	}
	return w.file(rel, buf.Bytes())
}

func shaHex(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}
