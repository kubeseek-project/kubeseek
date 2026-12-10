package mcp

import (
	"bytes"
	"encoding/json"
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/compile"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/deploy"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/eval"
	rt "github.com/kubeseek-project/kubeseek/mcp/internal/siem/runtime"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/sigma"
)

// RuntimeESQLIndex is the index the CI check loads runtime events into, shaped
// like falcosidekick's Elasticsearch documents (fields under output_fields).
const RuntimeESQLIndex = "kubeseek-ci-falco"

// RuntimeRuleEntry is one shipped runtime rule.
type RuntimeRuleEntry struct {
	RuleID           string          `json:"rule_id"`
	Key              string          `json:"key"`
	Title            string          `json:"title"`
	Level            string          `json:"level"`
	Actions          []string        `json:"actions"`
	Steps            int             `json:"covered_steps"`
	Paths            int             `json:"covered_paths"`
	Valid            bool            `json:"valid"`
	Errors           []string        `json:"errors,omitempty"`
	Grade            string          `json:"grade"`
	TunedGrade       string          `json:"grade_after_tuning"`
	Recall           float64         `json:"recall"`
	Missed           []string        `json:"missed_variants,omitempty"`
	NoisePerDay      float64         `json:"fp_noise_per_day"`
	NoisePerDayTuned float64         `json:"fp_noise_per_day_after_tuning"`
	LookalikesPerDay float64         `json:"lookalikes_per_day"`
	Tuning           []rt.Suggestion `json:"tuning,omitempty"`
	SHA256           string          `json:"sha256"`
	FalcoSHA256      string          `json:"falco_sha256"`
}

// BlindAction is an engine action no telemetry covers.
type BlindAction struct {
	Action string `json:"action"`
	Steps  int    `json:"steps"`
	Reason string `json:"reason"`
}

// RuntimeManifest is the runtime part of a build.
type RuntimeManifest struct {
	Catalog  string             `json:"catalog_version"`
	Summary  rt.Summary         `json:"summary"`
	Rules    []RuntimeRuleEntry `json:"rules"`
	Policies []string           `json:"tetragon_policies"`
	Blind    []BlindAction      `json:"blind_actions"`
}

type runtimeOut struct {
	manifest *RuntimeManifest
	cases    []ESQLCase
	items    []deploy.Item
	res      *rt.Result
	// parsed holds each valid runtime rule's shipped (tuned) Sigma by key.
	parsed map[string]*sigma.Rule
}

// buildRuntime generates, replays and writes the runtime rules for the step
// coverage of every built path.
func buildRuntime(a *App, o BuildOptions, cov []rt.StepCoverage, w *writer) (*runtimeOut, error) {
	res, err := rt.Run(a.rt, cov, rt.Options{BuildOptions: rt.BuildOptions{Date: o.RuleDate, Targets: o.Targets}, NoTuning: o.NoAutoTune})
	if err != nil {
		return nil, err
	}
	out := &runtimeOut{res: res, parsed: map[string]*sigma.Rule{}, manifest: &RuntimeManifest{Catalog: a.rt.Version, Summary: res.Summary, Rules: []RuntimeRuleEntry{}, Policies: []string{}, Blind: []BlindAction{}}}
	for _, r := range res.Rules {
		e := RuntimeRuleEntry{RuleID: r.RuleID, Key: r.Key, Title: r.Title, Level: r.Level, Actions: r.Actions, Steps: r.Steps, Paths: r.Paths,
			Valid: r.Valid, Errors: r.Errors, Tuning: r.Tuning, SHA256: r.SHA256}
		if r.Valid {
			e.FalcoSHA256 = shaHex(r.Falco.Condition)
		}
		if s := r.Score; s != nil {
			e.Grade, e.TunedGrade, e.Recall, e.Missed = s.Grade, s.Grade, round3(s.Recall), s.Missed
			e.NoisePerDay, e.NoisePerDayTuned, e.LookalikesPerDay = s.NoisePerDay, s.NoisePerDay, s.LookalikesPerDay
			if t := r.TunedScore; t != nil {
				e.TunedGrade, e.NoisePerDayTuned = t.Grade, t.NoisePerDay
			}
		}
		out.manifest.Rules = append(out.manifest.Rules, e)
		if err := w.file(filepath.Join("runtime", "sigma", r.RuleID+".yml"), []byte(r.SigmaYAML)); err != nil {
			return nil, err
		}
	}
	reasons := map[string]string{}
	for _, s := range cov {
		if s.Telemetry == rt.CoveredNone && reasons[s.Action] == "" {
			reasons[s.Action] = s.Reason
		}
	}
	for act, n := range res.Summary.BlindByAction {
		out.manifest.Blind = append(out.manifest.Blind, BlindAction{Action: act, Steps: n, Reason: reasons[act]})
	}
	sort.Slice(out.manifest.Blind, func(i, j int) bool {
		if out.manifest.Blind[i].Steps != out.manifest.Blind[j].Steps {
			return out.manifest.Blind[i].Steps > out.manifest.Blind[j].Steps
		}
		return out.manifest.Blind[i].Action < out.manifest.Blind[j].Action
	})
	if err := w.file(filepath.Join("runtime", "falco", "kubeseek_rules.yaml"), []byte(rt.FalcoRules(res.Rules))); err != nil {
		return nil, err
	}
	for _, p := range res.Policies {
		out.manifest.Policies = append(out.manifest.Policies, p.Name)
		if err := w.file(filepath.Join("runtime", "tetragon", p.Name+".yaml"), []byte(p.YAML)); err != nil {
			return nil, err
		}
	}
	if err := w.json(filepath.Join("runtime", "rules.json"), res.Rules); err != nil {
		return nil, err
	}
	if err := w.json(filepath.Join("runtime", "coverage.json"), cov); err != nil {
		return nil, err
	}
	if err := writeRuntimeCorpus(w, filepath.Join("runtime", "corpus", "attack.ndjson"), res.Attack); err != nil {
		return nil, err
	}
	if err := writeRuntimeCorpus(w, filepath.Join("runtime", "corpus", "benign.ndjson"), res.Benign); err != nil {
		return nil, err
	}

	// SIEM packages and the ES|QL differential cases.
	all := append(append([]rt.Event{}, res.Attack...), res.Benign...)
	for _, r := range res.Rules {
		if !r.Valid {
			continue
		}
		parsed, _ := sigma.Parse([]byte(r.SigmaYAML))
		if parsed == nil {
			return nil, fmt.Errorf("runtime %s: emitted rule does not parse", r.Key)
		}
		out.parsed[r.Key] = parsed
		for _, t := range o.Targets {
			lang := compile.Languages[t][0]
			q, err := compile.Compile(parsed, t, "", lang, nil)
			if err != nil {
				return nil, fmt.Errorf("runtime %s: %w", r.Key, err)
			}
			out.items = append(out.items, deploy.Item{Rule: parsed, Query: q})
		}
		q, err := compile.Compile(parsed, "elastic", "", "esql", map[string]string{"index": RuntimeESQLIndex})
		if err != nil {
			return nil, fmt.Errorf("runtime %s: %w", r.Key, err)
		}
		body := q.Query
		if i := strings.LastIndex(body, "\n| KEEP "); i >= 0 {
			body = body[:i]
		}
		ec := ESQLCase{RuleID: r.RuleID, Kind: "detection", Telemetry: "runtime", Query: body + "\n| KEEP kubeseek_event_id\n| LIMIT 10000", Expect: []string{}}
		for _, wn := range q.Warnings {
			ec.Warnings = append(ec.Warnings, wn.Message)
		}
		c, err := eval.Compile(parsed)
		if err != nil {
			return nil, err
		}
		for i := range all {
			if c.Match(all[i].Nested()).Matched {
				ec.Expect = append(ec.Expect, all[i].ID)
			}
		}
		out.cases = append(out.cases, ec)
	}
	return out, nil
}

// writeRuntimeCorpus writes events in the shape esql-check loads.
func writeRuntimeCorpus(w *writer, rel string, evs []rt.Event) error {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	for i := range evs {
		e := &evs[i]
		line := map[string]any{"id": e.ID, "kind": e.Kind, "timestamp": e.Time, "event": e.Nested()}
		if e.RuleKey != "" {
			line["rule_key"], line["variant"] = e.RuleKey, e.Variant
		}
		if e.Template != "" {
			line["template"] = e.Template
		}
		if err := enc.Encode(line); err != nil {
			return err
		}
	}
	return w.file(rel, buf.Bytes())
}

func round3(f float64) float64 { return float64(int64(f*1000+0.5)) / 1000 }
