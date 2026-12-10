package mcp

import (
	"encoding/json"
	"io"
	"sync"

	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/generate"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/replay"
)

var (
	benignOnce sync.Once
	benignTune []*replay.Labelled
	benignHeld []*replay.Labelled
)

// benignCorpus returns the held-out corpus scores are measured on and the
// corpus tuning suggestions are derived from: two independent synthetic days,
// plus alternating halves of the workspace baseline export when one is given.
func (a *App) benignCorpus(baselinePath string, scale int) (measure, tuneOn []*replay.Labelled, err error) {
	if scale <= 1 {
		benignOnce.Do(func() {
			benignTune = replay.Benign(replay.BenignOptions{Day: 0})
			benignHeld = replay.Benign(replay.BenignOptions{Day: 1})
		})
		measure = append(measure, benignHeld...)
		tuneOn = append(tuneOn, benignTune...)
	} else {
		tuneOn = replay.Benign(replay.BenignOptions{Scale: scale, Day: 0})
		measure = replay.Benign(replay.BenignOptions{Scale: scale, Day: 1})
	}
	if baselinePath == "" {
		return measure, tuneOn, nil
	}
	rel, err := cleanRel(baselinePath)
	if err != nil {
		return nil, nil, &invalidParams{msg: "baseline_path: " + err.Error()}
	}
	f, err := a.root.Open(rel)
	if err != nil {
		return nil, nil, &toolError{Code: "E-NOT-FOUND", Message: "baseline_path: " + err.Error()}
	}
	defer f.Close()
	base, err := replay.ReadBaseline(io.LimitReader(f, 512<<20))
	if err != nil {
		return nil, nil, &toolError{Code: "E-BASELINE", Message: err.Error()}
	}
	t, h := replay.SplitBaseline(base)
	return append(measure, h...), append(tuneOn, t...), nil
}

type replayIn struct {
	ScenarioID       string           `json:"scenario_id"`
	PathID           string           `json:"path_id"`
	ReportPath       string           `json:"report_path"`
	Bundle           *generate.Bundle `json:"bundle"`
	BaselinePath     string           `json:"baseline_path"`
	BenignScale      int              `json:"benign_scale"`
	IncludeEvents    bool             `json:"include_events"`
	ApplySuggestions bool             `json:"apply_suggestions"`
	AllowNonTrue     bool             `json:"allow_non_true"`
	Timespan         string           `json:"timespan"`
}

func hReplay(a *App, args json.RawMessage) (any, error) {
	var in replayIn
	if err := decode(args, &in); err != nil {
		return nil, err
	}
	if in.BenignScale < 0 || in.BenignScale > 10 {
		return nil, &invalidParams{msg: "benign_scale must be 1-10"}
	}
	b := in.Bundle
	if b != nil {
		if b.Format != generate.BundleFormat {
			return nil, &invalidParams{msg: "bundle.format must be " + generate.BundleFormat}
		}
		if in.ScenarioID == "" {
			in.ScenarioID = b.Lineage.ScenarioID
		}
		if in.PathID == "" {
			in.PathID = b.Lineage.PathID
		}
	}
	x, rep, err := a.extract(in.ScenarioID, in.PathID, in.ReportPath, nil)
	if err != nil {
		return nil, err
	}
	if b == nil {
		// The replay only needs the rules' logic; the date is fixed so the
		// bundle is reproducible.
		b, err = generate.Draft(x, generate.Request{Grouping: "sequence", Timespan: in.Timespan, AllowNonTrue: in.AllowNonTrue, RuleDate: "2026-01-01"})
		if err != nil {
			return nil, &toolError{Code: "E-DRAFT", Message: err.Error()}
		}
		if b, err = applyBaseline(a, b, x); err != nil {
			return nil, err
		}
	}
	d, err := a.definition(in.ScenarioID)
	if err != nil {
		return nil, err
	}
	at, err := replay.Synthesize(a.cat, d, in.PathID, replay.Options{Report: rep})
	if err != nil {
		return nil, &toolError{Code: "E-REPLAY", Message: err.Error()}
	}
	benign, tuneOn, err := a.benignCorpus(in.BaselinePath, in.BenignScale)
	if err != nil {
		return nil, err
	}
	s, err := replay.Evaluate(b, at, benign, replay.ScoreOptions{TuneOn: tuneOn})
	if err != nil {
		return nil, &toolError{Code: "E-REPLAY", Message: err.Error()}
	}
	out := map[string]any{"score": s, "replay_plan": at.Steps, "chains": at.Chains}
	if in.Bundle == nil {
		out["bundle"] = b
	}
	if in.ApplySuggestions && len(s.Suggestions) > 0 {
		tb, err := replay.ApplySuggestions(b, s.Suggestions)
		if err != nil {
			return nil, &toolError{Code: "E-PATCH-OP", Message: err.Error()}
		}
		out["tuned_bundle"] = tb
		out["tuned_validation"] = validateBundle(a, tb, rep, nil, false)
	}
	if in.IncludeEvents {
		evs := at.Events
		if len(evs) > 200 {
			evs = evs[:200]
		}
		out["attack_events"] = evs
	}
	return out, nil
}

var replayTool = &tool{
	Name: "kubeseek_replay_attack", Title: "Replay a path against its rules", ReadOnly: true,
	Description: "Synthesize the audit events an attacker leaves on one path (every realistic client variant: kubectl exec over WebSocket and SPDY, list instead of get, server-side apply, privileged init containers, impersonation ...), mix them with a benign cluster day (optionally your own audit export), and score the rules: detection per variant, whole-path sequence detection, false positives per day, time to detect, findings and ready-to-apply tuning patches that remove noise without losing any attack event. Drafts a sequence bundle when none is passed.",
	Input: obj([]string{}, map[string]any{
		"scenario_id": pScenario, "path_id": pPath, "report_path": pReport,
		"bundle":            bundleSchema,
		"baseline_path":     str("Optional workspace-relative NDJSON export of your own audit log (benign reference, max 200k events)"),
		"benign_scale":      map[string]any{"type": "integer", "minimum": 1, "maximum": 10, "description": "Multiply the synthetic benign day (busier cluster); default 1"},
		"include_events":    boolean("Return up to 200 synthesized attack events"),
		"apply_suggestions": boolean("Also return the bundle with every tuning suggestion applied, validated"),
		"allow_non_true":    boolean("Draft for FALSE/UNKNOWN paths too"),
		"timespan":          str("Sequence window when drafting, e.g. 30m"),
	}),
	handler: hReplay,
}

func init() {
	tools = append(tools, replayTool)
	toolsByName[replayTool.Name] = replayTool
}
