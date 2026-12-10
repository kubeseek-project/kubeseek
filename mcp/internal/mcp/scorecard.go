package mcp

import (
	"fmt"
	"sort"
	"strings"
)

// PathChange is one path whose result moved between builds.
type PathChange struct {
	ID          string  `json:"path"`
	OldGrade    string  `json:"old_grade"`
	NewGrade    string  `json:"new_grade"`
	OldRecall   float64 `json:"old_recall"`
	NewRecall   float64 `json:"new_recall"`
	OldNoise    float64 `json:"old_noise_per_day"`
	NewNoise    float64 `json:"new_noise_per_day"`
	OldHigh     int     `json:"old_high_findings"`
	NewHigh     int     `json:"new_high_findings"`
	Regression  bool    `json:"regression"`
	Improvement bool    `json:"improvement"`
	Note        string  `json:"note,omitempty"`
}

// Diff compares two build manifests.
type Diff struct {
	Format       string       `json:"format"`
	RulesAdded   []string     `json:"rules_added"`
	RulesRemoved []string     `json:"rules_removed"`
	RulesChanged []string     `json:"rules_changed"`
	Paths        []PathChange `json:"paths"`
	Regressions  []string     `json:"regressions"`
	Old          Totals       `json:"old_totals"`
	New          Totals       `json:"new_totals"`
	OldGenerator string       `json:"old_generator"`
	NewGenerator string       `json:"new_generator"`
}

var gradeRank = map[string]int{"A": 5, "B": 4, "C": 3, "D": 2, "F": 1, "N/A": 0, "": 0}

// Compare diffs two manifests. A regression is a path whose recall dropped,
// whose tuned grade got worse, that gained high findings, or that stopped
// building.
func Compare(old, cur *Manifest) *Diff {
	d := &Diff{Format: "kubeseek.build-diff.v1", RulesAdded: []string{}, RulesRemoved: []string{}, RulesChanged: []string{}, Paths: []PathChange{}, Regressions: []string{},
		Old: old.Totals, New: cur.Totals, OldGenerator: old.Generator, NewGenerator: cur.Generator}
	or := map[string]RuleEntry{}
	for _, r := range old.Rules {
		or[r.RuleID] = r
	}
	nr := map[string]RuleEntry{}
	for _, r := range cur.Rules {
		nr[r.RuleID] = r
		if o, ok := or[r.RuleID]; !ok {
			d.RulesAdded = append(d.RulesAdded, label(r))
		} else if o.SHA256 != r.SHA256 {
			d.RulesChanged = append(d.RulesChanged, label(r))
		}
	}
	for _, r := range old.Rules {
		if _, ok := nr[r.RuleID]; !ok {
			d.RulesRemoved = append(d.RulesRemoved, label(r))
		}
	}
	op := map[string]PathEntry{}
	for _, p := range old.Paths {
		op[p.ScenarioID+"/"+p.PathID] = p
	}
	seen := map[string]bool{}
	for _, p := range cur.Paths {
		id := p.ScenarioID + "/" + p.PathID
		seen[id] = true
		o, ok := op[id]
		if !ok {
			continue
		}
		c := PathChange{ID: id, OldGrade: o.TunedGrade, NewGrade: p.TunedGrade, OldRecall: o.Recall, NewRecall: p.Recall, OldNoise: o.NoisePerDayTuned, NewNoise: p.NoisePerDayTuned, OldHigh: o.High, NewHigh: p.High}
		switch {
		case o.Skipped == "" && p.Skipped != "":
			c.Regression, c.Note = true, "no longer builds: "+p.Skipped
		case p.Recall < o.Recall-0.0005:
			c.Regression, c.Note = true, "recall dropped"
		case gradeRank[p.TunedGrade] < gradeRank[o.TunedGrade]:
			c.Regression, c.Note = true, "grade got worse"
		case p.High > o.High:
			c.Regression, c.Note = true, "new high findings"
		case p.Recall > o.Recall+0.0005 || gradeRank[p.TunedGrade] > gradeRank[o.TunedGrade] || p.NoisePerDayTuned < o.NoisePerDayTuned-0.05 || p.High < o.High:
			c.Improvement = true
		case p.NoisePerDayTuned > o.NoisePerDayTuned+0.05:
			c.Note = "noisier"
		default:
			continue
		}
		d.Paths = append(d.Paths, c)
		if c.Regression {
			d.Regressions = append(d.Regressions, id+": "+c.Note)
		}
	}
	for id, o := range op {
		if !seen[id] && o.Skipped == "" {
			d.Regressions = append(d.Regressions, id+": path disappeared")
		}
	}
	if old.Totals.Steps > 0 && cur.Totals.BlindSteps > old.Totals.BlindSteps {
		d.Regressions = append(d.Regressions, fmt.Sprintf("coverage: blind path steps %d -> %d", old.Totals.BlindSteps, cur.Totals.BlindSteps))
	}
	if old.Runtime != nil && cur.Runtime != nil {
		cr := map[string]RuntimeRuleEntry{}
		for _, r := range cur.Runtime.Rules {
			cr[r.Key] = r
		}
		for _, o := range old.Runtime.Rules {
			c, ok := cr[o.Key]
			switch {
			case !ok && o.Valid:
				d.Regressions = append(d.Regressions, "runtime "+o.Key+": rule disappeared")
			case !ok:
			case c.Recall < o.Recall-0.0005:
				d.Regressions = append(d.Regressions, fmt.Sprintf("runtime %s: recall %.3f -> %.3f", o.Key, o.Recall, c.Recall))
			case gradeRank[c.TunedGrade] < gradeRank[o.TunedGrade]:
				d.Regressions = append(d.Regressions, fmt.Sprintf("runtime %s: grade %s -> %s", o.Key, o.TunedGrade, c.TunedGrade))
			}
		}
	}
	if old.Chains != nil && cur.Chains != nil {
		was, cs := old.Chains.Summary, cur.Chains.Summary
		if cs.CrossTelemetry < was.CrossTelemetry {
			d.Regressions = append(d.Regressions, fmt.Sprintf("chains: cross-telemetry chain rules %d -> %d", was.CrossTelemetry, cs.CrossTelemetry))
		}
		if was.Instances > 0 && cs.Recall < was.Recall-0.0005 {
			d.Regressions = append(d.Regressions, fmt.Sprintf("chains: replayed chain recall %.3f -> %.3f", was.Recall, cs.Recall))
		}
		if cs.DecoysFired > was.DecoysFired {
			d.Regressions = append(d.Regressions, fmt.Sprintf("chains: decoys fired %d -> %d", was.DecoysFired, cs.DecoysFired))
		}
		if cs.OtherAlerts > was.OtherAlerts {
			d.Regressions = append(d.Regressions, fmt.Sprintf("chains: alerts outside the replayed chains %d -> %d", was.OtherAlerts, cs.OtherAlerts))
		}
	}
	sort.Strings(d.Regressions)
	sort.Slice(d.Paths, func(i, j int) bool {
		if d.Paths[i].Regression != d.Paths[j].Regression {
			return d.Paths[i].Regression
		}
		return d.Paths[i].ID < d.Paths[j].ID
	})
	return d
}

func label(r RuleEntry) string {
	return r.ScenarioID + "/" + r.PathID + " " + r.Kind + " " + r.RuleID + " (" + r.Title + ")"
}

// Scorecard renders the build (and optionally its diff) as Markdown for an MR.
func Scorecard(m *Manifest, d *Diff) string {
	var b strings.Builder
	t := m.Totals
	status := "passed"
	if len(m.GateFailed) > 0 {
		status = "**failed**"
	}
	fmt.Fprintf(&b, "## KubeSeek detection build — %s\n\n", status)
	fmt.Fprintf(&b, "Generator %s, catalog %s, %d scenario definitions.\n\n", m.Generator, m.Catalog, len(m.Definitions))
	b.WriteString("| | |\n|---|---|\n")
	fmt.Fprintf(&b, "| Paths built / total | %d / %d (%d skipped) |\n", t.PathsBuilt, t.Paths, t.PathsSkipped)
	fmt.Fprintf(&b, "| Rules (deployed per SIEM after dedupe) | %d (%d) |\n", t.Rules, t.DeployedRules)
	fmt.Fprintf(&b, "| Replayed attack events detected | %d / %d (recall %.3f) |\n", t.Detected, t.AttackEvents, t.Recall)
	fmt.Fprintf(&b, "| Benign alerts per day, before → after tuning | %.1f → %.1f |\n", t.NoisePerDay, t.NoisePerDayTuned)
	fmt.Fprintf(&b, "| High findings | %d |\n", t.HighFindings)
	fmt.Fprintf(&b, "| Grades before tuning | %s |\n", grades(t.Grades))
	fmt.Fprintf(&b, "| Grades after tuning | %s |\n", grades(t.TunedGrades))
	if t.Steps > 0 {
		fmt.Fprintf(&b, "| Path steps seen by audit / runtime / nothing | %d / %d / %d (of %d) |\n", t.AuditSteps, t.RuntimeSteps, t.BlindSteps, t.Steps)
	}
	if ch := m.Chains; ch != nil && ch.Summary.Rules > 0 {
		fmt.Fprintf(&b, "| Workload chains (audit + runtime) | %d rules, replayed recall %.3f, decoys fired %d |\n", ch.Summary.Rules, ch.Summary.Recall, ch.Summary.DecoysFired)
	}
	b.WriteString("\n")
	if len(m.GateFailed) > 0 {
		b.WriteString("### Gate failures\n\n")
		for i, f := range m.GateFailed {
			if i == 30 {
				fmt.Fprintf(&b, "- … %d more\n", len(m.GateFailed)-30)
				break
			}
			b.WriteString("- " + esc(f) + "\n")
		}
		b.WriteString("\n")
	}
	if d != nil {
		b.WriteString("### Change against the target branch\n\n")
		fmt.Fprintf(&b, "Rules: +%d added, −%d removed, %d changed. Recall %.3f → %.3f, benign alerts/day after tuning %.1f → %.1f.\n\n",
			len(d.RulesAdded), len(d.RulesRemoved), len(d.RulesChanged), d.Old.Recall, d.New.Recall, d.Old.NoisePerDayTuned, d.New.NoisePerDayTuned)
		if len(d.Regressions) > 0 {
			b.WriteString("**Regressions**\n\n")
			for _, r := range d.Regressions {
				b.WriteString("- " + esc(r) + "\n")
			}
			b.WriteString("\n")
		}
		if len(d.Paths) > 0 {
			b.WriteString("| Path | Grade | Recall | Alerts/day | High | |\n|---|---|---|---|---|---|\n")
			for i, p := range d.Paths {
				if i == 40 {
					break
				}
				mark := ""
				switch {
				case p.Regression:
					mark = "regression: " + p.Note
				case p.Improvement:
					mark = "improved"
				default:
					mark = p.Note
				}
				fmt.Fprintf(&b, "| %s | %s → %s | %.3f → %.3f | %.1f → %.1f | %d → %d | %s |\n", p.ID, p.OldGrade, p.NewGrade, p.OldRecall, p.NewRecall, p.OldNoise, p.NewNoise, p.OldHigh, p.NewHigh, esc(mark))
			}
			b.WriteString("\n")
		}
	}
	if rt := m.Runtime; rt != nil && rt.Summary.Rules > 0 {
		rs := rt.Summary
		b.WriteString("### Runtime telemetry (Falco rules, Tetragon policies)\n\n")
		fmt.Fprintf(&b, "%d runtime rules (%d valid) cover %d path steps the audit log cannot see. Replayed attack variants detected: %d / %d (recall %.3f). "+
			"Benign alerts/day %.1f → %.1f after tuning, plus %.1f lookalikes/day (legitimate use of the same technique). %d Tetragon policies.\n\n",
			rs.Rules, rs.ValidRules, rs.RuntimeSteps, rs.Detected, rs.AttackEvents, rs.Recall, rs.NoisePerDay, rs.NoisePerDayTuned, rs.LookalikesPerDay, rs.TracingPolicies)
		b.WriteString("| Runtime rule | Steps | Grade (tuned) | Recall | Alerts/day (tuned) | Missed variants |\n|---|---|---|---|---|---|\n")
		for _, r := range rt.Rules {
			fmt.Fprintf(&b, "| %s | %d | %s (%s) | %.3f | %.1f (%.1f) | %s |\n", esc(r.Title), r.Steps, r.Grade, r.TunedGrade, r.Recall, r.NoisePerDay, r.NoisePerDayTuned, esc(strings.Join(r.Missed, "; ")))
		}
		b.WriteString("\n")
		if len(rt.Blind) > 0 {
			b.WriteString("Still blind:\n\n")
			for _, x := range rt.Blind {
				fmt.Fprintf(&b, "- %s (%d steps): %s\n", x.Action, x.Steps, esc(x.Reason))
			}
			b.WriteString("\n")
		}
	}
	if ch := m.Chains; ch != nil && ch.Summary.Rules > 0 {
		cs := ch.Summary
		b.WriteString("### Workload chains (audit + runtime, joined per workload)\n\n")
		fmt.Fprintf(&b, "%d chain rules (%d valid; %d join audit and Falco steps, %d runtime only) on %d of %d paths that mix audit and runtime steps, covering %d steps (%d joined through a pod-bound token). "+
			"Replayed chains detected: %d / %d (recall %.3f). Decoys (the same steps split across two workloads of one namespace) fired: %d / %d. "+
			"Chain alerts on the audit and runtime corpora outside the replayed chains: %d.\n\n",
			cs.Rules, cs.ValidRules, cs.CrossTelemetry, cs.RuntimeOnly, cs.Paths, cs.MixedPaths, cs.ChainedSteps, cs.TokenJoins,
			cs.Detected, cs.Instances, cs.Recall, cs.DecoysFired, cs.Decoys, cs.OtherAlerts)
		weak := append([]ChainRuleEntry{}, ch.Rules...)
		sort.SliceStable(weak, func(i, j int) bool { return weak[i].Recall < weak[j].Recall })
		b.WriteString("| Chain | Steps | Recall | Missed instances | Decoys fired |\n|---|---|---|---|---|\n")
		for i, r := range weak {
			if i == 12 {
				break
			}
			fmt.Fprintf(&b, "| %s/%s | %s | %.3f | %s | %d |\n", r.ScenarioID, r.PathID, esc(strings.Join(r.Steps, " → ")), r.Recall, esc(strings.Join(r.Missed, "; ")), r.DecoysFired)
		}
		b.WriteString("\n")
	}
	paths := append([]PathEntry{}, m.Paths...)
	sort.SliceStable(paths, func(i, j int) bool {
		a, c := paths[i], paths[j]
		if (a.Skipped == "") != (c.Skipped == "") {
			return a.Skipped == ""
		}
		if gradeRank[a.TunedGrade] != gradeRank[c.TunedGrade] {
			return gradeRank[a.TunedGrade] < gradeRank[c.TunedGrade]
		}
		return a.Recall < c.Recall
	})
	b.WriteString("### Weakest paths\n\n| Path | Grade (tuned) | Recall | Alerts/day (tuned) | Blind steps | Sequence | Top finding |\n|---|---|---|---|---|---|---|\n")
	n := 0
	for _, p := range paths {
		if p.Skipped != "" {
			continue
		}
		if n == 15 {
			break
		}
		n++
		top := ""
		if len(p.Findings) > 0 {
			top = p.Findings[0]
			if len(top) > 140 {
				top = top[:140] + "…"
			}
		}
		seq := "-"
		if p.HasSequence {
			seq = map[bool]string{true: "caught", false: "**missed**"}[p.SequenceDetected]
		}
		fmt.Fprintf(&b, "| %s/%s | %s (%s) | %.3f | %.1f (%.1f) | %d | %s | %s |\n", p.ScenarioID, p.PathID, p.Grade, p.TunedGrade, p.Recall, p.NoisePerDay, p.NoisePerDayTuned, p.BlindSteps, seq, esc(top))
	}
	b.WriteString("\nNumbers come from replaying synthesized attacker activity (independent client model) against a synthetic benign cluster day; they compare rule versions and are not a forecast for a real cluster. Per-path details: `replay/<scenario>/<path>.json`.\n")
	return b.String()
}

func grades(m map[string]int) string {
	var p []string
	for _, g := range []string{"A", "B", "C", "D", "F", "N/A"} {
		if m[g] > 0 {
			p = append(p, fmt.Sprintf("%s %d", g, m[g]))
		}
	}
	if len(p) == 0 {
		return "-"
	}
	return strings.Join(p, " · ")
}

func esc(s string) string { return strings.ReplaceAll(strings.ReplaceAll(s, "|", `\|`), "\n", " ") }
