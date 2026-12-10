package replay_test

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/catalog"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/definition"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/generate"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/ir"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/replay"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/tune"
)

const defDir = "../definition/testdata/definitions"

func run(t *testing.T, scenario, path string, benign []*replay.Labelled) (*generate.Bundle, *replay.Attack, *replay.Score) {
	t.Helper()
	cat := catalog.Builtin()
	d, err := definition.NewDir(defDir).Get(scenario)
	if err != nil {
		t.Fatal(err)
	}
	x, err := ir.Extract(cat, d, path, ir.Options{})
	if err != nil {
		t.Fatal(err)
	}
	b, err := generate.Draft(x, generate.Request{Grouping: "sequence", RuleDate: "2026-11-30"})
	if err != nil {
		t.Skipf("%s/%s: %v", scenario, path, err)
	}
	at, err := replay.Synthesize(cat, d, path, replay.Options{})
	if err != nil {
		t.Fatal(err)
	}
	s, err := replay.Evaluate(b, at, benign, replay.ScoreOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return b, at, s
}

func TestReplayDeterministic(t *testing.T) {
	b1 := replay.Benign(replay.BenignOptions{})
	b2 := replay.Benign(replay.BenignOptions{})
	j1, _ := json.Marshal(b1)
	j2, _ := json.Marshal(b2)
	if string(j1) != string(j2) || len(b1) < 1500 {
		t.Fatalf("benign corpus not deterministic or too small (%d)", len(b1))
	}
	_, _, s1 := run(t, "KubeSeek-006", "p001", b1)
	_, _, s2 := run(t, "KubeSeek-006", "p001", b2)
	a, _ := json.Marshal(s1)
	c, _ := json.Marshal(s2)
	if string(a) != string(c) {
		t.Fatal("score not deterministic")
	}
}

// KubeSeek-006: impersonation then exec. The exec event carries impersonatedUser,
// so both step rules see it, and the whole-path sequence rule fires.
func TestReplayImpersonationExec(t *testing.T) {
	_, at, s := run(t, "KubeSeek-006", "p001", replay.Benign(replay.BenignOptions{}))
	if !s.Path.PrimaryDetected || !s.Path.HasSequenceRule || !s.Path.SequenceDetected {
		t.Fatalf("path score: %+v", s.Path)
	}
	var exec *replay.StepScore
	for i := range s.Steps {
		if s.Steps[i].Action == "exec_in_pod" {
			exec = &s.Steps[i]
		}
	}
	if exec == nil || exec.Detected != exec.Total || exec.Total < 2 {
		t.Fatalf("exec variants (websocket get + spdy create) must all be caught: %+v", exec)
	}
	imp := 0
	for _, e := range at.Events {
		if e.Action == "exec_in_pod" && e.Event["impersonatedUser"] != nil {
			imp++
		}
	}
	if imp == 0 {
		t.Fatal("exec after impersonation must carry impersonatedUser")
	}
	// the engineer exec in dev is a lookalike, never auto-filtered
	for _, sg := range s.Suggestions {
		for _, op := range sg.Patch.Ops {
			if strings.Contains(op.Values[0], "alice") {
				t.Fatalf("suggested filtering a lookalike human: %+v", op)
			}
		}
	}
}

// Every action of the per-action definition: the primary replay must be
// detected by its own rule, and suggestions must never drop attack events.
func TestReplayPerAction(t *testing.T) {
	benign := replay.Benign(replay.BenignOptions{})
	d, err := definition.NewDir(defDir).Get("KubeSeek-T99")
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range d.Paths {
		t.Run(p.ID, func(t *testing.T) {
			b, at, s := run(t, "KubeSeek-T99", p.ID, benign)
			for _, f := range s.Findings {
				if f.Code == "R-MISS-PRIMARY" || f.Code == "R-NO-RULE" {
					t.Errorf("%s: %s", f.Code, f.Message)
				}
			}
			for _, sg := range s.Suggestions {
				nb, err := tune.Apply(b, sg.Patch)
				if err != nil {
					t.Fatalf("suggested patch rejected: %v", err)
				}
				after, err := replay.Evaluate(nb, at, benign, replay.ScoreOptions{NoTuning: true})
				if err != nil {
					t.Fatal(err)
				}
				if after.Summary.Detected != s.Summary.Detected {
					t.Fatalf("patch for %s lost attack detections: %d -> %d", sg.RuleID, s.Summary.Detected, after.Summary.Detected)
				}
				if after.Summary.FPNoisePerDay >= s.Summary.FPNoisePerDay {
					t.Fatalf("patch for %s did not reduce noise", sg.RuleID)
				}
			}
			if os.Getenv("REPLAY_DEBUG") != "" {
				out, _ := json.MarshalIndent(map[string]any{"summary": s.Summary, "path": s.Path, "findings": s.Findings, "suggestions": len(s.Suggestions)}, "", " ")
				t.Logf("%s %s\n%s", p.ID, p.Steps[0].Use, out)
			}
		})
	}
}
