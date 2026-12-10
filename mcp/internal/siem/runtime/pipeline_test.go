package runtime

import (
	"os"
	"strings"
	"testing"
)

func allCovered(c *Catalog) []StepCoverage {
	var cov []StepCoverage
	for _, n := range c.Names() {
		cov = append(cov, StepCoverage{ScenarioID: "KubeSeek-T", PathID: "p001", StepID: "s-" + n, Action: n, Telemetry: CoveredRuntime, RuleKey: c.Actions[n].Key(), Status: "TRUE"})
	}
	cov = append(cov, StepCoverage{ScenarioID: "KubeSeek-T", PathID: "p001", StepID: "s-x", Action: "run_static_pod", Telemetry: CoveredNone})
	return cov
}

func TestRunAllRules(t *testing.T) {
	c := Builtin()
	res, err := Run(c, allCovered(c), Options{BuildOptions: BuildOptions{Date: "2026-11-30", Targets: []string{"splunk", "elastic", "sentinel"}}})
	if err != nil {
		t.Fatal(err)
	}
	if res.Summary.Rules != res.Summary.ValidRules {
		for _, r := range res.Rules {
			if !r.Valid {
				t.Errorf("%s invalid: %v", r.Key, r.Errors)
			}
		}
	}
	keys := map[string]bool{}
	for _, r := range res.Rules {
		keys[r.Key] = true
		if r.Falco.Condition == "" || len(r.Queries) != 3 {
			t.Errorf("%s: falco %q, %d queries", r.Key, r.Falco.Condition, len(r.Queries))
		}
		if os.Getenv("RUNTIME_DEBUG") != "" {
			ts := r.Score
			if r.TunedScore != nil {
				ts = r.TunedScore
			}
			t.Logf("%-28s %s->%s recall %.2f noise %.0f->%.0f look %.0f cross %d missed %v tuning %v", r.Key, r.Score.Grade, ts.Grade, r.Score.Recall, r.Score.NoisePerDay, ts.NoisePerDay, r.Score.LookalikesPerDay, r.Score.CrossHits, r.Score.Missed, r.Tuning)
		}
	}
	if keys["verify_scc_host_control"] || !keys["obtain_host_control"] {
		t.Fatalf("same_as entries must share one rule: %v", keys)
	}
	if res.Summary.BlindSteps != 1 || res.Summary.RuntimeSteps != len(c.Actions) {
		t.Fatalf("coverage summary: %+v", res.Summary)
	}
	ff := FalcoRules(res.Rules)
	if strings.Count(ff, "\n- rule: ") != len(res.Rules) {
		t.Fatalf("falco file has %d rules", strings.Count(ff, "\n- rule: "))
	}
	if len(res.Policies) < 4 {
		t.Fatalf("tetragon policies: %d", len(res.Policies))
	}
	if os.Getenv("RUNTIME_DEBUG") != "" {
		t.Logf("summary %+v", res.Summary)
		t.Log(ff[:2500])
		for _, q := range res.Rules[0].Queries {
			t.Log(q.Target, q.Language, "\n", q.Query)
		}
	}
}
