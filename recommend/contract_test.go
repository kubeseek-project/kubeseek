package recommend

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/kubeseek-project/kubeseek/recommend/criteria"
	"github.com/kubeseek-project/kubeseek/recommend/custom"
)

func encode(t *testing.T, o *Output) []byte {
	t.Helper()
	raw, err := json.Marshal(o)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestOutputMeetsSchema(t *testing.T) {
	for name, o := range map[string]*Output{"builtin": build(t, impactDoc), "user criteria": buildCustom(t),
		"draft impact": build(t, strings.Replace(impactDoc, "status: APPROVED", "status: DRAFT", 1))} {
		if err := ValidateJSON(encode(t, o)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if err := CheckReferences(o); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// mutate decodes the fixture output with user criteria, changes it and
// re-encodes it.
func mutate(t *testing.T, change func(map[string]any)) []byte {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(encode(t, buildCustom(t)), &doc); err != nil {
		t.Fatal(err)
	}
	change(doc)
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func at(doc map[string]any, path ...any) any {
	var v any = doc
	for _, p := range path {
		switch k := p.(type) {
		case string:
			v = v.(map[string]any)[k]
		case int:
			v = v.([]any)[k]
		}
	}
	return v
}

// pathCrit is the first path ranking of criterion id that ok accepts.
func pathCrit(d map[string]any, id string, ok func(map[string]any) bool) map[string]any {
	for _, p := range d["path_results"].([]any) {
		for _, c := range p.(map[string]any)["criteria"].([]any) {
			if m := c.(map[string]any); m["criterion"] == id && (ok == nil || ok(m)) {
				return m
			}
		}
	}
	panic(id)
}

func crit(d map[string]any, id string) map[string]any { return pathCrit(d, id, nil) }

// metricsOf is the first candidate's metrics of a built-in criterion.
func metricsOf(d map[string]any, id string) map[string]any {
	for _, c := range d["candidates"].([]any) {
		if m, ok := c.(map[string]any)["metrics"].(map[string]any)[id]; ok {
			return m.(map[string]any)
		}
	}
	panic(id)
}

func firstOf(m any) map[string]any {
	for _, v := range m.(map[string]any) {
		return v.(map[string]any)
	}
	panic("empty")
}

func component(d map[string]any, status string) map[string]any {
	for _, p := range d["path_results"].([]any) {
		for _, r := range p.(map[string]any)["criteria"].([]any) {
			if r.(map[string]any)["criterion"] != "custom-a" {
				continue
			}
			for _, s := range r.(map[string]any)["candidate_scores"].(map[string]any) {
				for _, c := range s.(map[string]any)["components"].([]any) {
					if c.(map[string]any)["status"] == status {
						return c.(map[string]any)
					}
				}
			}
		}
	}
	panic(status)
}

func hasUnknown(m map[string]any) bool { return len(m["unknown"].([]any)) > 0 }

func TestSchemaRejectsBrokenOutputs(t *testing.T) {
	cases := map[string]func(map[string]any){
		"format":           func(d map[string]any) { d["format"] = "kubeseek.action-recommendations.v2" },
		"extra top field":  func(d map[string]any) { d["note"] = "x" },
		"missing catalog":  func(d map[string]any) { delete(d, "metric_catalog") },
		"bad snapshot sha": func(d map[string]any) { d["snapshot_sha256"] = "snap" },
		"no builtin":       func(d map[string]any) { d["criteria"] = d["criteria"].([]any)[1:] },
		"user def builtin": func(d map[string]any) { at(d, "criteria", 4).(map[string]any)["source"] = "builtin" },
		"def extra":        func(d map[string]any) { at(d, "criteria", 0).(map[string]any)["ranked"] = []any{} },
		"selected type":    func(d map[string]any) { d["selected_criterion"] = 1 },
		"no selected":      func(d map[string]any) { delete(d, "selected_criterion") },
		"user metrics": func(d map[string]any) {
			at(d, "candidates", 0, "metrics").(map[string]any)["custom-a"] = map[string]any{}
		},
		"no metrics": func(d map[string]any) { delete(at(d, "candidates", 0).(map[string]any), "metrics") },
		"no impact":  func(d map[string]any) { delete(at(d, "path_results", 0).(map[string]any), "impact") },
		"impact score text": func(d map[string]any) {
			at(d, "path_results", 0, "impact").(map[string]any)["score"] = "9"
		},
		"no likelihood": func(d map[string]any) { delete(at(d, "path_results", 0).(map[string]any), "likelihood") },
		"no risk":       func(d map[string]any) { delete(at(d, "path_results", 0).(map[string]any), "risk") },
		"likelihood null no reason": func(d map[string]any) {
			at(d, "path_results", 0).(map[string]any)["likelihood"] = map[string]any{"score": nil}
		},
		"likelihood out of range": func(d map[string]any) {
			at(d, "path_results", 0).(map[string]any)["likelihood"] = map[string]any{"score": 10, "level": "HIGH",
				"factors": map[string]any{"entry": map[string]any{"level": 3, "class": "x"}, "steps": map[string]any{"level": 3, "count": 1},
					"assumptions": map[string]any{"level": 3, "count": 1}}}
		},
		"risk likelihood on impact basis": func(d map[string]any) {
			at(d, "path_results", 0, "risk").(map[string]any)["likelihood"] = 5
		},
		"path risk basis": func(d map[string]any) { at(d, "path_results", 0, "risk").(map[string]any)["basis"] = "SUM" },
		"risk null no reason": func(d map[string]any) {
			at(d, "path_results", 0).(map[string]any)["risk"] = map[string]any{"score": nil, "basis": "APPROVED_IMPACT_TABLE", "impact": nil, "likelihood": nil}
		},
		"risk metric basis": func(d map[string]any) {
			at(d, "candidates", 0, "metrics", "RISK").(map[string]any)["score_basis"] = "SUM"
		},
		"impact null no reason": func(d map[string]any) {
			d["path_results"].([]any)[0].(map[string]any)["impact"] = map[string]any{"score": nil}
		},
		"impact score and reason": func(d map[string]any) {
			at(d, "path_results", 0, "impact").(map[string]any)["reason"] = "unapproved_definition"
		},
		"unknown family":   func(d map[string]any) { at(d, "candidates", 0).(map[string]any)["family"] = "quota" },
		"candidate extra":  func(d map[string]any) { at(d, "candidates", 0).(map[string]any)["score"] = 1 },
		"empty tier":       func(d map[string]any) { crit(d, "RISK")["ranked"] = []any{[]any{}} },
		"risk basis":       func(d map[string]any) { crit(d, "RISK")["basis"] = "OBSERVED_WITNESSES" },
		"builtin as user":  func(d map[string]any) { crit(d, "RISK")["source"] = "user" },
		"selection status": func(d map[string]any) { crit(d, "RISK")["selection_reason"].(map[string]any)["status"] = "BEST" },
		"direction":        func(d map[string]any) { crit(d, "EASE")["metric_directions"].([]any)[0] = "down" },
		"blocking metric":  func(d map[string]any) { delete(metricsOf(d, "BLOCKING_EFFECT"), "cut_paths") },
		"ease grade":       func(d map[string]any) { metricsOf(d, "EASE")["grade"] = "EASY" },
		"service metric":   func(d map[string]any) { delete(metricsOf(d, "SERVICE_IMPACT"), "restarted_pods") },
		"risk metric":      func(d map[string]any) { metricsOf(d, "RISK")["max_score"] = -1 },
		"user metrics map": func(d map[string]any) { crit(d, "custom-lex")["metrics"] = map[string]any{} },
		"user basis":       func(d map[string]any) { crit(d, "custom-lex")["basis"] = "APPROVED_IMPACT_TABLE" },
		"user metric name": func(d map[string]any) { crit(d, "custom-lex")["metric_order"].([]any)[0] = "Ease Steps" },
		"path metrics leak": func(d map[string]any) {
			at(d, "path_results", 0, "criteria", 0).(map[string]any)["metrics"] = map[string]any{}
		},
		"weight":           func(d map[string]any) { crit(d, "custom-a")["weights"].(map[string]any)["EASE"] = 101 },
		"weighted score":   func(d map[string]any) { firstOf(crit(d, "custom-a")["candidate_scores"])["score"] = 1.5 },
		"ranked component": func(d map[string]any) { delete(component(d, "RANKED"), "rank") },
		"weighted unknown": func(d map[string]any) {
			pathCrit(d, "custom-c", hasUnknown)["unknown"].([]any)[0].(map[string]any)["reason"] = "x"
		},
		"weighted no score": func(d map[string]any) { delete(crit(d, "custom-a"), "candidate_scores") },
		"catalog direction": func(d map[string]any) { d["metric_catalog"].([]any)[0].(map[string]any)["direction"] = "up" },
	}
	for name, change := range cases {
		if err := ValidateJSON(mutate(t, change)); !errors.Is(err, ErrContract) {
			t.Errorf("%s: accepted (err %v)", name, err)
		}
	}
}

func TestCheckReferencesFindsBrokenKeys(t *testing.T) {
	o := buildCustom(t)
	r := o.PathResults[0].Criteria[0].(criteria.Ranked)
	r.Top = []string{"nope"}
	o.PathResults[0].Criteria[0] = r
	if err := CheckReferences(o); !errors.Is(err, ErrContract) {
		t.Fatalf("top outside first tier: %v", err)
	}
	o = buildCustom(t)
	var w custom.Result
	for _, p := range o.PathResults {
		if w = weightedOf(p.Criteria, "custom-a"); len(w.Tiers) > 1 {
			w.Tiers = w.Tiers[1:]
			w.Top = w.Tiers[0]
			p.Criteria[4] = w
			break
		}
	}
	if err := CheckReferences(o); err == nil || !strings.Contains(err.Error(), "covers") {
		t.Fatalf("dropped tier: %v", err)
	}
	o = buildCustom(t)
	o.Selected = "nope"
	if err := CheckReferences(o); !errors.Is(err, ErrContract) {
		t.Fatalf("selected outside criteria: %v", err)
	}
	o = buildCustom(t)
	o.Criteria[5] = o.Criteria[4]
	if err := CheckReferences(o); !errors.Is(err, ErrContract) {
		t.Fatalf("duplicate criterion: %v", err)
	}
	o = buildCustom(t)
	o.PathResults[0].Criteria[0], o.PathResults[0].Criteria[1] = o.PathResults[0].Criteria[1], o.PathResults[0].Criteria[0]
	if err := CheckReferences(o); !errors.Is(err, ErrContract) {
		t.Fatalf("path criteria out of order: %v", err)
	}
	o = buildCustom(t)
	p := o.PathResults[0]
	lex := p.Criteria[7].(criteria.Ranked)
	lex.Tiers = append(lex.Tiers, []string{p.CandidateKeys[0]})
	p.Criteria[7] = lex
	if err := CheckReferences(o); !errors.Is(err, ErrContract) {
		t.Fatalf("duplicate key in path ranking: %v", err)
	}
	o = buildCustom(t)
	o.PathResults[0].Criteria = o.PathResults[0].Criteria[:9]
	if err := CheckReferences(o); !errors.Is(err, ErrContract) {
		t.Fatalf("path lacks a criterion: %v", err)
	}
	var _ custom.Result = w
}
