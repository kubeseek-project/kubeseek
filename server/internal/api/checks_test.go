package api_test

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/kubeseek-project/kubeseek/server/internal/store"
	"github.com/kubeseek-project/kubeseek/server/internal/tools"
)

// The runner runs scenario-engine check with the framework results; the
// server keeps checks.json, counts it into the summary and serves it as
// the engine judged it.
func TestChecks(t *testing.T) {
	e := newEnv(t, "ok", tools.Finder{}, "", "")
	id := e.start()
	ev := e.wait(id, time.Minute)
	if ev.State != store.Succeeded {
		t.Fatalf("state %s error %q warnings %q", ev.State, ev.Error, ev.Warnings)
	}
	var sum struct {
		Checks *struct {
			Checks         map[string]int `json:"checks"`
			FailBySeverity map[string]int `json:"fail_by_severity"`
			Linked         int            `json:"linked"`
			Groups         []struct {
				ID   string `json:"id"`
				Fail int    `json:"fail"`
			} `json:"groups"`
			Frameworks []struct {
				ID      string         `json:"id"`
				Summary map[string]int `json:"summary"`
			} `json:"frameworks"`
		} `json:"checks"`
	}
	if err := json.Unmarshal(ev.Summary, &sum); err != nil || sum.Checks == nil {
		t.Fatalf("summary %s has no checks: %v", ev.Summary, err)
	}
	if c := sum.Checks.Checks; c["fail"] != 3 || c["pass"] != 2 || c["unknown"] != 1 || c["not_applicable"] != 1 {
		t.Errorf("check counts %v, want the sample's 3 fail, 2 pass, 1 unknown, 1 not applicable", c)
	}
	if sum.Checks.Linked != 1 {
		t.Errorf("linked %d, want 1 (pod.privileged on CUSTOM-900/p001)", sum.Checks.Linked)
	}
	if len(sum.Checks.Frameworks) != 2 {
		t.Errorf("frameworks %+v, want isms-p and nist-800-53", sum.Checks.Frameworks)
	}

	resp, b := e.do("GET", "/api/v1/evaluations/"+id+"/checks", nil)
	if resp.StatusCode != 200 {
		t.Fatalf("checks: %d %s", resp.StatusCode, b)
	}
	var list struct {
		Labels struct {
			Groups map[string]map[string]string `json:"groups"`
		} `json:"labels"`
		Checks []struct {
			ID      string   `json:"id"`
			Paths   []string `json:"paths"`
			Objects any      `json:"objects"`
		} `json:"checks"`
	}
	if err := json.Unmarshal(b, &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Checks) != 7 || len(list.Labels.Groups) == 0 {
		t.Fatalf("checks list: %s", b)
	}
	for _, c := range list.Checks {
		if c.Objects != nil {
			t.Errorf("the list carries the objects of %s", c.ID)
		}
		if c.ID == "pod.privileged" && (len(c.Paths) != 1 || c.Paths[0] != "CUSTOM-900/p001") {
			t.Errorf("pod.privileged paths %v", c.Paths)
		}
	}

	// one check by an alias, a page of its objects, failing first
	resp, b = e.do("GET", "/api/v1/evaluations/"+id+"/checks/pod.run-as-nonroot?limit=1", nil)
	if resp.StatusCode != 200 {
		t.Fatalf("check by alias: %d %s", resp.StatusCode, b)
	}
	var one struct {
		Check struct {
			ID string `json:"id"`
		} `json:"check"`
		Objects []struct {
			Result string `json:"result"`
		} `json:"objects"`
		Total    int              `json:"total"`
		Controls map[string][]any `json:"controls"`
	}
	if err := json.Unmarshal(b, &one); err != nil {
		t.Fatal(err)
	}
	if one.Check.ID != "pod.run-as-non-root" || len(one.Objects) != 1 || one.Total != 2 || one.Objects[0].Result != "FAIL" {
		t.Errorf("check page: %s", b)
	}
	resp, b = e.do("GET", "/api/v1/evaluations/"+id+"/checks/pod.privileged?result=PASS", nil)
	one.Objects = nil
	if err := json.Unmarshal(b, &one); resp.StatusCode != 200 || err != nil || one.Total != 1 || len(one.Objects) != 1 || one.Objects[0].Result != "PASS" {
		t.Errorf("result filter: %d %s", resp.StatusCode, b)
	}
	if resp, _ := e.do("GET", "/api/v1/evaluations/"+id+"/checks/pod.privileged?result=MAYBE", nil); resp.StatusCode != 400 {
		t.Errorf("bad result filter: %d", resp.StatusCode)
	}
	if resp, _ := e.do("GET", "/api/v1/evaluations/"+id+"/checks/no.such", nil); resp.StatusCode != 404 {
		t.Errorf("unknown check: %d", resp.StatusCode)
	}

	resp, b = e.do("GET", "/api/v1/evaluations/"+id+"/checks/frameworks/nist-800-53", nil)
	if resp.StatusCode != 200 || !strings.Contains(string(b), `"controls"`) || !strings.Contains(string(b), `"pod.privileged"`) {
		t.Errorf("framework: %d %s", resp.StatusCode, b)
	}
	if resp, b := e.do("GET", "/api/v1/evaluations/"+id+"/checks/frameworks/other", nil); resp.StatusCode != 404 ||
		!strings.Contains(string(b), "no_framework") {
		t.Errorf("unknown framework: %d %s", resp.StatusCode, b)
	}
	if resp, _ := e.do("GET", "/api/v1/evaluations/"+id+"/files/checks.json", nil); resp.StatusCode != 200 {
		t.Errorf("checks.json download: %d", resp.StatusCode)
	}
}

// A check step that fails leaves the evaluation standing with a warning,
// as a failed recommendation does; a checks file bound to another input
// fails the whole evaluation.
func TestChecksFailures(t *testing.T) {
	t.Run("check-fails", func(t *testing.T) {
		e := newEnv(t, "check-fails", tools.Finder{}, "", "")
		id := e.start()
		ev := e.wait(id, time.Minute)
		if ev.State != store.Succeeded || len(ev.Warnings) != 1 || !strings.Contains(ev.Warnings[0], "no posture checks") {
			t.Fatalf("state %s warnings %q", ev.State, ev.Warnings)
		}
		if strings.Contains(string(ev.Summary), `"checks"`) {
			t.Errorf("summary %s has checks", ev.Summary)
		}
		if resp, b := e.do("GET", "/api/v1/evaluations/"+id+"/checks", nil); resp.StatusCode != 404 ||
			!strings.Contains(string(b), "no_checks") {
			t.Errorf("checks: %d %s", resp.StatusCode, b)
		}
	})
	t.Run("wrong-checks", func(t *testing.T) {
		e := newEnv(t, "wrong-checks", tools.Finder{}, "", "")
		ev := e.wait(e.start(), time.Minute)
		if ev.State != store.Failed || !strings.Contains(ev.Error, "checks.json") || !strings.Contains(ev.Error, "snapshot_sha256") {
			t.Errorf("state %s error %q", ev.State, ev.Error)
		}
	})
}
