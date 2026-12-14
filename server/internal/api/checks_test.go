package api_test

import (
	"encoding/json"
	"sort"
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
			FailObjects    *int           `json:"fail_objects"`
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
	if sum.Checks.FailObjects == nil || *sum.Checks.FailObjects < 1 {
		t.Errorf("fail_objects %v, want the failing objects counted", sum.Checks.FailObjects)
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

// Check exceptions: requested and approved as path exceptions are, applied
// to the failing objects they name when the checks are read, with the pass
// rate counted without them; results stay the engine's. Path exports leave
// them out; the checks CSV takes them.
func TestCheckExceptions(t *testing.T) {
	e := newEnv(t, "ok", tools.Finder{}, "", "")
	ev := e.succeed()
	future := time.Now().AddDate(0, 1, 0).UTC().Format(time.RFC3339)
	// refused: both targets, a match on a check, an empty object, a bad id
	e.json("POST", "/api/v1/exceptions", `{"path_key":"KubeSeek-001/1","check":"pod.privileged","reason":"r","expires_at":"`+future+`"}`, 400, nil)
	e.json("POST", "/api/v1/exceptions", `{"check":"pod.privileged","match":{"source":{"name":"x"}},"reason":"r","expires_at":"`+future+`"}`, 400, nil)
	e.json("POST", "/api/v1/exceptions", `{"check":"pod.privileged","object":{},"reason":"r","expires_at":"`+future+`"}`, 400, nil)
	e.json("POST", "/api/v1/exceptions", `{"check":"../x","reason":"r","expires_at":"`+future+`"}`, 400, nil)

	var one, whole, other struct {
		ID      string `json:"id"`
		Check   string `json:"check"`
		PathKey string `json:"path_key"`
		Object  *struct {
			Kind, Namespace, Name string
		} `json:"object"`
	}
	e.json("POST", "/api/v1/exceptions", `{"check":"pod.privileged","object":{"kind":"Deployment","namespace":"shop","name":"api"},"label":"api","reason":"needs the host","expires_at":"`+future+`"}`, 201, &one)
	if one.Check != "pod.privileged" || one.PathKey != "" || one.Object == nil || one.Object.Name != "api" {
		t.Fatalf("check exception: %+v", one)
	}
	// by an alias, for every object
	e.json("POST", "/api/v1/exceptions", `{"check":"pod.run-as-nonroot","reason":"all of it","expires_at":"`+future+`"}`, 201, &whole)
	// a check this evaluation does not have
	e.json("POST", "/api/v1/exceptions", `{"check":"pod.gone","reason":"old","expires_at":"`+future+`"}`, 201, &other)
	for _, id := range []string{one.ID, whole.ID, other.ID} {
		e.json("PATCH", "/api/v1/exceptions/"+id, `{"operation":"approve"}`, 200, nil)
	}

	var list struct {
		Summary struct {
			Checks map[string]int `json:"checks"`
		} `json:"summary"`
		Tallies map[string]struct {
			Pass, Fail, Unknown, Accepted int
		} `json:"tallies"`
		Acceptance struct {
			Accepted   int      `json:"accepted"`
			Partial    int      `json:"partially_accepted"`
			Objects    int      `json:"objects"`
			WholeCheck []string `json:"whole_check"`
			Unknown    []string `json:"unknown"`
		} `json:"acceptance"`
		Checks []struct {
			ID         string `json:"id"`
			Result     string `json:"result"`
			Acceptance *struct {
				State      string   `json:"state"`
				Fail       int      `json:"fail"`
				Accepted   int      `json:"accepted"`
				Exceptions []string `json:"exceptions"`
			} `json:"acceptance"`
		} `json:"checks"`
	}
	e.json("GET", "/api/v1/evaluations/"+ev.ID+"/checks", "", 200, &list)
	if c := list.Summary.Checks; c["fail"] != 3 {
		t.Errorf("summary changed by exceptions: %v", c)
	}
	a := list.Acceptance
	if a.Accepted != 1 || a.Partial != 1 || a.Objects != 2 || len(a.WholeCheck) != 1 || a.WholeCheck[0] != whole.ID ||
		len(a.Unknown) != 1 || a.Unknown[0] != other.ID {
		t.Errorf("acceptance %+v", a)
	}
	// by check: pod.run-as-non-root is accepted whole, so 2 fail left of 3
	if c := list.Tallies["checks"]; c.Fail != 2 || c.Accepted != 1 || c.Pass != 2 {
		t.Errorf("check tally %+v", c)
	}
	for _, c := range list.Checks {
		switch c.ID {
		case "pod.privileged":
			if c.Result != "FAIL" || c.Acceptance == nil || c.Acceptance.State != "partially_accepted" || c.Acceptance.Accepted != 1 || c.Acceptance.Fail != 3 {
				t.Errorf("pod.privileged %+v %+v", c, c.Acceptance)
			}
		case "pod.run-as-non-root":
			if c.Result != "FAIL" || c.Acceptance == nil || c.Acceptance.State != "accepted" || c.Acceptance.Exceptions[0] != whole.ID {
				t.Errorf("pod.run-as-non-root %+v", c.Acceptance)
			}
		case "ns.no-network-policy":
			if c.Acceptance != nil {
				t.Errorf("ns.no-network-policy accepted: %+v", c.Acceptance)
			}
		}
	}

	var detail struct {
		Objects []struct {
			Name       string   `json:"name"`
			Result     string   `json:"result"`
			Exceptions []string `json:"exceptions"`
		} `json:"objects"`
	}
	e.json("GET", "/api/v1/evaluations/"+ev.ID+"/checks/pod.privileged", "", 200, &detail)
	n := 0
	for _, o := range detail.Objects {
		if len(o.Exceptions) > 0 {
			n++
			if o.Name != "api" || o.Exceptions[0] != one.ID || o.Result != "FAIL" {
				t.Errorf("accepted object %+v", o)
			}
		}
	}
	if n != 1 {
		t.Errorf("accepted objects %d, want 1: %+v", n, detail.Objects)
	}

	// the path export leaves them out
	resp, b := e.do("GET", "/api/v1/evaluations/"+ev.ID+"/export/ocsf", nil)
	if resp.StatusCode != 200 || strings.Contains(string(b), "pod.privileged") {
		t.Errorf("ocsf export: %d %s", resp.StatusCode, b)
	}
	// the checks CSV: by the CLI, every result, the exceptions of checks it has
	resp, b = e.do("GET", "/api/v1/evaluations/"+ev.ID+"/export/checks-csv", nil)
	s := string(b)
	if resp.StatusCode != 200 || !strings.HasPrefix(s, "\uFEFFargs,--format csv --result all --lang ko --exceptions ") ||
		!strings.Contains(s, "exception,"+one.ID+",pod.privileged") || !strings.Contains(s, "exception,"+whole.ID+",pod.run-as-nonroot") ||
		strings.Contains(s, other.ID) || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/csv") {
		t.Errorf("checks csv: %d %q", resp.StatusCode, s)
	}
	if resp, _ := e.do("GET", "/api/v1/evaluations/"+ev.ID+"/export/checks-csv?lang=fr", nil); resp.StatusCode != 400 {
		t.Errorf("checks csv lang fr: %d", resp.StatusCode)
	}
	// the checks as findings: the same exceptions, every result, the Security Hub target for ASFF
	var found struct {
		Format     string   `json:"format"`
		Args       string   `json:"args"`
		Exceptions []string `json:"exceptions"`
	}
	resp, b = e.do("GET", "/api/v1/evaluations/"+ev.ID+"/export/checks-ocsf", nil)
	if err := json.Unmarshal(b, &found); err != nil || resp.StatusCode != 200 || found.Format != "kubeseek.ocsf-checks-export.v1" ||
		!strings.HasPrefix(found.Args, "--format ocsf --result all --exceptions ") || strings.Join(found.Exceptions, ",") != strings.Join(sortedIDs(one.ID, whole.ID), ",") ||
		!strings.Contains(resp.Header.Get("Content-Disposition"), ev.ID+"-checks-ocsf.json") {
		t.Errorf("checks ocsf: %d %s %s", resp.StatusCode, resp.Header.Get("Content-Disposition"), b)
	}
	if resp, _ := e.do("GET", "/api/v1/evaluations/"+ev.ID+"/export/checks-asff", nil); resp.StatusCode != 400 {
		t.Errorf("checks asff without a target: %d", resp.StatusCode)
	}
	target := "aws_account_id=123456789012&region=ap-northeast-2&product_arn=arn:aws:securityhub:ap-northeast-2:123456789012:product/123456789012/default"
	resp, b = e.do("GET", "/api/v1/evaluations/"+ev.ID+"/export/checks-asff?"+target, nil)
	if err := json.Unmarshal(b, &found); err != nil || resp.StatusCode != 200 || found.Format != "kubeseek.asff-checks-export.v1" ||
		!strings.HasPrefix(found.Args, "--format asff --result all --aws-account-id 123456789012 --aws-region ap-northeast-2 --aws-product-arn arn:aws:securityhub:") {
		t.Errorf("checks asff: %d %s", resp.StatusCode, b)
	}
	// infra=exclude asks the CLI to leave the node infrastructure objects out; anything else but include is refused
	resp, b = e.do("GET", "/api/v1/evaluations/"+ev.ID+"/export/checks-ocsf?infra=exclude", nil)
	if err := json.Unmarshal(b, &found); err != nil || resp.StatusCode != 200 || !strings.HasPrefix(found.Args, "--format ocsf --result all --exclude-infra --exceptions ") {
		t.Errorf("checks ocsf infra=exclude: %d %s", resp.StatusCode, b)
	}
	resp, b = e.do("GET", "/api/v1/evaluations/"+ev.ID+"/export/checks-csv?infra=include", nil)
	if resp.StatusCode != 200 || strings.Contains(string(b), "--exclude-infra") {
		t.Errorf("checks csv infra=include: %d %s", resp.StatusCode, b)
	}
	if resp, _ := e.do("GET", "/api/v1/evaluations/"+ev.ID+"/export/checks-csv?infra=hide", nil); resp.StatusCode != 400 {
		t.Errorf("checks csv infra=hide: %d", resp.StatusCode)
	}

	// a comparison has the check changes (the same checks: none)
	ev2 := e.succeed()
	var cmp struct {
		Checks *struct {
			Counts         map[string]int `json:"counts"`
			NewlyFailing   []any          `json:"newly_failing"`
			CatalogChanged bool           `json:"catalog_changed"`
		} `json:"checks"`
	}
	e.json("GET", "/api/v1/comparisons?base="+ev.ID+"&head="+ev2.ID, "", 200, &cmp)
	if cmp.Checks == nil || cmp.Checks.Counts["newly_failing"] != 0 || cmp.Checks.Counts["resolved"] != 0 || cmp.Checks.CatalogChanged {
		t.Errorf("comparison checks %+v", cmp.Checks)
	}
}

// sortedIDs is ids in the order the exceptions file lists them.
func sortedIDs(ids ...string) []string {
	sort.Strings(ids)
	return ids
}
