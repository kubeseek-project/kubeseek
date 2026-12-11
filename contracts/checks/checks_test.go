package checks

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

const examplePath = "../examples/checks/checks.json"

func readExample(t *testing.T) []byte {
	t.Helper()
	raw, err := os.ReadFile(examplePath)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// TestExampleParses keeps the example file (contracts/examples/checks, the
// format sample the server and dashboard test with) a valid checks file
// that uses every part of the format at least once.
func TestExampleParses(t *testing.T) {
	r, err := Parse(readExample(t))
	if err != nil {
		t.Fatal(err)
	}
	results := map[string]bool{}
	objResults := map[string]bool{}
	states := map[string]bool{}
	var template, infra, paths, alias, noObjects bool
	for _, c := range r.Checks {
		results[c.Result] = true
		alias = alias || len(c.Aliases) > 0
		noObjects = noObjects || len(c.Objects) == 0
		for _, o := range c.Objects {
			objResults[o.Result] = true
			template = template || o.FromTemplate
			infra = infra || o.Infrastructure != nil
			paths = paths || len(o.Paths) > 0
			for _, e := range o.Evidence {
				states[e.ValueState] = true
			}
		}
	}
	controls := map[string]bool{}
	for _, f := range r.Frameworks {
		for _, c := range f.Controls {
			controls[c.Result] = true
		}
	}
	for _, need := range []struct {
		what string
		ok   bool
	}{
		{"check results", len(results) == 4},
		{"object results", len(objResults) == 3},
		{"value states", len(states) == 4},
		{"control results", len(controls) == 5},
		{"a template object", template},
		{"an infrastructure object", infra},
		{"a linked path", paths},
		{"an alias", alias},
		{"a check without objects", noObjects},
		{"two frameworks", len(r.Frameworks) == 2},
	} {
		if !need.ok {
			t.Errorf("the example lacks %s", need.what)
		}
	}
}

// TestExampleBindsToItsReport: the example names the report next to it, so
// a reader that checks report_sha256 accepts the pair.
func TestExampleBindsToItsReport(t *testing.T) {
	r, err := Parse(readExample(t))
	if err != nil {
		t.Fatal(err)
	}
	rep, err := os.ReadFile("../examples/checks/report.json")
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(rep)
	if r.ReportSHA256 == nil || *r.ReportSHA256 != hex.EncodeToString(sum[:]) {
		t.Fatalf("report_sha256 %v is not the hash of report.json", r.ReportSHA256)
	}
	var head struct {
		Snapshot   string  `json:"snapshot_sha256"`
		Supplement *string `json:"supplement_sha256"`
	}
	if err := json.Unmarshal(rep, &head); err != nil {
		t.Fatal(err)
	}
	if head.Snapshot != r.SnapshotSHA256 || (head.Supplement == nil) != (r.SupplementSHA256 == nil) {
		t.Fatalf("the example is bound to another snapshot than report.json")
	}
}

// mutate parses the example, changes it and returns the error Parse gives.
func mutate(t *testing.T, change func(m map[string]any)) error {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(readExample(t), &m); err != nil {
		t.Fatal(err)
	}
	change(m)
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	_, err = Parse(raw)
	return err
}

func checkByID(m map[string]any, id string) map[string]any {
	for _, c := range m["checks"].([]any) {
		if c.(map[string]any)["id"] == id {
			return c.(map[string]any)
		}
	}
	panic("no check " + id)
}

func object(c map[string]any, i int) map[string]any {
	return c["objects"].([]any)[i].(map[string]any)
}

func TestParseRejects(t *testing.T) {
	cases := map[string]struct {
		change func(m map[string]any)
		want   string
	}{
		"other schema":  {func(m map[string]any) { m["schema"] = "kubeseek.checks.v2" }, "unsupported schema"},
		"unknown field": {func(m map[string]any) { m["extra"] = 1 }, "schema_validation_failed"},
		"bad check id":  {func(m map[string]any) { checkByID(m, "pod.privileged")["id"] = "Privileged" }, "schema_validation_failed"},
		"duplicate check": {func(m map[string]any) {
			m["checks"] = append(m["checks"].([]any), checkByID(m, "rbac.wildcard"))
		}, "listed twice"},
		"alias is an id": {func(m map[string]any) {
			checkByID(m, "pod.run-as-non-root")["aliases"] = []any{"pod.privileged"}
		}, "is the id of a check"},
		"counts off": {func(m map[string]any) {
			checkByID(m, "pod.privileged")["counts"].(map[string]any)["pass"] = 2
		}, "do not match the objects"},
		"result off":       {func(m map[string]any) { checkByID(m, "rbac.wildcard")["result"] = "FAIL" }, "the objects give"},
		"reason on a pass": {func(m map[string]any) { checkByID(m, "rbac.wildcard")["reason"] = "WITHHELD" }, "reason is set exactly"},
		"reason without label": {func(m map[string]any) {
			c := checkByID(m, "secret.env-injection")
			c["reason"] = "SOMETHING_ELSE"
		}, "has no label"},
		"group without label": {func(m map[string]any) {
			delete(m["labels"].(map[string]any)["groups"].(map[string]any), "image")
		}, "group image has no label"},
		"level on a non-PSS check": {func(m map[string]any) { checkByID(m, "rbac.wildcard")["level"] = "baseline" }, "level is set exactly"},
		"paths on a pass": {func(m map[string]any) {
			object(checkByID(m, "rbac.wildcard"), 0)["paths"] = []any{"CUSTOM-900/p001"}
		}, "only on failing objects"},
		"paths without report": {func(m map[string]any) { m["report_sha256"] = nil }, "without a linked report"},
		"template with pods": {func(m map[string]any) {
			object(checkByID(m, "pod.privileged"), 2)["pods"] = map[string]any{"total": 1, "fail": 1}
		}, "has no Pods"},
		"summary off": {func(m map[string]any) {
			m["summary"].(map[string]any)["checks"].(map[string]any)["pass"] = 9
		}, "summary"},
		"control result off": {func(m map[string]any) {
			fw := m["frameworks"].([]any)[1].(map[string]any)
			fw["controls"].([]any)[0].(map[string]any)["result"] = "PASS"
		}, "its checks give"},
		"control names a missing check": {func(m map[string]any) {
			fw := m["frameworks"].([]any)[1].(map[string]any)
			fw["controls"].([]any)[0].(map[string]any)["checks"] = []any{"pod.nothing"}
		}, "no check pod.nothing"},
		"mapping disagrees with controls": {func(m map[string]any) {
			checkByID(m, "rbac.wildcard")["mappings"].(map[string]any)["nist-800-53"] = []any{"CM-6"}
		}, "the controls list it under"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			err := mutate(t, tc.change)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want an error with %q", err, tc.want)
			}
		})
	}
}

// A check whose listed objects all pass may be UNKNOWN when the engine could
// not list every target; with a failing or unknown object it may not.
func TestUnknownTargets(t *testing.T) {
	toUnknown := func(m map[string]any) {
		c := checkByID(m, "rbac.wildcard")
		c["result"], c["reason"] = "UNKNOWN", "NOT_COLLECTED"
		sum := m["summary"].(map[string]any)["checks"].(map[string]any)
		sum["pass"] = sum["pass"].(float64) - 1
		sum["unknown"] = sum["unknown"].(float64) + 1
		m["frameworks"] = []any{}
	}
	if err := mutate(t, toUnknown); err != nil {
		t.Fatalf("all-pass check read as UNKNOWN: %v", err)
	}
	err := mutate(t, func(m map[string]any) {
		toUnknown(m)
		c := checkByID(m, "pod.privileged")
		c["result"], c["reason"] = "UNKNOWN", "NOT_COLLECTED"
	})
	if err == nil || !strings.Contains(err.Error(), "the objects give FAIL") {
		t.Fatalf("a failing check read as UNKNOWN: %v", err)
	}
}

func TestControlResult(t *testing.T) {
	for _, tc := range []struct {
		in   []string
		want string
	}{
		{nil, NotAssessed},
		{[]string{Pass, Fail}, Fail},
		{[]string{Pass, Unknown}, Unknown},
		{[]string{Unknown, Fail}, Fail},
		{[]string{NotApplicable, NotApplicable}, NotApplicable},
		{[]string{NotApplicable, Pass}, Pass},
		{[]string{Pass}, Pass},
	} {
		if got := ControlResult(tc.in); got != tc.want {
			t.Errorf("ControlResult(%v) = %s, want %s", tc.in, got, tc.want)
		}
	}
}

func TestPick(t *testing.T) {
	if got := (Text{Ko: "가", En: "a"}).Pick("ko"); got != "가" {
		t.Fatal(got)
	}
	if got := (Text{Ko: "", En: "a"}).Pick("ko"); got != "a" {
		t.Fatal(got)
	}
	if got := (Text{Ko: "가"}).Pick("en"); got != "가" {
		t.Fatal(got)
	}
}
