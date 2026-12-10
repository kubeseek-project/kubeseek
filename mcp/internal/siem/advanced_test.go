package siem_test

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/compile"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/definition"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/deploy"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/eval"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/generate"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/ir"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/sigma"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/validate"
	"github.com/kubeseek-project/kubeseek/mcp/internal/yamlx"
)

func parseAll(t *testing.T, b *generate.Bundle) (map[string]*sigma.Rule, []*sigma.Rule) {
	t.Helper()
	m := map[string]*sigma.Rule{}
	var order []*sigma.Rule
	for _, r := range b.Rules {
		pr, issues := sigma.Parse([]byte(r.SigmaYAML))
		if pr == nil || len(issues) > 0 {
			t.Fatalf("parse %s: %+v\n%s", r.RuleID, issues, r.SigmaYAML)
		}
		m[pr.ID] = pr
		order = append(order, pr)
	}
	return m, order
}

func TestSequenceRules(t *testing.T) {
	cat, src := setup(t)
	_, b := draft(t, "KubeSeek-006", "p001", generate.Request{Grouping: "sequence"}, nil)
	if len(b.Rules) != 3 || b.Rules[2].Kind != "correlation" {
		t.Fatalf("want 2 detections + 1 correlation, got %+v", b.Rules)
	}
	byID, order := parseAll(t, b)
	corr := order[2]
	for _, r := range b.Rules {
		_, res := validate.YAML(r.SigmaYAML, validate.Context{Definitions: src, Catalog: cat, Bundle: byID, Strict: true})
		if !res.Valid {
			t.Fatalf("%s: %+v", r.RuleID, res.Errors)
		}
	}
	// per-step rule ids are shared with per_signal drafts
	_, ps := draft(t, "KubeSeek-006", "p001", generate.Request{}, nil)
	if ps.Rules[0].RuleID != b.Rules[0].RuleID {
		t.Fatal("sequence drafting changed the detection rule ids")
	}
	for _, lang := range [][2]string{{"splunk", "spl"}, {"elastic", "esql"}, {"sentinel", "kql"}} {
		q, err := compile.Correlation(corr, byID, lang[0], "", lang[1], 1800, nil)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(q.Query, "1800") {
			t.Errorf("%s: window missing\n%s", lang[1], q.Query)
		}
	}
	if _, err := compile.Correlation(corr, byID, "elastic", "", "lucene", 1800, nil); err == nil {
		t.Fatal("lucene sequence should be refused")
	}
	// evaluator: impersonated exec satisfies both steps; reversed order does not
	steps := []*eval.Compiled{}
	for _, id := range corr.Correlation.Rules {
		c, _ := eval.Compile(byID[id])
		steps = append(steps, c)
	}
	t0 := time.Date(2026, 11, 30, 1, 0, 0, 0, time.UTC)
	ev := func(at time.Duration, verb, sub string, imp bool, code int) map[string]any {
		e := map[string]any{"verb": verb, "requestReceivedTimestamp": t0.Add(at).Format(time.RFC3339),
			"user": map[string]any{"username": "dev-bob"}, "objectRef": map[string]any{"resource": "pods", "subresource": sub},
			"responseStatus": map[string]any{"code": json.Number(itoa(code))}}
		if imp {
			e["impersonatedUser"] = map[string]any{"username": "system:serviceaccount:kube-system:admin"}
		}
		return e
	}
	in := []map[string]any{ev(0, "list", "", true, 200), ev(time.Minute, "create", "exec", true, 101)}
	if m := eval.Sequence(corr.Correlation, steps, 1800, in); len(m) != 1 {
		t.Fatalf("impersonated exec chain not matched: %v", m)
	}
	rev := []map[string]any{ev(0, "create", "exec", false, 101), ev(time.Minute, "list", "", true, 200)}
	if m := eval.Sequence(corr.Correlation, steps, 1800, rev); len(m) != 0 {
		t.Fatalf("reverse order matched: %v", m)
	}
	// identity switch: no sequence on KubeSeek-022 p002, with an explanation
	_, b2 := draft(t, "KubeSeek-022", "p002", generate.Request{Grouping: "sequence"}, nil)
	for _, r := range b2.Rules {
		if r.Kind == "correlation" {
			t.Fatal("sequence across a token switch must not be generated")
		}
	}
	if len(b2.Notes) == 0 {
		t.Fatal("missing explanation for skipped sequence")
	}
	// tampering
	bad := map[string][2]string{
		"E-COR-004": {"timespan: 30m", "timespan: 90y"},
		"E-COR-003": {"    - user.username\n  timespan", "    - requestObject.spec.hostPID\n  timespan"},
		"E-COR-001": {"type: temporal_ordered", "type: event_count"},
		"E-COR-002": {"    - " + corr.Correlation.Rules[0], "    - 00000000-0000-5000-8000-000000000000"},
	}
	for code, e := range bad {
		y := strings.Replace(b.Rules[2].SigmaYAML, e[0], e[1], 1)
		_, res := validate.YAML(y, validate.Context{Definitions: src, Catalog: cat, Bundle: byID})
		found := false
		for _, i := range res.Errors {
			if i.Code == code {
				found = true
			}
		}
		if !found {
			t.Errorf("%s not reported: %+v", code, res.Errors)
		}
	}
}

func itoa(i int) string { b, _ := json.Marshal(i); return string(b) }

// TestReportBoundRequests: p005 starts as ServiceAccount prod-app/ci-bot,
// creates a Deployment (the proposal create_workload generates, shaped as
// facts.proposal writes it) and later reads Secret prod-app/db-cred. The
// report binds the workload's group and resource, and the Secret's name;
// the Deployment's name is one the engine generated, so it is not bound.
func TestReportBoundRequests(t *testing.T) {
	sa := `{"apiVersion": "v1", "cluster_id": "k8s:test", "kind": "ServiceAccount", "namespace": "prod-app", "name": "ci-bot", "uid": "sa-2"}`
	ns := `{"apiVersion": "v1", "cluster_id": "k8s:test", "kind": "Namespace", "namespace": "", "name": "prod-app", "uid": "ns-1"}`
	operator := `{"resource_ref": ` + sa + `, "authentication": {"kind": "SERVICEACCOUNT_TOKEN"}}`
	rep := engineReport(t, `{"format":"kubeseek.scenario-report.v1","results":[{"id":"KubeSeek-022","definition_ref":"builtin:KubeSeek-022",
	 "scenario_file_sha256":"@SHA022@","paths":[
	 {"id":"p005","result":{"value":true,"status":"EVALUATED"},"candidates":[{"result":{"value":true,"status":"EVALUATED"},
	   "choices":{"entry":{"operator":`+operator+`},
	     "s01.target":{"resource_ref":`+ns+`},
	     "s01.proposal":{"action":"create_workload","target_ref":`+ns+`,"verb":"create","api_group":"apps","api_version":"v1",
	       "resource":"deployments","subresource":"","namespace":"prod-app","name":"kubeseek-workload-6f1c","workload_kind":"Deployment",
	       "body":{"kind":"Deployment"},"options":{},"user_agent":"kubeseek-proposal"},
	     "s04.target":{"resource_ref":{"apiVersion":"v1","kind":"Secret","namespace":"prod-app","name":"db-cred","uid":"secret-1"}}},
	   "trace":{"steps":[{"step":"s01","action":"create_workload","resolved_inputs":{"operator":`+operator+`}},
	     {"step":"s04","action":"read_secret","resolved_inputs":{"operator":`+operator+`}}]}}]}]}]}`)
	x, b := draft(t, "KubeSeek-022", "p005", generate.Request{}, rep)
	sig := map[string]*ir.Signal{}
	for _, s := range x.Signals {
		sig[s.StepID] = s
	}
	s1, s4 := sig["s01"], sig["s04"]
	if s1 == nil || s4 == nil {
		t.Fatalf("signals %v", x.Signals)
	}
	if strings.Join(s1.Resources, ",") != "deployments" || !strings.HasPrefix(s1.ResolvedFrom["resource"], "report") {
		t.Fatalf("report binding not used: %v %v", s1.Resources, s1.ResolvedFrom)
	}
	if got := s1.ScopeCandidates["objectRef.name"]; len(got) != 0 {
		t.Fatalf("generated workload name bound: %v", got)
	}
	if !strings.Contains(b.Rules[0].SigmaYAML, "objectRef.resource: deployments") {
		t.Fatalf("rule not narrowed:\n%s", b.Rules[0].SigmaYAML)
	}
	if got := s4.ScopeCandidates["objectRef.name"]; len(got) != 1 || got[0] != "db-cred" {
		t.Fatalf("name scope from report: %v", got)
	}
	if got := x.ClusterContext.Subjects; len(got) != 1 || got[0].Username != "system:serviceaccount:prod-app:ci-bot" {
		t.Fatalf("subjects %+v", got)
	}
}

// TestReportFromOtherDefinition: a report made from another definition
// file is refused instead of read against this one.
func TestReportFromOtherDefinition(t *testing.T) {
	rep, err := definition.ParseReport([]byte(`{"format":"kubeseek.scenario-report.v1","results":[{"id":"KubeSeek-022",
	 "scenario_file_sha256":"0000000000000000000000000000000000000000000000000000000000000000",
	 "paths":[{"id":"p001","result":{"value":true},"candidates":[]}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	cat, src := setup(t)
	d, _ := src.Get("KubeSeek-022")
	if _, err := ir.Extract(cat, d, "p001", ir.Options{Report: rep}); err == nil || !strings.Contains(err.Error(), "another definition file") {
		t.Fatalf("mismatched report accepted: %v", err)
	}
}
func TestDeployPackages(t *testing.T) {
	_, b := draft(t, "KubeSeek-006", "p001", generate.Request{Grouping: "sequence"}, nil)
	byID, order := parseAll(t, b)
	var items []deploy.Item
	for _, r := range order {
		for _, tg := range [][2]string{{"splunk", "spl"}, {"elastic", "esql"}, {"sentinel", "kql"}} {
			var q *compile.Query
			var err error
			if r.IsCorrelation() {
				q, err = compile.Correlation(r, byID, tg[0], "", tg[1], 1800, nil)
			} else {
				q, err = compile.Compile(r, tg[0], "", tg[1], nil)
			}
			if err != nil {
				t.Fatal(err)
			}
			items = append(items, deploy.Item{Rule: r, Query: q})
		}
	}
	files, err := deploy.Build(items, deploy.Options{Interval: "10m"})
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 3 {
		t.Fatalf("want 3 package files, got %d", len(files))
	}
	for _, f := range files {
		switch f.Target {
		case "splunk":
			if strings.Count(f.Content, "disabled = 1") != 3 || !strings.Contains(f.Content, "cron_schedule = */10 * * * *") {
				t.Errorf("splunk package:\n%s", f.Content)
			}
			if !strings.Contains(f.Content, "dispatch.earliest_time = -2700s") {
				t.Errorf("correlation lookback should cover interval+delay+timespan")
			}
		case "elastic":
			lines := strings.Split(strings.TrimSpace(f.Content), "\n")
			if len(lines) != 3 {
				t.Fatalf("want 3 ndjson lines")
			}
			for _, l := range lines {
				var m map[string]any
				if err := json.Unmarshal([]byte(l), &m); err != nil {
					t.Fatal(err)
				}
				if m["enabled"] != false || m["type"] != "esql" || len(m["threat"].([]any)) == 0 {
					t.Errorf("elastic rule: %v", m)
				}
			}
			if !strings.Contains(lines[0], "METADATA _id, _index, _version") {
				t.Error("non-aggregating ES|QL rule needs METADATA")
			}
		case "sentinel":
			for _, doc := range strings.Split(f.Content, "---\n") {
				n, err := yamlx.Parse([]byte(doc))
				if err != nil {
					t.Fatalf("sentinel yaml: %v\n%s", err, doc)
				}
				if n.Get("kind").Str() != "Scheduled" || n.Get("tactics") == nil || !strings.Contains(n.Get("query").Str(), "AKSAudit") {
					t.Errorf("sentinel rule:\n%s", doc)
				}
			}
		}
	}
}
