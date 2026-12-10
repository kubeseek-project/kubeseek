package siem_test

import (
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/catalog"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/compile"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/definition"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/eval"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/fixtures"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/generate"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/ir"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/policy"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/profiles"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/sigma"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/tune"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/validate"
	"github.com/kubeseek-project/kubeseek/mcp/internal/version"
)

var update = flag.Bool("update", false, "rewrite golden files")

const defDir = "definition/testdata/definitions"

func setup(t *testing.T) (*catalog.Catalog, *definition.FS) {
	t.Helper()
	return catalog.Builtin(), definition.NewDir(defDir)
}

func draft(t *testing.T, scenario, path string, req generate.Request, rep *definition.Report) (*ir.IR, *generate.Bundle) {
	t.Helper()
	cat, src := setup(t)
	d, err := src.Get(scenario)
	if err != nil {
		t.Fatal(err)
	}
	x, err := ir.Extract(cat, d, path, ir.Options{Report: rep})
	if err != nil {
		t.Fatal(err)
	}
	if req.RuleDate == "" {
		req.RuleDate = "2026-11-30"
	}
	b, err := generate.Draft(x, req)
	if err != nil {
		t.Fatal(err)
	}
	return x, b
}

// The generator version goes into lineage, never into rule ids: a release
// that only changes the version keeps every deployed rule id.
func TestGeneratorVersionNotInRuleIDs(t *testing.T) {
	old := version.Generator
	t.Cleanup(func() { version.Generator = old })
	run := func(v string) ([]string, string) {
		version.Generator = v
		_, b := draft(t, "KubeSeek-022", "p001", generate.Request{}, nil)
		var ids []string
		for _, r := range b.Rules {
			ids = append(ids, r.RuleID)
		}
		return ids, b.Lineage.GeneratorVersion
	}
	a, la := run("1.0.0")
	b, lb := run("2.0.0")
	if len(a) == 0 || strings.Join(a, ",") != strings.Join(b, ",") {
		t.Fatalf("rule ids depend on the generator version: %v vs %v", a, b)
	}
	if la != "1.0.0" || lb != "2.0.0" {
		t.Fatalf("lineage generator_version: %q, %q", la, lb)
	}
}

// Every action with fixtures: its single-step rule matches all positives and no negatives.
func TestFixturesPerAction(t *testing.T) {
	for _, act := range fixtures.Actions() {
		t.Run(act, func(t *testing.T) {
			_, b := draft(t, "KubeSeek-T99", act, generate.Request{}, nil)
			if len(b.Rules) != 1 {
				t.Fatalf("expected 1 rule, got %d (gaps %+v)", len(b.Rules), b.CoverageGaps)
			}
			r, issues := sigma.Parse([]byte(b.Rules[0].SigmaYAML))
			if len(issues) > 0 {
				t.Fatalf("parse: %+v", issues)
			}
			c, err := eval.Compile(r)
			if err != nil {
				t.Fatal(err)
			}
			cases, err := fixtures.For(act)
			if err != nil {
				t.Fatal(err)
			}
			pos, neg := 0, 0
			for _, fc := range cases {
				if got := c.Match(fc.Event).Matched; got != fc.Expect {
					t.Errorf("%s: matched=%v want %v\n%s", fc.Name, got, fc.Expect, b.Rules[0].SigmaYAML)
				}
				if fc.Expect {
					pos++
				} else {
					neg++
				}
			}
			if pos == 0 || neg == 0 {
				t.Errorf("need at least one positive and one negative fixture, have %d/%d", pos, neg)
			}
		})
	}
}

func TestCoverageGaps(t *testing.T) {
	cat, src := setup(t)
	d, _ := src.Get("KubeSeek-T99")
	for path, want := range map[string]string{
		"read_provided_token":      "NOT_OBSERVABLE",
		"connect_internal_service": "NOT_OBSERVABLE",
		"obtain_host_control":      "NOT_OBSERVABLE",
		"unmapped_custom":          "UNMAPPED",
	} {
		x, err := ir.Extract(cat, d, path, ir.Options{})
		if err != nil {
			t.Fatal(err)
		}
		if len(x.Signals) != 0 || len(x.CoverageGaps) != 1 || x.CoverageGaps[0].Observability != want {
			t.Errorf("%s: signals=%d gaps=%+v", path, len(x.Signals), x.CoverageGaps)
		}
	}
	// bind/escalate are RBAC checks, never audit verbs
	x, _ := ir.Extract(cat, d, "change_role_binding", ir.Options{})
	for _, v := range x.Signals[0].Verbs {
		if v == "bind" || v == "escalate" {
			t.Fatalf("verb %s leaked into the rule", v)
		}
	}
}

// Same input, byte-identical output; golden files pin the format.
func TestGoldenAndDeterminism(t *testing.T) {
	cases := [][2]string{{"KubeSeek-006", "p001"}, {"KubeSeek-022", "p001"}, {"KubeSeek-022", "p005"}}
	for _, c := range cases {
		_, b1 := draft(t, c[0], c[1], generate.Request{}, nil)
		_, b2 := draft(t, c[0], c[1], generate.Request{}, nil)
		j1, _ := json.MarshalIndent(b1, "", "  ")
		j2, _ := json.MarshalIndent(b2, "", "  ")
		if string(j1) != string(j2) {
			t.Fatalf("%v: output is not deterministic", c)
		}
		var sb strings.Builder
		for _, r := range b1.Rules {
			sb.WriteString("# rule " + r.RuleID + "\n" + r.SigmaYAML)
			rule, _ := sigma.Parse([]byte(r.SigmaYAML))
			for _, tg := range [][2]string{{"splunk", "spl"}, {"elastic", "esql"}, {"elastic", "lucene"}, {"sentinel", "kql"}} {
				q, err := compile.Compile(rule, tg[0], "", tg[1], nil)
				if err != nil {
					t.Fatal(err)
				}
				sb.WriteString("# " + tg[0] + "/" + tg[1] + "\n" + q.Query + "\n")
			}
		}
		golden := filepath.Join("testdata", "golden", c[0]+"_"+c[1]+".txt")
		if *update {
			os.MkdirAll(filepath.Dir(golden), 0o755)
			if err := os.WriteFile(golden, []byte(sb.String()), 0o644); err != nil {
				t.Fatal(err)
			}
			continue
		}
		want, err := os.ReadFile(golden)
		if err != nil {
			t.Fatalf("%v (run go test ./... -update)", err)
		}
		if string(want) != sb.String() {
			t.Errorf("%s differs from golden; rerun with -update and review the diff", golden)
		}
	}
}

func TestDraftedRulesValidate(t *testing.T) {
	cat, src := setup(t)
	for _, c := range [][2]string{{"KubeSeek-006", "p001"}, {"KubeSeek-022", "p001"}, {"KubeSeek-022", "p002"}, {"KubeSeek-022", "p005"}} {
		for _, g := range []string{"per_signal", "any_step"} {
			_, b := draft(t, c[0], c[1], generate.Request{Grouping: g}, nil)
			for _, r := range b.Rules {
				_, res := validate.YAML(r.SigmaYAML, validate.Context{Definitions: src, Catalog: cat, Strict: true})
				if !res.Valid || len(res.Warnings) > 0 {
					t.Errorf("%v %s: %+v %+v", c, g, res.Errors, res.Warnings)
				}
			}
		}
	}
}

func TestValidatorCatchesBadEdits(t *testing.T) {
	cat, src := setup(t)
	_, b := draft(t, "KubeSeek-022", "p001", generate.Request{}, nil)
	base := b.Rules[0].SigmaYAML
	ctx := validate.Context{Definitions: src, Catalog: cat}
	edits := map[string]struct{ from, to, code string }{
		"hallucinated field": {"objectRef.resource: secrets", "objectRef.kind: secrets", "E-FLD-001"},
		"weakened condition": {"condition: sel_s03_read_secret and sel_s03_read_secret_ok", "condition: sel_s03_read_secret or sel_s03_read_secret_ok", "E-SEM-005"},
		"changed selection":  {"objectRef.resource: secrets", "objectRef.resource: configmaps", "E-SEM-005"},
		"level above cap":    {"level: medium", "level: high", "E-SEM-004"},
		"critical":           {"level: medium", "level: critical", "W-SEM-002"},
		"stable status":      {"status: experimental", "status: stable", "W-SEM-002"},
		"id changed":         {"id: " + b.Rules[0].RuleID, "id: 9d362249-ef91-50d3-bc12-0afe7f395653", "E-SEM-001"},
		"string status code": {"      - 200\n", "      - '200'\n", "E-FLD-002"},
		"aggregation":        {"condition: sel_s03_read_secret and sel_s03_read_secret_ok", "condition: sel_s03_read_secret | count() > 5", "E-SUB-003"},
		"regex modifier":     {"objectRef.resource: secrets", "objectRef.resource|re: sec.*", "E-SUB-001"},
		"overclaim":          {"does not confirm a compromise", "means the cluster is compromised", "W-SEM-003"},
		"verified":           {"execution_verified: false", "execution_verified: true", "E-SEM-010"},
	}
	for name, e := range edits {
		if !strings.Contains(base, e.from) {
			t.Fatalf("%s: fixture text %q not in rule", name, e.from)
		}
		y := strings.Replace(base, e.from, e.to, 1)
		_, res := validate.YAML(y, ctx)
		found := false
		for _, i := range append(res.Errors, res.Warnings...) {
			if i.Code == e.code {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: want %s, got errors=%+v warnings=%+v", name, e.code, res.Errors, res.Warnings)
		}
	}
}

func TestTuningPatch(t *testing.T) {
	cat, src := setup(t)
	_, b := draft(t, "KubeSeek-022", "p001", generate.Request{}, nil)
	r := b.Rules[0]
	good := tune.Patch{Format: tune.PatchFormat, BaseRuleID: r.RuleID, BaseRuleSHA256: r.SHA256, Ops: []tune.Op{
		{Op: "add_filter", Name: "filter_system_controllers", Field: "user.username", Modifier: "startswith", Values: []string{"system:serviceaccount:kube-system:"}},
		{Op: "add_falsepositives", Values: []string{"Approved secret controllers"}},
		{Op: "set_level", Value: "low"},
	}}
	nb, err := tune.Apply(b, good)
	if err != nil {
		t.Fatal(err)
	}
	y := nb.Rules[0].SigmaYAML
	_, res := validate.YAML(y, validate.Context{Definitions: src, Catalog: cat, Strict: true})
	if !res.Valid {
		t.Fatalf("tuned rule invalid: %+v\n%s", res.Errors, y)
	}
	rule, _ := sigma.Parse([]byte(y))
	c, _ := eval.Compile(rule)
	ev := map[string]any{"verb": "get", "objectRef": map[string]any{"resource": "secrets"}, "responseStatus": map[string]any{"code": json.Number("200")}, "user": map[string]any{"username": "system:serviceaccount:kube-system:cert-manager"}}
	if c.Match(ev).Matched {
		t.Fatal("filter did not exclude kube-system")
	}
	ev["user"] = map[string]any{"username": "system:serviceaccount:prod-app:jenkins"}
	if !c.Match(ev).Matched {
		t.Fatal("tuned rule lost its detection")
	}
	q, _ := compile.Compile(rule, "elastic", "", "esql", nil)
	if !strings.Contains(q.Query, "IS NOT NULL AND NOT STARTS_WITH") && !strings.Contains(q.Query, "IS NOT NULL AND STARTS_WITH") {
		t.Fatalf("negated ES|QL predicate is not null-safe:\n%s", q.Query)
	}
	bad := map[string]tune.Op{
		"wildcard filter":      {Op: "add_filter", Name: "filter_all", Field: "user.username", Values: []string{"*"}},
		"selection field":      {Op: "add_filter", Name: "filter_x", Field: "verb", Values: []string{"get"}},
		"level above cap":      {Op: "set_level", Value: "high"},
		"unknown op":           {Op: "replace_condition", Value: "1 of them"},
		"bad tag":              {Op: "add_tags", Values: []string{"owner.alice"}},
		"scope without report": {Op: "apply_scope", Field: "objectRef.namespace"},
	}
	for name, op := range bad {
		_, err := tune.Apply(b, tune.Patch{Format: tune.PatchFormat, BaseRuleID: r.RuleID, BaseRuleSHA256: r.SHA256, Ops: []tune.Op{op}})
		if err == nil {
			t.Errorf("%s: expected rejection", name)
		}
	}
	if _, err := tune.Apply(nb, good); err == nil || !strings.Contains(err.Error(), "E-PATCH-STALE") {
		t.Errorf("stale patch accepted: %v", err)
	}
}

// reportJSON has the shape the engine writes (report.candidateRow and the
// choices of an execution start): entry, <step>.<binding> choices and trace
// steps with resolved inputs. The Secret row's data and the identity's token
// are not in real reports (the collector keeps neither); they are here to
// prove the adapter copies only identifiers.
const reportJSON = `{
 "format": "kubeseek.scenario-report.v1",
 "execution_verified": false,
 "results": [{
  "id": "KubeSeek-022", "scenario_no": "KubeSeek-022", "definition_ref": "builtin:KubeSeek-022",
  "scenario_file_sha256": "@SHA022@", "execution_verified": false,
  "result": {"value": true, "status": "EVALUATED", "reason": "decisive_any"},
  "paths": [
   {"id": "p001", "result": {"value": true, "status": "EVALUATED", "reason": "decisive_any"},
    "candidates": [{"assumption_uses": [], "lineage_id": "l1", "model_profile": {"id": "general-v1", "kind": "GENERAL"},
      "result": {"value": true, "status": "EVALUATED", "reason": "complete_all"},
      "choices": {
       "entry": {"execution": {"container_ref": {"name": "web", "pod_uid": "pod-1"}, "observed": true, "run_state": "RUNNING",
         "pod_ref": {"apiVersion": "v1", "cluster_id": "k8s:test", "kind": "Pod", "namespace": "prod-app", "name": "web-1", "uid": "pod-1"},
         "resource_ref": {"apiVersion": "v1", "cluster_id": "k8s:test", "kind": "Pod", "namespace": "prod-app", "name": "web-1", "uid": "pod-1"},
         "serviceaccount_ref": {"apiVersion": "v1", "cluster_id": "k8s:test", "kind": "ServiceAccount", "namespace": "prod-app", "name": "jenkins-deployer", "uid": "sa-1"}}},
       "s01.target": {"kind": "SERVICEACCOUNT_TOKEN", "location": {"execution_ref": {"apiVersion": "v1", "kind": "Pod", "namespace": "prod-app", "name": "web-1", "uid": "pod-1"}}},
       "s02.target": {"resource_ref": {"apiVersion": "v1", "cluster_id": "k8s:test", "kind": "Service", "namespace": "default", "name": "kubernetes", "uid": "svc-1"}},
       "s03.target": {"resource_ref": {"apiVersion": "v1", "cluster_id": "k8s:test", "kind": "Secret", "namespace": "prod-app", "name": "db-cred", "uid": "secret-1"},
         "type": "Opaque", "data": {"password": "aHVudGVyMg=="}}},
      "trace": {"calculations": [], "steps": [
       {"step": "s01", "action": "read_provided_token", "checks": {}, "request_status": "SELECTED_NOT_MATERIALIZED", "resolved_inputs": {}},
       {"step": "s02", "action": "use_token_for_api", "checks": {}, "request_status": "SELECTED_NOT_MATERIALIZED", "resolved_inputs": {}},
       {"step": "s03", "action": "read_secret", "checks": {}, "request_status": "SELECTED_NOT_MATERIALIZED", "resolved_inputs": {
         "operator": {"resource_ref": {"apiVersion": "v1", "kind": "ServiceAccount", "namespace": "prod-app", "name": "jenkins-deployer", "uid": "sa-1"},
          "authentication": {"kind": "SERVICEACCOUNT_TOKEN", "token": "eyJhbGciOiJSUzI1NiIsImtpZCI6IngifQ.eyJzdWIiOiJ4In0.sig"}}}},
       {"step": "s04", "action": "export_read_data", "checks": {}, "request_status": "SELECTED_NOT_MATERIALIZED", "resolved_inputs": {}}]}}]},
   {"id": "p002", "result": {"value": false, "status": "EVALUATED", "reason": "decisive_all"}, "candidates": []},
   {"id": "p005", "result": {"value": "UNKNOWN", "status": "INPUT_MISSING", "reason": "incomplete_any"}, "candidates": []}
  ]}]}`

// engineReport fills in the definition file hash the engine writes for
// KubeSeek-022 and parses the report.
func engineReport(t *testing.T, doc string) *definition.Report {
	t.Helper()
	_, src := setup(t)
	d, err := src.Get("KubeSeek-022")
	if err != nil {
		t.Fatal(err)
	}
	rep, err := definition.ParseReport([]byte(strings.ReplaceAll(doc, "@SHA022@", d.SHA256)))
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

func TestReportAdapter(t *testing.T) {
	rep := engineReport(t, reportJSON)
	_, src := setup(t)
	def, _ := src.Get("KubeSeek-022")
	p, _ := rep.Find("KubeSeek-022", "p001")
	bind := p.Bind(def)
	if p.Status != "TRUE" || strings.Join(bind.Namespaces, ",") != "prod-app" || len(bind.Subjects) != 1 ||
		bind.Subjects[0].Username() != "system:serviceaccount:prod-app:jenkins-deployer" {
		t.Fatalf("binding: %+v %+v", p, bind)
	}
	if s3 := bind.Step("s03"); s3 == nil || strings.Join(s3.Names, ",") != "db-cred" || strings.Join(s3.Namespaces, ",") != "prod-app" {
		t.Fatalf("s03 request: %+v", s3)
	}
	if s, _ := rep.Find("KubeSeek-022", "p005"); s.Status != "UNKNOWN" {
		t.Fatalf("p005 = %s", s.Status)
	}
	x, b := draft(t, "KubeSeek-022", "p001", generate.Request{ScopeToClusterContext: true}, rep)
	all, _ := json.Marshal(x)
	if strings.Contains(string(all), "aHVudGVy") || strings.Contains(string(all), "eyJhbGci") {
		t.Fatal("secret or token value leaked into the IR")
	}
	y := b.Rules[0].SigmaYAML
	if !strings.Contains(y, "level: high") || !strings.Contains(y, "objectRef.namespace: prod-app") || !strings.Contains(y, "system:serviceaccount:prod-app:jenkins-deployer") {
		t.Fatalf("report context not applied:\n%s", y)
	}
	cat, src := setup(t)
	_, res := validate.YAML(y, validate.Context{Definitions: src, Catalog: cat, Report: rep, Strict: true})
	if !res.Valid {
		t.Fatalf("%+v", res.Errors)
	}
	// filtering the attack identity must be flagged (W-SEM-007)
	nb, err := tune.Apply(b, tune.Patch{Format: tune.PatchFormat, BaseRuleID: b.Rules[0].RuleID, BaseRuleSHA256: b.Rules[0].SHA256, Ops: []tune.Op{
		{Op: "add_filter", Name: "filter_ci", Field: "user.username", Modifier: "startswith", Values: []string{"system:serviceaccount:prod-app:"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	_, res = validate.YAML(nb.Rules[0].SigmaYAML, validate.Context{Definitions: src, Catalog: cat, Report: rep})
	if len(res.Warnings) == 0 || res.Warnings[0].Code != "W-SEM-007" {
		t.Fatalf("want W-SEM-007, got %+v", res.Warnings)
	}
	// FALSE paths need allow_non_true and are capped at low
	d, _ := src.Get("KubeSeek-022")
	xf, _ := ir.Extract(cat, d, "p002", ir.Options{Report: rep})
	if _, err := generate.Draft(xf, generate.Request{RuleDate: "2026-11-30"}); err == nil {
		t.Fatal("FALSE path drafted without allow_non_true")
	}
	bf, err := generate.Draft(xf, generate.Request{RuleDate: "2026-11-30", AllowNonTrue: true})
	if err != nil || !strings.Contains(bf.Rules[0].SigmaYAML, "level: low") {
		t.Fatalf("FALSE path not capped at low: %v", err)
	}
}

func TestTargetObservabilityAKSAdmin(t *testing.T) {
	cat, src := setup(t)
	d, _ := src.Get("KubeSeek-022")
	admin, _ := profiles.Get("sentinel", "aks-admin-only")
	x, _ := ir.Extract(cat, d, "p001", ir.Options{Targets: map[string]*profiles.Profile{"sentinel": admin}})
	if got := x.Signals[0].PerTargetObservability["sentinel"]; got != "NOT_OBSERVABLE" && got != "PARTIAL" {
		t.Fatalf("AKSAuditAdmin should not observe secret reads, got %s", got)
	}
	_, b := draft(t, "KubeSeek-022", "p001", generate.Request{}, nil)
	_, res := validate.YAML(b.Rules[0].SigmaYAML, validate.Context{Definitions: src, Catalog: cat, Targets: map[string]*profiles.Profile{"sentinel": admin}})
	if len(res.Warnings) == 0 || res.Warnings[0].Code != "W-OBS-001" {
		t.Fatalf("want W-OBS-001, got %+v", res.Warnings)
	}
}

func TestAuditPolicy(t *testing.T) {
	x, _ := draft(t, "KubeSeek-T99", "create_privileged_workload", generate.Request{}, nil)
	y := policy.Render(x.AuditPolicyRequirements)
	if !strings.Contains(y, "level: Request") || !strings.Contains(y, "- pods") {
		t.Fatalf("privileged pod detection needs Request level for pods:\n%s", y)
	}
	x2, _ := draft(t, "KubeSeek-T99", "read_secret", generate.Request{}, nil)
	for _, r := range x2.AuditPolicyRequirements {
		for _, res := range r.Resources {
			if strings.HasPrefix(res, "secrets") && r.Level != "Metadata" {
				t.Fatal("secrets must never be logged above Metadata")
			}
		}
	}
}

func TestCompilerEscaping(t *testing.T) {
	y := `title: t
id: 9d362249-ef91-50d3-bc12-0afe7f395653
status: experimental
logsource:
  category: application
  product: kubernetes
  service: audit
detection:
  sel:
    userAgent|contains: 'evil" | delete'
    objectRef.name: 'a*b?c'
  condition: sel
`
	r, issues := sigma.Parse([]byte(y))
	if len(issues) > 0 {
		t.Fatal(issues)
	}
	for _, tg := range [][2]string{{"splunk", "spl"}, {"elastic", "esql"}, {"elastic", "lucene"}, {"sentinel", "kql"}} {
		q, err := compile.Compile(r, tg[0], "", tg[1], nil)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(q.Query, `evil" |`) {
			t.Errorf("%s: unescaped quote breaks out of the string:\n%s", tg[1], q.Query)
		}
	}
}
