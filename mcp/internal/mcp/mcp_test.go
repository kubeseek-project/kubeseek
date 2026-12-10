package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/definition"
	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
	"io"
	"log/slog"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const defDir = "../siem/definition/testdata/definitions"

// newTestApp opens an app and closes it before the test's temp dirs are
// removed (an open workspace root blocks the removal on Windows).
func newTestApp(t *testing.T, cfg Config) (*App, error) {
	t.Helper()
	app, err := NewApp(cfg)
	if err == nil {
		t.Cleanup(func() { app.Close() })
	}
	return app, err
}

// Without --definitions the app reads the definitions built into the
// scenarios module.
func TestBuiltinDefinitionsByDefault(t *testing.T) {
	app, err := newTestApp(t, Config{Workspace: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	defs, err := app.defs.List()
	if err != nil || len(defs) == 0 {
		t.Fatalf("built-in definitions: %d, %v", len(defs), err)
	}
	if d, err := app.defs.Get("KubeSeek-001"); err != nil || d.ID != "KubeSeek-001" {
		t.Fatalf("KubeSeek-001: %v %v", d, err)
	}
	if _, err := newTestApp(t, Config{Workspace: t.TempDir(), DefinitionsDir: filepath.Join(t.TempDir(), "missing")}); err == nil {
		t.Fatal("a missing --definitions directory must be refused")
	}
}

// writeReport writes an engine report with one TRUE path, KubeSeek-022
// p001, whose one witness has the given choices, computed from the test
// definitions.
func writeReport(t *testing.T, file, choices string) {
	t.Helper()
	d, err := definition.NewDir(defDir).Get("KubeSeek-022")
	if err != nil {
		t.Fatal(err)
	}
	doc := `{"format":"kubeseek.scenario-report.v1","results":[{"id":"KubeSeek-022","definition_ref":"builtin:KubeSeek-022",` +
		`"scenario_file_sha256":"` + d.SHA256 + `","paths":[{"id":"p001","result":{"value":true},` +
		`"candidates":[{"result":{"value":true},"choices":{` + choices + `},"trace":{"steps":[]}}]}]}]}`
	if err := os.WriteFile(file, []byte(doc), 0o644); err != nil {
		t.Fatal(err)
	}
}

func newTestServer(t *testing.T) (*Server, string) {
	t.Helper()
	ws := t.TempDir()
	os.MkdirAll(filepath.Join(ws, "reports"), 0o755)
	writeReport(t, filepath.Join(ws, "reports", "r.json"), `"s03.target":{"resource_ref":{"apiVersion":"v1","kind":"Secret","namespace":"prod-app","name":"db-cred","uid":"secret-1"}}`)
	app, err := newTestApp(t, Config{Workspace: ws, DefinitionsDir: defDir})
	if err != nil {
		t.Fatal(err)
	}
	return NewServer(app, slog.New(slog.NewTextHandler(io.Discard, nil))), ws
}

// session connects the SDK's own client to s over in-memory transports.
func session(t *testing.T, s *Server) *sdk.ClientSession {
	t.Helper()
	ctx := context.Background()
	ct, st := sdk.NewInMemoryTransports()
	ss, err := s.sdk.Connect(ctx, st, nil)
	if err != nil {
		t.Fatal(err)
	}
	cs, err := sdk.NewClient(&sdk.Implementation{Name: "test", Version: "1"}, nil).Connect(ctx, ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cs.Close(); ss.Wait() })
	return cs
}

// call runs a tool through an MCP client and returns its structured
// content and isError.
func call(t *testing.T, s *Server, tool string, args any) (map[string]any, bool) {
	t.Helper()
	res, err := session(t, s).CallTool(context.Background(), &sdk.CallToolParams{Name: tool, Arguments: args})
	if err != nil {
		t.Fatalf("%s: protocol error %v", tool, err)
	}
	b, _ := json.Marshal(res.StructuredContent)
	var sc map[string]any
	json.Unmarshal(b, &sc)
	return sc, res.IsError
}

// callErr runs a tool through an MCP client and returns the protocol
// error (invalid arguments are one).
func callErr(t *testing.T, s *Server, tool string, args any) error {
	t.Helper()
	_, err := session(t, s).CallTool(context.Background(), &sdk.CallToolParams{Name: tool, Arguments: args})
	return err
}

// readText reads a text resource through an MCP client.
func readText(t *testing.T, s *Server, uri string) (string, error) {
	t.Helper()
	r, err := session(t, s).ReadResource(context.Background(), &sdk.ReadResourceParams{URI: uri})
	if err != nil {
		return "", err
	}
	return r.Contents[0].Text, nil
}
func TestProtocol(t *testing.T) {
	s, _ := newTestServer(t)
	cs := session(t, s)
	ctx := context.Background()
	init := cs.InitializeResult()
	if init.ServerInfo.Name != "kubeseek" || !strings.Contains(init.Instructions, "kubeseek_draft_sigma_rule") || init.Capabilities.Tools == nil {
		t.Fatalf("initialize: %+v", init)
	}
	list, err := cs.ListTools(ctx, nil)
	if err != nil || len(list.Tools) != 15 {
		t.Fatalf("want 15 tools, got %v %v", list, err)
	}
	for _, tl := range list.Tools {
		if tl.Annotations == nil || tl.InputSchema == nil {
			t.Fatalf("%s: no annotations or schema", tl.Name)
		}
	}
	_, err = cs.CallTool(ctx, &sdk.CallToolParams{Name: "kubeseek_extract_detection_ir", Arguments: map[string]any{"scenario_id": "KubeSeek-022", "path_id": "p001", "evil": 1}})
	var je *jsonrpc.Error
	if !errors.As(err, &je) || je.Code != jsonrpc.CodeInvalidParams {
		t.Fatalf("unknown argument: %v", err)
	}
	if _, err := cs.ReadResource(ctx, &sdk.ReadResourceParams{URI: "kubeseek://scenarios/KubeSeek-006/paths/p001/ir"}); err != nil {
		t.Fatalf("resource read: %v", err)
	}
	if _, err := cs.ReadResource(ctx, &sdk.ReadResourceParams{URI: "kubeseek://nothing"}); err == nil {
		t.Fatal("unknown resource read")
	}
	if _, err := cs.GetPrompt(ctx, &sdk.GetPromptParams{Name: "generate_siem_rules", Arguments: map[string]string{"scenario_id": "KubeSeek-022", "path_id": "p001", "rule_date": "2026-11-30"}}); err != nil {
		t.Fatalf("prompt: %v", err)
	}
	if _, err := cs.GetPrompt(ctx, &sdk.GetPromptParams{Name: "generate_siem_rules", Arguments: map[string]string{"scenario_id": "KubeSeek-022"}}); err == nil {
		t.Fatal("prompt without required arguments")
	}
}
func TestToolLoop(t *testing.T) {
	s, ws := newTestServer(t)
	irOut, isErr := call(t, s, "kubeseek_extract_detection_ir", map[string]any{"scenario_id": "KubeSeek-022", "path_id": "p001", "report_path": "reports/r.json", "target_siems": []string{"sentinel"}})
	if isErr || irOut["evaluation"].(map[string]any)["status"] != "TRUE" {
		t.Fatalf("ir: %v", irOut)
	}
	bundle, isErr := call(t, s, "kubeseek_draft_sigma_rule", map[string]any{"scenario_id": "KubeSeek-022", "path_id": "p001", "report_path": "reports/r.json", "rule_date": "2026-11-30", "scope_to_cluster_context": true})
	if isErr {
		t.Fatalf("draft: %v", bundle)
	}
	rule := bundle["rules"].([]any)[0].(map[string]any)
	patch := map[string]any{"format": "kubeseek.tuning-patch.v1", "base_rule_id": rule["rule_id"], "base_rule_sha256": rule["sha256"], "ops": []any{
		map[string]any{"op": "add_filter", "name": "filter_system", "field": "user.username", "modifier": "startswith", "values": []string{"system:serviceaccount:kube-system:"}},
	}}
	tuned, isErr := call(t, s, "kubeseek_apply_tuning_patch", map[string]any{"bundle": bundle, "patch": patch, "report_path": "reports/r.json"})
	if isErr || tuned["validation"].(map[string]any)["valid"] != true {
		t.Fatalf("tune: %v", tuned)
	}
	nb := tuned["bundle"]
	val, _ := call(t, s, "kubeseek_validate_sigma_rule", map[string]any{"bundle": nb, "report_path": "reports/r.json"})
	if val["valid"] != true {
		t.Fatalf("validate: %v", val)
	}
	test, _ := call(t, s, "kubeseek_test_sigma_rule", map[string]any{"bundle": nb})
	r0 := test["rules"].([]any)[0].(map[string]any)
	if r0["failed"].(float64) != 0 || r0["passed"].(float64) == 0 {
		t.Fatalf("fixtures: %v", r0)
	}
	comp, _ := call(t, s, "kubeseek_compile_siem_query", map[string]any{"bundle": nb, "elastic_language": "both"})
	q := comp["rules"].([]any)[0].(map[string]any)["compiled"].([]any)
	if len(q) != 4 {
		t.Fatalf("want 4 queries, got %d", len(q))
	}
	exp, isErr := call(t, s, "kubeseek_export_rule_bundle", map[string]any{"bundle": nb, "output_dir": "detections"})
	if isErr {
		t.Fatalf("export: %v", exp)
	}
	if _, err := os.Stat(filepath.Join(ws, "detections", "KubeSeek-022", "p001", "audit-policy.yaml")); err != nil {
		t.Fatal(err)
	}
	// second export without overwrite must refuse
	if _, isErr := call(t, s, "kubeseek_export_rule_bundle", map[string]any{"bundle": nb, "output_dir": "detections"}); !isErr {
		t.Fatal("overwrote existing files")
	}
	// hand-edited YAML inside a bundle is rejected
	edited := strings.Replace(rule["sigma_yaml"].(string), "level: high", "level: low", 1)
	bundle["rules"].([]any)[0].(map[string]any)["sigma_yaml"] = edited
	v2, _ := call(t, s, "kubeseek_validate_sigma_rule", map[string]any{"bundle": bundle})
	if v2["valid"] != false {
		t.Fatal("hand edit inside bundle not detected")
	}
}

func TestSandbox(t *testing.T) {
	s, ws := newTestServer(t)
	outside := filepath.Join(filepath.Dir(ws), "outside.json")
	os.WriteFile(outside, []byte(`{}`), 0o644)
	os.Symlink(outside, filepath.Join(ws, "link.json"))
	for _, p := range []string{"../outside.json", "/etc/passwd", "reports/../../outside.json", "link.json"} {
		out, isErr := call(t, s, "kubeseek_extract_detection_ir", map[string]any{"scenario_id": "KubeSeek-022", "path_id": "p001", "report_path": p})
		if !isErr || out["code"] != "E-PATH" {
			t.Errorf("%s: want E-PATH, got %v", p, out)
		}
	}
	if out, isErr := call(t, s, "kubeseek_get_scenario", map[string]any{"scenario_id": "../../etc/passwd"}); !isErr {
		t.Errorf("scenario id traversal accepted: %v", out)
	}
	if _, isErr := call(t, s, "kubeseek_export_rule_bundle", map[string]any{"bundle": map[string]any{"format": "kubeseek.rule-bundle.v1", "rules": []any{}, "lineage": map[string]any{"scenario_id": "KubeSeek-022", "path_id": "p001"}}, "output_dir": "../escape"}); !isErr {
		t.Error("export outside the workspace accepted")
	}
}

func TestHTTPTransport(t *testing.T) {
	s, _ := newTestServer(t)
	h := s.HTTPHandler(HTTPOptions{Token: "0123456789abcdef"})
	do := func(method, origin, token, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "/mcp", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Accept", "application/json, text/event-stream")
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	list := `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`
	if w := do("POST", "", "0123456789abcdef", list); w.Code != 200 || !strings.Contains(w.Body.String(), "kubeseek_draft_sigma_rule") {
		t.Fatalf("post: %d %s", w.Code, w.Body.String())
	}
	for _, tok := range []string{"", "wrong", "0123456789abcde"} {
		if w := do("POST", "", tok, list); w.Code != 401 {
			t.Fatalf("token %q: %d", tok, w.Code)
		}
	}
	if w := do("POST", "https://evil.example", "0123456789abcdef", list); w.Code != 403 {
		t.Fatalf("foreign origin: %d", w.Code)
	}
	if w := do("POST", "http://localhost:3000", "0123456789abcdef", list); w.Code != 200 {
		t.Fatalf("loopback origin: %d", w.Code)
	}
	if w := do("GET", "", "0123456789abcdef", ""); w.Code != 405 {
		t.Fatalf("get: %d", w.Code)
	}
	if w := do("POST", "", "0123456789abcdef", `{"jsonrpc":"2.0","method":"notifications/initialized"}`); w.Code != 202 {
		t.Fatalf("notification: %d", w.Code)
	}
	// the SDK answers a method it does not know with 400 before any handler
	if w := do("POST", "", "0123456789abcdef", `{"jsonrpc":"2.0","id":2,"method":"nope"}`); w.Code != 400 {
		t.Fatalf("unknown method: %d %s", w.Code, w.Body.String())
	}
	if w := do("POST", "", "0123456789abcdef", `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"kubeseek_list_scenarios","arguments":{}}}`); w.Code != 200 || !strings.Contains(w.Body.String(), "KubeSeek-022") {
		t.Fatalf("tool call: %d %s", w.Code, w.Body.String())
	}
}
func TestBaselineAndPackages(t *testing.T) {
	ws := t.TempDir()
	os.MkdirAll(filepath.Join(ws, ".kubeseek"), 0o755)
	os.WriteFile(filepath.Join(ws, ".kubeseek", "siem.yaml"), []byte(`format: kubeseek.siem-config.v1
defaults:
  targets: [splunk, sentinel]
sources:
  splunk:
    index: k8s_audit
schedule:
  interval: 5m
baseline_filters:
  - name: filter_kube_system
    field: user.username
    modifier: startswith
    values: ['system:serviceaccount:kube-system:']
    reason: controllers
  - name: filter_prod_app
    field: user.username
    modifier: startswith
    values: ['system:serviceaccount:prod-app:']
`), 0o644)
	os.MkdirAll(filepath.Join(ws, "reports"), 0o755)
	writeReport(t, filepath.Join(ws, "reports", "r.json"), `"entry":{"operator":{"resource_ref":{"apiVersion":"v1","kind":"ServiceAccount","namespace":"prod-app","name":"jenkins","uid":"sa-1"}}}`)
	app, err := newTestApp(t, Config{Workspace: ws, DefinitionsDir: defDir, DefaultReport: "reports/r.json"})
	if err != nil {
		t.Fatal(err)
	}
	s := NewServer(app, slog.New(slog.NewTextHandler(io.Discard, nil)))
	b, isErr := call(t, s, "kubeseek_draft_sigma_rule", map[string]any{"scenario_id": "KubeSeek-022", "path_id": "p001", "rule_date": "2026-11-30"})
	if isErr {
		t.Fatal(b)
	}
	bl := b["baseline_filters"].([]any)
	if bl[0].(map[string]any)["applied"] != true || bl[1].(map[string]any)["applied"] != false {
		t.Fatalf("baseline: %v", bl)
	}
	y := b["rules"].([]any)[0].(map[string]any)["sigma_yaml"].(string)
	if !strings.Contains(y, "filter_kube_system") || strings.Contains(y, "filter_prod_app") {
		t.Fatalf("baseline filters wrong:\n%s", y)
	}
	v, _ := call(t, s, "kubeseek_validate_sigma_rule", map[string]any{"bundle": b, "strict": true})
	if v["valid"] != true {
		t.Fatalf("baseline rule invalid: %v", v)
	}
	p, isErr := call(t, s, "kubeseek_package_rules", map[string]any{"bundle": b})
	if isErr {
		t.Fatal(p)
	}
	pk := p["packages"].([]any)
	if len(pk) != 2 {
		t.Fatalf("config targets not applied: %d packages", len(pk))
	}
	var spl string
	for _, f := range pk {
		if f.(map[string]any)["target"] == "splunk" {
			spl = f.(map[string]any)["content"].(string)
		}
	}
	if !strings.Contains(spl, "index=k8s_audit") || !strings.Contains(spl, "*/5 * * * *") {
		t.Fatalf("config sources/schedule not applied:\n%s", spl)
	}
	cov, _ := call(t, s, "kubeseek_coverage_report", map[string]any{})
	if cov["totals"].(map[string]any)["true_paths"].(float64) != 1 {
		t.Fatalf("coverage: %v", cov["totals"])
	}
}

// TestCoverageReportFromOtherDefinition: coverage does not link verdicts
// computed from another definition file; it says so per scenario.
func TestCoverageReportFromOtherDefinition(t *testing.T) {
	ws := t.TempDir()
	os.MkdirAll(filepath.Join(ws, "reports"), 0o755)
	os.WriteFile(filepath.Join(ws, "reports", "old.json"), []byte(`{"format":"kubeseek.scenario-report.v1","results":[{"id":"KubeSeek-022",`+
		`"scenario_file_sha256":"0000000000000000000000000000000000000000000000000000000000000000","paths":[{"id":"p001","result":{"value":true},"candidates":[]}]}]}`), 0o644)
	app, err := newTestApp(t, Config{Workspace: ws, DefinitionsDir: defDir})
	if err != nil {
		t.Fatal(err)
	}
	s := NewServer(app, slog.New(slog.NewTextHandler(io.Discard, nil)))
	b, isErr := call(t, s, "kubeseek_coverage_report", map[string]any{"report_path": "reports/old.json", "query": "KubeSeek-022"})
	if isErr {
		t.Fatal(b)
	}
	rows := b["scenarios"].([]any)
	row := rows[0].(map[string]any)
	st := row["path_status"].(map[string]any)
	if !strings.Contains(fmt.Sprint(row["report_mismatch"]), "another definition file") || st["TRUE"] != nil || st["DEFINITION_MISMATCH"] == nil {
		t.Fatalf("mismatch not surfaced: %v", row)
	}
	if g, isErr := call(t, s, "kubeseek_get_scenario", map[string]any{"scenario_id": "KubeSeek-022", "report_path": "reports/old.json"}); !isErr {
		t.Fatalf("get_scenario accepted a mismatched report: %v", g)
	}
}
