package mcp

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/catalog"
)

func TestReplayTool(t *testing.T) {
	s, ws := newTestServer(t)
	// A tiny "real" export: two kubelet token requests, as Elastic ships them.
	line := `{"kubernetes":{"audit":{"auditID":"ID","verb":"create","user":{"username":"system:node:prod-1"},"objectRef":{"resource":"serviceaccounts","subresource":"token","namespace":"a","name":"b"},"responseStatus":{"code":201},"requestReceivedTimestamp":"2026-01-01T01:00:00Z"}}}`
	os.WriteFile(filepath.Join(ws, "audit.ndjson"), []byte(strings.Replace(line, "ID", "x1", 1)+"\n"+strings.Replace(line, "ID", "x2", 1)+"\n"), 0o644)
	out, isErr := call(t, s, "kubeseek_replay_attack", map[string]any{"scenario_id": "KubeSeek-006", "path_id": "p001", "apply_suggestions": true, "include_events": true, "baseline_path": "audit.ndjson"})
	if isErr {
		t.Fatalf("replay failed: %v", out)
	}
	sc := out["score"].(map[string]any)
	if sc["format"] != "kubeseek.replay-score.v1" {
		t.Fatalf("format %v", sc["format"])
	}
	path := sc["path"].(map[string]any)
	if path["sequence_detected_primary"] != true {
		t.Fatalf("KubeSeek-006 sequence must be detected: %v", path)
	}
	if out["bundle"] == nil || out["attack_events"] == nil {
		t.Fatal("drafted bundle and events must be returned")
	}
	if c := sc["corpus"].(map[string]any); c["baseline_events"].(float64) != 1 {
		t.Fatalf("baseline half not used: %v", c)
	}
	// path traversal stays inside the workspace
	if err := callErr(t, s, "kubeseek_replay_attack", map[string]any{"scenario_id": "KubeSeek-006", "path_id": "p001", "baseline_path": "../etc/passwd"}); err == nil || !strings.Contains(err.Error(), "leaves the workspace") {
		t.Fatalf("escape accepted: %v", err)
	}
}

func TestBuildAndDiff(t *testing.T) {
	app, err := newTestApp(t, Config{Workspace: t.TempDir(), DefinitionsDir: defDir})
	if err != nil {
		t.Fatal(err)
	}
	out := t.TempDir()
	m, err := Build(app, BuildOptions{Out: out, Gates: Gates{FailOnHigh: true}})
	if err != nil {
		t.Fatal(err)
	}
	if m.Totals.PathsBuilt == 0 || m.Totals.Recall < 0.9 || len(m.GateFailed) != 0 {
		t.Fatalf("build: %+v gates %v", m.Totals, m.GateFailed)
	}
	if m.Totals.NoisePerDayTuned >= m.Totals.NoisePerDay {
		t.Fatalf("tuning did not reduce held-out noise: %+v", m.Totals)
	}
	if m.Totals.DeployedRules >= m.Totals.Rules {
		t.Fatalf("identical queries were not deduplicated: %+v", m.Totals)
	}
	for _, f := range []string{"manifest.json", "scorecard.md", "corpus/attack.ndjson", "corpus/benign.ndjson", "esql/cases.json", "dist/splunk/savedsearches.conf", "replay/KubeSeek-006/p001.json", "rules/KubeSeek-006/p001/bundle.json"} {
		if _, err := os.Stat(filepath.Join(out, f)); err != nil {
			t.Errorf("missing %s", f)
		}
	}
	var cases []ESQLCase
	b, _ := os.ReadFile(filepath.Join(out, "esql", "cases.json"))
	json.Unmarshal(b, &cases)
	if len(cases) == 0 {
		t.Fatal("no ES|QL cases")
	}
	runtimeCases, chainCases := 0, 0
	for _, c := range cases {
		idx := ESQLIndex
		switch c.Telemetry {
		case "runtime":
			idx = RuntimeESQLIndex
			runtimeCases++
		case "chain":
			idx = ESQLIndex + ", " + ChainAuditIndex + ", " + RuntimeESQLIndex + ", " + ChainRuntimeIndex
			chainCases++
			if len(c.Expect) == 0 || c.GroupBy[0] != "ks_entity" {
				t.Fatalf("chain case %s: %+v", c.RuleID, c)
			}
		}
		if !strings.HasPrefix(c.Query, "FROM "+idx+"\n") {
			t.Fatalf("case not compiled against the CI index: %s", c.Query)
		}
	}
	if m.Runtime == nil || runtimeCases != m.Runtime.Summary.ValidRules {
		t.Fatalf("runtime cases %d for %+v", runtimeCases, m.Runtime)
	}
	for _, f := range []string{"runtime/falco/kubeseek_rules.yaml", "runtime/coverage.json", "runtime/corpus/attack.ndjson", "runtime/corpus/benign.ndjson"} {
		if _, err := os.Stat(filepath.Join(out, f)); err != nil {
			t.Errorf("missing %s", f)
		}
	}
	if m.Chains == nil || m.Chains.Summary.CrossTelemetry == 0 || chainCases != m.Chains.Summary.ValidRules {
		t.Fatalf("chains: %d cases for %+v", chainCases, m.Chains)
	}
	if cs := m.Chains.Summary; cs.DecoysFired != 0 || cs.Decoys == 0 || cs.Detected == 0 {
		t.Fatalf("chain replay: %+v", cs)
	}
	for _, f := range []string{"chains/chains.json", "chains/corpus/audit/attack.ndjson", "chains/corpus/runtime/attack.ndjson"} {
		if _, err := os.Stat(filepath.Join(out, f)); err != nil {
			t.Errorf("missing %s", f)
		}
	}
	if sc, _ := os.ReadFile(filepath.Join(out, "scorecard.md")); !strings.Contains(string(sc), "### Workload chains") {
		t.Error("scorecard lacks the chain section")
	}
	if m.Totals.Steps != m.Totals.AuditSteps+m.Totals.RuntimeSteps+m.Totals.BlindSteps {
		t.Fatalf("step totals do not add up: %+v", m.Totals)
	}

	// Same inputs: no change, no regression.
	if d := Compare(m, m); len(d.Regressions) != 0 || len(d.RulesChanged) != 0 {
		t.Fatalf("self diff: %+v", d)
	}
	// A weaker catalog (exec rule loses the WebSocket verb) must show up as a regression.
	weak := strings.Replace(string(catalog.Builtin().Raw), "    extra_verbs: [get]\n    attack_tags: [attack.execution, attack.t1609]\n    scope_fields: [objectRef.namespace, objectRef.name, user.username]", "    attack_tags: [attack.execution, attack.t1609]\n    scope_fields: [objectRef.namespace, objectRef.name, user.username]", 1)
	if weak == string(catalog.Builtin().Raw) {
		t.Fatal("test catalog edit did not apply")
	}
	cf := filepath.Join(t.TempDir(), "cat.yaml")
	os.WriteFile(cf, []byte(weak), 0o644)
	app2, err := newTestApp(t, Config{Workspace: t.TempDir(), DefinitionsDir: defDir, CatalogFile: cf})
	if err != nil {
		t.Fatal(err)
	}
	m2, err := Build(app2, BuildOptions{Out: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	d := Compare(m, m2)
	found := false
	for _, r := range d.Regressions {
		if strings.Contains(r, "KubeSeek-006/p001") || strings.Contains(r, "exec_in_pod") {
			found = true
		}
	}
	if !found {
		t.Fatalf("dropping the WebSocket exec verb must regress: %+v", d.Regressions)
	}
	if md := Scorecard(m2, d); !strings.Contains(md, "Regressions") {
		t.Fatal("scorecard misses the regression section")
	}
}
