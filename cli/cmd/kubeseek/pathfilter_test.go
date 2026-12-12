package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func filterTestDigest(t *testing.T) *digestDoc {
	t.Helper()
	raw := `{
 "cluster_id": "k8s:filter-test", "object_names": true,
 "names": {
  "p1": {"Kind": "Pod", "Namespace": "shop", "Name": "web"},
  "sa1": {"Kind": "ServiceAccount", "Namespace": "shop", "Name": "shop-sa"},
  "s1": {"Kind": "Secret", "Namespace": "shop", "Name": "db-pass"},
  "p2": {"Kind": "Pod", "Namespace": "ops", "Name": "batch"},
  "n1": {"Kind": "Node", "Name": "worker-1"}
 },
 "paths": [
  {
   "scenario": "KubeSeek-015", "path": "p001", "name": "Secret access", "value": "TRUE", "effect": "SECRET_READ",
   "connections": [{"effect": "SECRET_READ", "source": {"kind": "Pod", "uid": "p1"}, "via": ["sa1"], "target": {"kind": "Secret", "uid": "s1"}}]
  },
  {
   "scenario": "KubeSeek-064", "path": "p001", "name": "Host escape", "value": "TRUE", "effect": "NODE_ROOT",
   "connections": [{"effect": "NODE_ROOT", "source": {"kind": "Pod", "uid": "p2"}, "target": {"kind": "Node", "uid": "n1"}}]
  },
  {
   "scenario": "KubeSeek-023", "path": "p001", "name": "Network policy gap", "value": "UNKNOWN", "reasons": ["cnp_not_collected"]
  },
  {
   "scenario": "KubeSeek-001", "path": "p001", "name": "Not holding", "value": "FALSE"
  }
 ]
}`
	var d digestDoc
	if err := json.Unmarshal([]byte(raw), &d); err != nil {
		t.Fatal(err)
	}
	d.raw = []byte(raw)
	return &d
}

func TestPathFilterMatches(t *testing.T) {
	d := filterTestDigest(t)
	sevs := map[string]string{"KubeSeek-015/p001": "HIGH", "KubeSeek-064/p001": "CRITICAL"}
	pick := func(f pathFilter) []string {
		var out []string
		for _, p := range d.Paths {
			id := p.Scenario + "/" + p.Path
			if f.matches(d, p, sevs[id]) {
				out = append(out, id)
			}
		}
		return out
	}

	if got := strings.Join(pick(pathFilter{namespace: "shop"}), ","); got != "KubeSeek-015/p001" {
		t.Errorf("namespace shop = %s", got)
	}
	if got := strings.Join(pick(pathFilter{namespace: "ops"}), ","); got != "KubeSeek-064/p001" {
		t.Errorf("namespace ops = %s", got)
	}
	if got := strings.Join(pick(pathFilter{severities: []string{"critical"}}), ","); got != "KubeSeek-064/p001" {
		t.Errorf("severity critical = %s", got)
	}
	if got := strings.Join(pick(pathFilter{values: []string{"unknown"}}), ","); got != "KubeSeek-023/p001" {
		t.Errorf("value unknown = %s", got)
	}
	if got := strings.Join(pick(pathFilter{values: []string{"all"}}), ","); len(strings.Split(got, ",")) != 4 {
		t.Errorf("value all = %s", got)
	}
	if got := strings.Join(pick(pathFilter{search: "db-pass"}), ","); got != "KubeSeek-015/p001" {
		t.Errorf("search db-pass = %s", got)
	}
	if got := strings.Join(pick(pathFilter{search: "cnp_not_collected"}), ","); got != "KubeSeek-023/p001" {
		t.Errorf("search reason = %s", got)
	}
	if got := strings.Join(pick(pathFilter{namespace: "shop", severities: []string{"critical"}}), ","); got != "" {
		t.Errorf("shop + critical = %s, want empty", got)
	}
}

func TestPathFilterSummaryAndExport(t *testing.T) {
	d := filterTestDigest(t)
	a := &app{lang: "en"}
	var out bytes.Buffer
	pf := pathFilter{namespace: "shop"}
	n, err := a.writeSummary(&out, d, summaryIn{shown: "res", filter: pf})
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Errorf("holding count = %d, want 1", n)
	}
	wantIn(t, "filtered summary", out.String(), "Filtered: namespace shop", "KubeSeek-015")
	wantNot(t, "filtered summary", out.String(), "KubeSeek-064", "KubeSeek-023")

	// Export CSV with value=true and namespace=ops
	var csvOut bytes.Buffer
	if err := a.writeExport(&csvOut, "csv", d, exportIn{report: filepath.Join(t.TempDir(), reportFile), filter: pathFilter{namespace: "ops", values: []string{"true"}}}); err != nil {
		t.Fatal(err)
	}
	wantIn(t, "filtered csv", csvOut.String(), "KubeSeek-064")
	wantNot(t, "filtered csv", csvOut.String(), "KubeSeek-015", "KubeSeek-023")

	// --value unknown must NOT print misleading "No attack path holds."
	var unkOut bytes.Buffer
	if _, err := a.writeSummary(&unkOut, d, summaryIn{shown: "res", filter: pathFilter{values: []string{"unknown"}}}); err != nil {
		t.Fatal(err)
	}
	wantNot(t, "value=unknown summary", unkOut.String(), "No attack path holds.")

	// filter matching zero paths prints neutral "No paths match the filter."
	var zeroOut bytes.Buffer
	if _, err := a.writeSummary(&zeroOut, d, summaryIn{shown: "res", filter: pathFilter{search: "does-not-exist"}}); err != nil {
		t.Fatal(err)
	}
	wantIn(t, "empty filter summary", zeroOut.String(), "No paths match the filter.")
	wantNot(t, "empty filter summary", zeroOut.String(), "No attack path holds.")

	// --namespace without snapshot object names must fail instead of returning 0 paths
	noNames := *d
	noNames.ObjectNames = false
	noNames.Names = nil
	if _, err := a.writeSummary(&bytes.Buffer{}, &noNames, summaryIn{shown: "res", filter: pathFilter{namespace: "shop"}}); err == nil {
		t.Errorf("summary -n without ObjectNames succeeded, want error")
	}
	if err := a.writeExport(&bytes.Buffer{}, "csv", &noNames, exportIn{report: filepath.Join(t.TempDir(), reportFile), filter: pathFilter{namespace: "shop"}}); err == nil {
		t.Errorf("export -n without ObjectNames succeeded, want error")
	}
}

func TestReportFilterUsageErrors(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, reportFile), []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"bad value", []string{"report", dir, "--value", "maybe"}},
		{"bad severity", []string{"report", dir, "--severity", "urgent"}},
		{"namespace with path", []string{"report", dir, "--path", "KubeSeek-015/p001", "-n", "shop"}},
		{"search with html", []string{"report", dir, "--search", "secret", "--format", "html"}},
		{"severity with json", []string{"report", dir, "--severity", "high", "--format", "json"}},
		{"value with ocsf", []string{"report", dir, "--value", "unknown", "--format", "ocsf"}},
		{"value with asff", []string{"report", dir, "--value", "false", "--format", "asff", "--aws-account-id", "123456789012", "--aws-region", "ap-northeast-2"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if r := runApp(t, "", tc.args...); r.code != exitUsage {
				t.Errorf("%s: exit %d, want 2\n%s", tc.name, r.code, r.stderr)
			}
		})
	}
	// --severity without action-recommendations.json must fail (not silently show 0 paths)
	for _, args := range [][]string{
		{"report", dir, "--severity", "critical"},
		{"report", dir, "--severity", "high", "--format", "csv"},
	} {
		if r := runApp(t, "", args...); r.code != exitRuntime {
			t.Errorf("report %v without recommendations: exit %d, want 3\n%s", args, r.code, r.stderr)
		}
	}
}
