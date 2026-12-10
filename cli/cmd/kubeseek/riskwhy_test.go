package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// riskDoc is a recommendation whose candidate a removes settings matching
// rows of several grades, one through a token, and b has no row.
const riskDoc = `{
 "setting_basis": {
  "rows": {
   "R-2":  {"doc": "Escalate verb", "source": "RBAC", "title": "RBAC Good Practices", "url": "https://k/rbac#escalate", "cis": ["5.1.10"]},
   "R-10": {"doc": "Bind verb", "source": "RBAC", "url": "https://k/rbac#bind", "cis": ["5.1.3", "5.1.10"]},
   "R-11": {"doc": "(자체 분류: 노드 프록시)", "source": "OWN", "cis": []},
   "W-01": {"doc": "Host namespaces", "source": "PSS", "cis": ["5.2.2"]}
  },
  "cis_benchmark": "CIS Kubernetes Benchmark v2.0",
  "cis": {"5.1.3": "Minimize wildcard use", "5.1.10": "Limit bind", "5.2.2": "Host PID"},
  "class_labels": {"cluster_control": "클러스터 전체 관리 권한 확보", "node_control": "노드 운영체제 제어", "limited_read": "제한된 읽기"}
 },
 "candidates": [
  {"key": "a", "family": "RBAC_RULE", "metrics": {"RISK": {
   "settings": [
    {"row": "T-01/R-10", "class": "cluster_control", "score": 9, "scope": 3, "setting": "T-01/bind clusterroles"},
    {"row": "R-2", "class": "node_control", "score": 9, "scope": 3, "setting": "escalate roles"},
    {"row": "R-10", "class": "cluster_control", "score": 9, "scope": 2, "setting": "bind roles"},
    {"row": "R-11", "class": "cluster_control", "score": 9, "scope": 1, "setting": "nodes/proxy"},
    {"row": "W-01", "class": "limited_read", "score": 5, "scope": 1, "setting": "hostPID"},
    {"row": "X-99", "class": "limited_read", "score": 5, "scope": 1, "setting": "not in the bases"}],
   "unclassified_settings": ["get configmaps", "list pods"]}}},
  {"key": "b", "family": "RBAC_RULE", "metrics": {"RISK": {"settings": [], "unclassified_settings": ["get pods"]}}}
 ],
 "path_results": [
  {"path_id": "KubeSeek-001/p001", "scenario_id": "KubeSeek-001", "scenario_name": "one", "candidate_keys": ["a", "b"],
   "criteria": [
    {"criterion": "RISK", "ranked": [["a"]], "top_candidates": ["a"], "unknown": [{"key": "b", "reason": "setting_unclassified"}], "selection_reason": {"status": "ONLY_RANKED"}},
    {"criterion": "EASE", "ranked": [["a"]], "top_candidates": ["a"], "selection_reason": {"status": "ONLY_RANKED"}}]}]
}`

func TestRiskWhy(t *testing.T) {
	var d recDoc
	if err := json.Unmarshal([]byte(riskDoc), &d); err != nil {
		t.Fatal(err)
	}
	ko, en := &app{lang: "ko"}, &app{lang: "en"}

	reasons, token, unclassified := ko.riskReasons(&d, 0)
	var rows []string
	for _, r := range reasons {
		rows = append(rows, r.Row+":"+strings.Join(r.Settings, ","))
	}
	// highest score first, rows in number order; the token row is read as
	// R-10 and joins its setting; a row the bases do not have is left out
	if got, want := strings.Join(rows, " "), "R-2:escalate roles R-10:bind clusterroles,bind roles R-11:nodes/proxy W-01:hostPID"; got != want || !token || unclassified != 2 {
		t.Errorf("reasons %q token %v unclassified %d, want %q", got, token, unclassified, want)
	}
	if reasons[2].Doc != "노드 프록시" || reasons[1].Scope != "클러스터 전체" || reasons[3].Scope != "노드 하나" {
		t.Errorf("doc %q, scopes %q %q", reasons[2].Doc, reasons[1].Scope, reasons[3].Scope)
	}

	if got, want := ko.riskWhy(&d, 0), "위험한 이유: 토큰 권한 · 노드 운영체제 제어 외 1 · 클러스터 전체 · 공식 근거 2개 (CIS 5.1.3, 5.1.10) · 자체 분류 1개 · 낮은 등급 1개 · 표 밖 설정 2개"; got != want {
		t.Errorf("ko:\n got %s\nwant %s", got, want)
	}
	if got, want := en.riskWhy(&d, 0), "Why risky: token permissions · control of a node's operating system and 1 more · the whole cluster · official bases: 2 (CIS 5.1.3, 5.1.10) · the table's own rows: 1 · lower grades: 1 · settings outside the table: 2"; got != want {
		t.Errorf("en:\n got %s\nwant %s", got, want)
	}
	// no row: nothing; without setting_basis (before setting table 1.1): nothing
	if s := ko.riskWhy(&d, 1); s != "" {
		t.Errorf("candidate without a row: %q", s)
	}
	d.SettingBasis = nil
	if s := ko.riskWhy(&d, 0); s != "" {
		t.Errorf("document without setting_basis: %q", s)
	}

	for _, c := range [][2]string{{"R-2", "R-10"}, {"5.1.3", "5.1.10"}, {"W-01", "W-1a"}, {"a", "ab"}} {
		if !naturalLess(c[0], c[1]) || naturalLess(c[1], c[0]) {
			t.Errorf("naturalLess(%s, %s)", c[0], c[1])
		}
	}
}

// TestRiskWhySection: the 위험한 이유 goes under the risk criterion's first
// candidate, and under each ranked one with --criterion risk; not under
// other criteria.
func TestRiskWhySection(t *testing.T) {
	file := filepath.Join(t.TempDir(), recommendFile)
	os.WriteFile(file, []byte(riskDoc), 0o600)
	show := func(criterion string) string {
		var out bytes.Buffer
		a := &app{lang: "ko"}
		if err := a.recSection(&out, recIn{file: file, criterion: criterion}, nil, func(_, s string) string { return s }); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	for _, criterion := range []string{"", "RISK"} {
		out := show(criterion)
		if n := strings.Count(out, "위험한 이유: 토큰 권한"); n != 1 {
			t.Errorf("--criterion %q: %d 위험한 이유 lines:\n%s", criterion, n, out)
		}
	}
	if out := show("EASE"); strings.Contains(out, "위험한 이유") {
		t.Errorf("위험한 이유 under another criterion:\n%s", out)
	}
}
