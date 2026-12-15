package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// shortFixture: five paths that hold (one from node infrastructure, one
// no single fix cuts), one undetermined, two that do not hold; fixes that
// remove a RoleBinding or narrow its Role (one line), a node setting that
// cuts the infrastructure path only, and a DaemonSet fix that is node
// infrastructure.
func shortFixture(t *testing.T) (*digestDoc, string) {
	t.Helper()
	d := &digestDoc{ClusterID: "k8s:test", CollectedAt: "2026-12-14T00:00:00Z"}
	for _, p := range []struct{ s, p, v string }{
		{"KubeSeek-001", "p001", "TRUE"}, {"KubeSeek-001", "p002", "TRUE"}, {"KubeSeek-002", "p001", "TRUE"},
		{"KubeSeek-064", "p001", "TRUE"}, {"KubeSeek-003", "p001", "TRUE"},
		{"KubeSeek-004", "p001", "UNKNOWN"}, {"KubeSeek-005", "p001", "FALSE"}, {"KubeSeek-006", "p001", "FALSE"},
	} {
		d.Paths = append(d.Paths, digestPath{Scenario: p.s, Path: p.p, Name: "n", Value: p.v})
	}
	// two paths carry a start and target list, one of them incomplete
	d.Paths[0].Relations = json.RawMessage(`{"complete": true, "total": 3, "listed": 3, "items": []}`)
	d.Paths[2].Relations = json.RawMessage(`{"complete": false, "incomplete_reasons": ["search_limited"], "total": 2, "listed": 2, "items": []}`)
	cuts := func(ids ...string) []map[string]any {
		var out []map[string]any
		for _, id := range ids {
			out = append(out, map[string]any{"path_id": id, "cut": true})
		}
		return out
	}
	doc := map[string]any{
		"candidates": []map[string]any{
			{"key": "rbac.binding.remove|RBAC_GRANT|RoleBinding/ns/rb", "family": "rbac.binding.remove",
				"targets": []map[string]any{{"kind": "RoleBinding", "namespace": "ns", "name": "rb"}},
				"paths":   cuts("KubeSeek-001/p001", "KubeSeek-001/p002")},
			{"key": "rbac.rule.narrow|RBAC_GRANT|RoleBinding/ns/rb", "family": "rbac.rule.narrow",
				"targets": []map[string]any{{"kind": "Role", "namespace": "ns", "name": "r"}},
				"paths":   cuts("KubeSeek-001/p002", "KubeSeek-002/p001")},
			{"key": "node.setting|NODE_SETTING|Node//n1|x=y", "family": "node.setting", "assumed": "STATIC_POD_CONFIG",
				"targets": []map[string]any{{"kind": "Node", "name": "n1"}},
				"paths":   cuts("KubeSeek-064/p001")},
			{"key": "workload.security|WORKLOAD_SECURITY|DaemonSet/kube-system/ds|c|privileged", "family": "workload.security",
				"infrastructure": "daemonset_host_access",
				"targets":        []map[string]any{{"kind": "DaemonSet", "namespace": "kube-system", "name": "ds"}},
				"paths":          cuts("KubeSeek-001/p001")},
			// touches a path without cutting it
			{"key": "rbac.binding.remove|RBAC_GRANT|RoleBinding/ns/other", "family": "rbac.binding.remove",
				"targets": []map[string]any{{"kind": "RoleBinding", "namespace": "ns", "name": "other"}},
				"paths":   []map[string]any{{"path_id": "KubeSeek-003/p001", "cut": false}}},
		},
		"summary": map[string]any{"node_infrastructure_paths": []string{"KubeSeek-064/p001"}},
		"path_results": []map[string]any{
			{"path_id": "KubeSeek-001/p001", "risk": map[string]any{"score": 56}},
			{"path_id": "KubeSeek-064/p001", "risk": map[string]any{"score": 72}},
		},
	}
	b, _ := json.Marshal(doc)
	file := filepath.Join(t.TempDir(), recommendFile)
	if err := os.WriteFile(file, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return d, file
}

// TestShortSummary: one count line, the fixes of one object on one line
// with the paths they cut counted once, node infrastructure left out unless
// asked for, the paths no single fix cuts, and where to look next.
func TestShortSummary(t *testing.T) {
	d, file := shortFixture(t)
	run := func(lang string, in summaryIn) (string, int) {
		t.Helper()
		var buf bytes.Buffer
		in.shown, in.short = "r", true
		n, err := (&app{lang: lang}).writeSummary(&buf, d, in)
		if err != nil {
			t.Fatal(err)
		}
		return buf.String(), n
	}
	out, n := run("ko", summaryIn{rec: recIn{file: file}})
	if n != 5 {
		t.Errorf("paths that hold for --fail-on-paths = %d, want 5", n)
	}
	for _, want := range []string{
		"! 성립한 공격 경로 5개   ? 판단 불가 1개 · 불성립 2개",
		"성립 경로 중 1개는 노드 인프라에서만 시작해",
		"성립 관계(시작 → 목표) 5쌍 (성립 경로 2개) · 그중 1개 경로는 목록이 빠졌을 수 있음 (이유는 경로 상세)",
		"먼저 고칠 것",
		"1.  RBAC 바인딩 제거 또는 RBAC 규칙 축소  RoleBinding ns/rb  경로 3개",
		"조치 하나로 끊기지 않는 성립 경로 1개",
		"kubeseek report r --full",
		"kubeseek report r --path KubeSeek-001/p001",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("lacks %q:\n%s", want, out)
		}
	}
	for _, not := range []string{"Node n1", "DaemonSet", "2.", "RoleBinding ns/other", "판단 불가 경로", "설정만 보고 판정한 결과"} {
		if strings.Contains(out, not) {
			t.Errorf("has %q:\n%s", not, out)
		}
	}
	if lines := strings.Count(out, "\n"); lines > 20 {
		t.Errorf("%d lines, want at most 20:\n%s", lines, out)
	}

	// --include-infra: the node infrastructure fixes count too
	out, _ = run("ko", summaryIn{rec: recIn{file: file, infra: true}})
	for _, want := range []string{"2.  노드 kubelet 설정 변경", "Node n1  노드 설정 가정", "3.  워크로드 호스트 접근 설정 제거", "DaemonSet kube-system/ds"} {
		if !strings.Contains(out, want) {
			t.Errorf("--include-infra: lacks %q:\n%s", want, out)
		}
	}

	// no recommendation: the counts and the next steps only
	out, _ = run("en", summaryIn{})
	if !strings.Contains(out, "! attack paths hold: 5   ? undetermined: 1 · do not hold: 2") || strings.Contains(out, "Fix first") || !strings.Contains(out, "kubeseek report r --full") {
		t.Errorf("without a recommendation:\n%s", out)
	}

	// the full summary has the same line; a report without the lists none
	var full bytes.Buffer
	if _, err := (&app{lang: "ko"}).writeSummary(&full, d, summaryIn{shown: "r"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(full.String(), "성립 관계(시작 → 목표) 5쌍 (성립 경로 2개)") {
		t.Errorf("full summary without the relations line:\n%s", full.String())
	}
	// pairs from node infrastructure are counted apart; a list cut short
	// may miss some
	d.Paths[0].Relations = json.RawMessage(`{"complete": true, "total": 3, "listed": 3, "items": [{"source": {"label": "s", "infrastructure": "control_plane"}}, {"source": {"label": "a"}, "target": {"label": "t", "infrastructure": "control_plane"}}]}`)
	if out, _ = run("ko", summaryIn{}); !strings.Contains(out, "성립 관계(시작 → 목표) 4쌍 (성립 경로 2개) · 노드 인프라 출발 1쌍은 접음 (경로 상세에서 --include-infra로 보기) · 그중 1개 경로는") {
		t.Errorf("infrastructure pairs:\n%s", out)
	}
	d.Paths[0].Relations = json.RawMessage(`{"complete": true, "total": 3, "listed": 2, "items": []}`)
	if out, _ = run("ko", summaryIn{}); !strings.Contains(out, "5쌍 (성립 경로 2개) · 그중 2개 경로는") || strings.Contains(out, "노드 인프라 출발") {
		t.Errorf("a list cut short:\n%s", out)
	}
	d.Paths[0].Relations, d.Paths[2].Relations = nil, nil
	if out, _ = run("ko", summaryIn{}); strings.Contains(out, "성립 관계") {
		t.Errorf("a report without relations has the line:\n%s", out)
	}
}

func TestFixObject(t *testing.T) {
	for key, want := range map[string]string{
		"rbac.rule.narrow|RBAC_GRANT|RoleBinding/ns/rb":                 "RoleBinding ns/rb",
		"node.setting|NODE_SETTING|Node//n1|staticPodPath=/etc/k":       "Node n1",
		"workload.security|WORKLOAD_SECURITY|DaemonSet/ns/ds|c|hostPID": "DaemonSet ns/ds",
		"ds":                        "",
		"family|KIND|not-an-object": "",
	} {
		if _, got := fixObject(key); got != want {
			t.Errorf("fixObject(%q) = %q, want %q", key, got, want)
		}
	}
}
