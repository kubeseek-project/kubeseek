package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// infraFixture is a digest and an action recommendation with one workload
// path (KubeSeek-043/p001), one path from node infrastructure with a
// result (KubeSeek-064/p001, CRITICAL, two DaemonSets and the control
// plane) and one listed only in summary.node_infrastructure_paths
// (KubeSeek-014/p004, no candidates).
func infraFixture(t *testing.T, withScope bool) (*digestDoc, string) {
	t.Helper()
	d := &digestDoc{Names: map[string]struct{ Kind, Namespace, Name string }{
		"app": {"Pod", "shop", "app"}, "cni": {"Pod", "kube-system", "calico-node-a"}, "db": {"Secret", "shop", "db"}}}
	conn := func(src string) []digestConn {
		return []digestConn{{Effect: "SECRET_READ", Source: map[string]any{"kind": "Pod", "uid": src}, Target: map[string]any{"kind": "Secret", "uid": "db"}}}
	}
	d.Paths = []digestPath{
		{Scenario: "KubeSeek-043", Name: "manifest", Path: "p001", Value: "TRUE", Connections: conn("app")},
		{Scenario: "KubeSeek-064", Name: "escape", Path: "p001", Value: "TRUE", Connections: conn("cni")},
		{Scenario: "KubeSeek-014", Name: "hostfile", Path: "p004", Value: "TRUE", Connections: conn("cni")},
	}
	risk := func(n int) map[string]any { return map[string]any{"score": n, "basis": "IMPACT_X_LIKELIHOOD"} }
	crit := []map[string]any{{"criterion": "RISK", "top_candidates": []string{"ds"}, "ranked": [][]string{{"ds"}}}}
	p043 := map[string]any{"path_id": "KubeSeek-043/p001", "scenario_id": "KubeSeek-043", "scenario_name": "manifest", "risk": risk(56),
		"impact": map[string]any{"score": 7, "severity": "HIGH"}, "candidate_keys": []string{"ds"}, "criteria": crit}
	p064 := map[string]any{"path_id": "KubeSeek-064/p001", "scenario_id": "KubeSeek-064", "scenario_name": "escape", "risk": risk(72),
		"impact": map[string]any{"score": 9, "severity": "CRITICAL"}, "candidate_keys": []string{"ds"}, "criteria": crit}
	doc := map[string]any{
		"candidates": []map[string]any{{"key": "ds", "family": "workload.security", "infrastructure": "daemonset_host_access",
			"limitations": []string{limNodeInfra}, "targets": []map[string]any{{"kind": "DaemonSet", "namespace": "kube-system", "name": "calico-node"}}}},
		"limitation_notes": map[string]string{limNodeInfra: "벤더 대안을 확인한다"},
	}
	if withScope {
		p043["start_scope"] = map[string]any{"scope": "workload", "reason": "start_not_node_infrastructure"}
		p064["start_scope"] = map[string]any{"scope": "node_infrastructure", "basis": "OBSERVED_WITNESSES",
			"limitations": []string{"start_scope_from_observed_witnesses"},
			"starts": []map[string]any{
				{"start": "kube-system/calico-node-a", "infrastructure": "daemonset_host_access", "owner": map[string]any{"kind": "DaemonSet", "namespace": "kube-system", "name": "calico-node"}, "witnesses": 2},
				{"start": "kube-system/calico-node-b", "infrastructure": "daemonset_host_access", "owner": map[string]any{"kind": "DaemonSet", "namespace": "kube-system", "name": "calico-node"}, "witnesses": 1},
				{"start": "kube-system/etcd-cp", "class": "control_plane_pod", "infrastructure": "control_plane", "witnesses": 1},
				{"start": "kubescape/node-agent-x", "infrastructure": "daemonset_host_access", "owner": map[string]any{"kind": "DaemonSet", "namespace": "kubescape", "name": "node-agent"}, "witnesses": 1},
			}}
		doc["summary"] = map[string]any{"node_infrastructure_paths": []string{"KubeSeek-014/p004", "KubeSeek-064/p001"}}
	}
	doc["path_results"] = []map[string]any{p043, p064}
	b, _ := json.Marshal(doc)
	file := filepath.Join(t.TempDir(), recommendFile)
	if err := os.WriteFile(file, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return d, file
}

// TestInfraSummary: the summary lists and recommends the workload paths;
// those from node infrastructure are one line with their grades, or with
// --include-infra a group of their own with where they start. The verdict
// counts and the count for --fail-on-paths keep every path.
func TestInfraSummary(t *testing.T) {
	d, file := infraFixture(t, true)
	run := func(lang string, include bool) (string, int) {
		t.Helper()
		var buf bytes.Buffer
		a := &app{lang: lang}
		n, err := a.writeSummary(&buf, d, summaryIn{shown: "r", rec: recIn{file: file, infra: include}})
		if err != nil {
			t.Fatal(err)
		}
		return buf.String(), n
	}
	out, n := run("ko", false)
	if n != 3 {
		t.Errorf("paths that hold for --fail-on-paths = %d, want 3", n)
	}
	for _, want := range []string{"성립         3", "시나리오 1개 · 경로 1개",
		"노드 인프라 구성 요소에서만 시작하는 성립 경로 2개 (CRITICAL 1)는 위 목록과 조치 추천에서 뺐습니다.",
		"보기: kubeseek report r --include-infra", "조치 추천  성립 경로 1개",
		"노드 인프라 구성 요소(벤더 설정)", "벤더 대안을 확인한다", "kubeseek report r --path KubeSeek-043/p001"} {
		if !strings.Contains(out, want) {
			t.Errorf("default: lacks %q:\n%s", want, out)
		}
	}
	for _, not := range []string{"KubeSeek-064", "KubeSeek-014", "노드 인프라 구성 요소에서 시작하는 경로"} {
		if strings.Contains(out, not) {
			t.Errorf("default: has %q:\n%s", not, out)
		}
	}

	out, n = run("ko", true)
	if n != 3 {
		t.Errorf("--include-infra: count %d, want 3", n)
	}
	for _, want := range []string{"노드 인프라 구성 요소에서 시작하는 경로 (CRITICAL 1)  시나리오 2개 · 경로 2개",
		"시작: DaemonSet kube-system/calico-node, DaemonSet kubescape/node-agent, 컨트롤 플레인 Pod",
		"관측 사례가 모두", "관측 사례 기준입니다", "조치 추천 · 노드 인프라 구성 요소에서 시작하는 경로  성립 경로 1개",
		"KubeSeek-064/p001  escape  위험도 72"} {
		if !strings.Contains(out, want) {
			t.Errorf("--include-infra: lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "뺐습니다") || strings.Index(out, "KubeSeek-043") > strings.Index(out, "KubeSeek-064") {
		t.Errorf("--include-infra: hidden line, or the group before the workload paths:\n%s", out)
	}

	out, _ = run("en", false)
	for _, want := range []string{"2 paths that hold start from node infrastructure components only (CRITICAL 1)",
		"node infrastructure component (vendor setting)", "check whether the vendor documents an alternative"} {
		if !strings.Contains(out, want) {
			t.Errorf("en: lacks %q:\n%s", want, out)
		}
	}

	// no workload path left: say so, not "none holds"
	only := &digestDoc{Names: d.Names, Paths: d.Paths[1:]}
	var buf bytes.Buffer
	if _, err := (&app{lang: "ko"}).writeSummary(&buf, only, summaryIn{shown: "r", rec: recIn{file: file}}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "노드 인프라 구성 요소 밖에서 시작하는 성립 경로는 없습니다.") || strings.Contains(buf.String(), "--path") {
		t.Errorf("only infrastructure paths:\n%s", buf.String())
	}

	// an output from before start_scope: every path is a workload path
	d, file = infraFixture(t, false)
	out, _ = run("ko", false)
	if !strings.Contains(out, "시나리오 3개 · 경로 3개") || strings.Contains(out, "뺐습니다") {
		t.Errorf("without start_scope:\n%s", out)
	}
}

func TestInfraHelpers(t *testing.T) {
	a := &app{lang: "ko"}
	sev := func(s string) *recPath {
		p := &recPath{}
		p.Impact = &struct {
			Score    *int   `json:"score"`
			Severity string `json:"severity"`
			Class    string `json:"class"`
			Label    string `json:"label"`
		}{Severity: s}
		return p
	}
	if got := infraGrades([]*recPath{sev("MEDIUM"), sev("CRITICAL"), nil, sev("CRITICAL"), sev("WEIRD"), &recPath{}}); got != " (CRITICAL 2, MEDIUM 1, WEIRD 1)" {
		t.Errorf("infraGrades = %q", got)
	}
	if got := infraGrades(nil); got != "" {
		t.Errorf("infraGrades(nil) = %q", got)
	}
	if got := a.infraStarts([]*recPath{nil, {}}); got != "" {
		t.Errorf("infraStarts without starts = %q", got)
	}
	if got := a.limitationNote(nil, "no_such_code"); got != "no_such_code" {
		t.Errorf("limitationNote of an unknown code = %q", got)
	}
	var d *recDoc
	if len(d.infraPaths()) != 0 || d.pathRisks() != nil {
		t.Error("a missing recommendation has paths")
	}
}

// TestReportIncludeInfra: --include-infra is for the text summary and a
// path's text detail (its pairs from node infrastructure) only.
func TestReportIncludeInfra(t *testing.T) {
	for _, args := range [][]string{{"--format", "json"}, {"--format", "csv"}, {"--path", "KubeSeek-001/p001", "--format", "json"}} {
		r := runApp(t, "", append([]string{"report", t.TempDir(), "--include-infra"}, args...)...)
		if r.code != exitUsage || !strings.Contains(r.stderr, "--include-infra") {
			t.Errorf("report --include-infra %v: exit %d\n%s", args, r.code, r.stderr)
		}
	}
}
