package htmlreport

import (
	"bytes"
	"strings"
	"testing"
)

// TestRenderSelf: a connection that starts from KubeSeek's own identity
// carries the self note, the header counts such connections, and an
// excluded identity is said so in the header.
func TestRenderSelf(t *testing.T) {
	obj := func(src string, via ...any) map[string]any {
		return map[string]any{"effect": "SECRET_READ", "source": map[string]any{"kind": "Pod", "uid": src},
			"identity_chain": via, "target": map[string]any{"kind": "Secret", "uid": "secret-db"}}
	}
	proj := map[string]any{"snapshot_sha256": "aa", "report_sha256": "bb", "paths": map[string]any{
		"KubeSeek-015/p001": map[string]any{"effect_key": "SECRET_READ", "models": map[string]any{"general-v1": map[string]any{
			"witnesses": 2, "objects": map[string]any{"c1": obj("pod-self", "sa-self"), "c2": obj("pod-app", "sa-app")}}}}}}
	snap := func(self map[string]any) map[string]any {
		return map[string]any{"cluster_id": "k8s:x", "collector": map[string]any{"self": self}, "inventory": map[string]any{"resources": []any{
			map[string]any{"uid": "pod-self", "kind": "Pod", "namespace": "kubeseek", "name": "kubeseek-scan-x"},
			map[string]any{"uid": "pod-app", "kind": "Pod", "namespace": "shop", "name": "app"}}}}
	}
	var buf bytes.Buffer
	st, err := Render(&buf, Input{Projection: proj, SnapshotSHA: "aa", Snapshot: snap(map[string]any{
		"namespace": "kubeseek", "service_account": "kubeseek", "handling": "marked", "principals": []any{"pod-self", "sa-self"}})})
	if err != nil || st.Connections != 2 {
		t.Fatalf("%v %+v", err, st)
	}
	page := buf.String()
	if n := strings.Count(page, "<span>"+selfConnNote+"</span>"); n != 1 {
		t.Errorf("%d connections carry the self note, want 1", n)
	}
	if !strings.Contains(page, "연결 1개는 KubeSeek 자신(ServiceAccount kubeseek/kubeseek)") {
		t.Error("header does not count the self connections")
	}

	buf.Reset()
	if _, err := Render(&buf, Input{Projection: proj, SnapshotSHA: "aa", Snapshot: snap(map[string]any{
		"namespace": "kubeseek", "service_account": "kubeseek", "handling": "excluded",
		"excluded": map[string]any{"Pod": float64(1)}})}); err != nil {
		t.Fatal(err)
	}
	if page := buf.String(); !strings.Contains(page, "수집에서 뺐습니다(Pod 1)") || strings.Contains(page, "<span>"+selfConnNote+"</span>") {
		t.Error("excluded identity: header or marks wrong")
	}

	buf.Reset()
	if _, err := Render(&buf, Input{Projection: proj, SnapshotSHA: "aa", Snapshot: snap(nil)}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), "KubeSeek 자신") {
		t.Error("a snapshot without collector.self says nothing about KubeSeek itself")
	}
}

// TestRenderNoGraphPath: a holding path whose witnesses do not project to a
// connection is marked as holding without a graph, stays listed, and its
// projection reasons are split and said in Korean.
func TestRenderNoGraphPath(t *testing.T) {
	proj := map[string]any{"snapshot_sha256": "aa", "report_sha256": "bb", "paths": map[string]any{
		"KubeSeek-019/p001": map[string]any{"effect_key": "HOST_ROOT", "models": map[string]any{"general-v1": map[string]any{
			"witnesses": 3, "unverifiable": []any{
				map[string]any{"reason": "action_not_projected:obtain_host_control,effect_key_not_mapped:HOST_ROOT,target_not_reconstructed"},
				map[string]any{"reason": "action_not_projected:obtain_host_control,effect_key_not_mapped:HOST_ROOT,target_not_reconstructed"},
				map[string]any{"reason": "host_file_path_not_collected"}}}}}}}
	var buf bytes.Buffer
	st, err := Render(&buf, Input{Projection: proj})
	if err != nil || st.Connections != 0 || st.Paths != 1 {
		t.Fatalf("%v %+v", err, st)
	}
	page := buf.String()
	for _, want := range []string{
		"경로 성립 · 그래프 표시 미지원 — 증인 3건",
		`data-ng="kubeseek-019/p001`,
		"표시 미지원 사유: 단계 &#39;obtain_host_control&#39;의 연결 표현이 아직 없음 (2건)",
		"표시 미지원 사유: 효과 HOST_ROOT의 연결 표현이 아직 없음 (2건)",
		"표시 미지원 사유: 목표를 증거에서 다시 만들 수 없음 (2건)",
		"표시 미지원 사유: 호스트 파일 실제 경로가 수집되지 않음 (1건)",
		"그래프가 비어 있습니다",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	if strings.Contains(page, "action_not_projected") || strings.Contains(page, "검증 불가 연결") {
		t.Error("a raw projection code or the old wording is shown")
	}
}

// TestRenderWitnessCoverage: a path whose witnesses were not all kept says
// so and why in Korean; an unknown reason stays as its code.
func TestRenderWitnessCoverage(t *testing.T) {
	proj := map[string]any{"snapshot_sha256": "aa", "report_sha256": "bb", "paths": map[string]any{
		"KubeSeek-019/p001": map[string]any{"effect_key": "HOST_ROOT",
			"witness_coverage": map[string]any{"status": "PARTIAL", "reasons": []any{"evidence_retention_budget", "candidate_budget_exhausted", "new_reason"}},
			"models":           map[string]any{"general-v1": map[string]any{"witnesses": 1}}}}}
	var buf bytes.Buffer
	if _, err := Render(&buf, Input{Projection: proj}); err != nil {
		t.Fatal(err)
	}
	page := buf.String()
	want := "증인이 모두 남지는 않았습니다 (보고서 크기 한도로 일부 증인을 남기지 않음, 탐색 예산을 다 씀, new_reason)"
	if !strings.Contains(page, want) {
		t.Errorf("page lacks %q", want)
	}
	if strings.Contains(page, "evidence_retention_budget") || strings.Contains(page, "PARTIAL") {
		t.Error("a raw coverage code is shown")
	}
}

// TestRenderProjectVocabulary: effects, roles and ends of the project
// vocabulary are named in Korean, not by their codes.
func TestRenderProjectVocabulary(t *testing.T) {
	proj := map[string]any{"snapshot_sha256": "aa", "report_sha256": "bb", "paths": map[string]any{
		"KubeSeek-019/p001": map[string]any{"effect_key": "HOST_ROOT", "models": map[string]any{"general-v1": map[string]any{
			"witnesses": 1, "objects": map[string]any{"c1": map[string]any{"effect": "HOST_ROOT",
				"source":           map[string]any{"kind": "ServiceAccount", "uid": "sa-op"},
				"generation_roles": []any{map[string]any{"role": "host-control-execution", "namespace_uid": "ns"}},
				"target":           map[string]any{"kind": "Node", "uid": "node-a"}}}}}},
		"KubeSeek-065/p001": map[string]any{"effect_key": "EXTERNAL_REACH", "models": map[string]any{"general-v1": map[string]any{
			"witnesses": 1, "objects": map[string]any{"c2": map[string]any{"effect": "EXTERNAL_REACH",
				"source":         map[string]any{"kind": "ExternalNetworkStart"},
				"effect_details": map[string]any{"entry_points": []any{map[string]any{"kind": "NODE_PORT", "node_port": float64(30003)}}},
				"target": map[string]any{"kind": "ServiceEndpoint", "service_ref": map[string]any{"kind": "Service", "uid": "svc"},
					"backend_ref": map[string]any{"kind": "Pod", "uid": "pod"}}}}}}}}}
	var buf bytes.Buffer
	st, err := Render(&buf, Input{Projection: proj})
	if err != nil || st.Connections != 2 {
		t.Fatalf("%v %+v", err, st)
	}
	page := buf.String()
	for _, want := range []string{"노드 root 확보", "호스트 장악용 실행을 만듦", "외부에서 도달", "클러스터 외부", "외부 진입점 NODE_PORT 30003"} {
		if !strings.Contains(page, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	if strings.Contains(page, "그래프 표시 미지원") {
		t.Error("projected paths are not no-graph paths")
	}
}

// TestRenderUserStart: a user start has no uid and is named by its
// username, not as an object missing from the snapshot.
func TestRenderUserStart(t *testing.T) {
	proj := map[string]any{"snapshot_sha256": "aa", "report_sha256": "bb", "paths": map[string]any{
		"KubeSeek-015/p001": map[string]any{"effect_key": "SECRET_READ", "models": map[string]any{"general-v1": map[string]any{
			"witnesses": 2, "objects": map[string]any{
				"c1": map[string]any{"effect": "SECRET_READ", "source": map[string]any{"kind": "User", "username": "system:anonymous"},
					"target": map[string]any{"kind": "Secret", "uid": "s1"}},
				"c2": map[string]any{"effect": "SECRET_READ", "source": map[string]any{"kind": "User", "username": "alice@example.com"},
					"target": map[string]any{"kind": "Secret", "uid": "s1"}}}}}}}}
	var buf bytes.Buffer
	st, err := Render(&buf, Input{Projection: proj})
	if err != nil || st.Connections != 2 {
		t.Fatalf("%v %+v", err, st)
	}
	page := buf.String()
	for _, want := range []string{"사용자", "system:anonymous", "인증 없는 요청", "alice@example.com"} {
		if !strings.Contains(page, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	if strings.Count(page, "uid: (스냅샷에 없음)") != 0 {
		t.Error("a user start is named as a missing object")
	}
}

func TestRenderEmptyAndMismatch(t *testing.T) {
	proj := map[string]any{"paths": map[string]any{}, "snapshot_sha256": "aa", "report_sha256": "bb"}
	var buf bytes.Buffer
	st, err := Render(&buf, Input{Projection: proj})
	if err != nil || st != (Stats{}) || !strings.Contains(buf.String(), "<html") {
		t.Fatalf("empty projection: %v %+v", err, st)
	}
	// a cluster with no connection still gets a drawable (empty) graph
	if page := buf.String(); strings.Contains(page, "Inf") || strings.Contains(page, "NaN") {
		t.Error("empty graph: SVG size is not a finite number")
	}
	buf.Reset()
	_, err = Render(&buf, Input{Projection: proj, Snapshot: map[string]any{"cluster_id": "c"}, SnapshotSHA: "cc"})
	if err == nil {
		t.Fatal("a snapshot of another report must be refused")
	}
}
