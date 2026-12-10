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
