package report

import (
	"strings"
	"testing"

	"github.com/kubeseek-project/kubeseek/engine/internal/engine"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
)

// untraced_witnesses counts true lineages merged without a trace, not
// distinct witnesses (several lineages can be one witness), while witnesses
// counts distinct witnesses: the summary must not show the two as one unit.
func TestFixPointsTextCountsUntracedAsLineages(t *testing.T) {
	cov := map[string]any{"fix_points": map[string]any{
		"basis": "OBSERVED_WITNESSES", "witnesses": int64(112), "untraced_witnesses": int64(1908),
		"omitted_points": int64(0), "points": []any{},
	}}
	got := fixPointsText(cov)
	var line string
	for _, l := range strings.Split(got, "\n") {
		if strings.Contains(l, "1908") {
			line = l
		}
	}
	if line == "" {
		t.Fatalf("no untraced line:\n%s", got)
	}
	if !strings.Contains(line, "계보 1908개") || !strings.Contains(line, "증인 수가 아님") {
		t.Fatalf("untraced count shown as witnesses: %q", line)
	}
}

// The report carries every point; the summary shows only the greedy cut
// (cut_order set) and counts the cut, not the points it did not pick.
func TestFixPointsTextShowsOnlyTheCut(t *testing.T) {
	alt := func(name string) []any {
		return []any{map[string]any{"kind": "RBAC_GRANT", "objects": []any{map[string]any{"kind": "ClusterRoleBinding", "name": name}},
			"detail": map[string]any{}, "requests": []any{}, "fix": "remove_or_narrow_bindings"}}
	}
	cov := map[string]any{"fix_points": map[string]any{
		"basis": "OBSERVED_WITNESSES", "witnesses": int64(10), "untraced_witnesses": int64(0),
		"cut_points": int64(1), "omitted_points": int64(4),
		"points": []any{
			map[string]any{"covers": int64(10), "covers_total": int64(10), "cut_order": int64(1), "alternatives": alt("picked")},
			map[string]any{"covers": int64(0), "covers_total": int64(5), "cut_order": nil, "alternatives": alt("other")},
		}}}
	got := fixPointsText(cov)
	if !strings.Contains(got, "고칠 지점: 1곳") || !strings.Contains(got, "1. RBAC 권한 부여: ClusterRoleBinding picked") {
		t.Fatalf("cut not shown:\n%s", got)
	}
	if strings.Contains(got, "other") || strings.Contains(got, "2. ") {
		t.Fatalf("a point the cut did not pick is shown:\n%s", got)
	}
}

// fixPlanWire reports every point of the plan: the cut with its order,
// the others with a null cut_order, and covers_total for both.
func TestFixPlanWireReportsPointsTheCutDoesNotPick(t *testing.T) {
	p := &engine.FixPlan{Witnesses: 10, Omitted: 2, Points: []*engine.FixPoint{
		{Alternatives: []*evaluate.Enabler{{Kind: "RBAC_GRANT", Key: "RBAC_GRANT|a"}}, Covers: 10, CoversTotal: 10, CutOrder: 1, Example: engine.FixExample{Model: -1}},
		{Alternatives: []*evaluate.Enabler{{Kind: "RBAC_GRANT", Key: "RBAC_GRANT|b"}}, CoversTotal: 5, Example: engine.FixExample{Model: -1}},
	}}
	w := fixPlanWire(p, &engine.PathRun{})
	if w["cut_points"] != 1 || w["omitted_points"] != 2 {
		t.Fatalf("counts: cut %v omitted %v", w["cut_points"], w["omitted_points"])
	}
	pts := w["points"].([]any)
	a, b := pts[0].(map[string]any), pts[1].(map[string]any)
	if a["cut_order"] != 1 || a["covers_total"] != int64(10) || b["cut_order"] != nil || b["covers"] != int64(0) || b["covers_total"] != int64(5) {
		t.Fatalf("points: %v / %v", a, b)
	}
	if _, ok := b["cut_order"]; !ok {
		t.Fatal("cut_order left out instead of null")
	}
}

// Every alternative carries its enabler key: two paths resting on the same
// binding name it the same way, so the recommendation can merge them
// without rebuilding the key from the objects.
func TestFixPointWireCarriesTheKey(t *testing.T) {
	rb := &evaluate.Enabler{Kind: "RBAC_GRANT", Key: "RBAC_GRANT|RoleBinding/lab/pod-create",
		Objects: []map[string]any{{"kind": "RoleBinding", "namespace": "lab", "name": "pod-create"}}}
	other := &evaluate.Enabler{Kind: "RBAC_GRANT", Key: "RBAC_GRANT|ClusterRoleBinding/admin"}
	keyOf := func(p *engine.FixPlan) []any {
		var out []any
		for _, pt := range fixPlanWire(p, &engine.PathRun{})["points"].([]any) {
			for _, a := range pt.(map[string]any)["alternatives"].([]any) {
				out = append(out, a.(map[string]any)["key"])
			}
		}
		return out
	}
	p1 := &engine.FixPlan{Points: []*engine.FixPoint{{Alternatives: []*evaluate.Enabler{rb}, CutOrder: 1, Example: engine.FixExample{Model: -1}}}}
	p2 := &engine.FixPlan{Points: []*engine.FixPoint{{Alternatives: []*evaluate.Enabler{other, rb}, CutOrder: 1, Example: engine.FixExample{Model: -1}}}}
	k1, k2 := keyOf(p1), keyOf(p2)
	if len(k1) != 1 || k1[0] != rb.Key || len(k2) != 2 || k2[0] != other.Key || k2[1] != k1[0] {
		t.Fatalf("keys: %v / %v", k1, k2)
	}
}

// A workload or node fix point shows its settings (all must change), the
// container, the model plan assumption that stood for an unobserved setting
// and the decisions it rests on (not "requests": those are RBAC's).
func TestFixPointsTextShowsSettings(t *testing.T) {
	cov := map[string]any{"fix_points": map[string]any{
		"basis": "OBSERVED_WITNESSES", "witnesses": int64(3), "untraced_witnesses": int64(0), "omitted_points": int64(0),
		"points": []any{map[string]any{"covers": int64(3), "alternatives": []any{
			map[string]any{"kind": "WORKLOAD_SECURITY", "objects": []any{map[string]any{"kind": "Deployment", "namespace": "app", "name": "web"}},
				"detail":   map[string]any{"container": "c", "settings": []any{"privileged", "hostPath /etc (volume etc)"}},
				"requests": []any{"host root"}, "fix": "remove_host_access_settings"},
			map[string]any{"kind": "WORKLOAD_SECURITY", "objects": []any{map[string]any{"kind": "Pod", "namespace": "kube-system", "name": "etcd-cp"}},
				"detail":   map[string]any{"container": "etcd", "settings": []any{"hostPath /etc/kubernetes/pki/etcd (volume certs)"}, "static_pod_of_node": "cp"},
				"requests": []any{"host root"}, "fix": "remove_host_access_settings"},
			map[string]any{"kind": "NODE_SETTING", "objects": []any{map[string]any{"kind": "Node", "name": "n1"}},
				"detail":   map[string]any{"settings": []any{"staticPodPath=/etc/kubernetes/manifests"}, "assumed": "STATIC_POD_CONFIG"},
				"requests": []any{"kubelet runs static Pod manifests"}, "fix": "disable_static_pod_path"}}}},
	}}
	got := fixPointsText(cov)
	for _, want := range []string{
		"1. 워크로드 보안 설정: Deployment app/web 컨테이너 c / 증인 3개",
		"설정: privileged, hostPath /etc (volume etc) (모두 바꿔야 함)",
		"기댄 판정: host root",
		"static Pod: 노드 cp의 manifest 파일에서 고침",
		"또는 노드 설정: Node n1",
		"설정: staticPodPath=/etc/kubernetes/manifests\n",
		"가정: STATIC_POD_CONFIG",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %q in:\n%s", want, got)
		}
	}
}
