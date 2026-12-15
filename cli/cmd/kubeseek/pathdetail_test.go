package main

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

// pathDigest is a digest of one path that holds: two starts through one
// ServiceAccount to a Secret (one seen twice, once assumed), and a start
// with only the effect; its fix points carry counts both as numbers and as
// {} (as the digest can write them).
const pathDigest = `{
 "cluster_id": "k8s:t", "object_names": true,
 "names": {"p1": {"Kind": "Pod", "Namespace": "ns", "Name": "web"}, "p2": {"Kind": "Pod", "Namespace": "ns", "Name": "api"},
   "sa": {"Kind": "ServiceAccount", "Namespace": "ns", "Name": "deployer"}, "s1": {"Kind": "Secret", "Namespace": "ns", "Name": "db"}},
 "paths": [{
  "scenario": "KubeSeek-001", "path": "p001", "name": "역할 연결 변경 → Secret 접근", "value": "TRUE", "effect": "SECRET_READ",
  "definition_ref": "builtin:KubeSeek-001",
  "connections": [
   {"effect": "SECRET_READ", "source": {"kind": "Pod", "uid": "p1"}, "via": ["sa"], "target": {"kind": "Secret", "uid": "s1"}},
   {"effect": "SECRET_READ", "source": {"kind": "Pod", "uid": "p1"}, "via": ["sa"], "target": {"kind": "Secret", "uid": "s1"}},
   {"effect": "SECRET_READ", "source": {"kind": "Pod", "uid": "p2"}, "via": ["sa"], "target": {"kind": "Secret", "uid": "s1", "assumed": "x"}},
   {"effect": "SECRET_READ", "source": {"kind": "Pod", "uid": "p2"}}],
  "fix_points": {"basis": "OBSERVED_WITNESSES", "witnesses": 4, "points": [
   {"covers": 3, "alternatives": [
     {"fix": "remove_or_narrow_bindings", "kind": "RBAC_GRANT", "objects": [{"kind": "RoleBinding", "namespace": "ns", "name": "deployer-bind", "uid": "rb"}],
      "requests": ["get secrets in ns"]},
     {"fix": "remove_host_access_settings", "kind": "WORKLOAD_SECURITY", "objects": [{"kind": "Deployment", "namespace": "ns", "name": "web", "uid": "d"}],
      "detail": {"settings": ["hostPID", "privileged", 7, "a", "b", "c", "d"], "assumed": "node setting"}}]},
   {"covers": {}, "alternatives": [{"fix": "f", "kind": "K", "objects": []}]}]},
  "relations": {"complete": false, "incomplete_reasons": ["untraced_lineages", "search_limited"], "total": 3, "listed": 2,
   "untraced_lineages": 4, "unseeded_lineages": 1, "target_unresolved": 0, "relation_bound": 0, "example_paths_omitted": 1, "items": [
   {"source": {"label": "Deployment ns/web", "kind": "Deployment", "uid": "d"}, "target": {"label": "Secret ns/db", "kind": "Secret", "uid": "s1"},
    "target_basis": "CONNECTION", "models": ["general-v1", "vulnerable-v1"], "witnesses": 3, "untraced_lineages": 0, "points": [0, 1], "points_omitted": 0, "example_lineage": null,
    "example_path": {"model": "general-v1", "omitted": 1, "steps": [
     {"step": "entry", "objects": [{"role": "pod", "label": "Pod ns/web", "kind": "Pod", "uid": "p1"}, {"role": "serviceaccount", "label": "ServiceAccount ns/deployer", "kind": "ServiceAccount", "uid": "sa"}]},
     {"step": "path", "objects": [{"role": "binding", "label": "RoleBinding ns/deployer-bind", "kind": "RoleBinding", "uid": "rb"}]},
     {"step": "s01", "action": "read_secret", "request": "get secrets", "objects": [{"role": "data", "label": "Secret ns/db", "kind": "Secret", "uid": "s1"}]},
     {"step": "s02", "action": "x", "request": "x", "objects": []}]}},
   {"source": null, "target": null, "target_basis": "NONE", "models": ["general-v1"], "witnesses": 1, "untraced_lineages": 0, "points": [], "points_omitted": 0, "example_lineage": null}]}
 }, {
  "scenario": "KubeSeek-001", "path": "p002", "name": "역할 연결 변경 → Secret 접근", "value": "UNKNOWN", "reasons": ["incomplete_any"],
  "definition_ref": "builtin:KubeSeek-001"
 }]
}`

func readPathDigest(t *testing.T) *digestDoc {
	t.Helper()
	var d digestDoc
	if err := json.Unmarshal([]byte(pathDigest), &d); err != nil {
		t.Fatal(err)
	}
	d.raw = []byte(pathDigest)
	return &d
}

// TestPathGraph: the connections merge into one graph as the dashboard's
// pathGraph does (the same object whether or not assumed), and the route
// runs from the first start along the first edge out of each node.
func TestPathGraph(t *testing.T) {
	d := readPathDigest(t)
	a := &app{lang: "en"}
	g := a.pathGraph(d, &d.Paths[0])
	if len(g.nodes) != 5 || len(g.starts) != 2 || len(g.ends) != 2 || g.steps != 2 || g.witnesses != 4 {
		t.Errorf("nodes %d starts %d ends %d steps %d witnesses %d", len(g.nodes), len(g.starts), len(g.ends), g.steps, g.witnesses)
	}
	var route []string
	for _, s := range g.route() {
		route = append(route, s.node.label+"+"+string(rune('0'+s.more)))
	}
	if got, want := strings.Join(route, " | "), "Pod ns/web+1 | SA ns/deployer+0 | Secret ns/db+1"; got != want {
		t.Errorf("route %s, want %s", got, want)
	}
	u := uniqueConns(d.Paths[0].Connections)
	if len(u) != 3 || u[0].count != 2 || u[1].count != 1 {
		t.Errorf("unique connections %+v", u)
	}
}

// TestPathDetailText: the detail of a path that holds, in the dashboard's
// order: what it is, the route, why it holds, the fix points, the
// recommendation with the risk criterion's bases; of an undetermined one
// its reasons.
func TestPathDetailText(t *testing.T) {
	d := readPathDigest(t)
	var rd recDoc
	if err := json.Unmarshal([]byte(riskDoc), &rd); err != nil {
		t.Fatal(err)
	}
	show := func(lang string, i int, rd *recDoc) string {
		var out bytes.Buffer
		a := &app{lang: lang}
		a.writePathDetail(&out, d, &d.Paths[i], rd, pathDetailIn{shown: "DIR"}, func(_, s string) string { return s })
		return out.String()
	}
	ko := show("ko", 0, &rd)
	for _, want := range []string{
		"KubeSeek-001/p001  역할 연결 변경 → Secret 접근  성립",
		"「역할 연결 변경」 단계를 거쳐 「Secret 접근」에 이르는 경로가",
		"시작  Pod ns/web",
		"외 1곳",
		"시작 2곳에서 대상 2곳까지 최대 2단계 · 관측 사례 4개",
		"서로 다른 연결 3개",
		"관측 사례 2개",
		"관측 사례 기준입니다 (관측 사례 4개).",
		"지점 1  관측 사례 3개 차단 · 대안 2개 중 하나",
		"RBAC 바인딩 제거 또는 규칙 축소  RBAC 권한",
		"RoleBinding ns/deployer-bind",
		"가정: node setting",
		"외 2개", // settings past four (7 is not a setting)
		"get secrets in ns",
		"지점 2\n", // a count written as {} is left out
		"성립 관계 (시작 → 목표)  3쌍 이상, 빠졌을 수 있음: 시작·목표 기록 없이 합쳐진 계보, 탐색 한도 · 보고서에는 2쌍만 나열",
		"  Deployment ns/web → Secret ns/db   관측 사례 3개 · 모델 general-v1, vulnerable-v1 · 지점 1, 2에서 끊김",
		"  (시작 선택 없음) → (목표를 정하지 못함)   관측 사례 1개 · 모델 general-v1",
		"      경로 예시 (관측 사례 하나, 모델 general-v1)\n        시작       Pod ns/web, ServiceAccount ns/deployer\n        경로 대상  RoleBinding ns/deployer-bind\n        1단계      read_secret (get secrets): Secret ns/db\n        2단계      x\n        대상 객체가 없는 선택 1개는 뺐습니다\n  (시작 선택 없음)",
		"  1쌍은 경로 예시가 없습니다 (엔진이 저장하는 양에 한도가 있음)\n",
		"위험도 우선",
		"위험한 이유: 토큰 권한",
		"공식 근거\n",
		"https://k/rbac#escalate",
		"정의 builtin:KubeSeek-001",
	} {
		if !strings.Contains(ko, want) {
			t.Errorf("no %q:\n%s", want, ko)
		}
	}
	if en := show("en", 0, &rd); !strings.Contains(en, "A path to “Secret 접근” through “역할 연결 변경” holds") || !strings.Contains(en, "Where it can be cut") {
		t.Errorf("English:\n%s", en)
	}
	if out := show("ko", 0, nil); !strings.Contains(out, "이 결과에는 조치 추천이 없습니다.") {
		t.Errorf("without a recommendation:\n%s", out)
	}
	old := d.Paths[0]
	// a pair that starts from node infrastructure is folded unless
	// --include-infra; one that only ends there is not
	d.Paths[0].Relations = json.RawMessage(`{"complete": true, "incomplete_reasons": [], "total": 2, "listed": 2, "items": [
	 {"source": {"label": "DaemonSet kube-system/calico-node", "kind": "DaemonSet", "uid": "c", "infrastructure": "daemonset_host_access"},
	  "target": {"label": "Secret ns/db", "kind": "Secret", "uid": "s1"}, "models": ["general-v1"], "witnesses": 5, "points": []},
	 {"source": {"label": "Deployment ns/web", "kind": "Deployment", "uid": "d"},
	  "target": {"label": "DaemonSet kube-system/kube-proxy", "kind": "DaemonSet", "uid": "k", "infrastructure": "daemonset_host_access"}, "models": ["general-v1"], "witnesses": 1, "points": []}]}`)
	detail := func(infra bool) string {
		var out bytes.Buffer
		(&app{lang: "ko"}).writePathDetail(&out, d, &d.Paths[0], &rd, pathDetailIn{shown: "DIR", rec: recIn{infra: infra}}, func(_, s string) string { return s })
		return out.String()
	}
	if out := detail(false); strings.Contains(out, "calico-node") || !strings.Contains(out, "Deployment ns/web → DaemonSet kube-system/kube-proxy") ||
		!strings.Contains(out, "노드 인프라에서 출발하는 1쌍은 접었습니다: kubeseek report DIR --path KubeSeek-001/p001 --include-infra") {
		t.Errorf("infrastructure starts folded:\n%s", out)
	}
	if out := detail(true); !strings.Contains(out, "DaemonSet kube-system/calico-node → Secret ns/db   시작이 노드 인프라 · 관측 사례 5개") || strings.Contains(out, "접었습니다") {
		t.Errorf("--include-infra:\n%s", out)
	}
	// a target the engine folded from several stands with how many: Pods an
	// attacker makes through one controller, one host file on every node;
	// a single one (variants 1) gets no count
	d.Paths[0].Relations = json.RawMessage(`{"complete": true, "incomplete_reasons": [], "total": 3, "listed": 3, "items": [
	 {"source": {"label": "Deployment ns/web", "kind": "Deployment", "uid": "d"},
	  "target": {"label": "Pod ns/kubeseek-cronjob-deployer-*", "kind": "Pod", "uid": null, "variants": 4}, "models": ["general-v1"], "witnesses": 4, "points": []},
	 {"source": {"label": "Deployment ns/web", "kind": "Deployment", "uid": "d"},
	  "target": {"label": "HostFile *:/etc/kubernetes/admin.conf", "kind": "HostFile", "uid": null, "variants": 3}, "models": ["general-v1"], "witnesses": 3, "points": []},
	 {"source": {"label": "Deployment ns/web", "kind": "Deployment", "uid": "d"},
	  "target": {"label": "Pod ns/kubeseek-static-x-*", "kind": "Pod", "uid": null, "variants": 1}, "models": ["general-v1"], "witnesses": 1, "points": []}]}`)
	out := detail(false)
	for _, w := range []string{"Deployment ns/web → Pod ns/kubeseek-cronjob-deployer-* (실제 목표 4개)", "Deployment ns/web → HostFile *:/etc/kubernetes/admin.conf (실제 목표 3개)"} {
		if !strings.Contains(out, w) {
			t.Errorf("folded target: lacks %q:\n%s", w, out)
		}
	}
	if strings.Contains(out, "실제 목표 1개") {
		t.Errorf("a single target counted:\n%s", out)
	}
	d.Paths[0] = old
	// a report written before the relations: the section says so
	d.Paths[0].Relations = nil
	if out := show("ko", 0, &rd); !strings.Contains(out, "이 보고서에는 이 경로의 시작·목표 목록이 없습니다.") {
		t.Errorf("without relations:\n%s", out)
	}
	d.Paths[0] = old
	unknown := show("ko", 1, &rd)
	if !strings.Contains(unknown, "판단 불가") || !strings.Contains(unknown, "판단하지 못한 이유") || !strings.Contains(unknown, "경로에 필요한 입력이 없음\n") || !strings.Contains(unknown, "엔진 코드: incomplete_any") || strings.Contains(unknown, "성립 근거") {
		t.Errorf("undetermined:\n%s", unknown)
	}
}

// TestReportPath: report DIR --path on a scanned result, text and json, and
// its usage errors.
func TestReportPath(t *testing.T) {
	out := filepath.Join(t.TempDir(), "out")
	if r := runAppRec(t, "", "ok", "scan", collected(t), "-o", out, "--scenario", recScenario); r.code != exitOK {
		t.Fatalf("scan: exit %d\n%s", r.code, r.stderr)
	} else if !strings.Contains(r.stdout, "--path "+recScenario+"/p001") {
		t.Errorf("the next steps do not point to --path:\n%s", r.stdout)
	}
	id := recScenario + "/p001"
	r := runApp(t, "", "report", out, "--path", strings.ToLower(id), "--lang", "en")
	if r.code != exitOK || !strings.Contains(r.stdout, id) || !strings.Contains(r.stdout, "Why it holds") || !strings.Contains(r.stdout, "Action recommendation") {
		t.Errorf("--path: exit %d\n%s\n%s", r.code, r.stdout, r.stderr)
	}
	r = runApp(t, "", "report", out, "--path", id, "--format", "json")
	var doc struct {
		Format string `json:"format"`
		Path   struct {
			Scenario, Path string
		} `json:"path"`
		Recommendation struct {
			PathID string `json:"path_id"`
		} `json:"recommendation"`
	}
	if err := json.Unmarshal([]byte(r.stdout), &doc); err != nil || doc.Format != "kubeseek.path-detail.v1" || doc.Path.Path != "p001" || doc.Recommendation.PathID != id {
		t.Errorf("--path --format json: %v %+v\n%s", err, doc, r.stdout)
	}
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"--path", recScenario}, "SCENARIO/PATH"},
		{[]string{"--path", recScenario + "/p999"}, recScenario + "/p001"},
		{[]string{"--path", "KubeSeek-999/p001"}, "kubeseek report " + out},
		{[]string{"--path", id, "--format", "csv"}, "--path"},
		{[]string{"--path", id, "--scenario", recScenario}, "--scenario"},
	} {
		r := runApp(t, "", append([]string{"report", out, "--lang", "en"}, c.args...)...)
		if r.code != exitUsage || !strings.Contains(r.stderr, c.want) {
			t.Errorf("report %v: exit %d, want 2 with %q\n%s", c.args, r.code, c.want, r.stderr)
		}
	}
}

func TestKubectlCommands(t *testing.T) {
	got := kubectlCommands(recRef{Kind: "Deployment", Namespace: "shop", Name: "web"})
	if len(got) != 2 || got[0] != "kubectl get deployment web -n shop -o yaml" || got[1] != "kubectl edit deployment web -n shop" {
		t.Errorf("namespaced target = %v", got)
	}
	got = kubectlCommands(recRef{Kind: "ClusterRoleBinding", Name: "admin-bind"})
	if len(got) != 2 || got[0] != "kubectl get clusterrolebinding admin-bind -o yaml" || got[1] != "kubectl edit clusterrolebinding admin-bind" {
		t.Errorf("cluster target = %v", got)
	}
	for _, bad := range []recRef{
		{Kind: "", Name: "web"},
		{Kind: "Pod", Name: "web; rm -rf /"},
		{Kind: "Pod", Namespace: "../bad", Name: "web"},
		{Kind: "Pod/exec", Name: "web"},
		{Kind: "Pod", Name: "UPPER"},
	} {
		if cmds := kubectlCommands(bad); len(cmds) != 0 {
			t.Errorf("unsafe target %+v returned %v", bad, cmds)
		}
	}
	// Shown under candidate in path detail
	var rd recDoc
	if err := json.Unmarshal([]byte(riskDoc), &rd); err != nil {
		t.Fatal(err)
	}
	rd.Candidates[0].Targets = []recRef{{Kind: "RoleBinding", Namespace: "ns", Name: "deployer-bind"}}
	d := readPathDigest(t)
	var out bytes.Buffer
	a := &app{lang: "ko"}
	a.writePathDetail(&out, d, &d.Paths[0], &rd, pathDetailIn{shown: "DIR"}, func(_, s string) string { return s })
	wantIn(t, "path detail kubectl", out.String(),
		"확인·수정 명령",
		"kubectl get rolebinding deployer-bind -n ns -o yaml",
		"kubectl edit rolebinding deployer-bind -n ns",
	)
}
