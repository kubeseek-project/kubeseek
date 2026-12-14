package mcp

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

const (
	evNew = "20261214T025243Z-3d8dad"
	evOld = "20261214T024630Z-396444"
)

// fakeKubeSeekServer answers the kubeseek-server API paths the tools read and
// records every request.
func fakeKubeSeekServer(t *testing.T) (*httptest.Server, *[]string) {
	t.Helper()
	var mu sync.Mutex
	var seen []string
	docs := map[string]any{
		"/api/v1/evaluations": map[string]any{"evaluations": []any{
			map[string]any{"id": "20261214T030000Z-aaaaaa", "state": "RUNNING", "trigger": "MANUAL", "created_at": "x"},
			map[string]any{"id": evNew, "state": "SUCCEEDED", "trigger": "MANUAL", "created_at": "x", "snapshot_sha256": "drop",
				"summary": map[string]any{"paths": map[string]any{"TRUE": 2, "FALSE": 1, "UNKNOWN": 1}}},
			map[string]any{"id": evOld, "state": "SUCCEEDED", "trigger": "AUTO", "created_at": "x"},
		}},
		"/api/v1/evaluations/" + evNew: map[string]any{"id": evNew, "collected_at": "2026-12-14T02:52:44Z",
			"summary": map[string]any{"paths": map[string]any{"TRUE": 2, "FALSE": 1, "UNKNOWN": 1}}},
		"/api/v1/evaluations/" + evNew + "/paths": map[string]any{"evaluation": evNew,
			"names": map[string]any{
				"pod-1": map[string]any{"kind": "Pod", "namespace": "lab-shop", "name": "agent"},
				"sa-1":  map[string]any{"kind": "ServiceAccount", "namespace": "lab-shop", "name": "reader"},
				"sec-1": map[string]any{"kind": "Secret", "namespace": "lab-shop", "name": "db"},
				"sa-2":  map[string]any{"kind": "ServiceAccount", "namespace": "ops", "name": "admin"},
			},
			"paths": []any{
				map[string]any{"scenario": "KubeSeek-015", "path": "p001", "name": "Secret read", "value": "TRUE", "effect": "SECRET_READ",
					"connections": []any{map[string]any{"source": map[string]any{"kind": "Pod", "uid": "pod-1"}, "via": []any{"sa-1"}, "target": map[string]any{"kind": "Secret", "uid": "sec-1"}}}},
				map[string]any{"scenario": "KubeSeek-009", "path": "p001", "name": "Template", "value": "TRUE", "effect": "POD_EXEC",
					"connections": []any{map[string]any{"source": map[string]any{"kind": "ServiceAccount", "uid": "sa-2"}, "target": map[string]any{"kind": "Secret", "uid": "sec-1"}}}},
				map[string]any{"scenario": "KubeSeek-016", "path": "p038", "name": "Kubelet", "value": "UNKNOWN", "reasons": []any{"kubelet_anonymous_auth_not_observed"}},
				map[string]any{"scenario": "KubeSeek-001", "path": "p001", "name": "No", "value": "FALSE"},
				map[string]any{"scenario": "KubeSeek-064", "path": "p001", "name": "Host root", "value": "TRUE", "effect": "HOST_ROOT",
					"connections": []any{map[string]any{"effect": "HOST_ROOT", "source": map[string]any{"kind": "PodContainer", "uid": "pod-1", "container": "agent"}}}},
			},
			"acceptance": map[string]any{"KubeSeek-009/p001": map[string]any{"state": "accepted"}},
		},
		"/api/v1/evaluations/" + evNew + "/paths/KubeSeek-015/p001": map[string]any{"evaluation": evNew,
			"path": map[string]any{"scenario": "KubeSeek-015", "path": "p001", "name": "Secret read", "value": "TRUE", "effect": "SECRET_READ",
				"assumptions": []any{map[string]any{"name": "STANDARD_API_CONNECTIVITY", "category": "GENERAL"}},
				"connections": []any{map[string]any{"source": map[string]any{"kind": "Pod", "uid": "pod-1"}, "via": []any{"sa-1"}, "target": map[string]any{"kind": "Secret", "uid": "sec-1"}}},
				"fix_points":  map[string]any{"basis": "OBSERVED_WITNESSES"}},
			"names": map[string]any{"pod-1": map[string]any{"kind": "Pod", "namespace": "lab-shop", "name": "agent"},
				"sa-1": map[string]any{"kind": "ServiceAccount", "namespace": "lab-shop", "name": "reader"}}},
		"/api/v1/evaluations/" + evNew + "/recommendations": map[string]any{
			"path_results": []any{
				map[string]any{"path_id": "KubeSeek-015/p001", "risk": map[string]any{"score": 35}, "impact": map[string]any{"severity": "MEDIUM"},
					"residual": []any{"enumeration_incomplete"},
					"criteria": []any{map[string]any{"criterion": "RISK", "label": "위험도 우선", "top_candidates": []any{"rb|k"},
						"selection_reason": map[string]any{"status": "UNIQUE_TOP"}, "ranked": []any{[]any{"rb|k"}, []any{"rule|k"}}}}},
				map[string]any{"path_id": "KubeSeek-009/p001", "risk": map[string]any{"score": 42}, "impact": map[string]any{"severity": "HIGH"}},
				map[string]any{"path_id": "KubeSeek-064/p001", "risk": map[string]any{"score": 72}, "impact": map[string]any{"severity": "CRITICAL"},
					"start_scope": map[string]any{"scope": "node_infrastructure"}},
			},
			"candidates": []any{
				map[string]any{"key": "rb|k", "fix": "remove_or_narrow_bindings", "description": "RBAC 바인딩 제거", "limitations": []any{"observed_witnesses_only"},
					"targets": []any{map[string]any{"kind": "RoleBinding", "namespace": "lab-shop", "name": "read-l"}}},
				map[string]any{"key": "rule|k", "fix": "narrow_rules", "targets": []any{map[string]any{"kind": "Role", "namespace": "lab-shop", "name": "read"}}},
			},
			"limitation_notes": map[string]any{"enumeration_incomplete": map[string]any{"ko": "열거 미완료", "en": "enumeration incomplete"}},
		},
		"/api/v1/remediations": map[string]any{"remediations": []any{map[string]any{"key": "rb|k", "status": "IN_PROGRESS", "note": "ticket 12"}}},
		"/api/v1/evaluations/" + evNew + "/checks": map[string]any{"summary": map[string]any{"checks": map[string]any{"fail": 2}},
			"labels": map[string]any{"reasons": map[string]any{}},
			"checks": []any{
				map[string]any{"id": "pod.privileged", "title": map[string]any{"ko": "특권 컨테이너", "en": "Privileged"}, "group": "pod-security", "severity": "HIGH", "result": "FAIL", "paths": []any{"KubeSeek-043/p001"}},
				map[string]any{"id": "rbac.wildcard", "title": map[string]any{"ko": "와일드카드", "en": "Wildcard"}, "group": "rbac", "severity": "LOW", "result": "FAIL"},
				map[string]any{"id": "img.tag", "title": map[string]any{"ko": "태그", "en": "Tag"}, "group": "image", "severity": "MEDIUM", "result": "PASS"},
			}},
		"/api/v1/comparisons": map[string]any{"base": map[string]any{"id": evOld}, "head": map[string]any{"id": evNew}, "counts": map[string]any{"NEW": 1},
			"paths": []any{map[string]any{"key": "KubeSeek-015/p001", "change": "NEW"}}, "warnings": []any{}},
		"/api/v1/exceptions": map[string]any{"exceptions": []any{
			map[string]any{"id": "aaaaaaaaaaaa", "path_key": "KubeSeek-009/p001", "effective_status": "APPROVED"},
			map[string]any{"id": "bbbbbbbbbbbb", "path_key": "KubeSeek-015/p001", "effective_status": "EXPIRED"}}},
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Method+" "+r.URL.RequestURI())
		mu.Unlock()
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		d, ok := docs[r.URL.Path]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			io.WriteString(w, `{"error":{"code":"not_found","message":"no such path"}}`)
			return
		}
		json.NewEncoder(w).Encode(d)
	}))
	t.Cleanup(srv.Close)
	return srv, &seen
}

func newServerModeServer(t *testing.T, groups ...string) (*Server, *[]string) {
	t.Helper()
	api, seen := fakeKubeSeekServer(t)
	app, err := newTestApp(t, Config{Workspace: t.TempDir(), DefinitionsDir: defDir, Server: api.URL, Tools: groups, Lang: "ko"})
	if err != nil {
		t.Fatal(err)
	}
	return NewServer(app, slog.New(slog.NewTextHandler(io.Discard, nil))), seen
}

func TestServerModeToolsets(t *testing.T) {
	for _, c := range []struct {
		groups  []string
		tools   int
		prompts bool
	}{{nil, 8 + 15, true}, {[]string{"results"}, 8, false}, {[]string{"siem"}, 15, true}} {
		s, _ := newServerModeServer(t, c.groups...)
		cs := session(t, s)
		list, err := cs.ListTools(context.Background(), nil)
		if err != nil || len(list.Tools) != c.tools {
			t.Fatalf("%v: %d tools %v", c.groups, len(list.Tools), err)
		}
		pl, perr := cs.ListPrompts(context.Background(), nil)
		if c.prompts != (perr == nil && len(pl.Prompts) > 0) {
			t.Fatalf("%v: prompts %v %v", c.groups, pl, perr)
		}
		ins := cs.InitializeResult().Instructions
		if strings.Contains(ins, "kubeseek_list_exceptions") != (c.groups == nil || c.groups[0] == "results") {
			t.Fatalf("%v: instructions %q", c.groups, ins)
		}
	}
	if _, err := NewApp(Config{Workspace: t.TempDir(), Tools: []string{"admin"}}); err == nil {
		t.Fatal("unknown group accepted")
	}
}

func TestServerURLChecked(t *testing.T) {
	for _, u := range []string{"http://192.0.2.10:30880", "http://kubeseek.example.com", "ftp://127.0.0.1", "http://u:p@127.0.0.1:1", "http://127.0.0.1:1/?x=1"} {
		if _, err := NewApp(Config{Workspace: t.TempDir(), Server: u}); err == nil {
			t.Errorf("%s accepted", u)
		}
	}
	for _, u := range []string{"http://127.0.0.1:18080", "http://localhost:1", "http://[::1]:1/", "https://kubeseek.example.com"} {
		app, err := NewApp(Config{Workspace: t.TempDir(), Server: u})
		if err != nil {
			t.Errorf("%s: %v", u, err)
			continue
		}
		app.Close()
	}
}

func TestServerListAndSummary(t *testing.T) {
	s, seen := newServerModeServer(t)
	sc, isErr := call(t, s, "kubeseek_list_results", map[string]any{})
	if isErr || len(sc["evaluations"].([]any)) != 3 || strings.Contains(mustJSON(sc), "snapshot_sha256") {
		t.Fatalf("list %v", sc)
	}
	sc, isErr = call(t, s, "kubeseek_scan_summary", map[string]any{})
	if isErr {
		t.Fatal(sc)
	}
	// newest succeeded evaluation, TRUE by risk then UNKNOWN, FALSE left out
	if sc["evaluation"] != evNew || sc["total"] != float64(3) || sc["node_infrastructure_paths_left_out"] != float64(1) {
		t.Fatalf("summary %v", sc)
	}
	all, _ := call(t, s, "kubeseek_scan_summary", map[string]any{"include_infra": true})
	infra := all["paths"].([]any)[0].(map[string]any)
	if all["total"] != float64(4) || infra["scenario"] != "KubeSeek-064" || infra["start_scope"] != "node_infrastructure" ||
		infra["targets"] != nil || infra["starts"].([]any)[0] != "Pod lab-shop/agent (container agent)" {
		t.Fatalf("include_infra %v", all)
	}
	rows := sc["paths"].([]any)
	first := rows[0].(map[string]any)
	if first["scenario"] != "KubeSeek-009" || first["risk_score"] != float64(42) || first["acceptance"] != "accepted" || rows[2].(map[string]any)["value"] != "UNKNOWN" {
		t.Fatalf("order %v", rows)
	}
	if second := rows[1].(map[string]any); second["starts"].([]any)[0] != "Pod lab-shop/agent" || second["targets"].([]any)[0] != "Secret lab-shop/db" {
		t.Fatalf("names %v", second)
	}
	sc, _ = call(t, s, "kubeseek_scan_summary", map[string]any{"namespace": "ops"})
	if sc["total"] != float64(1) {
		t.Fatalf("namespace %v", sc)
	}
	sc, _ = call(t, s, "kubeseek_scan_summary", map[string]any{"severity": []string{"medium"}, "search": "agent"})
	if sc["total"] != float64(1) || sc["paths"].([]any)[0].(map[string]any)["scenario"] != "KubeSeek-015" {
		t.Fatalf("filters %v", sc)
	}
	for _, r := range *seen {
		if !strings.HasPrefix(r, "GET /api/v1/") {
			t.Fatalf("request %s", r)
		}
	}
}

func TestServerExplainPath(t *testing.T) {
	s, _ := newServerModeServer(t)
	sc, isErr := call(t, s, "kubeseek_explain_path", map[string]any{"scenario_id": "KubeSeek-015", "path_id": "p001", "criterion": "risk"})
	if isErr {
		t.Fatal(sc)
	}
	route := sc["route"].(map[string]any)
	if route["starts"].([]any)[0] != "Pod lab-shop/agent" || route["through"].([]any)[0] != "ServiceAccount lab-shop/reader" {
		t.Fatalf("route %v", route)
	}
	rec := sc["recommendation"].(map[string]any)
	cands := rec["candidates"].([]any)
	if len(cands) != 2 {
		t.Fatalf("candidates %v", cands)
	}
	c0 := cands[0].(map[string]any)
	if c0["check_commands"].([]any)[0] != "kubectl get rolebinding read-l -n lab-shop -o yaml" || c0["progress"].(map[string]any)["status"] != "IN_PROGRESS" {
		t.Fatalf("candidate %v", c0)
	}
	if rec["limitation_notes"].(map[string]any)["enumeration_incomplete"] != "열거 미완료" {
		t.Fatalf("notes %v", rec["limitation_notes"])
	}
	sc, isErr = call(t, s, "kubeseek_explain_path", map[string]any{"scenario_id": "KubeSeek-999", "path_id": "p001"})
	if !isErr || sc["code"] != "E-NOT-FOUND" {
		t.Fatalf("missing path %v", sc)
	}
	if err := callErr(t, s, "kubeseek_explain_path", map[string]any{"scenario_id": "KubeSeek-015", "path_id": "p001", "evaluation": "../../settings"}); err == nil {
		t.Fatal("bad evaluation id accepted")
	}
}

func TestServerChecksCompareExceptions(t *testing.T) {
	s, seen := newServerModeServer(t)
	sc, isErr := call(t, s, "kubeseek_posture_checks", map[string]any{"lang": "en"})
	if isErr {
		t.Fatal(sc)
	}
	rows := sc["checks"].([]any)
	if len(rows) != 2 || rows[0].(map[string]any)["title"] != "Privileged" {
		t.Fatalf("checks %v", rows)
	}
	sc, isErr = call(t, s, "kubeseek_compare_results", map[string]any{})
	if isErr || sc["paths_total"] != float64(1) {
		t.Fatalf("compare %v", sc)
	}
	found := false
	for _, r := range *seen {
		found = found || r == "GET /api/v1/comparisons?base="+evOld+"&head="+evNew
	}
	if !found {
		t.Fatalf("compare request %v", *seen)
	}
	sc, isErr = call(t, s, "kubeseek_list_exceptions", map[string]any{"status": []string{"approved"}})
	if isErr || len(sc["exceptions"].([]any)) != 1 {
		t.Fatalf("exceptions %v", sc)
	}
	sc, isErr = call(t, s, "kubeseek_remediation_status", map[string]any{})
	if isErr || len(sc["remediations"].([]any)) != 1 {
		t.Fatalf("remediations %v", sc)
	}
}

func TestServerUnreachable(t *testing.T) {
	api := httptest.NewServer(http.NotFoundHandler())
	url := api.URL
	api.Close()
	app, err := newTestApp(t, Config{Workspace: t.TempDir(), Server: url})
	if err != nil {
		t.Fatal(err)
	}
	s := NewServer(app, slog.New(slog.NewTextHandler(io.Discard, nil)))
	sc, isErr := call(t, s, "kubeseek_list_results", map[string]any{})
	if !isErr || sc["code"] != "E-SERVER-UNREACHABLE" {
		t.Fatalf("%v", sc)
	}
}

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}
