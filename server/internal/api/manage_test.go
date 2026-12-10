package api_test

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kubeseek-project/kubeseek/contracts/exceptions"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
	"github.com/kubeseek-project/kubeseek/server/internal/eval"
	"github.com/kubeseek-project/kubeseek/server/internal/store"
	"github.com/kubeseek-project/kubeseek/server/internal/tools"
)

func (e *env) succeed() *store.Evaluation {
	e.t.Helper()
	ev := e.wait(e.start(), time.Minute)
	if ev.State != store.Succeeded {
		e.t.Fatalf("state %s: %s", ev.State, ev.Error)
	}
	return ev
}

func (e *env) json(method, path, body string, want int, out any) {
	e.t.Helper()
	var hdr []string
	var rd *strings.Reader
	if body != "" {
		rd, hdr = strings.NewReader(body), []string{"Content-Type", "application/json"}
	}
	var resp *http.Response
	var b []byte
	if rd != nil {
		resp, b = e.do(method, path, rd, hdr...)
	} else {
		resp, b = e.do(method, path, nil)
	}
	if resp.StatusCode != want {
		e.t.Fatalf("%s %s: %d %s, want %d", method, path, resp.StatusCode, b, want)
	}
	if out != nil {
		if err := json.Unmarshal(b, out); err != nil {
			e.t.Fatalf("%s %s: %v in %s", method, path, err, b)
		}
	}
}

// richSnapshot is the sample snapshot with a few objects in it, sealed
// again.
func richSnapshot(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(sampleSnap)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	sid, _ := doc["snapshot_id"].(string)
	res := func(uid, typ, kind, ns, name string, labels map[string]any, owners []any, props map[string]any) map[string]any {
		r := map[string]any{"api_version": "v1", "execution_verified": false, "id": "k8s://fixture/" + uid, "kind": kind,
			"labels": labels, "name": name, "owner_references": owners, "properties": props, "resource_version": "1",
			"snapshot_id": sid, "source_refs": []any{"inventory:" + typ}, "type": typ, "uid": uid}
		if ns == "" {
			r["namespace"] = nil
		} else {
			r["namespace"] = ns
		}
		return r
	}
	inv := doc["inventory"].(map[string]any)
	inv["resources"] = []any{
		res("u-ns", "K8S::core::Namespace", "Namespace", "", "shop", map[string]any{}, []any{}, map[string]any{}),
		res("u-node", "K8S::core::Node", "Node", "", "n1", map[string]any{}, []any{},
			map[string]any{"status": map[string]any{"nodeInfo": map[string]any{"kubeletVersion": "v1.37.2"}}}),
		res("u-web", "K8S::core::Pod", "Pod", "shop", "web", map[string]any{"app": "web"},
			[]any{map[string]any{"apiVersion": "apps/v1", "kind": "ReplicaSet", "name": "web-1", "uid": "u-rs", "controller": true}},
			map[string]any{"spec": map[string]any{"nodeName": "n1", "serviceAccountName": "default"}}),
		res("u-svc", "K8S::core::Service", "Service", "shop", "web", map[string]any{}, []any{},
			map[string]any{"spec": map[string]any{"selector": map[string]any{"app": "web"}}}),
		res("u-ev", "K8S::core::Event", "Event", "shop", "web.1", map[string]any{}, []any{}, map[string]any{}),
	}
	inv["collections"] = map[string]any{
		"K8S::core::Pod":   map[string]any{"count": 1, "status": "COMPLETE", "source_refs": []any{"inventory:K8S::core::Pod"}},
		"K8S::core::Event": map[string]any{"count": 1, "status": "PARTIAL", "source_refs": []any{"inventory:K8S::core::Event"}},
		// an alpha API the cluster does not serve: the reason reaches the dashboard
		"K8S::scheduling.k8s.io::PodGroup": map[string]any{"count": 0, "status": "UNKNOWN", "reason": "kind_not_served", "source_refs": []any{"inventory:K8S::scheduling.k8s.io::PodGroup"}},
	}
	if _, err := wire.Seal(doc); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "snapshot.json")
	b, _ = json.Marshal(doc)
	if err := os.WriteFile(out, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestAssets(t *testing.T) {
	e := newEnv(t, "ok", tools.Finder{}, richSnapshot(t), "")
	ev := e.succeed()
	var sum eval.Summary
	_ = json.Unmarshal(ev.Summary, &sum)
	var list struct {
		ClusterID         string `json:"cluster_id"`
		SettingsAvailable bool   `json:"settings_available"`
		Kinds             []struct {
			Type, Status string
			Count        int
		} `json:"kinds"`
		Assets []struct {
			UID, Kind, Name string
			Labels          map[string]string
		} `json:"assets"`
	}
	e.json("GET", "/api/v1/evaluations/"+ev.ID+"/assets", "", 200, &list)
	if len(list.Assets) != 4 || len(list.Kinds) != 3 || list.SettingsAvailable {
		t.Fatalf("assets (Events left out): %d objects, %d kinds, settings %v", len(list.Assets), len(list.Kinds), list.SettingsAvailable)
	}
	_, raw := e.do("GET", "/api/v1/evaluations/"+ev.ID+"/assets", nil)
	for _, want := range []string{`"selector":{"app":"web"}`, `"node":"n1"`, `"service_account":"default"`, `"version":"v1.37.2"`, `"controller":true`, `"listed":false`, `"reason":"kind_not_served"`} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("assets lack %s: %s", want, raw)
		}
	}
	if sum.Assets == nil || *sum.Assets != len(list.Assets) {
		t.Errorf("summary assets %v, listed %d", sum.Assets, len(list.Assets))
	}
	var one map[string]json.RawMessage
	e.json("GET", "/api/v1/evaluations/"+ev.ID+"/assets/"+list.Assets[0].UID, "", 200, &one)
	if _, ok := one["properties"]; ok {
		t.Errorf("settings shown while snapshot download is off: %s", one["properties"])
	}
	e.json("GET", "/api/v1/evaluations/"+ev.ID+"/assets/no-such-uid", "", 404, nil)

	// a second evaluation of the same snapshot: nothing changed
	ev2 := e.succeed()
	var cmp struct {
		Counts map[string]int `json:"counts"`
		Paths  []struct {
			Key, Change string
		} `json:"paths"`
		Assets struct {
			Counts map[string]int `json:"counts"`
		} `json:"assets"`
	}
	e.json("GET", "/api/v1/comparisons?base="+ev.ID+"&head="+ev2.ID, "", 200, &cmp)
	if cmp.Counts["KEPT"] != 1 || cmp.Counts["UNCHANGED"] != 2 || len(cmp.Paths) != 1 || cmp.Paths[0].Key != "KubeSeek-001/1" {
		t.Errorf("path changes: %+v", cmp)
	}
	for k, n := range cmp.Assets.Counts {
		if n != 0 {
			t.Errorf("asset changes %s=%d between the same snapshot", k, n)
		}
	}
	e.json("GET", "/api/v1/comparisons?base="+ev.ID+"&head="+ev.ID, "", 400, nil)
	e.json("GET", "/api/v1/comparisons?base="+ev.ID, "", 400, nil)
}

func TestManage(t *testing.T) {
	e := newEnv(t, "ok", tools.Finder{}, "", "")
	ev := e.succeed()

	// projects
	e.json("POST", "/api/v1/projects", `{"name":"web"}`, 400, nil)
	e.json("POST", "/api/v1/projects", `{"name":"web","namespaces":["Bad_NS"]}`, 400, nil)
	var p store.Project
	e.json("POST", "/api/v1/projects", `{"name":"web","namespaces":["shop"],"labels":{"app.kubernetes.io/part-of":"payments"}}`, 201, &p)
	var projects struct{ Projects []store.Project }
	e.json("GET", "/api/v1/projects", "", 200, &projects)
	if len(projects.Projects) != 1 || projects.Projects[0].Labels["app.kubernetes.io/part-of"] != "payments" {
		t.Errorf("projects: %+v", projects)
	}
	e.json("DELETE", "/api/v1/projects/"+p.ID, "", 204, nil)
	e.json("DELETE", "/api/v1/projects/"+p.ID, "", 404, nil)

	// exports are kubeseek report --format on the evaluation's directory
	// (the fake kubeseek echoes its arguments and the exceptions file)
	type excFile struct {
		Format     string
		Exceptions []struct {
			ID, Scenario, Path, Reason, Expires string
			Match                               *exceptions.Match
		}
	}
	type exported struct {
		Format, Evaluation string
		Args               []string
		File               *excFile `json:"exceptions_file"`
	}
	var ocsf exported
	e.json("GET", "/api/v1/evaluations/"+ev.ID+"/export/ocsf", "", 200, &ocsf)
	if ocsf.Format != "kubeseek.ocsf-export.v1" || ocsf.Evaluation != ev.ID || strings.Join(ocsf.Args, " ") != "--format ocsf" || ocsf.File != nil {
		t.Errorf("ocsf before any exception: %+v", ocsf)
	}
	e.json("GET", "/api/v1/evaluations/"+ev.ID+"/export/asff", "", 400, nil)
	e.json("GET", "/api/v1/evaluations/"+ev.ID+"/export/xml", "", 404, nil)

	// exceptions
	future := time.Now().Add(48 * time.Hour).UTC().Format(time.RFC3339)
	e.json("POST", "/api/v1/exceptions", `{"path_key":"KubeSeek-001/1","reason":"","expires_at":"`+future+`"}`, 400, nil)
	e.json("POST", "/api/v1/exceptions", `{"path_key":"KubeSeek-001/1","reason":"r","expires_at":"2001-01-01T00:00:00Z"}`, 400, nil)
	var x store.Exception
	e.json("POST", "/api/v1/exceptions", `{"path_key":"KubeSeek-001/1","label":"web","reason":"accepted for the demo","expires_at":"`+future+`"}`, 201, &x)
	if x.Status != store.ExceptionPending || x.EffectiveStatus != store.ExceptionPending {
		t.Errorf("new exception: %+v", x)
	}
	e.json("PATCH", "/api/v1/exceptions/"+x.ID, `{"operation":"approve"}`, 200, &x)
	if x.EffectiveStatus != store.ExceptionApproved {
		t.Errorf("approved exception: %+v", x)
	}
	e.json("PATCH", "/api/v1/exceptions/"+x.ID, `{"operation":"approve"}`, 409, nil)
	// an approved exception of a path this evaluation does not have stays out
	var other store.Exception
	e.json("POST", "/api/v1/exceptions", `{"path_key":"KubeSeek-999/1","reason":"elsewhere","expires_at":"`+future+`"}`, 201, &other)
	e.json("PATCH", "/api/v1/exceptions/"+other.ID, `{"operation":"approve"}`, 200, nil)
	const arn = "arn:aws:securityhub:ap-northeast-2:123456789012:product/123456789012/default"
	var asff exported
	e.json("GET", "/api/v1/evaluations/"+ev.ID+"/export/asff?aws_account_id=123456789012&region=ap-northeast-2&product_arn="+arn, "", 200, &asff)
	if want := "--format asff --aws-account-id 123456789012 --aws-region ap-northeast-2 --aws-product-arn " + arn; !strings.HasPrefix(strings.Join(asff.Args, " "), want+" --exceptions ") {
		t.Errorf("asff arguments %q, want %q and the exceptions file", asff.Args, want)
	}
	if f := asff.File; f == nil || f.Format != exceptions.Format || len(f.Exceptions) != 1 || f.Exceptions[0].ID != x.ID ||
		f.Exceptions[0].Scenario != "KubeSeek-001" || f.Exceptions[0].Path != "1" || f.Exceptions[0].Reason != "accepted for the demo" ||
		f.Exceptions[0].Expires != future || f.Exceptions[0].Match != nil {
		t.Errorf("asff exceptions file: %+v", f)
	}
	type acceptance struct {
		State      string
		Exceptions []string
	}
	var list struct {
		Acceptance map[string]acceptance `json:"acceptance"`
	}
	e.json("GET", "/api/v1/evaluations/"+ev.ID+"/paths?value=TRUE", "", 200, &list)
	if a := list.Acceptance["KubeSeek-001/1"]; a.State != "accepted" || len(a.Exceptions) != 1 || a.Exceptions[0] != x.ID {
		t.Errorf("paths acceptance: %+v", list.Acceptance)
	}
	var one struct{ Acceptance *acceptance }
	e.json("GET", "/api/v1/evaluations/"+ev.ID+"/paths/KubeSeek-001/1", "", 200, &one)
	if one.Acceptance == nil || one.Acceptance.State != "accepted" {
		t.Errorf("path acceptance: %+v", one.Acceptance)
	}
	e.json("PATCH", "/api/v1/exceptions/"+x.ID, `{"operation":"revoke"}`, 200, &x)
	e.json("PATCH", "/api/v1/exceptions/"+x.ID, `{"operation":"revoke"}`, 409, nil)
	e.json("PATCH", "/api/v1/exceptions/"+x.ID, `{"operation":"delete"}`, 400, nil)

	// an exception on some connections: conditions are checked, kept, and
	// accept nothing when no connection meets them
	for _, bad := range []string{`{}`, `{"source":{}}`, `{"source":{"name":""}}`, `{"owner":{"name":"x"}}`} {
		e.json("POST", "/api/v1/exceptions", `{"path_key":"KubeSeek-001/1","match":`+bad+`,"reason":"r","expires_at":"`+future+`"}`, 400, nil)
	}
	var y store.Exception
	e.json("POST", "/api/v1/exceptions", `{"path_key":"KubeSeek-001/1","match":{"source":{"namespace":"no-such-ns"}},"reason":"one start only","expires_at":"`+future+`"}`, 201, &y)
	e.json("PATCH", "/api/v1/exceptions/"+y.ID, `{"operation":"approve"}`, 200, &y)
	if y.Match == nil || y.Match.Source == nil || y.Match.Source.Namespace != "no-such-ns" {
		t.Errorf("match not kept: %+v", y)
	}
	list.Acceptance = nil
	e.json("GET", "/api/v1/evaluations/"+ev.ID+"/paths?value=TRUE", "", 200, &list)
	if len(list.Acceptance) != 0 {
		t.Errorf("a condition no connection meets: %+v", list.Acceptance)
	}
	// the revoked exception is gone; the conditioned one goes with its match
	ocsf = exported{}
	e.json("GET", "/api/v1/evaluations/"+ev.ID+"/export/ocsf", "", 200, &ocsf)
	if f := ocsf.File; f == nil || len(f.Exceptions) != 1 || f.Exceptions[0].ID != y.ID || f.Exceptions[0].Match == nil ||
		f.Exceptions[0].Match.Source == nil || f.Exceptions[0].Match.Source.Namespace != "no-such-ns" {
		t.Errorf("ocsf exceptions file: %+v", f)
	}

	// remediations
	e.json("PUT", "/api/v1/remediations", `{"key":"k","status":"MAYBE"}`, 400, nil)
	var r store.Remediation
	e.json("PUT", "/api/v1/remediations", `{"key":"rbac.binding.remove|RBAC_GRANT|ClusterRoleBinding//x","status":"IN_PROGRESS"}`, 200, &r)
	e.json("PUT", "/api/v1/remediations", `{"key":"rbac.binding.remove|RBAC_GRANT|ClusterRoleBinding//x","status":"REPORTED_DONE","note":"done"}`, 200, &r)
	var rems struct{ Remediations []store.Remediation }
	e.json("GET", "/api/v1/remediations", "", 200, &rems)
	if len(rems.Remediations) != 1 || rems.Remediations[0].Status != store.RemediationDone {
		t.Errorf("remediations: %+v", rems)
	}

	if resp, b := e.do("POST", "/api/v1/projects", strings.NewReader(`{"name":"x","namespaces":["a"]}`), "Content-Type", "application/json",
		"Origin", "http://evil.example"); resp.StatusCode != 403 {
		t.Errorf("cross-origin project: %d %s", resp.StatusCode, b)
	}
	_, b := e.do("GET", "/api/v1/audit", nil)
	for _, a := range []string{"project.create", "project.delete", "exception.request", "exception.approve", "exception.revoke", "remediation.update", "export.ocsf"} {
		if !strings.Contains(string(b), a) {
			t.Errorf("audit has no %s: %s", a, b)
		}
	}
}
