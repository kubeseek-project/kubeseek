package recommend

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
	"github.com/kubeseek-project/kubeseek/recommend/adapter"
	"github.com/kubeseek-project/kubeseek/recommend/candidate"
	"github.com/kubeseek-project/kubeseek/recommend/criteria"
	"github.com/kubeseek-project/kubeseek/recommend/policy"
)

// Fix points v1 (contracts/report/fix-points-v1.json): the points the greedy
// cut did not pick, enabler keys and TOKEN_EXPOSURE.

func tokenSnapshot() *observation.Snapshot {
	tmpl := func(app string, extra map[string]any) map[string]any {
		spec := map[string]any{"serviceAccountName": "web"}
		for k, v := range extra {
			spec[k] = v
		}
		return map[string]any{"template": map[string]any{"metadata": map[string]any{"labels": map[string]any{"app": app}}, "spec": spec}}
	}
	podSpec := func(extra map[string]any) map[string]any {
		spec := map[string]any{"serviceAccountName": "web"}
		for k, v := range extra {
			spec[k] = v
		}
		return map[string]any{"spec": spec}
	}
	return snapshot(
		obj{kind: "ServiceAccount", ns: "app", name: "web", uid: "sa-web"},
		obj{kind: "Deployment", ns: "app", name: "web", uid: "dep-web", props: tmpl("web", nil)},
		obj{kind: "ReplicaSet", ns: "app", name: "web-1", uid: "rs-web",
			owners: []any{map[string]any{"kind": "Deployment", "name": "web", "uid": "dep-web", "controller": true}}},
		obj{kind: "Pod", ns: "app", name: "web-1-a", uid: "pod-web", labels: map[string]any{"app": "web"}, props: podSpec(nil),
			owners: []any{map[string]any{"kind": "ReplicaSet", "name": "web-1", "uid": "rs-web", "controller": true}}},
		// another workload of the same ServiceAccount, field unset
		obj{kind: "Deployment", ns: "app", name: "worker", uid: "dep-worker", props: tmpl("worker", nil)},
		obj{kind: "Pod", ns: "app", name: "worker-x", uid: "pod-worker", labels: map[string]any{"app": "worker"}, props: podSpec(nil),
			owners: []any{map[string]any{"kind": "Deployment", "name": "worker", "uid": "dep-worker", "controller": true}}},
		// a Pod that writes true keeps its token whatever the ServiceAccount says
		obj{kind: "Pod", ns: "app", name: "cli", uid: "pod-cli", props: podSpec(map[string]any{"automountServiceAccountToken": true})},
		obj{kind: "Service", ns: "app", name: "web-svc", uid: "svc-web", props: map[string]any{
			"spec": map[string]any{"selector": map[string]any{"app": "web"}}}},
		obj{kind: "Role", ns: "app", name: "editor", uid: "role-editor", props: map[string]any{"rules": []any{
			rule([]any{""}, []any{"secrets"}, []any{"get"}),
		}}},
		obj{kind: "RoleBinding", ns: "app", name: "rb-web", uid: "rb-web", props: map[string]any{
			"roleRef":  map[string]any{"kind": "Role", "name": "editor"},
			"subjects": []any{sa("app", "web")}}},
	)
}

func dimOf(examples ...any) map[string]any {
	return map[string]any{"count": int64(len(examples)), "examples": examples, "more": false}
}

// v1Point is a fix point of the v1 contract; order 0 is a point the cut did
// not pick.
func v1Point(covers, total int64, order int64, alts ...map[string]any) map[string]any {
	as := make([]any, len(alts))
	for i, a := range alts {
		as[i] = a
	}
	var co any
	if order > 0 {
		co = order
	}
	return map[string]any{"covers": covers, "covers_total": total, "cut_order": co, "alternatives": as,
		"starts": dimOf("Pod app/web-1-a"), "attacker_choices": map[string]any{}, "example_lineage": nil}
}

func v1Path(id string, witnesses, cutPoints int64, points ...map[string]any) map[string]any {
	ps := make([]any, len(points))
	for i, p := range points {
		ps[i] = p
	}
	return map[string]any{"id": id, "enumeration_complete": true, "result": map[string]any{"value": true},
		"witness_coverage": map[string]any{"fix_points": map[string]any{"basis": "OBSERVED_WITNESSES",
			"witnesses": witnesses, "untraced_witnesses": int64(0), "omitted_points": int64(0), "cut_points": cutPoints,
			"without_enabler": nil, "points": ps}}}
}

func rbacV1() map[string]any {
	binding := ref("RoleBinding", "app", "rb-web", "rb-web")
	return map[string]any{"kind": "RBAC_GRANT", "key": "RBAC_GRANT|RoleBinding/app/rb-web", "fix": "remove_or_narrow_bindings",
		"objects": []any{binding}, "requests": []any{"get secrets in app"},
		"detail": map[string]any{"subject": "system:serviceaccount:app:web", "grants": []any{map[string]any{
			"binding": binding, "role": ref("Role", "app", "editor", "role-editor"),
			"rule": rule([]any{""}, []any{"secrets"}, []any{"get"})}}}}
}

func tokenV1(object map[string]any) map[string]any {
	return map[string]any{"kind": "TOKEN_EXPOSURE", "fix": "disable_automount",
		"key":     "TOKEN_EXPOSURE|" + object["kind"].(string) + "/" + object["namespace"].(string) + "/" + object["name"].(string),
		"objects": []any{object}, "requests": []any{"token of Pod app/web-1-a (volume kube-api-access-abcde)"},
		"detail": map[string]any{"pod": ref("Pod", "app", "web-1-a", "pod-web"), "service_account": ref("ServiceAccount", "app", "web", "sa-web"),
			"volume": "kube-api-access-abcde", "governed_by": "default", "pod_spec_value": nil, "service_account_value": nil}}
}

func tokenDoc() map[string]any {
	dep := tokenV1(ref("Deployment", "app", "web", "dep-web"))
	sacc := tokenV1(ref("ServiceAccount", "app", "web", "sa-web"))
	return map[string]any{
		"format": "kubeseek.scenario-report.v1", "snapshot_sha256": snapSHA, "supplement_sha256": nil,
		"results": []any{map[string]any{"id": "S1", "definition_ref": "builtin:S1", "scenario_sha256": "h1",
			"paths": []any{
				// the binding cuts all ten; the token rests six of them and the
				// greedy cut does not pick it
				v1Path("p001", 10, 1, v1Point(10, 10, 1, rbacV1()), v1Point(0, 6, 0, dep, sacc)),
				// only the token: the cut's one point
				v1Path("p002", 4, 1, v1Point(4, 4, 1, dep, sacc)),
			}}},
	}
}

func parseV1(t *testing.T, doc map[string]any) (*adapter.Report, error) {
	t.Helper()
	raw, err := wire.Canonical(doc)
	if err != nil {
		t.Fatal(err)
	}
	v, err := wire.Decode(raw, wire.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	rep, err := adapter.Parse(v.(map[string]any))
	if rep != nil {
		rep.SHA256 = wire.SHA256Hex(raw)
	}
	return rep, err
}

func buildToken(t *testing.T) *Output {
	t.Helper()
	rep, err := parseV1(t, tokenDoc())
	if err != nil {
		t.Fatal(err)
	}
	proc, err := policy.LoadProcedures("")
	if err != nil {
		t.Fatal(err)
	}
	ctx := &observation.Context{Snapshot: tokenSnapshot(), SnapshotSHA: snapSHA}
	out, err := Build(Inputs{Report: rep, Context: ctx, Impact: loadImpact(t, impactDoc), Procedures: proc, clusterScope: true})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

const (
	kTokDep = "serviceaccount.automount|TOKEN_EXPOSURE|Deployment/app/web"
	kTokSA  = "serviceaccount.automount|TOKEN_EXPOSURE|ServiceAccount/app/web"
)

func TestV1FixPointsAreRead(t *testing.T) {
	rep, err := parseV1(t, tokenDoc())
	if err != nil {
		t.Fatal(err)
	}
	p := rep.Paths[0]
	if p.Legacy || p.CutPoints != 1 || len(p.Points) != 2 {
		t.Fatalf("path = %+v", p)
	}
	if pt := p.Points[1]; pt.Covers != 0 || pt.CoversTotal != 6 || pt.CutOrder != 0 || len(pt.Alternatives) != 2 {
		t.Fatalf("unpicked point = %+v", pt)
	}
	a := p.Points[1].Alternatives[1]
	if a.EngineKey != "TOKEN_EXPOSURE|ServiceAccount/app/web" || a.ServiceAccount == nil || a.ServiceAccount.Name != "web" ||
		a.TokenPod == nil || a.TokenPod.Name != "web-1-a" || a.Volume != "kube-api-access-abcde" || a.GovernedBy != "default" {
		t.Fatalf("token alternative = %+v", a)
	}
	if !p.CutAlone(p.Points[0]) || p.CutAlone(p.Points[1]) {
		t.Fatal("cut alone")
	}
}

func TestV1FixPointsAreCheckedByTheContract(t *testing.T) {
	cases := map[string]func(fp map[string]any){
		"unknown kind": func(fp map[string]any) {
			fp["points"].([]any)[0].(map[string]any)["alternatives"].([]any)[0].(map[string]any)["kind"] = "FOOTHOLD"
		},
		"unpicked point with covers": func(fp map[string]any) {
			fp["points"].([]any)[1].(map[string]any)["covers"] = int64(2)
		},
		"token without volume": func(fp map[string]any) {
			alt := fp["points"].([]any)[1].(map[string]any)["alternatives"].([]any)[0].(map[string]any)
			delete(alt["detail"].(map[string]any), "volume")
		},
		"key of another kind": func(fp map[string]any) {
			fp["points"].([]any)[1].(map[string]any)["alternatives"].([]any)[0].(map[string]any)["key"] = "RBAC_GRANT|Deployment/app/web"
		},
	}
	for name, mutate := range cases {
		doc := tokenDoc()
		res := doc["results"].([]any)[0].(map[string]any)
		fp := res["paths"].([]any)[0].(map[string]any)["witness_coverage"].(map[string]any)["fix_points"].(map[string]any)
		mutate(fp)
		if _, err := parseV1(t, doc); err == nil || !strings.Contains(err.Error(), "report_invalid") {
			t.Fatalf("%s: err = %v", name, err)
		}
	}
}

func TestUnpickedPointIsACandidate(t *testing.T) {
	o := buildToken(t)
	if o.Summary.Candidates != 4 {
		t.Fatalf("candidates = %d", o.Summary.Candidates)
	}
	dep := candidateOf(o, kTokDep)
	byPath := map[string]candidate.PathHit{}
	for _, h := range dep.Paths {
		byPath[h.PathID] = h
	}
	// p001: rests six of ten witnesses alone, not in the cut
	if h := byPath["S1/p001"]; h.Covers != 6 || h.Cut || h.CutOrder != nil || h.Marginal {
		t.Fatalf("p001 hit = %+v", h)
	}
	if h := byPath["S1/p002"]; h.Covers != 4 || !h.Cut || h.CutOrder == nil || *h.CutOrder != 1 {
		t.Fatalf("p002 hit = %+v", h)
	}
	if has(dep.Limitations, candidate.LimitMarginalCovers) {
		t.Fatal("marginal limitation on a v1 report")
	}
	for _, pr := range o.PathResults {
		want := map[string][2]int64{"S1/p001": {2, 1}, "S1/p002": {1, 1}}[pr.PathID]
		if int64(pr.Points) != want[0] || pr.CutPoints != want[1] {
			t.Fatalf("%s points = %d cut_points = %d", pr.PathID, pr.Points, pr.CutPoints)
		}
	}
	// inside p001 the binding cuts the path, the token only part of it
	b := criterion(o, criteria.Blocking)
	if m := b.CandidateMetrics[kTokDep]; m["cut_paths"] != 1 || m["touched_paths"] != 2 {
		t.Fatalf("token blocking = %v", m)
	}
}

func TestTokenCandidates(t *testing.T) {
	o := buildToken(t)
	dep, sacc := candidateOf(o, kTokDep), candidateOf(o, kTokSA)
	if dep.Family != candidate.FamilyAutomount || dep.FixKind != "TOKEN_EXPOSURE" || dep.Fix != "disable_automount" {
		t.Fatalf("dep = %+v", dep.Candidate)
	}
	if len(dep.Changes) != 1 || dep.Changes[0].Mode != "edit_pod_template" || !dep.Changes[0].Observed ||
		!reflect.DeepEqual(dep.Changes[0].Settings, []string{candidate.AutomountSetting}) {
		t.Fatalf("dep changes = %+v", dep.Changes)
	}
	if len(sacc.Changes) != 1 || sacc.Changes[0].Mode != "edit_service_account" ||
		!has(sacc.Limitations, candidate.LimitExistingPodsKeepToken) {
		t.Fatalf("sa = %+v", sacc.Candidate)
	}
	for _, c := range []CandidateOut{dep, sacc} {
		if !has(c.Limitations, candidate.LimitWorkloadFunction) {
			t.Fatalf("%s: workload function limitation missing", c.Key)
		}
		if !strings.Contains(c.Description, "토큰 자동 마운트 끄기") {
			t.Fatalf("description = %q", c.Description)
		}
	}
	if !strings.Contains(sacc.Description, "다시 만들기") {
		t.Fatalf("sa description = %q", sacc.Description)
	}

	svc := criterion(o, criteria.ServiceImpact)
	if m := svc.CandidateMetrics[kTokDep]; m["workloads"] != 1 || m["pods"] != 1 || m["restarted_pods"] != 1 ||
		m["services"] != 1 || m["service_accounts"] != 1 || m["subjects"] != 0 {
		t.Fatalf("dep impact = %v", m)
	}
	// the ServiceAccount reaches both workloads; the Pod writing true is left
	if m := svc.CandidateMetrics[kTokSA]; m["workloads"] != 2 || m["pods"] != 2 || m["restarted_pods"] != 2 ||
		!reflect.DeepEqual(m["workload_names"], []string{"Deployment app/web", "Deployment app/worker"}) {
		t.Fatalf("sa impact = %v", m)
	}

	ease := criterion(o, criteria.Ease)
	if m := ease.CandidateMetrics[kTokDep]; m["grade"] != "MODERATE" || m["changes"] != 1 || m["steps"] != 7 {
		t.Fatalf("dep ease = %v", m)
	}
	// remaking the Pods is a task of its own
	if m := ease.CandidateMetrics[kTokSA]; m["grade"] != "MODERATE" || m["changes"] != 2 {
		t.Fatalf("sa ease = %v", m)
	}
}

func TestTokenOutputMeetsContract(t *testing.T) {
	o := buildToken(t)
	if err := CheckReferences(o); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(o)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateJSON(raw); err != nil {
		t.Fatal(err)
	}
	if _, ok := o.Limitations[candidate.LimitExistingPodsKeepToken]; !ok {
		t.Fatal("limitation note missing")
	}
}
