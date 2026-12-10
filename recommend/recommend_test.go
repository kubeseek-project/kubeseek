package recommend

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
	"github.com/kubeseek-project/kubeseek/recommend/adapter"
	"github.com/kubeseek-project/kubeseek/recommend/criteria"
	"github.com/kubeseek-project/kubeseek/recommend/policy"
)

// ---- synthetic snapshot ----

type obj struct {
	kind, ns, name, uid string
	labels              map[string]any
	props               map[string]any
	owners              []any
}

func snapshot(objs ...obj) *observation.Snapshot {
	s := &observation.Snapshot{ByUID: map[string]*observation.Resource{}}
	for _, o := range objs {
		r := &observation.Resource{
			Ref:    observation.ResourceRef{Kind: o.kind, Namespace: o.ns, Name: o.name, UID: o.uid},
			Labels: o.labels, Properties: o.props,
			Row: map[string]any{"owner_references": o.owners},
		}
		if r.Labels == nil {
			r.Labels = map[string]any{}
		}
		if r.Properties == nil {
			r.Properties = map[string]any{}
		}
		s.Resources = append(s.Resources, r)
		s.ByUID[o.uid] = r
	}
	return s
}

func sa(ns, name string) map[string]any {
	return map[string]any{"kind": "ServiceAccount", "namespace": ns, "name": name}
}

func rule(groups, resources, verbs []any) map[string]any {
	return map[string]any{"apiGroups": groups, "resources": resources, "verbs": verbs}
}

func fixtureSnapshot() *observation.Snapshot {
	return snapshot(
		obj{kind: "ServiceAccount", ns: "app", name: "web", uid: "sa-web"},
		obj{kind: "ServiceAccount", ns: "app", name: "ops", uid: "sa-ops"},
		obj{kind: "Deployment", ns: "app", name: "web", uid: "dep-web", props: map[string]any{
			"template": map[string]any{"metadata": map[string]any{"labels": map[string]any{"app": "web"}},
				"spec": map[string]any{"serviceAccountName": "web"}}}},
		obj{kind: "ReplicaSet", ns: "app", name: "web-1", uid: "rs-web",
			owners: []any{map[string]any{"kind": "Deployment", "name": "web", "uid": "dep-web", "controller": true}}},
		obj{kind: "Pod", ns: "app", name: "web-1-a", uid: "pod-web", labels: map[string]any{"app": "web"},
			props:  map[string]any{"spec": map[string]any{"serviceAccountName": "web"}},
			owners: []any{map[string]any{"kind": "ReplicaSet", "name": "web-1", "uid": "rs-web", "controller": true}}},
		obj{kind: "Service", ns: "app", name: "web-svc", uid: "svc-web", props: map[string]any{
			"spec": map[string]any{"selector": map[string]any{"app": "web"}}}},
		obj{kind: "Service", ns: "app", name: "headless", uid: "svc-none", props: map[string]any{"spec": map[string]any{}}},
		obj{kind: "Role", ns: "app", name: "editor", uid: "role-editor", props: map[string]any{"rules": []any{
			rule([]any{"apps"}, []any{"deployments"}, []any{"get", "update"}),
			rule([]any{""}, []any{"pods"}, []any{"create"}),
		}}},
		obj{kind: "RoleBinding", ns: "app", name: "rb-web", uid: "rb-web", props: map[string]any{
			"roleRef":  map[string]any{"kind": "Role", "name": "editor"},
			"subjects": []any{sa("app", "web"), sa("app", "ops")}}},
		obj{kind: "RoleBinding", ns: "app", name: "rb-ops", uid: "rb-ops", props: map[string]any{
			"roleRef":  map[string]any{"kind": "Role", "name": "editor"},
			"subjects": []any{sa("app", "ops")}}},
		obj{kind: "ClusterRole", name: "cluster-admin", uid: "cr-admin",
			labels: map[string]any{"kubernetes.io/bootstrapping": "rbac-defaults"},
			props:  map[string]any{"rules": []any{rule([]any{"*"}, []any{"*"}, []any{"*"})}}},
		obj{kind: "ClusterRoleBinding", name: "crb-admin", uid: "crb-admin", props: map[string]any{
			"roleRef":  map[string]any{"kind": "ClusterRole", "name": "cluster-admin"},
			"subjects": []any{sa("app", "ops")}}},
	)
}

// ---- synthetic report ----

func alt(kind, ns, name, uid, subject string, requests ...string) map[string]any {
	reqs := make([]any, len(requests))
	for i, r := range requests {
		reqs[i] = r
	}
	return map[string]any{"kind": "RBAC_GRANT", "fix": "remove_or_narrow_bindings",
		"objects":  []any{map[string]any{"kind": kind, "namespace": ns, "name": name, "uid": uid}},
		"requests": reqs, "detail": map[string]any{"subject": subject}}
}

func tpath(id string, witnesses int64, points ...map[string]any) map[string]any {
	ps := make([]any, len(points))
	for i, p := range points {
		ps[i] = p
	}
	return map[string]any{"id": id, "enumeration_complete": true, "result": map[string]any{"value": true},
		"witness_coverage": map[string]any{"fix_points": map[string]any{"basis": "OBSERVED_WITNESSES",
			"witnesses": witnesses, "untraced_witnesses": int64(0), "omitted_points": int64(0), "points": ps}}}
}

func point(covers int64, alts ...map[string]any) map[string]any {
	as := make([]any, len(alts))
	for i, a := range alts {
		as[i] = a
	}
	return map[string]any{"covers": covers, "alternatives": as}
}

func fixtureReport(t *testing.T) *adapter.Report {
	web := alt("RoleBinding", "app", "rb-web", "rb-web", "system:serviceaccount:app:web", "update apps/deployments in app")
	admin := alt("ClusterRoleBinding", "", "crb-admin", "crb-admin", "system:serviceaccount:app:ops", "delete apps/deployments in app")
	doc := map[string]any{
		"format": "kubeseek.scenario-report.v1", "snapshot_sha256": snapSHA, "supplement_sha256": nil,
		"results": []any{
			map[string]any{"id": "S1", "definition_ref": "builtin:S1", "scenario_sha256": "h1",
				"paths": []any{tpath("p001", 10, point(10, web))}},
			map[string]any{"id": "S2", "definition_ref": "builtin:S2", "scenario_sha256": "changed",
				"paths": []any{tpath("p001", 4, point(3, web), point(1, admin))}},
			map[string]any{"id": "S3", "definition_ref": "builtin:S3", "scenario_sha256": "h3",
				"paths": []any{map[string]any{"id": "p001", "result": map[string]any{"value": false}}}},
		},
	}
	raw, err := wire.Canonical(doc)
	if err != nil {
		t.Fatal(err)
	}
	v, err := wire.Decode(raw, wire.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	rep, err := adapter.Parse(v.(map[string]any))
	if err != nil {
		t.Fatal(err)
	}
	rep.SHA256 = wire.SHA256Hex(raw)
	return rep
}

const (
	snapSHA = "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a"
	critSHA = "c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0"
)

const impactDoc = `format: kubeseek.recommend.impact.v1
policy_version: test/1
status: APPROVED
classes:
  - {key: cluster_control, score: 9, severity: CRITICAL, label: "x"}
  - {key: workload_execution, score: 7, severity: HIGH, label: "y"}
  - {key: node_control, score: 9, severity: CRITICAL, label: "n"}
  - {key: credential_access, score: 7, severity: HIGH, label: "c"}
  - {key: service_control, score: 7, severity: HIGH, label: "s"}
  - {key: limited_read, score: 5, severity: MEDIUM, label: "l"}
  - {key: evidence_deletion, score: 4, severity: MEDIUM, label: "e"}
  - {key: internal_reach, score: 2, severity: LOW, label: "i"}
scenarios:
  - {id: S1, definition_ref: "builtin:S1", scenario_sha256: h1, class: cluster_control, score: 9, basis: "b"}
  - {id: S2, definition_ref: "builtin:S2", scenario_sha256: h2, class: workload_execution, score: 7, basis: "b"}
`

func loadImpact(t *testing.T, doc string) *policy.Impact {
	p := filepath.Join(t.TempDir(), "impact.yaml")
	if err := os.WriteFile(p, []byte(doc), 0o644); err != nil {
		t.Fatal(err)
	}
	im, err := policy.LoadImpact(p)
	if err != nil {
		t.Fatal(err)
	}
	return im
}

func build(t *testing.T, impact string) *Output {
	t.Helper()
	proc, err := policy.LoadProcedures("")
	if err != nil {
		t.Fatal(err)
	}
	ctx := &observation.Context{Snapshot: fixtureSnapshot(), SnapshotSHA: snapSHA}
	out, err := Build(Inputs{Report: fixtureReport(t), Context: ctx, Impact: loadImpact(t, impact), Procedures: proc, clusterScope: true})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

const (
	kWebRemove   = "rbac.binding.remove|RBAC_GRANT|RoleBinding/app/rb-web"
	kWebNarrow   = "rbac.rule.narrow|RBAC_GRANT|RoleBinding/app/rb-web"
	kAdminRemove = "rbac.binding.remove|RBAC_GRANT|ClusterRoleBinding//crb-admin"
	kAdminNarrow = "rbac.rule.narrow|RBAC_GRANT|ClusterRoleBinding//crb-admin"
)

// clusterCriterion is a built-in criterion ranked over every candidate
// (test scope) with the candidates' metrics of the output.
type clusterCriterion struct {
	criteria.Ranked
	CandidateMetrics map[string]map[string]any
}

func criterion(o *Output, id string) clusterCriterion {
	m := map[string]map[string]any{}
	for _, c := range o.Candidates {
		if v, ok := c.Metrics[id]; ok {
			m[c.Key] = v
		}
	}
	return clusterCriterion{Ranked: rankedOf(o.cluster, id), CandidateMetrics: m}
}

func candidateOf(o *Output, key string) CandidateOut {
	for _, c := range o.Candidates {
		if c.Key == key {
			return c
		}
	}
	panic(key)
}

func TestCandidatesAndChanges(t *testing.T) {
	o := build(t, impactDoc)
	if o.Summary.TPaths != 2 || o.Summary.Candidates != 4 || o.Summary.TPathsWithCandidates != 2 {
		t.Fatalf("summary = %+v", o.Summary)
	}
	web := candidateOf(o, kWebRemove)
	ch := web.Changes[0]
	if ch.Mode != "remove_subject" || len(ch.RemovedSubjects) != 1 || ch.RemovedSubjects[0].Name != "web" || ch.RemainingSubjects != 1 {
		t.Fatalf("rb-web removal = %+v", ch)
	}
	if len(web.Paths) != 2 || !web.Paths[0].Cut || web.Paths[1].Cut {
		t.Fatalf("rb-web hits = %+v", web.Paths)
	}
	adm := candidateOf(o, kAdminRemove)
	if adm.Changes[0].Mode != "delete_binding" || !adm.Paths[0].Marginal {
		t.Fatalf("crb-admin = %+v", adm.Candidate)
	}
	nar := candidateOf(o, kWebNarrow)
	nc := nar.Changes[0]
	if nc.Object.Name != "editor" || len(nc.Rules) != 1 || nc.Rules[0].Index != 0 ||
		!reflect.DeepEqual(nc.Rules[0].RemovedVerbs, []string{"update"}) || nc.Rules[0].RemoveRule {
		t.Fatalf("narrow editor = %+v", nc)
	}
	if !has(nar.Limitations, "narrow_not_verified") {
		t.Fatalf("narrow limitations = %v", nar.Limitations)
	}
	an := candidateOf(o, kAdminNarrow)
	if an.Changes[0].Unsupported != "bootstrap_object_reconciled_by_apiserver" {
		t.Fatalf("narrowing cluster-admin must be unsupported: %+v", an.Changes[0])
	}
}

func TestBlockingTiesVariantsAndOrdersByCutPaths(t *testing.T) {
	c := criterion(build(t, impactDoc), criteria.Blocking)
	want := [][]string{{kWebRemove, kWebNarrow}, {kAdminRemove, kAdminNarrow}}
	if !reflect.DeepEqual(c.Tiers, want) {
		t.Fatalf("blocking = %v", c.Tiers)
	}
	m := c.CandidateMetrics[kWebRemove]
	if m["cut_paths"] != 1 || m["path_share"] != 1.75 || m["touched_paths"] != 2 {
		t.Fatalf("metrics = %v", m)
	}
	if c.Selection.Status != "TIED_TOP" || c.Selection.DecidingMetric != "cut_paths" {
		t.Fatalf("selection = %+v", c.Selection)
	}
}

func TestRiskUsesPinnedGrades(t *testing.T) {
	// setting grade first (setting-impact.yaml), then its scope, then the
	// highest pinned path risk of the cut paths
	//   crb-admin removal: */*/* at cluster scope (R-04 and the rest) 9, scope 3
	//   rb-web removal: create pods, update deployments in namespace app,
	//     which has no Pod Security label (privileged Pods not blocked) 9, scope 2
	//   rb-web narrowing: update deployments (R-10, no Pod Security label) 9, scope 2
	//   crb-admin narrowing: delete on */* leaves delete events (R-17) 4
	c := criterion(build(t, impactDoc), criteria.Risk)
	want := [][]string{{kAdminRemove}, {kWebRemove, kWebNarrow}, {kAdminNarrow}}
	if !reflect.DeepEqual(c.Tiers, want) || len(c.Unknown) != 0 {
		t.Fatalf("risk = %v unknown %+v", c.Tiers, c.Unknown)
	}
	if v := c.Values[kWebRemove]; !reflect.DeepEqual(v, []any{int64(9), int64(2), int64(9)}) {
		t.Fatalf("values = %v", v)
	}
	// S2's definition changed: the crb-admin candidates cut no graded path
	m := c.CandidateMetrics[kAdminRemove]
	if m["max_score"] != 0 || !reflect.DeepEqual(m["ungraded"], []string{policy.GradeUnapproved}) || m["setting_class"] != "cluster_control" {
		t.Fatalf("admin metrics = %v", m)
	}
	// an impact table that is not approved leaves the path part at 0; the
	// setting grade still ranks
	c = criterion(build(t, strings.Replace(impactDoc, "status: APPROVED", "status: DRAFT", 1)), criteria.Risk)
	if !reflect.DeepEqual(c.Tiers, want) || c.CandidateMetrics[kWebRemove]["max_score"] != 0 {
		t.Fatalf("draft table: ranked %v", c.Tiers)
	}
}

func TestServiceImpactFollowsSAPodsWorkloadsServices(t *testing.T) {
	c := criterion(build(t, impactDoc), criteria.ServiceImpact)
	want := [][]string{{kAdminRemove}, {kWebRemove}, {kWebNarrow}}
	if !reflect.DeepEqual(c.Tiers, want) {
		t.Fatalf("service = %v", c.Tiers)
	}
	m := c.CandidateMetrics[kWebRemove]
	if m["services"] != 1 || m["workloads"] != 1 || m["pods"] != 1 || m["subjects"] != 1 || m["removed_verbs"] != 3 {
		t.Fatalf("rb-web metrics = %v", m)
	}
	if got := m["workload_names"].([]string); !reflect.DeepEqual(got, []string{"Deployment app/web"}) {
		t.Fatalf("workloads = %v", got)
	}
	// narrowing the shared Role reaches every subject bound to it
	if n := c.CandidateMetrics[kWebNarrow]; n["subjects"] != 2 || n["removed_verbs"] != 1 {
		t.Fatalf("narrow metrics = %v", n)
	}
	if len(c.Unknown) != 1 || c.Unknown[0].Key != kAdminNarrow {
		t.Fatalf("unknown = %+v", c.Unknown)
	}
}

func TestEaseGrades(t *testing.T) {
	c := criterion(build(t, impactDoc), criteria.Ease)
	want := [][]string{{kWebRemove, kWebNarrow}, {kAdminRemove}}
	if !reflect.DeepEqual(c.Tiers, want) {
		t.Fatalf("ease = %v", c.Tiers)
	}
	if g := c.CandidateMetrics[kAdminRemove]["grade"]; g != "COMPLEX" {
		t.Fatalf("delete grade = %v", g)
	}
	if g := c.CandidateMetrics[kWebRemove]["grade"]; g != "SIMPLE" {
		t.Fatalf("subject removal grade = %v", g)
	}
}

func TestPathResultsRankOnlyThePathsCandidates(t *testing.T) {
	o := build(t, impactDoc)
	var s2 PathResult
	for _, p := range o.PathResults {
		if p.PathID == "S2/p001" {
			s2 = p
		}
	}
	if len(s2.CandidateKeys) != 4 {
		t.Fatalf("S2 candidates = %v", s2.CandidateKeys)
	}
	c := rankedOf(s2.Criteria, criteria.Blocking)
	if c.Metrics[0] != "cuts_this_path" || !reflect.DeepEqual(c.Tiers[0], []string{kWebRemove, kWebNarrow}) {
		t.Fatalf("S2 blocking = %v %v", c.Metrics, c.Tiers)
	}
	for _, p := range o.PathResults {
		if p.PathID == "S1/p001" && len(p.CandidateKeys) != 2 {
			t.Fatalf("S1 candidates = %v", p.CandidateKeys)
		}
	}
}

func TestBindingMismatchIsRejected(t *testing.T) {
	proc, _ := policy.LoadProcedures("")
	ctx := &observation.Context{Snapshot: fixtureSnapshot(), SnapshotSHA: "other"}
	_, err := Build(Inputs{Report: fixtureReport(t), Context: ctx, Impact: loadImpact(t, impactDoc), Procedures: proc})
	if !errors.Is(err, ErrBinding) {
		t.Fatalf("err = %v", err)
	}
	ctx = &observation.Context{Snapshot: fixtureSnapshot(), SnapshotSHA: snapSHA, SupplementSHA: "sup"}
	if _, err := Build(Inputs{Report: fixtureReport(t), Context: ctx, Impact: loadImpact(t, impactDoc), Procedures: proc}); !errors.Is(err, ErrBinding) {
		t.Fatalf("supplement mismatch: err = %v", err)
	}
}

func TestOutputRanksPerPathOnly(t *testing.T) {
	proc, _ := policy.LoadProcedures("")
	ctx := &observation.Context{Snapshot: fixtureSnapshot(), SnapshotSHA: snapSHA}
	o, err := Build(Inputs{Report: fixtureReport(t), Context: ctx, Impact: loadImpact(t, impactDoc), Procedures: proc})
	if err != nil {
		t.Fatal(err)
	}
	if o.cluster != nil || o.Selected != nil {
		t.Fatalf("cluster ranking %d, selected %v", len(o.cluster), o.Selected)
	}
	raw := string(encode(t, o))
	if !strings.Contains(raw, `"selected_criterion":null`) {
		t.Fatalf("selected_criterion not null")
	}
	ids := []string{}
	for _, c := range o.Criteria {
		ids = append(ids, c.Criterion)
	}
	if !reflect.DeepEqual(ids, []string{"RISK", "SERVICE_IMPACT", "BLOCKING_EFFECT", "EASE"}) {
		t.Fatalf("criteria = %v", ids)
	}
	// every path is ranked by the four criteria over its own candidates
	for _, p := range o.PathResults {
		if len(p.Criteria) != 4 {
			t.Fatalf("%s has %d criteria", p.PathID, len(p.Criteria))
		}
	}
	// the built-in metrics moved to the candidates
	if m := candidateOf(o, kWebRemove).Metrics; m["EASE"]["grade"] != "SIMPLE" || m["BLOCKING_EFFECT"] == nil {
		t.Fatalf("web remove metrics = %v", m)
	}
}

func TestPathImpactIsTheScenarioGrade(t *testing.T) {
	o := build(t, impactDoc)
	seen := map[string]PathImpact{}
	for _, p := range o.PathResults {
		seen[p.ScenarioID] = p.Impact
	}
	if g := seen["S1"]; g.Score == nil || g.Severity == "" || g.Class == "" || g.Label == "" || g.Reason != "" {
		t.Fatalf("S1 impact = %+v", g)
	}
	// S2's definition changed since approval: no score, the reason instead
	if g := seen["S2"]; g.Score != nil || g.Reason != policy.GradeUnapproved {
		t.Fatalf("S2 impact = %+v", g)
	}
	if o.Limitations[policy.GradeUnapproved] == "" {
		t.Fatal("reason not explained in limitation_notes")
	}
	// a draft table grades nothing
	d := build(t, strings.Replace(impactDoc, "status: APPROVED", "status: DRAFT", 1))
	for _, p := range d.PathResults {
		if p.Impact.Score != nil || p.Impact.Reason != policy.GradeTableNotApproved {
			t.Fatalf("%s draft impact = %+v", p.PathID, p.Impact)
		}
	}
	raw := string(encode(t, d))
	if !strings.Contains(raw, `"impact":{"score":null,"reason":"impact_table_not_approved"}`) {
		t.Fatal("ungraded impact not encoded as score null with a reason")
	}
}

func TestSelectCriterion(t *testing.T) {
	proc, _ := policy.LoadProcedures("")
	ctx := &observation.Context{Snapshot: fixtureSnapshot(), SnapshotSHA: snapSHA}
	in := Inputs{Report: fixtureReport(t), Context: ctx, Impact: loadImpact(t, impactDoc), Procedures: proc, Select: "SERVICE_IMPACT"}
	o, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	if o.Selected != "SERVICE_IMPACT" {
		t.Fatalf("selected = %v", o.Selected)
	}
	if err := ValidateJSON(encode(t, o)); err != nil {
		t.Fatal(err)
	}
	if err := CheckReferences(o); err != nil {
		t.Fatal(err)
	}
	// a user criterion can be selected when its file was given
	cs, err := parseCriteria(t, criteriaDoc)
	if err != nil {
		t.Fatal(err)
	}
	cs.SHA256 = critSHA
	in.Custom, in.Select = cs, "custom-lex"
	if o, err = Build(in); err != nil || o.Selected != "custom-lex" {
		t.Fatalf("user criterion: %v %v", o, err)
	}
	in.Custom, in.Select = nil, "custom-lex"
	if _, err := Build(in); !errors.Is(err, ErrSelect) {
		t.Fatalf("unknown criterion: err = %v", err)
	}
}

func TestEmbeddedPoliciesLoad(t *testing.T) {
	im, err := policy.LoadImpact("")
	if err != nil {
		t.Fatal(err)
	}
	if im.Status != "APPROVED" || len(im.Scenarios) != 60 {
		t.Fatalf("impact: status %s, %d rows", im.Status, len(im.Scenarios))
	}
	if _, err := policy.LoadProcedures(""); err != nil {
		t.Fatal(err)
	}
}

func has(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}
