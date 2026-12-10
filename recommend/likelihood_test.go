package recommend

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
	"github.com/kubeseek-project/kubeseek/recommend/adapter"
	"github.com/kubeseek-project/kubeseek/recommend/criteria"
	"github.com/kubeseek-project/kubeseek/recommend/likelihood"
	"github.com/kubeseek-project/kubeseek/recommend/policy"
)

// ---- witnesses ----

func podRef(ns, name, uid string) map[string]any {
	return map[string]any{"apiVersion": "v1", "kind": "Pod", "namespace": ns, "name": name, "uid": uid}
}

// witness is one T candidate: entry, steps (scopes s01..sNN, some repeated)
// and assumptions (one repeated, to check they are counted once).
func witness(lineage string, entry map[string]any, steps int, assumptions ...string) map[string]any {
	var calcs []any
	for i := 1; i <= steps; i++ {
		s := "p001/s" + string(rune('0'+i/10)) + string(rune('0'+i%10))
		calcs = append(calcs, map[string]any{"operation": "rbac.allowed", "scope": s}, map[string]any{"operation": "api.reachable", "scope": s})
	}
	var uses []any
	for _, a := range assumptions {
		uses = append(uses, map[string]any{"assumption": a, "kind": "APPROVED_MODEL_ASSUMPTION"}, map[string]any{"assumption": a, "kind": "APPROVED_MODEL_ASSUMPTION"})
	}
	return map[string]any{"lineage_id": lineage, "result": map[string]any{"value": true},
		"choices": map[string]any{"entry": entry}, "trace": map[string]any{"calculations": calcs}, "assumption_uses": uses}
}

func tokenEntry(pod map[string]any, state string) map[string]any {
	auth := map[string]any{"kind": "SERVICEACCOUNT_TOKEN", "state": state}
	if pod != nil {
		auth["source_pod_ref"] = pod
	}
	return map[string]any{"operator": map[string]any{"kind": "ServiceAccount", "authentication": auth},
		"source": map[string]any{"kind": "EXTERNAL"}}
}

func execEntry(pod map[string]any) map[string]any {
	return map[string]any{"execution": map[string]any{"network_position": map[string]any{"kind": "POD_NETWORK", "pod_ref": pod}}}
}

func withCandidates(p map[string]any, ws ...map[string]any) map[string]any {
	cs := []any{map[string]any{"lineage_id": "F", "result": map[string]any{"value": false}}}
	for _, w := range ws {
		cs = append(cs, w)
	}
	p["candidates"] = cs
	return p
}

func parseDoc(t *testing.T, doc map[string]any) *adapter.Report {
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
	if err != nil {
		t.Fatal(err)
	}
	rep.SHA256 = wire.SHA256Hex(raw)
	return rep
}

// likelyReport: S1/p001 has an in-cluster Pod witness (2 steps, 1
// assumption: 2+3+3 = 8) and an unresolved-credential witness (1+3+3 = 7);
// S2/p001 (definition changed) has a 6-step, 4-assumption witness
// (2+1+1 = 4); S4/p001 has no witness detail.
func likelyReport(t *testing.T) *adapter.Report {
	web := alt("RoleBinding", "app", "rb-web", "rb-web", "system:serviceaccount:app:web", "update apps/deployments in app")
	admin := alt("ClusterRoleBinding", "", "crb-admin", "crb-admin", "system:serviceaccount:app:ops", "delete apps/deployments in app")
	pod := podRef("app", "web-1-a", "pod-web")
	return parseDoc(t, map[string]any{
		"format": "kubeseek.scenario-report.v1", "snapshot_sha256": snapSHA, "supplement_sha256": nil,
		"results": []any{
			map[string]any{"id": "S1", "definition_ref": "builtin:S1", "scenario_sha256": "h1",
				"paths": []any{withCandidates(tpath("p001", 10, point(10, web)),
					witness("L-unresolved", tokenEntry(nil, "UNRESOLVED"), 1),
					witness("L-pod", tokenEntry(pod, "OBSERVED"), 2, "ASSUMED_ADMISSION_ALLOW"))}},
			map[string]any{"id": "S2", "definition_ref": "builtin:S2", "scenario_sha256": "changed",
				"paths": []any{withCandidates(tpath("p001", 4, point(3, web), point(1, admin)),
					witness("L-long", execEntry(pod), 6, "A1", "A2", "A3", "A4"))}},
			map[string]any{"id": "S4", "definition_ref": "builtin:S4", "scenario_sha256": "h4",
				"paths": []any{tpath("p001", 2, point(2, admin))}},
		},
	})
}

func loadLikelihood(t *testing.T, edit func(string) string) *policy.Likelihood {
	t.Helper()
	l, err := policy.LoadLikelihood("")
	if err != nil {
		t.Fatal(err)
	}
	if edit == nil {
		return l
	}
	raw, err := os.ReadFile(filepath.Join("policy", "likelihood.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "likelihood.yaml")
	if err := os.WriteFile(p, []byte(edit(string(raw))), 0o644); err != nil {
		t.Fatal(err)
	}
	if l, err = policy.LoadLikelihood(p); err != nil {
		t.Fatal(err)
	}
	return l
}

func buildLikely(t *testing.T, snap *observation.Snapshot, rep *adapter.Report, lk *policy.Likelihood) *Output {
	t.Helper()
	proc, err := policy.LoadProcedures("")
	if err != nil {
		t.Fatal(err)
	}
	ctx := &observation.Context{Snapshot: snap, SnapshotSHA: snapSHA}
	out, err := Build(Inputs{Report: rep, Context: ctx, Impact: loadImpact(t, impactDoc), Procedures: proc, Likelihood: lk})
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckReferences(out); err != nil {
		t.Fatal(err)
	}
	if err := ValidateJSON(encode(t, out)); err != nil {
		t.Fatal(err)
	}
	return out
}

func pathOf(o *Output, id string) PathResult {
	for _, p := range o.PathResults {
		if p.PathID == id {
			return p
		}
	}
	return PathResult{}
}

func TestRoutesAreReadFromTWitnesses(t *testing.T) {
	rep := likelyReport(t)
	rs := rep.Paths[0].Routes
	if len(rs) != 2 {
		t.Fatalf("routes = %+v (the F candidate must be skipped)", rs)
	}
	if rs[1].LineageID != "L-pod" || rs[1].Steps != 2 || !reflect.DeepEqual(rs[1].Assumptions, []string{"ASSUMED_ADMISSION_ALLOW"}) {
		t.Fatalf("pod route = %+v", rs[1])
	}
	if e := rs[1].Entry; !e.Operator || e.AuthState != "OBSERVED" || e.SourceKind != "EXTERNAL" || e.Pod == nil || e.Pod.Name != "web-1-a" {
		t.Fatalf("pod entry = %+v", e)
	}
	if rs[0].Entry.Pod != nil || rs[0].Entry.AuthState != "UNRESOLVED" {
		t.Fatalf("unresolved entry = %+v", rs[0].Entry)
	}
	if len(rep.Paths[2].Routes) != 0 {
		t.Fatalf("S4 routes = %+v", rep.Paths[2].Routes)
	}
}

func TestPathLikelihoodTakesTheEasiestWitness(t *testing.T) {
	o := buildLikely(t, fixtureSnapshot(), likelyReport(t), loadLikelihood(t, nil))
	s1 := pathOf(o, "S1/p001")
	l := s1.Likelihood
	if l.Score == nil || *l.Score != 8 || l.Level != "HIGH" || l.BasisLineage != "L-pod" || l.Reason != "" {
		t.Fatalf("S1 likelihood = %+v", l)
	}
	f := l.Factors
	if f.Entry.Class != policy.EntryClusterPod || f.Entry.Level != 2 || f.Entry.Start != "app/web-1-a" || f.Entry.Exposure != "" ||
		*f.Steps.Count != 2 || f.Steps.Level != 3 || *f.Assumptions.Count != 1 || f.Assumptions.Level != 3 {
		t.Fatalf("S1 factors = %+v", f)
	}
	if r := s1.Risk; r.Score == nil || *r.Score != 72 || r.Basis != criteria.RiskBasisImpactTimesLikelihood || *r.Impact != 9 || *r.Likelihood != 8 {
		t.Fatalf("S1 risk = %+v", s1.Risk)
	}
	// S2: likelihood 2+1+1 = 4 LOW, but its impact is unapproved, so no risk
	s2 := pathOf(o, "S2/p001")
	if s2.Likelihood.Score == nil || *s2.Likelihood.Score != 4 || s2.Likelihood.Level != "LOW" {
		t.Fatalf("S2 likelihood = %+v", s2.Likelihood)
	}
	if s2.Risk.Score != nil || s2.Risk.Reason != policy.GradeUnapproved || s2.Risk.Impact != nil {
		t.Fatalf("S2 risk = %+v", s2.Risk)
	}
	// S4 is not in the impact table and has no witness detail
	s4 := pathOf(o, "S4/p001")
	if s4.Likelihood.Score != nil || s4.Likelihood.Reason != likelihood.NoRouteDetail || s4.Risk.Reason != policy.GradeNotInTable {
		t.Fatalf("S4 = %+v %+v", s4.Likelihood, s4.Risk)
	}
	if o.Policy.LikelihoodStatus != "APPROVED" || o.Policy.LikelihoodVersion != "kubeseek-likelihood/1.0" {
		t.Fatalf("policy = %+v", o.Policy)
	}
	for _, code := range []string{likelihood.NoRouteDetail, "likelihood_is_policy_judgement"} {
		if o.Limitations[code] == "" {
			t.Fatalf("%s not explained", code)
		}
	}
}

func TestEntryClasses(t *testing.T) {
	lk := loadLikelihood(t, nil)
	score := func(snap *observation.Snapshot, entry map[string]any) (int, likelihood.Factor) {
		t.Helper()
		rep := parseDoc(t, map[string]any{
			"format": "kubeseek.scenario-report.v1", "snapshot_sha256": snapSHA, "supplement_sha256": nil,
			"results": []any{map[string]any{"id": "S1", "definition_ref": "builtin:S1", "scenario_sha256": "h1",
				"paths": []any{withCandidates(tpath("p001", 1, point(1, alt("RoleBinding", "app", "rb-web", "rb-web", "system:serviceaccount:app:web", "update apps/deployments in app"))),
					witness("L", entry, 3, "A1", "A2"))}}}})
		l := buildLikely(t, snap, rep, lk).PathResults[0].Likelihood
		if l.Score == nil {
			t.Fatalf("no likelihood: %+v", l)
		}
		return *l.Score, l.Factors.Entry
	}
	pod := podRef("app", "web-1-a", "pod-web")
	withSvc := func(spec map[string]any, extra ...obj) *observation.Snapshot {
		s := fixtureSnapshot()
		for _, r := range s.Resources {
			if r.Ref.Name == "web-svc" {
				r.Properties["spec"] = spec
			}
		}
		for _, o := range extra {
			s.Resources = append(s.Resources, snapshot(o).Resources[0])
		}
		return s
	}
	sel := map[string]any{"app": "web"}
	ingress := obj{kind: "Ingress", ns: "app", name: "web-in", uid: "ing", props: map[string]any{"spec": map[string]any{
		"rules": []any{map[string]any{"http": map[string]any{"paths": []any{map[string]any{"backend": map[string]any{
			"service": map[string]any{"name": "web-svc"}}}}}}}}}}
	cp := fixtureSnapshot()
	for _, r := range cp.Resources {
		if r.Ref.Name == "web-1-a" {
			r.Labels["tier"] = "control-plane"
		}
	}
	anonymous := map[string]any{"operator": map[string]any{"kind": "User", "authentication": map[string]any{"kind": "ANONYMOUS", "state": "ENABLED"}},
		"source": map[string]any{"kind": "EXTERNAL"}}
	node := map[string]any{"operator": map[string]any{"kind": "User", "authentication": map[string]any{"kind": "NODE_CLIENT_CREDENTIAL", "state": "OBSERVED", "source_pod_ref": pod}}}
	cases := []struct {
		name     string
		snap     *observation.Snapshot
		entry    map[string]any
		class    string
		score    int
		exposure string
	}{
		{"cluster pod", fixtureSnapshot(), execEntry(pod), policy.EntryClusterPod, 2 + 2 + 2, ""},
		{"node port", withSvc(map[string]any{"type": "NodePort", "selector": sel}), execEntry(pod), policy.EntryExposedPod, 3 + 2 + 2, "Service app/web-svc NodePort"},
		{"load balancer", withSvc(map[string]any{"type": "LoadBalancer", "selector": sel}), tokenEntry(pod, "OBSERVED"), policy.EntryExposedPod, 7, "Service app/web-svc LoadBalancer"},
		{"external ips", withSvc(map[string]any{"selector": sel, "externalIPs": []any{"203.0.113.1"}}), execEntry(pod), policy.EntryExposedPod, 7, "Service app/web-svc externalIPs"},
		{"ingress", withSvc(map[string]any{"type": "ClusterIP", "selector": sel}, ingress), execEntry(pod), policy.EntryExposedPod, 7, "Ingress app/web-in -> Service web-svc"},
		{"control plane", cp, execEntry(pod), policy.EntryControlPlane, 1 + 2 + 2, ""},
		{"node credential", fixtureSnapshot(), node, policy.EntryNodeCred, 5, ""},
		{"unresolved", fixtureSnapshot(), tokenEntry(nil, "UNRESOLVED"), policy.EntryUnresolved, 5, ""},
		{"anonymous", fixtureSnapshot(), anonymous, policy.EntryExternal, 7, ""},
		{"external network", fixtureSnapshot(), map[string]any{"source": map[string]any{"kind": "EXTERNAL"}}, policy.EntryExternal, 7, ""},
		{"pod not observed", fixtureSnapshot(), execEntry(podRef("app", "gone", "pod-gone")), policy.EntryClusterPod, 6, ""},
	}
	for _, c := range cases {
		s, f := score(c.snap, c.entry)
		if f.Class != c.class || s != c.score || f.Exposure != c.exposure {
			t.Errorf("%s: class %s score %d exposure %q, want %s %d %q", c.name, f.Class, s, f.Exposure, c.class, c.score, c.exposure)
		}
	}
	// an entry that fits no class (an observed token with no Pod) is skipped
	rep := parseDoc(t, map[string]any{
		"format": "kubeseek.scenario-report.v1", "snapshot_sha256": snapSHA, "supplement_sha256": nil,
		"results": []any{map[string]any{"id": "S1", "definition_ref": "builtin:S1", "scenario_sha256": "h1",
			"paths": []any{withCandidates(tpath("p001", 1, point(1, alt("RoleBinding", "app", "rb-web", "rb-web", "system:serviceaccount:app:web", "update apps/deployments in app"))),
				witness("L", tokenEntry(nil, "OBSERVED"), 1))}}}})
	p := buildLikely(t, fixtureSnapshot(), rep, lk).PathResults[0]
	if p.Likelihood.Reason != likelihood.EntryUnresolved || p.Risk.Score != nil || p.Risk.Reason != likelihood.EntryUnresolved || *p.Risk.Impact != 9 {
		t.Fatalf("unclassified = %+v %+v", p.Likelihood, p.Risk)
	}
}

func TestRiskRanksByPathRisk(t *testing.T) {
	o := buildLikely(t, fixtureSnapshot(), likelyReport(t), loadLikelihood(t, nil))
	m := candidateOf(o, kWebRemove).Metrics[criteria.Risk]
	if m["max_score"] != 72 || m["score_basis"] != criteria.RiskBasisImpactTimesLikelihood {
		t.Fatalf("rb-web risk metrics = %v", m)
	}
	r := rankedOf(pathOf(o, "S1/p001").Criteria, criteria.Risk)
	if r.Basis != criteria.RiskBasisSetting {
		t.Fatalf("basis = %s", r.Basis)
	}
	// the third key is the impact grade (9), not the path risk (72)
	if m["max_impact"] != 9 || !reflect.DeepEqual(r.Values[kWebRemove], []any{int64(9), int64(2), int64(9)}) {
		t.Fatalf("risk values = %v, max_impact %v", r.Values[kWebRemove], m["max_impact"])
	}
	// a draft likelihood table: no likelihood, risk is the impact alone
	d := buildLikely(t, fixtureSnapshot(), likelyReport(t), loadLikelihood(t, func(s string) string {
		return strings.Replace(s, "status: APPROVED", "status: DRAFT", 1)
	}))
	s1 := pathOf(d, "S1/p001")
	if s1.Likelihood.Score != nil || s1.Likelihood.Reason != policy.LikelihoodNotApprv ||
		s1.Risk.Score == nil || *s1.Risk.Score != 9 || s1.Risk.Basis != criteria.RiskBasisImpact || s1.Risk.Likelihood != nil {
		t.Fatalf("draft: %+v %+v", s1.Likelihood, s1.Risk)
	}
	if m := candidateOf(d, kWebRemove).Metrics[criteria.Risk]; m["max_score"] != 9 || m["score_basis"] != criteria.RiskBasisImpact {
		t.Fatalf("draft metrics = %v", m)
	}
	// without a table (tests, old callers) it is the same as a draft
	n := buildLikely(t, fixtureSnapshot(), likelyReport(t), nil)
	if p := pathOf(n, "S1/p001"); *p.Risk.Score != 9 || n.Policy.LikelihoodSHA256 != nil {
		t.Fatalf("no table: %+v %v", p.Risk, n.Policy.LikelihoodSHA256)
	}
}

func TestCheckReferencesPinsRiskParts(t *testing.T) {
	bad := func(edit func(*PathRisk)) error {
		o := buildLikely(t, fixtureSnapshot(), likelyReport(t), loadLikelihood(t, nil))
		for i := range o.PathResults {
			if o.PathResults[i].PathID == "S1/p001" {
				edit(&o.PathResults[i].Risk)
			}
		}
		return CheckReferences(o)
	}
	n := func(v int) *int { return &v }
	cases := map[string]func(*PathRisk){
		"score":      func(r *PathRisk) { r.Score = n(71) },
		"impact":     func(r *PathRisk) { r.Impact = n(7) },
		"likelihood": func(r *PathRisk) { r.Likelihood = n(7) },
		"no parts":   func(r *PathRisk) { r.Likelihood = nil },
	}
	for name, edit := range cases {
		if err := bad(edit); err == nil {
			t.Errorf("%s: tampered risk accepted", name)
		}
	}
}

func TestLikelihoodTableIsChecked(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("policy", "likelihood.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	for name, edit := range map[string][2]string{
		"missing class":  {"  - class: node_credential\n    level: 1\n", ""},
		"level 4":        {"    level: 3\n    label: 클러스터 밖에서", "    level: 4\n    label: 클러스터 밖에서"},
		"band order":     {"{max: 5, level: 2}", "{max: 1, level: 2}"},
		"open last band": {"  - {level: HIGH}", "  - {max: 9, level: HIGH}"},
		"combine":        {"combine: IMPACT_TIMES_LIKELIHOOD", "combine: SUM"},
	} {
		doc := strings.Replace(string(raw), edit[0], edit[1], 1)
		if doc == string(raw) {
			t.Fatalf("%s: edit did not apply", name)
		}
		p := filepath.Join(t.TempDir(), "likelihood.yaml")
		if err := os.WriteFile(p, []byte(doc), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := policy.LoadLikelihood(p); err == nil || !strings.HasPrefix(err.Error(), "likelihood_policy_invalid") {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	l := loadLikelihood(t, nil)
	for n, want := range map[int]int{0: 3, 1: 3, 2: 2, 3: 2, 4: 1, 9: 1} {
		if got := l.AssumptionsLevel(n); got != want {
			t.Errorf("assumptions %d -> %d, want %d", n, got, want)
		}
	}
	for n, want := range map[int]int{1: 3, 2: 3, 3: 2, 5: 2, 6: 1} {
		if got := l.StepsLevel(n); got != want {
			t.Errorf("steps %d -> %d, want %d", n, got, want)
		}
	}
	for s, want := range map[int]string{3: "LOW", 4: "LOW", 5: "MEDIUM", 6: "MEDIUM", 7: "HIGH", 9: "HIGH"} {
		if got := l.LevelName(s); got != want {
			t.Errorf("level %d -> %s, want %s", s, got, want)
		}
	}
}
