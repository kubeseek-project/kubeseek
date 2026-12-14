package recommend

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
	"github.com/kubeseek-project/kubeseek/recommend/criteria"
	"github.com/kubeseek-project/kubeseek/recommend/custom"
	"github.com/kubeseek-project/kubeseek/recommend/policy"
	"github.com/kubeseek-project/kubeseek/recommend/rank"
)

const criteriaDoc = `{"format": "kubeseek.recommend.criteria.v1", "criteria": [
 {"id": "custom-a", "kind": "weighted", "name": "위험·용이성 균형",
  "weights": {"RISK": 40, "SERVICE_IMPACT": 0, "BLOCKING_EFFECT": 20, "EASE": 40},
  "created_by": "op", "updated_at": "2026-12-07T00:00:00Z"},
 {"id": "custom-b", "kind": "weighted", "name": "서비스+선호", "weights": {"SERVICE_IMPACT": 100, "PREFERENCE": 100},
  "action_scores": {"rbac.rule.narrow": 0}},
 {"id": "custom-c", "kind": "weighted", "name": "바인딩 제외", "weights": {"SERVICE_IMPACT": 100},
  "excluded": ["rbac.binding.remove"]},
 {"id": "custom-gone", "name": "지움", "weights": {"RISK": 1}, "deleted": true},
 {"id": "custom-lex", "kind": "lexicographic", "name": "최소 변경", "description": "바꾸는 객체, 그다음 subject 수",
  "metrics": [{"metric": "ease.resources"}, {"metric": "service.subjects", "direction": "lower"}]},
 {"id": "custom-lex2", "kind": "lexicographic", "name": "바인딩 차단", "metrics": [{"metric": "blocking.cut_paths"}],
  "excluded": ["rbac.rule.narrow"]},
 {"id": "custom-mix", "kind": "weighted", "name": "선언 기준 조합", "weights": {"custom-lex2": 50, "PREFERENCE": 50}}
]}`

func parseCriteria(t *testing.T, doc string) (*custom.Set, error) {
	t.Helper()
	v, err := wire.Decode([]byte(doc), wire.Limits{MaxBytes: 1 << 20, MaxDepth: 16, MaxVisits: 100000})
	if err != nil {
		t.Fatal(err)
	}
	return custom.Parse(v)
}

func buildWith(t *testing.T, doc string) *Output {
	t.Helper()
	cs, err := parseCriteria(t, doc)
	if err != nil {
		t.Fatal(err)
	}
	cs.SHA256 = critSHA
	proc, _ := policy.LoadProcedures("")
	ctx := &observation.Context{Snapshot: fixtureSnapshot(), SnapshotSHA: snapSHA}
	out, err := Build(Inputs{Report: fixtureReport(t), Context: ctx, Impact: loadImpact(t, impactDoc), Procedures: proc, Custom: cs, clusterScope: true})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func buildCustom(t *testing.T) *Output { return buildWith(t, criteriaDoc) }

func rankingOf(rs []Ranking, id string) Ranking {
	for _, r := range rs {
		if got, _, _, _ := r.Partition(); got == id {
			return r
		}
	}
	panic(id)
}

func weightedOf(rs []Ranking, id string) custom.Result { return rankingOf(rs, id).(custom.Result) }

func rankedOf(rs []Ranking, id string) criteria.Ranked { return rankingOf(rs, id).(criteria.Ranked) }

func TestCustomCriteriaParse(t *testing.T) {
	cs, err := parseCriteria(t, criteriaDoc)
	if err != nil {
		t.Fatal(err)
	}
	if len(cs.Criteria) != 6 {
		t.Fatalf("deleted record must be skipped: %d criteria", len(cs.Criteria))
	}
	a := cs.Criteria[0]
	if a.Weights[custom.Preference] != 0 || a.ActionScores["networkpolicy.create"] != custom.NeutralScore || len(a.Excluded) != 0 {
		t.Fatalf("defaults = %+v", a)
	}
	lex := cs.Criteria[3]
	if lex.Kind != "lexicographic" || len(lex.Metrics) != 2 || lex.Metrics[0].Direction != "lower" {
		t.Fatalf("lexicographic = %+v (direction must default to the catalog's)", lex)
	}
	f := `{"format": "kubeseek.recommend.criteria.v1", "criteria": [%s]}`
	w := `"kind": "weighted", "weights": {"RISK": 40, "EASE": 40}`
	lx := `"kind": "lexicographic", "metrics": [{"metric": "ease.steps"}]`
	bad := []string{
		`{"format": "x", "criteria": []}`,
		`{"format": "kubeseek.recommend.criteria.v1", "criteria": [], "extra": 1}`,
		`{"id": "a", "name": "n", ` + w + `}, {"id": "a", "name": "n", ` + w + `}`,
		`{"id": "RISK", "name": "n", ` + w + `}`,
		`{"id": "PREFERENCE", "name": "n", ` + w + `}`,
		`{"id": "a b", "name": "n", ` + w + `}`,
		`{"id": "a", "name": " ", ` + w + `}`,
		`{"id": "a", "name": "12345678901234567890123456789012345678901", ` + w + `}`,
		`{"id": "a", "name": "n", "color": "red", ` + w + `}`,
		`{"id": "a", "name": "n", "weights": {"RISK": 10}}`,
		`{"id": "a", "name": "n", "kind": "magic", "weights": {"RISK": 10}}`,
		`{"id": "a", "name": "n", "kind": "weighted", "weights": {"RISK": 101}}`,
		`{"id": "a", "name": "n", "kind": "weighted", "weights": {"RISK": 1.5}}`,
		`{"id": "a", "name": "n", "kind": "weighted", "weights": {"RISK": 0, "EASE": 0}}`,
		`{"id": "a", "name": "n", "kind": "weighted", "weights": {"RISK": 1, "OTHER": 1}}`,
		`{"id": "a", "name": "n", "kind": "weighted", "weights": {"b": 1}}, {"id": "b", "name": "n", ` + w + `}`,
		`{"id": "a", "name": "n", ` + w + `, "action_scores": {"rbac.binding": 10}}`,
		`{"id": "a", "name": "n", ` + w + `, "action_scores": {"rbac.rule.narrow": -1}}`,
		`{"id": "a", "name": "n", ` + w + `, "excluded": ["rbac.rule.narrow", "rbac.rule.narrow"]}`,
		`{"id": "a", "name": "n", ` + w + `, "excluded": ["quota"]}`,
		`{"id": "a", "name": "n", ` + w + `, "excluded": ["rbac.binding.remove", "rbac.rule.narrow", "workload.security", "node.setting", "admission.psa", "serviceaccount.automount", "networkpolicy.create", "cloud.iam_trust", "cloud.pod_identity"]}`,
		`{"id": "a", "name": "n", ` + w + `, "deleted": "yes"}`,
		`{"id": "a", "name": "n", ` + w + `, "metrics": [{"metric": "ease.steps"}]}`,
		`{"id": "a", "name": "n", ` + lx + `, "weights": {"RISK": 1}}`,
		`{"id": "a", "name": "n", "kind": "lexicographic", "metrics": []}`,
		`{"id": "a", "name": "n", "kind": "lexicographic", "metrics": [{"metric": "ease.downtime"}]}`,
		`{"id": "a", "name": "n", "kind": "lexicographic", "metrics": [{"metric": "ease.steps", "direction": "up"}]}`,
		`{"id": "a", "name": "n", "kind": "lexicographic", "metrics": [{"metric": "ease.steps"}, {"metric": "ease.steps"}]}`,
		`{"id": "a", "name": "n", "kind": "lexicographic", "metrics": [{"metric": "ease.steps", "weight": 1}]}`,
	}
	for i, doc := range bad {
		if !strings.HasPrefix(doc, `{"format"`) {
			doc = strings.Replace(f, "%s", doc, 1)
		}
		if _, err := parseCriteria(t, doc); err == nil {
			t.Errorf("bad[%d] accepted: %s", i, doc)
		}
	}
}

// Rules the file schema cannot state are still caught by Parse.
func TestCriteriaRulesBeyondTheSchema(t *testing.T) {
	f := `{"format": "kubeseek.recommend.criteria.v1", "criteria": [%s]}`
	w := `"kind": "weighted", "weights": {"RISK": 40}`
	for name, body := range map[string]string{
		"duplicate id":       `{"id": "a", "name": "n", ` + w + `}, {"id": "a", "name": "n", ` + w + `}`,
		"unknown metric":     `{"id": "a", "name": "n", "kind": "lexicographic", "metrics": [{"metric": "ease.downtime"}]}`,
		"duplicate metric":   `{"id": "a", "name": "n", "kind": "lexicographic", "metrics": [{"metric": "ease.steps"}, {"metric": "ease.steps"}]}`,
		"weight of weighted": `{"id": "a", "name": "n", "kind": "weighted", "weights": {"b": 1}}, {"id": "b", "name": "n", ` + w + `}`,
		"unknown weight":     `{"id": "a", "name": "n", "kind": "weighted", "weights": {"OTHER": 1}}`,
		"all excluded": `{"id": "a", "name": "n", ` + w + `, "excluded": ["rbac.binding.remove", "rbac.rule.narrow", "workload.security", "node.setting", "admission.psa", "serviceaccount.automount"]},
		 {"id": "b", "name": "n", ` + w + `, "excluded": ["rbac.binding.remove", "rbac.rule.narrow", "workload.security", "node.setting", "admission.psa", "serviceaccount.automount", "networkpolicy.create", "cloud.iam_trust", "cloud.pod_identity"]}`,
	} {
		doc := strings.Replace(f, "%s", body, 1)
		v, err := wire.Decode([]byte(doc), wire.Limits{MaxBytes: 1 << 20, MaxDepth: 16, MaxVisits: 100000})
		if err != nil {
			t.Fatal(err)
		}
		if name != "all excluded" {
			if err := custom.CheckSchema(v); err != nil {
				t.Errorf("%s: the schema should not decide this: %v", name, err)
			}
		}
		if _, err := custom.Parse(v); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestExampleCriteriaFile(t *testing.T) {
	cs, err := custom.Load(filepath.Join("examples", "criteria.example.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(cs.Criteria) != 3 || cs.Criteria[2].Weights["least-change"] != 10 {
		t.Fatalf("example = %+v", cs.Criteria)
	}
	o := buildWith(t, mustRead(t, filepath.Join("examples", "criteria.example.json")))
	if err := ValidateJSON(encode(t, o)); err != nil {
		t.Fatal(err)
	}
	if err := CheckReferences(o); err != nil {
		t.Fatal(err)
	}
}

func mustRead(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestUserCriteriaFollowTheBuiltins(t *testing.T) {
	o := buildCustom(t)
	if o.Policy.CriteriaSHA256 != critSHA || len(o.Criteria) != 10 || o.Summary.UserCriteria != 6 || o.Summary.Criteria != 10 {
		t.Fatalf("criteria: sha %v, %d entries, summary %+v", o.Policy.CriteriaSHA256, len(o.Criteria), o.Summary)
	}
	want := []string{"RISK", "SERVICE_IMPACT", "BLOCKING_EFFECT", "EASE", "custom-a", "custom-b", "custom-c", "custom-lex", "custom-lex2", "custom-mix"}
	for i, r := range o.Criteria {
		if r.Criterion != want[i] {
			t.Fatalf("criteria[%d] = %s, want %s", i, r.Criterion, want[i])
		}
	}
	if d := o.Criteria[7]; d.Label != "최소 변경" || d.Source != "user" || d.Kind != "lexicographic" {
		t.Fatalf("custom-lex def = %+v", d)
	}
	if o.CriteriaLabels["custom-lex"] != "최소 변경" || len(o.MetricCatalog) == 0 {
		t.Fatalf("labels %v catalog %d", o.CriteriaLabels, len(o.MetricCatalog))
	}
}

func TestLexicographicCriterion(t *testing.T) {
	o := buildCustom(t)
	// ease.resources lower, then service.subjects lower; narrowing
	// cluster-admin has no ease metrics (bootstrap role) and is UNKNOWN
	lex := rankedOf(o.cluster, "custom-lex")
	if !reflect.DeepEqual(lex.Tiers, [][]string{{kAdminRemove, kWebRemove}, {kWebNarrow}}) {
		t.Fatalf("custom-lex = %v", lex.Tiers)
	}
	if len(lex.Unknown) != 1 || lex.Unknown[0].Key != kAdminNarrow || lex.Unknown[0].Reason != "bootstrap_object_reconciled_by_apiserver" {
		t.Fatalf("custom-lex unknown = %+v", lex.Unknown)
	}
	if lex.Source != "user" || lex.Kind != "lexicographic" || !reflect.DeepEqual(lex.Directions, []string{"lower", "lower"}) ||
		!reflect.DeepEqual(lex.Metrics, []string{"ease.resources", "service.subjects"}) {
		t.Fatalf("custom-lex header = %+v", lex)
	}
	// it carries the limitations of the criteria its metrics come from
	for _, l := range []string{"user_declared_criterion", "actual_traffic_not_evaluated", "field_revision_not_verified"} {
		if !has(lex.Limitations, l) {
			t.Fatalf("custom-lex limitations = %v", lex.Limitations)
		}
	}
	lex2 := rankedOf(o.cluster, "custom-lex2")
	if !reflect.DeepEqual(lex2.Tiers, [][]string{{kWebRemove}, {kAdminRemove}}) ||
		!reflect.DeepEqual(lex2.Excluded, []string{kAdminNarrow, kWebNarrow}) {
		t.Fatalf("custom-lex2 tiers %v excluded %v", lex2.Tiers, lex2.Excluded)
	}
	// the path ranking uses the same metrics over the path's candidates
	for _, p := range o.PathResults {
		pl := rankedOf(p.Criteria, "custom-lex")
		if p.PathID == "S1/p001" && !reflect.DeepEqual(pl.Tiers, [][]string{{kWebRemove}, {kWebNarrow}}) {
			t.Fatalf("S1 custom-lex = %v", pl.Tiers)
		}
	}
}

func TestWeightedCriteria(t *testing.T) {
	o := buildCustom(t)

	// custom-a: RISK 40 + BLOCKING 20 + EASE 40. RISK ranks crb-admin removal
	// first (cluster-wide */*), the rb-web pair second, crb-admin narrowing
	// last; crb-admin narrowing has no ease (bootstrap role): that part is 0.
	a := weightedOf(o.cluster, "custom-a")
	if !reflect.DeepEqual(a.Tiers, [][]string{{kWebRemove, kWebNarrow}, {kAdminRemove}, {kAdminNarrow}}) {
		t.Fatalf("custom-a = %v", a.Tiers)
	}
	if s := a.Scores[kWebRemove]; s.Score != 0.8 || len(s.MissingCriteria) != 0 {
		t.Fatalf("custom-a web = %+v", s)
	}
	if s := a.Scores[kAdminNarrow]; s.Score != 0 || !reflect.DeepEqual(s.MissingCriteria, []string{"EASE"}) {
		t.Fatalf("custom-a admin narrow = %+v", s)
	}
	if a.Shares["RISK"] != 0.4 || a.Selection.Status != "TIED_TOP" || a.Kind != "weighted" || a.Source != "user" {
		t.Fatalf("custom-a shares %v selection %+v", a.Shares, a.Selection)
	}

	// custom-b: SERVICE 100 + PREFERENCE 100, rule narrowing scored 0.
	b := weightedOf(o.cluster, "custom-b")
	if !reflect.DeepEqual(b.Tiers, [][]string{{kAdminRemove}, {kWebRemove}, {kAdminNarrow, kWebNarrow}}) {
		t.Fatalf("custom-b = %v", b.Tiers)
	}
	if b.Scores[kAdminRemove].Score != 0.75 || b.Scores[kWebRemove].Score != 0.5 {
		t.Fatalf("custom-b scores = %+v / %+v", b.Scores[kAdminRemove], b.Scores[kWebRemove])
	}
	comp := b.Scores[kWebRemove].Components
	if len(comp) != 2 || comp[0].Rank != 2 || comp[0].Of != 3 || comp[1].Status != custom.StatusPreference || *comp[1].ActionScore != 50 {
		t.Fatalf("custom-b components = %+v", comp)
	}

	// custom-c: binding removal excluded; crb-admin narrowing has no
	// service metric and nothing else weighted, so it is UNKNOWN.
	c := weightedOf(o.cluster, "custom-c")
	if !reflect.DeepEqual(c.Excluded, []string{kAdminRemove, kWebRemove}) ||
		!reflect.DeepEqual(c.Tiers, [][]string{{kWebNarrow}}) || c.Selection.Status != "ONLY_RANKED" {
		t.Fatalf("custom-c excluded %v tiers %v selection %+v", c.Excluded, c.Tiers, c.Selection)
	}
	if len(c.Unknown) != 1 || c.Unknown[0].Key != kAdminNarrow || c.Unknown[0].Reason != custom.ReasonAllWeightedUnknown {
		t.Fatalf("custom-c unknown = %+v", c.Unknown)
	}

	// custom-mix weighs a declared criterion: the candidates custom-lex2
	// excluded score 0 for it and keep their preference score.
	m := weightedOf(o.cluster, "custom-mix")
	if !reflect.DeepEqual(m.Tiers, [][]string{{kWebRemove}, {kAdminRemove, kAdminNarrow, kWebNarrow}}) {
		t.Fatalf("custom-mix = %v", m.Tiers)
	}
	n := m.Scores[kWebNarrow]
	if n.Score != 0.25 || !reflect.DeepEqual(n.MissingCriteria, []string{"custom-lex2"}) ||
		n.Components[0].Reason != custom.ReasonExcludedByCriterion {
		t.Fatalf("custom-mix web narrow = %+v", n)
	}

	for _, p := range o.PathResults {
		if len(p.Criteria) != 10 {
			t.Fatalf("%s criteria = %d", p.PathID, len(p.Criteria))
		}
		if p.PathID == "S1/p001" {
			if pc := weightedOf(p.Criteria, "custom-c"); len(pc.Scores) != len(p.CandidateKeys) {
				t.Fatalf("S1 custom-c scored %d of %d", len(pc.Scores), len(p.CandidateKeys))
			}
		}
	}
}

func TestCustomAllExcludedHasReason(t *testing.T) {
	o := buildWith(t, `{"format": "kubeseek.recommend.criteria.v1", "criteria": [
	 {"id": "x", "kind": "weighted", "name": "RBAC 제외", "weights": {"BLOCKING_EFFECT": 100},
	  "excluded": ["rbac.binding.remove", "rbac.rule.narrow"]}]}`)
	r := weightedOf(o.cluster, "x")
	if r.Reason != custom.ReasonAllExcluded || len(r.Tiers) != 0 || r.Selection.Status != "UNKNOWN" || len(r.Excluded) != 4 {
		t.Fatalf("all excluded = %+v", r)
	}
}

func TestNoUserCriteria(t *testing.T) {
	o := build(t, impactDoc)
	if o.Policy.CriteriaSHA256 != nil || len(o.Criteria) != 4 || o.Summary.UserCriteria != 0 {
		t.Fatalf("no criteria: sha %v, %d criteria", o.Policy.CriteriaSHA256, len(o.Criteria))
	}
}

func TestCatalogCoversTheBuiltinRankingMetrics(t *testing.T) {
	names := map[string]bool{}
	for _, e := range criteria.Catalog() {
		names[e.Name] = true
	}
	// every ranking metric of a built-in criterion is in the catalog
	for prefix, spec := range map[string][]rank.Metric{"risk": criteria.RiskSpec, "service": criteria.ServiceSpec,
		"blocking": criteria.BlockingSpec, "ease": criteria.EaseSpec} {
		for _, m := range spec {
			if !names[prefix+"."+m.Name] {
				t.Errorf("catalog lacks %s.%s", prefix, m.Name)
			}
		}
	}
}
