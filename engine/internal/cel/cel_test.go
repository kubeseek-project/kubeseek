package cel

import (
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
)

func TestParseAndEvalBasics(t *testing.T) {
	obj := map[string]any{
		"kind": "Pod",
		"metadata": map[string]any{
			"name":      "web",
			"namespace": "shop",
			"labels":    map[string]any{"app": "web", "team": "payments"},
		},
		"spec": map[string]any{
			"containers": []any{
				map[string]any{
					"name":            "app",
					"image":           "registry.internal/shop/web:v1.2.3",
					"securityContext": map[string]any{"readOnlyRootFilesystem": true},
				},
				map[string]any{
					"name":  "sidecar",
					"image": "registry.internal/common/proxy:v2.0.0",
				},
			},
		},
	}
	roots := map[string]any{"object": obj}

	for _, tc := range []struct {
		expr    string
		decided bool
		want    bool
	}{
		{`"team" in object.metadata.labels && object.metadata.labels["team"] != ""`, true, true},
		{`has(object.metadata.labels) && has(object.metadata.labels.team)`, true, true},
		{`has(object.spec.hostNetwork)`, true, false},
		{`!has(object.spec.hostNetwork) || !object.spec.hostNetwork`, true, true},
		{`object.spec.containers.all(c, c.image.startsWith("registry.internal/"))`, true, true},
		{`object.spec.containers.all(c, c.image.matches("^registry\\.internal/.+:v[0-9]+\\.[0-9]+\\.[0-9]+$"))`, true, true},
		{`object.spec.containers.exists(c, c.name == "sidecar")`, true, true},
		{`object.spec.containers.exists_one(c, c.name == "sidecar")`, true, true},
		{`object.spec.containers.exists_one(c, c.image.startsWith("registry.internal/"))`, true, false},
		{`object.spec.containers.filter(c, has(c.securityContext)).size() == 1`, true, true},
		{`object.spec.containers.all(c, has(c.securityContext) && has(c.securityContext.readOnlyRootFilesystem) && c.securityContext.readOnlyRootFilesystem)`, true, false},
		// missing field without has() stays undecided
		{`object.spec.hostNetwork == false`, false, false},
		// arithmetic operators including *, /, % and divide-by-zero
		{`2 * 3 == 6 && 10 / 2 == 5 && 10 % 3 == 1`, true, true},
		{`1.5 + 2.5 == 4.0 && 5.0 - 1.5 == 3.5`, true, true},
		{`10 / 0 == 0`, false, false},
		{`10 % 0 == 0`, false, false},
		// equal() symmetry with null and mixed scalar types
		{`object.metadata.name == null`, true, false},
		{`null == object.metadata.name`, true, false},
		{`object.metadata.name != null`, true, true},
		{`null != object.metadata.name`, true, true},
		{`null == null`, true, true},
		{`1 == "1"`, true, false},
		{`"1" == 1`, true, false},
		{`1 != "1"`, true, true},
		{`true == 1`, true, false},
		{`1 == true`, true, false},
		// map macro determinism
		{`object.metadata.labels.filter(k, k != "").size() == 2`, true, true},
	} {
		p, err := Parse(tc.expr)
		if err != nil {
			t.Fatalf("Parse(%q) error: %v", tc.expr, err)
		}
		got := p.EvalBool(roots)
		if got.Decided != tc.decided || (tc.decided && got.Value != tc.want) {
			t.Errorf("EvalBool(%q) = %+v, want decided=%v value=%v", tc.expr, got, tc.decided, tc.want)
		}
	}
}

func TestThreeValuedWithheld(t *testing.T) {
	obj := map[string]any{
		"metadata": map[string]any{"labels": map[string]any{"team": map[string]any{"$kubeseek_unknown": true}}},
		"spec": map[string]any{
			"containers": []any{
				map[string]any{"name": "a", "image": "ok:1"},
				map[string]any{"name": "b", "image": map[string]any{"$kubeseek_unknown": true}},
			},
		},
	}
	roots := map[string]any{"object": obj}

	// withheld field makes has() and equality Unknown with Withheld=true
	p, err := Parse(`has(object.metadata.labels.team)`)
	if err != nil {
		t.Fatal(err)
	}
	if out := p.EvalBool(roots); out.Decided || !out.Withheld {
		t.Fatalf("withheld has(): %+v, want undecided+withheld", out)
	}

	// all() with one true and one withheld -> Unknown
	p, err = Parse(`object.spec.containers.all(c, c.image == "ok:1")`)
	if err != nil {
		t.Fatal(err)
	}
	if out := p.EvalBool(roots); out.Decided || !out.Withheld {
		t.Fatalf("all with withheld: %+v, want undecided+withheld", out)
	}

	// all() with a decisive false still returns false
	p, err = Parse(`object.spec.containers.all(c, c.image == "other:1")`)
	if err != nil {
		t.Fatal(err)
	}
	if out := p.EvalBool(roots); !out.Decided || out.Value {
		t.Fatalf("all with decisive false: %+v, want decided false", out)
	}

	// exists() with a decisive true still returns true
	p, err = Parse(`object.spec.containers.exists(c, c.image == "ok:1")`)
	if err != nil {
		t.Fatal(err)
	}
	if out := p.EvalBool(roots); !out.Decided || !out.Value {
		t.Fatalf("exists with decisive true: %+v, want decided true", out)
	}
}

func TestParseRejectsInvalid(t *testing.T) {
	for _, bad := range []string{
		"",
		"   ",
		`object.metadata.name == "unterminated`,
		`unknownFunc(object)`,
		`has(object)`,
		`object.spec.containers.all(1, true)`,
		`object.metadata.name.matches("[invalid")`,
		`object.metadata.name == "a" trailing`,
	} {
		if _, err := Parse(bad); err == nil {
			t.Errorf("Parse(%q) succeeded, want error", bad)
		}
	}
}

func TestResourceAndPodTemplateObjects(t *testing.T) {
	// Unlabeled resource must have has(object.metadata.labels) == false
	unlabeled := &observation.Resource{
		Ref: observation.ResourceRef{APIVersion: "v1", Kind: "Pod", Namespace: "shop", Name: "bare"},
	}
	pHasLabels, err := Parse(`has(object.metadata.labels)`)
	if err != nil {
		t.Fatal(err)
	}
	if out := pHasLabels.EvalBool(map[string]any{"object": ResourceObject(unlabeled)}); !out.Decided || out.Value {
		t.Errorf("unlabeled ResourceObject has(metadata.labels) = %+v, want decided false", out)
	}

	// Template Deployment: workload has team label, Pod template does NOT -> must be false (no false PASS!)
	depNoTplLabel := &observation.Resource{
		Ref:    observation.ResourceRef{APIVersion: "apps/v1", Kind: "Deployment", Namespace: "shop", Name: "idle"},
		Labels: map[string]any{"team": "platform"},
		Properties: map[string]any{
			"spec": map[string]any{
				"replicas": int64(0),
				"template": map[string]any{"spec": map[string]any{"containers": []any{}}},
			},
			"status": map[string]any{"replicas": int64(0)},
		},
	}
	pTeam, err := Parse(`has(object.metadata.labels) && ("team" in object.metadata.labels)`)
	if err != nil {
		t.Fatal(err)
	}
	objNoTpl := PodObject(depNoTplLabel, map[string]any{"containers": []any{}})
	if out := pTeam.EvalBool(map[string]any{"object": objNoTpl}); !out.Decided || out.Value {
		t.Errorf("template Deployment without pod template label = %+v, want decided false", out)
	}
	if _, hasStatus := objNoTpl["status"]; hasStatus {
		t.Errorf("PodObject for template should not leak workload status")
	}

	// Template CronJob with jobTemplate.spec.template.metadata.labels -> true
	cronWithLabel := &observation.Resource{
		Ref: observation.ResourceRef{APIVersion: "batch/v1", Kind: "CronJob", Namespace: "batch", Name: "nightly"},
		Properties: map[string]any{
			"spec": map[string]any{
				"jobTemplate": map[string]any{
					"spec": map[string]any{
						"template": map[string]any{
							"metadata": map[string]any{"labels": map[string]any{"team": "data"}},
							"spec":     map[string]any{"containers": []any{}},
						},
					},
				},
			},
		},
	}
	objCron := PodObject(cronWithLabel, map[string]any{"containers": []any{}})
	if out := pTeam.EvalBool(map[string]any{"object": objCron}); !out.Decided || !out.Value {
		t.Errorf("template CronJob with pod template label = %+v, want decided true", out)
	}
}
