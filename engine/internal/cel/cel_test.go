package cel

import "testing"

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
