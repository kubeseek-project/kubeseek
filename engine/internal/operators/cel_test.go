package operators

import (
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

func TestCELSubset(t *testing.T) {
	spec := map[string]any{"automountServiceAccountToken": true, "serviceAccountName": "x"}
	env := &celEnv{
		roots: map[string]any{"object": map[string]any{"spec": spec}, "oldObject": nil,
			"request": map[string]any{"operation": "CREATE"}},
		variables: map[string]*celNode{"hidden": nil}, cache: map[string]any{}, active: map[string]bool{},
	}
	n, err := celParse("object.spec")
	if err != nil {
		t.Fatal(err)
	}
	env.variables["p"] = n
	cases := []struct {
		src  string
		want any
	}{
		{"has(variables.p.automountServiceAccountToken) && !variables.p.automountServiceAccountToken", false},
		{`request.operation != "UPDATE" || variables.p.serviceAccountName == variables.oldp.serviceAccountName`, true},
		{`variables.hidden == "a"`, unknownValue},
		{`variables.hidden == "a" || true`, true},
		{`variables.hidden == "a" && false`, false},
		{"has(variables.p.replicas)", unknownValue}, // may be defaulted
		{`!has(object.spec.replicas) || object.spec.replicas == 1`, unknownValue},
		{`variables.p.serviceAccountName in ["x", "y"]`, true},
		{`size(variables.p.serviceAccountName) > 0 ? 1 : 2`, int64(1)},
		{`object.spec.items.all(i, i > 0)`, unknownValue},
		{`"a" +`, unknownValue},
	}
	uid, err := wire.ParseNumber("1000")
	if err != nil {
		t.Fatal(err)
	}
	spec["securityContext"] = map[string]any{"runAsUser": uid}
	cases = append(cases, struct {
		src  string
		want any
	}{"variables.p.securityContext.runAsUser == 1000", true})
	for _, c := range cases {
		got := celEval(c.src, env)
		if got != c.want {
			t.Errorf("%s = %#v, want %#v", c.src, got, c.want)
		}
	}
}

// The interpreter reports the root paths an expression read, through
// variables too, so a denial can be attributed to fields the attacker
// chooses or not.
func TestCELReadsAndAttackerChoice(t *testing.T) {
	body := map[string]any{"metadata": map[string]any{"namespace": "app"}, "spec": map[string]any{
		"securityContext": map[string]any{"runAsUser": int64(65534)}}}
	newEnv := func() *celEnv {
		n, _ := celParse("object.spec")
		return &celEnv{roots: map[string]any{"object": body, "request": map[string]any{"namespace": "app"}},
			variables: map[string]*celNode{"p": n}, cache: map[string]any{}, active: map[string]bool{}}
	}
	cases := []struct {
		src        string
		choosable  bool
		wantResult any
	}{
		{"object.spec.securityContext.runAsUser == 1000", true, false},
		{"variables.p.securityContext.runAsUser == 1000", true, false},
		{`object.metadata.namespace != "app"`, false, false},
		{`request.namespace != "app"`, false, false},
	}
	for _, c := range cases {
		env := newEnv()
		env.reads = map[string]bool{}
		if got := celEval(c.src, env); got != c.wantResult {
			t.Fatalf("%s = %#v", c.src, got)
		}
		var reads []any
		for r := range env.reads {
			reads = append(reads, r)
		}
		if got := len(attackerChoosable(reads)) > 0; got != c.choosable {
			t.Errorf("%s: reads %v choosable=%v, want %v", c.src, reads, got, c.choosable)
		}
	}
	// a cached variable still reports what it read: through a plain field
	// path variable, the field selected from it
	env := newEnv()
	env.reads = map[string]bool{}
	celEval("variables.p.securityContext.runAsUser == 1000", env)
	env.reads = map[string]bool{}
	celEval("variables.p.securityContext.runAsUser == 1000", env)
	if !env.reads["object.spec.securityContext.runAsUser"] || env.reads["object.spec"] {
		t.Errorf("cached variable reads: %v", env.reads)
	}
	// the whole variable used as a value reads all of it
	env.reads = map[string]bool{}
	celEval("variables.p == variables.p", env)
	if !env.reads["object.spec"] {
		t.Errorf("whole variable reads: %v", env.reads)
	}
	// KubeSeek-010: a denial that reads only the ServiceAccount, the old
	// object and the request is not on attacker-choosable fields
	if got := attackerChoosable([]any{"object.spec.template.spec.serviceAccountName", "oldObject.spec.template.spec", "request.operation"}); len(got) != 0 {
		t.Errorf("identity field choosable: %v", got)
	}
}
