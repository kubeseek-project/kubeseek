package engine

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/wire"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
)

// The attacker-object abstraction rests on which code reads the requests
// applied to a hypothetical state: none of these readers looks at workload creates. A new reader
// must be checked against the abstraction (abstract.go) before it is
// added here.
func TestAppliedReaders(t *testing.T) {
	// facts/stateobjects.go reads workload creates: the merge key keeps
	// their namespace, Pod template and schedule flag (stateWire);
	// facts/rolestate.go reads role changes only, kept exactly
	allowed := map[string]bool{"facts/executions.go": true, "facts/facts.go": true, "facts/stateobjects.go": true,
		"facts/rolestate.go":     true,
		"operators/admission.go": true, "operators/rbac.go": true, "operators/webhook.go": true}
	var found []string
	for _, dir := range []string{"facts", "operators"} {
		files, _ := filepath.Glob(filepath.Join("..", dir, "*.go"))
		for _, f := range files {
			if strings.HasSuffix(f, "_test.go") {
				continue
			}
			b, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(b), ".Applied") {
				found = append(found, dir+"/"+filepath.Base(f))
			}
		}
	}
	sort.Strings(found)
	for _, f := range found {
		if !allowed[f] {
			t.Errorf("%s reads State.Applied: check it against the attacker-object abstraction", f)
		}
	}
	if len(found) == 0 {
		t.Fatal("no reader found: wrong directory")
	}
}

// The merge key keeps what a created workload's Pods are made of (they
// are readable as exec targets): states that created Pods with different
// ServiceAccounts differ; the workload kind and fresh names do not count.
func TestStateWireKeepsCreatedTemplate(t *testing.T) {
	mk := func(resource, name, sa string) StateRef {
		tmpl := map[string]any{"spec": map[string]any{"serviceAccountName": sa, "containers": []any{map[string]any{"name": "c"}}}}
		req := map[string]any{"verb": "create", "api_group": "apps", "resource": resource, "namespace": "app", "name": name,
			"body": map[string]any{"metadata": map[string]any{"name": name}, "spec": map[string]any{"template": tmpl}}}
		return StateRef{ID: "h", Hypothetical: true, Applied: []map[string]any{req}, Parent: &StateRef{ID: "base"}}
	}
	d := func(s StateRef) string { return wire.MustDigest(toWire(stateWire(s))) }
	if d(mk("deployments", "w", "sa1")) == d(mk("deployments", "w", "sa2")) {
		t.Fatal("created Pods with different ServiceAccounts must not share a key")
	}
	if d(mk("deployments", "w", "sa1")) != d(mk("statefulsets", "w", "sa1")) {
		t.Fatal("the workload kind stays abstracted")
	}
	// one template shape for every kind: a bare Pod's labels and spec are a
	// template's
	labels := map[string]any{"app": "w"}
	spec := map[string]any{"serviceAccountName": "sa1", "containers": []any{map[string]any{"name": "c"}}}
	pod := map[string]any{"verb": "create", "api_group": "", "resource": "pods", "namespace": "app", "name": "w",
		"body": map[string]any{"metadata": map[string]any{"name": "w", "labels": labels}, "spec": spec}}
	dep := map[string]any{"verb": "create", "api_group": "apps", "resource": "deployments", "namespace": "app", "name": "w",
		"body": map[string]any{"metadata": map[string]any{"name": "w"}, "spec": map[string]any{"template": map[string]any{
			"metadata": map[string]any{"labels": labels}, "spec": spec}}}}
	st := func(req map[string]any) StateRef {
		return StateRef{ID: "h", Hypothetical: true, Applied: []map[string]any{req}, Parent: &StateRef{ID: "base"}}
	}
	if d(st(pod)) != d(st(dep)) {
		t.Fatal("a bare Pod and a template with the same labels and spec must render alike")
	}
}

// created builds the lineage after a workload create of `resource` with a
// Pod template using ServiceAccount sa.
func created(t *testing.T, g *graphRun, resource, group, name, sa string) *gnode {
	t.Helper()
	oc := g.e.oc
	tmpl := map[string]any{"spec": map[string]any{"serviceAccountName": sa, "containers": []any{map[string]any{"name": "c", "image": "i"}}}}
	body := map[string]any{"metadata": map[string]any{"name": name, "namespace": "app"}, "spec": map[string]any{"template": tmpl}}
	if resource == "pods" {
		body["spec"] = tmpl["spec"]
	}
	req := map[string]any{"verb": "create", "api_group": group, "resource": resource, "namespace": "app", "name": name, "body": body}
	req["fingerprint"] = wire.MustDigest(req)
	st := facts.Observed(oc).Derive("KubeSeek-014/s01/create", []map[string]any{req})
	rows := facts.Produce(&facts.Env{Ctx: oc, Index: facts.IndexOf(oc), State: st, Hints: map[string]any{}}, "facts.execution_candidates").Rows
	var exec map[string]any
	for _, r := range rows {
		if get(r, "node_ref", "name") == "n1" {
			exec = r
		}
	}
	if exec == nil {
		t.Fatalf("no execution on n1 for %s", resource)
	}
	return lineage(g, 1, map[string]any{"operator": "op", "source": "src"}, map[string]map[string]any{"s01": {"execution": exec, "state": st}})
}

func TestObjectAbstractionKey(t *testing.T) {
	oc := daemonsetCluster(t, "n1", "n2")
	g := graphEval(t, oc, "KubeSeek-014", "p002")
	if !g.p.abstract {
		t.Fatal("KubeSeek-014/p002 binds execution candidates by its own request: abstraction must hold")
	}
	dep := created(t, g, "deployments", "apps", "kubeseek-deploy", "builder")
	rs := created(t, g, "replicasets", "apps", "kubeseek-rs", "builder")
	other := created(t, g, "deployments", "apps", "kubeseek-deploy", "default")
	if g.key(1, dep) != g.key(1, rs) {
		t.Error("lineages that differ only in workload kind and fresh names must be one state")
	}
	if g.key(1, dep) == g.key(1, other) {
		t.Error("a different ServiceAccount must stay a different state")
	}
	// a bare Pod is the same Pod as a controller's: its name is the
	// workload's name and its metadata is the template's (otherwise bare
	// Pods and Deployments can be over a thousand children of one state,
	// over the budget)
	pod := created(t, g, "pods", "", "kubeseek-pod", "builder")
	if g.key(1, dep) != g.key(1, pod) {
		t.Error("a bare Pod and a controller's Pod with one template must be one state")
	}
	g.p.abstract = false
	if g.key(1, dep) == g.key(1, rs) {
		t.Error("without the abstraction the states differ")
	}
	// a lineage with an unresolved create is never merged
	g.p.abstract = true
	miss := created(t, g, "deployments", "apps", "kubeseek-deploy", "builder")
	miss.c.stepOut["s01"]["outputs"].(map[string]any)["execution"] = map[string]any{"node_ref": map[string]any{"$unresolved": "x"}}
	if k := g.key(1, miss); !strings.HasPrefix(k, "!") {
		t.Errorf("unresolved execution must not merge: %s", k)
	}
	_ = evaluate.True
}
