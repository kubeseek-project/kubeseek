package engine

import (
	"fmt"
	"strings"
	"testing"

	"github.com/kubeseek-project/kubeseek/engine/internal/catalog"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
)

// pathText writes an example path as one line per step.
func pathText(p *ExamplePath) string {
	var b strings.Builder
	for _, s := range p.Steps {
		fmt.Fprintf(&b, "%s %s [%s]", s.Step, s.Action, s.Request)
		for _, o := range s.Objects {
			fmt.Fprintf(&b, " %s=%s(%s)", o.Role, o.Label, o.UID)
		}
		b.WriteString("\n")
	}
	return b.String()
}

// A witness's example path names the objects each step chose, the step's
// action and request, and leaves out bodies, digests and returned data.
func TestExamplePathNamesStepObjects(t *testing.T) {
	e := &pathEval{model: ModelProfile{ID: "general"}, path: catalog.PathDecl{ID: "p001", Doc: map[string]any{"steps": []any{
		map[string]any{"id": "s01", "use": "change_role_binding", "with": map[string]any{
			"operator": "$entry.operator", "goal_request": "$bindings.goal_request"}},
		map[string]any{"id": "s02", "use": "read_secret", "with": map[string]any{
			"secret_target": "$bindings.secret", "operator": "$s01.outputs.identity"}},
	}}}}
	ref := func(kind, ns, name, uid string) map[string]any {
		return map[string]any{"apiVersion": "v1", "kind": kind, "namespace": ns, "name": name, "uid": uid}
	}
	wch := map[string]any{
		"entry": map[string]any{
			"operator": map[string]any{"kind": "ServiceAccount", "resource_ref": ref("ServiceAccount", "app", "web", "sa-web"),
				"authentication": map[string]any{"source_pod_ref": ref("Pod", "app", "web-1", "pod-web-1")}},
			"source": map[string]any{"kind": "POD_NETWORK", "pod_ref": ref("Pod", "app", "web-1", "pod-web-1")},
		},
		"path.secret": map[string]any{"resource_ref": ref("Secret", "app", "db", "secret-db"),
			"labels": map[string]any{"a": "b"}, "properties": map[string]any{"type": "Opaque"}},
		"path.goal_request": map[string]any{"verb": "get", "resource": "secrets", "target": map[string]any{}}, // s01 reads it: its own request comes first
		"s01.proposal": map[string]any{"action": "change_role_binding", "verb": "create", "resource": "rolebindings",
			"body":          map[string]any{"metadata": map[string]any{"name": "evil"}, "subjects": []any{ref("ServiceAccount", "app", "web", "sa-web")}},
			"target_ref":    map[string]any{"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole", "name": "admin", "uid": "cr-admin"},
			"candidate_ref": map[string]any{"kind": "MethodCandidate", "name": "0c9c917f"}},
		"s01.result":        map[string]any{"candidate_lineage": "0c9c917f", "request_chain_fingerprint": "0104"},
		"s02.returned_data": map[string]any{"$empty_domain": "facts.read_data_candidates"},
		"s02.receiver":      map[string]any{"kind": "ExternalReceiver", "name": "attacker-receiver", "apiVersion": "kubeseek.io/v1"},
	}
	p := e.examplePath(wch)
	want := "entry  [] operator=ServiceAccount app/web(sa-web) source=Pod app/web-1(pod-web-1)\n" +
		"s01 change_role_binding [create rolebindings] target=ClusterRole admin(cr-admin)\n" +
		"s02 read_secret [] secret=Secret app/db(secret-db)\n"
	if got := pathText(p); got != want || p.Model != "general" {
		t.Fatalf("example path (%s):\n%s\nwant\n%s", p.Model, got, want)
	}
	// s01.result, s02.returned_data, s02.receiver
	if p.Omitted != 3 {
		t.Fatalf("omitted %d", p.Omitted)
	}
	if p.Size <= 0 || p.Size > 2048 {
		t.Fatalf("size %d", p.Size)
	}
}

// An execution entry is its Pod and ServiceAccount; a choice of no
// declared step comes after the steps.
func TestExamplePathOfExecutionEntry(t *testing.T) {
	e := relEval("s01")
	wch := map[string]any{
		"entry": map[string]any{"execution": map[string]any{
			"pod_ref":            map[string]any{"kind": "Pod", "namespace": "lab", "name": "a", "uid": "pod-a"},
			"serviceaccount_ref": map[string]any{"kind": "ServiceAccount", "namespace": "lab", "name": "default", "uid": "sa-d"}}},
		"s01.target":        relSecret("x"),
		"s09.extra":         relSecret("y"),
		"s01.attacker_made": map[string]any{"kind": "Pod", "namespace": "lab", "name": "evil", "apiVersion": "v1"},
	}
	want := "entry  [] pod=Pod lab/a(pod-a) serviceaccount=ServiceAccount lab/default(sa-d)\n" +
		"s01  [] attacker_made=Pod lab/evil() target=Secret lab/x(secret-x)\n" +
		"s09  [] extra=Secret lab/y(secret-y)\n"
	if got := pathText(e.examplePath(wch)); got != want {
		t.Fatalf("example path:\n%s\nwant\n%s", got, want)
	}
}

// pathWitness records a witness as the search does: retained ones become
// the relation's example and give it their path, the first one names it
// otherwise.
func pathWitness(e *pathEval, mr *ModelRun, entry, target map[string]any, variant int, idx int, retain bool) {
	wch := map[string]any{"entry": entry, "s02.target": target, "s01.variant": float64(variant)}
	rs := e.noteRelations(mr, wch, witnessConn{}, entry)
	e.noteFixIn(mr, wch, []*evaluate.Result{leafWith(evaluate.True, "rb")}, rs)
	path := e.examplePathOf(wch)
	if retain {
		mr.retainedRelations(rs, idx, path)
	}
	mr.notePaths(rs, path)
}

func TestExamplePathFollowsRetainedExample(t *testing.T) {
	e := relEval("s01", "s02")
	e.model = ModelProfile{ID: "general"}
	gen := &ModelRun{Profile: e.model}
	ev := relEval("s01", "s02")
	ev.model = ModelProfile{ID: "vulnerable"}
	vul := &ModelRun{Profile: ev.model}
	// a -> x: first seen unretained, then retained in general
	pathWitness(e, gen, relPod("a"), relSecret("x"), 1, 1, false)
	pathWitness(e, gen, relPod("a"), relSecret("x"), 2, 2, true)
	// c -> x: the first witness names it, none retained
	pathWitness(e, gen, relPod("c"), relSecret("x"), 3, 3, false)
	pathWitness(e, gen, relPod("c"), relSecret("x"), 4, 4, false)
	// d -> x: found first by general, retained only in vulnerable
	pathWitness(e, gen, relPod("d"), relSecret("x"), 5, 5, false)
	pathWitness(ev, vul, relPod("d"), relSecret("x"), 6, 6, true)
	pr := &PathRun{Models: []*ModelRun{gen, vul}}
	finishFixes(pr)
	variant := func(r *Relation) string {
		if r.Path == nil {
			return "none"
		}
		return r.Path.Model
	}
	for _, c := range []struct{ src, model string }{{"Pod lab/a", "general"}, {"Pod lab/c", "general"}, {"Pod lab/d", "vulnerable"}} {
		r := relItem(t, pr.Relations, c.src, "Secret lab/x")
		if variant(r) != c.model || r.Path.Steps[0].Objects[0].Label != c.src {
			t.Fatalf("%s: path %+v", c.src, r.Path)
		}
	}
}

// The run keeps example paths in selection order within its bound.
func TestExampleRoomAdmitsInOrder(t *testing.T) {
	def := func(sizes ...int64) *DefinitionRun {
		p := &RelationPlan{}
		for _, s := range sizes {
			p.Items = append(p.Items, &Relation{Path: &ExamplePath{Size: s}})
		}
		p.Items = append(p.Items, &Relation{}) // untraced only: nothing to keep
		return &DefinitionRun{Paths: []*PathRun{{Relations: p}}}
	}
	room := &exampleRoom{used: exampleRoomBytes - 300}
	a, b := def(100, 150), def(100, 10)
	room.admit(a)
	room.admit(b)
	kept := func(dr *DefinitionRun) string {
		var out []string
		for _, r := range dr.Paths[0].Relations.Items {
			out = append(out, fmt.Sprint(r.Path != nil, r.PathOmitted))
		}
		return strings.Join(out, " ")
	}
	if kept(a) != "true false true false false false" || kept(b) != "false true true false false false" {
		t.Fatalf("a %s, b %s", kept(a), kept(b))
	}
	if room.used != exampleRoomBytes-300+260 {
		t.Fatalf("used %d", room.used)
	}
	var none *exampleRoom
	none.admit(a) // no bound: nothing happens
}

// On a cluster every relation with a traced witness has an example path
// that starts at its start.
func TestExamplePathsOnCluster(t *testing.T) {
	pr := runBuiltin(t, privilegedCluster(t, nil), "KubeSeek-019", "p001")
	if pr.Relations == nil || len(pr.Relations.Items) == 0 {
		t.Fatalf("relations %+v", pr.Relations)
	}
	for _, r := range pr.Relations.Items {
		if r.Witnesses == 0 {
			continue
		}
		if r.Path == nil || len(r.Path.Steps) < 2 || r.Path.Steps[0].Step != "entry" || r.Path.Model == "" {
			t.Fatalf("relation %s -> %s path %+v", r.Source.Label, endLabel(r.Target), r.Path)
		}
		if r.Example.Model >= 0 && r.Path.Model != pr.Models[r.Example.Model].Profile.ID {
			t.Fatalf("relation %s: path of %s, example of model %d", r.Source.Label, r.Path.Model, r.Example.Model)
		}
		t.Logf("%s -> %s\n%s", r.Source.Label, endLabel(r.Target), pathText(r.Path))
	}
}
