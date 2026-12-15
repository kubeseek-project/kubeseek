package engine

import (
	"fmt"
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/workload"
	"github.com/kubeseek-project/kubeseek/engine/internal/catalog"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
)

// relEval is a path evaluation whose path has the given steps (no
// snapshot: a Pod start is named by its reference).
func relEval(steps ...string) *pathEval {
	var s []any
	for _, id := range steps {
		s = append(s, map[string]any{"id": id})
	}
	return &pathEval{path: catalog.PathDecl{ID: "p001", Doc: map[string]any{"steps": s}}}
}

func relPod(name string) map[string]any {
	return map[string]any{"execution": map[string]any{"pod_ref": map[string]any{"kind": "Pod", "namespace": "lab", "name": name, "uid": "pod-" + name}}}
}

func relSecret(name string) map[string]any {
	return map[string]any{"resource_ref": map[string]any{"kind": "Secret", "namespace": "lab", "name": name, "uid": "secret-" + name}}
}

// relWitness records one traced witness: its entry, its last step's target
// and a variant that makes it a lineage of its own.
func relWitness(e *pathEval, mr *ModelRun, entry, target map[string]any, variant int, wc witnessConn, enablers ...string) {
	wch := map[string]any{"entry": entry, "s02.target": target, "s01.variant": float64(variant)}
	rs := e.noteRelations(mr, wch, wc, entry)
	e.noteFixIn(mr, wch, []*evaluate.Result{leafWith(evaluate.True, enablers...)}, rs)
}

func relItem(t *testing.T, p *RelationPlan, source, target string) *Relation {
	t.Helper()
	for _, r := range p.Items {
		if r.Source.Label == source && endLabel(r.Target) == target {
			return r
		}
	}
	t.Fatalf("no relation %s -> %s in %+v", source, target, p.Items)
	return nil
}

// Witnesses with the same start and target are one relation; a witness
// with no connection projection is named by its last step's choice.
func TestRelationsGroupWitnessesByStartAndTarget(t *testing.T) {
	e := relEval("s01", "s02")
	mr := &ModelRun{Profile: ModelProfile{ID: "general"}}
	a, b := relPod("a"), relPod("b")
	relWitness(e, mr, a, relSecret("x"), 1, witnessConn{}, "rb-a")
	relWitness(e, mr, a, relSecret("x"), 2, witnessConn{}, "rb-a")
	relWitness(e, mr, a, relSecret("x"), 2, witnessConn{}, "rb-a") // the same lineage traced again
	relWitness(e, mr, b, relSecret("x"), 3, witnessConn{}, "rb-b")
	relWitness(e, mr, b, relSecret("y"), 4, witnessConn{}, "rb-b")
	pr := &PathRun{Models: []*ModelRun{mr}}
	finishFixes(pr)
	p := pr.Relations
	if p == nil || len(p.Items) != 3 || !p.Complete() {
		t.Fatalf("plan: %+v", p)
	}
	ax := relItem(t, p, "Pod lab/a", "Secret lab/x")
	if ax.Witnesses != 2 || ax.Basis != BasisLastStep || ax.Target.UID != "secret-x" || ax.Source.UID != "pod-a" {
		t.Fatalf("a -> x: %+v %+v", ax, ax.Target)
	}
	if p.Items[0] != ax {
		t.Fatalf("most witnesses first: %+v", p.Items[0])
	}
	// the points: a -> x rests on rb-a only
	if len(ax.Points) != 1 || pr.Fixes.Points[ax.Points[0]].Alternatives[0].Key != "rb-a" {
		t.Fatalf("a -> x points %v", ax.Points)
	}
	if by := relItem(t, p, "Pod lab/b", "Secret lab/y"); by.Witnesses != 1 || len(by.Points) != 1 ||
		pr.Fixes.Points[by.Points[0]].Alternatives[0].Key != "rb-b" {
		t.Fatalf("b -> y: %+v", by)
	}
	if mr.rel != nil {
		t.Fatal("the model keeps its relations after the plan")
	}
}

// Node infrastructure ends are marked: a start whose every part is a node
// infrastructure Pod (a credential taken from one counts as that Pod), a
// target that is one; an application part keeps a start unmarked.
func TestRelationsMarkNodeInfrastructure(t *testing.T) {
	host := map[string]any{"hostNetwork": true, "containers": []any{map[string]any{"name": "cni"}}}
	plain := map[string]any{"containers": []any{map[string]any{"name": "app"}}}
	snap := &observation.Snapshot{ByUID: map[string]*observation.Resource{}}
	add := func(kind, ns, name, uid string, labels, props map[string]any, ownerKind, ownerName, ownerUID string) {
		r := &observation.Resource{Labels: labels, Properties: props, Row: map[string]any{}}
		r.Ref.Kind, r.Ref.Namespace, r.Ref.Name, r.Ref.UID = kind, ns, name, uid
		if ownerUID != "" {
			r.Row["owner_references"] = []any{map[string]any{"kind": ownerKind, "name": ownerName, "uid": ownerUID, "controller": true}}
		}
		snap.Resources = append(snap.Resources, r)
		snap.ByUID[uid] = r
	}
	add("DaemonSet", "net", "cni", "ds", nil, map[string]any{"spec": map[string]any{"template": map[string]any{"spec": host}}}, "", "", "")
	add("Pod", "net", "cni-a", "pc", nil, map[string]any{"spec": host}, "DaemonSet", "cni", "ds")
	add("Pod", "kube-system", "etcd-cp", "pe", map[string]any{"component": "etcd"}, map[string]any{"spec": plain}, "Node", "cp", "n")
	add("Pod", "lab", "app", "pa", nil, map[string]any{"spec": plain}, "", "", "")
	pod := func(uid, ns, name string) map[string]any {
		return map[string]any{"kind": "Pod", "namespace": ns, "name": name, "uid": uid}
	}
	exec := func(p map[string]any) map[string]any { return map[string]any{"pod_ref": p} }
	nodeCred := func(p map[string]any) map[string]any {
		return map[string]any{"resource_ref": map[string]any{"kind": "User", "name": "system:node:cp"},
			"authentication": map[string]any{"source_pod_ref": p}}
	}
	cni, etcd, app := pod("pc", "net", "cni-a"), pod("pe", "kube-system", "etcd-cp"), pod("pa", "lab", "app")
	e := relEval("s01", "s02")
	e.oc = &observation.Context{Snapshot: snap}
	mr := &ModelRun{Profile: ModelProfile{ID: "general"}}
	relWitness(e, mr, map[string]any{"execution": exec(cni)}, map[string]any{"resource_ref": etcd}, 1, witnessConn{}, "rb")
	relWitness(e, mr, map[string]any{"execution": exec(etcd)}, relSecret("x"), 2, witnessConn{}, "rb")
	relWitness(e, mr, map[string]any{"execution": exec(app)}, map[string]any{"resource_ref": cni}, 3, witnessConn{}, "rb")
	relWitness(e, mr, map[string]any{"identity": nodeCred(cni), "execution": exec(cni)}, relSecret("y"), 4, witnessConn{}, "rb")
	relWitness(e, mr, map[string]any{"identity": nodeCred(cni), "execution": exec(app)}, relSecret("z"), 5, witnessConn{}, "rb")
	pr := &PathRun{Models: []*ModelRun{mr}}
	finishFixes(pr)
	markTargetInfra(pr.Relations, snap)
	p := pr.Relations
	cases := []struct{ source, target, sInfra, tInfra string }{
		{"DaemonSet net/cni", "Pod kube-system/etcd-cp", workload.InfraDaemonSet, workload.InfraControlPlane},
		{"Pod kube-system/etcd-cp (static Pod of Node cp)", "Secret lab/x", workload.InfraControlPlane, ""},
		{"Pod lab/app", "Pod net/cni-a", "", workload.InfraDaemonSet},
		{"DaemonSet net/cni + User system:node:cp (DaemonSet net/cni)", "Secret lab/y", workload.InfraDaemonSet, ""},
		{"Pod lab/app + User system:node:cp (DaemonSet net/cni)", "Secret lab/z", "", ""},
	}
	for _, c := range cases {
		r := relItem(t, p, c.source, c.target)
		if r.Source.Infra != c.sInfra || r.Target.Infra != c.tInfra {
			t.Errorf("%s -> %s: source %q target %q, want %q %q", c.source, c.target, r.Source.Infra, r.Target.Infra, c.sInfra, c.tInfra)
		}
	}
}

// A connection projection names the target; one witness reaching several
// targets is one relation per target.
func TestRelationsConnectionTargets(t *testing.T) {
	e := relEval("s01", "s02")
	mr := &ModelRun{Profile: ModelProfile{ID: "general"}}
	svc := map[string]any{"kind": "Service", "uid": "svc-1"}
	wc := witnessConn{ids: []string{"c1", "c2"}, targets: []any{
		map[string]any{"kind": "ServiceEndpoint", "service_ref": svc, "backend_ref": map[string]any{"kind": "Pod", "uid": "pod-1"}},
		map[string]any{"kind": "ServiceEndpoint", "service_ref": svc, "backend_ref": map[string]any{"kind": "IPAddress", "address": "10.0.0.9"}},
	}}
	relWitness(e, mr, relPod("a"), relSecret("unused"), 1, wc, "rb")
	pr := &PathRun{Models: []*ModelRun{mr}}
	finishFixes(pr)
	p := pr.Relations
	if len(p.Items) != 2 {
		t.Fatalf("items %+v", p.Items)
	}
	for _, r := range p.Items {
		if r.Basis != BasisConnection || r.Witnesses != 1 {
			t.Fatalf("relation %+v", r)
		}
	}
	relItem(t, p, "Pod lab/a", "Pod pod-1 via Service svc-1")
	relItem(t, p, "Pod lab/a", "IPAddress 10.0.0.9 via Service svc-1")
}

// A Pod the attacker makes is one target whatever node and request its
// generated name carries; a host file is one target whatever its node. The
// concrete targets are counted; observed objects and generated names
// without a digest stay as they are.
func TestRelationsFoldGeneratedTargets(t *testing.T) {
	e := relEval("s01", "s02")
	e.oc = synSnapshot(t, []string{"Node"}, synObj("v1", "Node", "", "n1", synNodeProps("10.0.0.11"), nil),
		synObj("v1", "Node", "", "n2", synNodeProps("10.0.0.12"), nil))
	mr := &ModelRun{Profile: ModelProfile{ID: "general"}}
	made := func(name string) map[string]any {
		return map[string]any{"resource_ref": map[string]any{"kind": "Pod", "namespace": "lab", "name": name, "uid": ""}, "attacker_defined": true}
	}
	file := func(node, name string) map[string]any {
		return map[string]any{"resource_ref": map[string]any{"kind": "HostFile", "name": node + ":" + name, "uid": "hf-" + node + "-" + name}}
	}
	a := relPod("a")
	relWitness(e, mr, a, made("kubeseek-cronjob-ops-1a2b3c4d"), 1, witnessConn{}, "rb")
	relWitness(e, mr, a, made("kubeseek-cronjob-ops-5e6f7a8b"), 2, witnessConn{}, "rb")
	relWitness(e, mr, a, made("kubeseek-cronjob-ops-5e6f7a8b"), 3, witnessConn{}, "rb") // the same concrete target
	relWitness(e, mr, a, made("kubeseek-static-0011aabb-n1"), 4, witnessConn{}, "rb")
	relWitness(e, mr, a, made("kubeseek-static-99887766-n2"), 5, witnessConn{}, "rb")
	relWitness(e, mr, a, made("kubeseek-pod-ops"), 6, witnessConn{}, "rb")
	relWitness(e, mr, a, file("uid-node-n1", "kubelet_config"), 7, witnessConn{}, "rb")
	relWitness(e, mr, a, file("n2", "kubelet_config"), 8, witnessConn{}, "rb")
	relWitness(e, mr, a, relSecret("x"), 9, witnessConn{}, "rb")
	relWitness(e, mr, a, relSecret("x"), 10, witnessConn{}, "rb")
	host := witnessConn{ids: []string{"c1"}, targets: []any{map[string]any{"kind": "HostFile", "node_uid": "uid-node-n2", "path": "/etc/kubernetes/kubelet.conf"}}}
	relWitness(e, mr, relPod("b"), relSecret("unused"), 11, host, "rb")
	pr := &PathRun{Models: []*ModelRun{mr}}
	finishFixes(pr)
	p := pr.Relations
	if len(p.Items) != 6 {
		t.Fatalf("items %+v", p.Items)
	}
	for _, c := range []struct {
		source, target string
		witnesses      uint64
		variants       int
	}{
		{"Pod lab/a", "Pod lab/kubeseek-cronjob-ops-*", 3, 2},
		{"Pod lab/a", "Pod lab/kubeseek-static-*", 2, 2},
		{"Pod lab/a", "Pod lab/kubeseek-pod-ops", 1, 0},
		{"Pod lab/a", "HostFile *:kubelet_config", 2, 2},
		{"Pod lab/a", "Secret lab/x", 2, 0},
		{"Pod lab/b", "HostFile *:/etc/kubernetes/kubelet.conf", 1, 1},
	} {
		r := relItem(t, p, c.source, c.target)
		if r.Witnesses != c.witnesses || r.Variants != c.variants {
			t.Errorf("%s -> %s: witnesses %d variants %d", c.source, c.target, r.Witnesses, r.Variants)
		}
		if r.Variants > 0 && r.Target.UID != "" {
			t.Errorf("%s: a folded target has no uid", c.target)
		}
	}
}

// A relation two models found names both; a witness both found counts once,
// and a model that reuses another's run adds only its name.
func TestRelationsAcrossModels(t *testing.T) {
	e := relEval("s01", "s02")
	gen := &ModelRun{Profile: ModelProfile{ID: "general"}}
	vul := &ModelRun{Profile: ModelProfile{ID: "vulnerable"}}
	relWitness(e, gen, relPod("a"), relSecret("x"), 1, witnessConn{}, "rb")
	relWitness(e, vul, relPod("a"), relSecret("x"), 1, witnessConn{}, "rb") // the same witness
	relWitness(e, vul, relPod("a"), relSecret("x"), 2, witnessConn{}, "rb")
	relWitness(e, vul, relPod("c"), relSecret("x"), 3, witnessConn{}, "rb")
	gen.retainedRelations(0, 7, nil)
	reused := &ModelRun{Profile: ModelProfile{ID: "none"}, FixGroups: gen.FixGroups, rel: gen.rel, ReusedFrom: "general"}
	pr := &PathRun{Models: []*ModelRun{gen, vul, reused}}
	finishFixes(pr)
	ax := relItem(t, pr.Relations, "Pod lab/a", "Secret lab/x")
	if ax.Witnesses != 2 || fmt.Sprint(ax.Models) != "[general vulnerable none]" || ax.Example != (FixExample{Model: 0, Index: 7}) {
		t.Fatalf("a -> x: %+v", ax)
	}
	cx := relItem(t, pr.Relations, "Pod lab/c", "Secret lab/x")
	if cx.Witnesses != 1 || fmt.Sprint(cx.Models) != "[vulnerable]" || cx.Example.Model != -1 {
		t.Fatalf("c -> x: %+v", cx)
	}
}

// Past maxRelations a model run only counts the witnesses: the list is not
// complete.
func TestRelationsBound(t *testing.T) {
	e := relEval("s01", "s02")
	mr := &ModelRun{Profile: ModelProfile{ID: "general"}}
	for i := 0; i <= maxRelations; i++ {
		relWitness(e, mr, relPod("a"), relSecret(fmt.Sprint("s", i)), i, witnessConn{}, "rb")
	}
	pr := &PathRun{Models: []*ModelRun{mr}}
	finishFixes(pr)
	p := pr.Relations
	if len(p.Items) != maxRelations || p.Bound != 1 || p.Complete() {
		t.Fatalf("items %d bound %d complete %v", len(p.Items), p.Bound, p.Complete())
	}
}

// A witness whose last step chose nothing has no target: the relation is
// kept with a null target and the list is not complete.
func TestRelationsTargetUnresolved(t *testing.T) {
	e := relEval("s01", "s02")
	mr := &ModelRun{Profile: ModelProfile{ID: "general"}}
	wch := map[string]any{"entry": relPod("a"), "s01.target": relSecret("x")}
	rs := e.noteRelations(mr, wch, witnessConn{}, wch["entry"])
	e.noteFixIn(mr, wch, []*evaluate.Result{leafWith(evaluate.True, "rb")}, rs)
	pr := &PathRun{Models: []*ModelRun{mr}}
	finishFixes(pr)
	p := pr.Relations
	if len(p.Items) != 1 || p.Items[0].Target != nil || p.Items[0].Basis != BasisNone || p.TargetUnresolved != 1 || p.Complete() {
		t.Fatalf("plan %+v item %+v", p, p.Items[0])
	}
}

// tNode is a true state whose representative lineage has these choices.
func tNode(e *pathEval, choices map[string]any) *gnode {
	return &gnode{c: &candidateRun{e: e, choices: choices}, val: evaluate.True, nT: 1, tClass: map[string]uint64{"": 1}}
}

// True lineages merged past maxWitnessReps keep no trace, but each leaves
// a seed: its start, and the target its last step chose before the merge
// (or, unbound, the one the representative chooses later). A lineage merged
// into a merged lineage continues as that one.
func TestRelationsSeedsOfUntracedLineages(t *testing.T) {
	e := relEval("s01", "s02")
	a := tNode(e, map[string]any{"entry": relPod("a")})
	a.nRep = maxWitnessReps // a holds as many traced lineages as it may
	b := tNode(e, map[string]any{"entry": relPod("b"), "s02.target": relSecret("y")})
	d := tNode(e, map[string]any{"entry": relPod("d")})
	merge(b, d) // d is traced in b and continues as b: its target is y too
	c := tNode(e, map[string]any{"entry": relPod("c")})
	merge(a, b)
	merge(a, c)
	if a.tDropped != 3 || a.nRep != maxWitnessReps || a.seeds == nil || len(a.seeds.list) != 3 {
		t.Fatalf("dropped %d reps %d seeds %+v", a.tDropped, a.nRep, a.seeds)
	}
	// a child shares the seeds; a merge into it does not change the parent's
	ch := a.child(&candidateRun{e: e, choices: map[string]any{"entry": relPod("a"), "s02.target": relSecret("x")}}, nil)
	merge(ch, tNode(e, map[string]any{"entry": relPod("f")}))
	if len(a.seeds.list) != 3 || len(ch.seeds.list) != 4 || ch.tDropped != 4 {
		t.Fatalf("parent %d child %d dropped %d", len(a.seeds.list), len(ch.seeds.list), ch.tDropped)
	}
	g := &graphRun{e: e, mr: &ModelRun{Profile: ModelProfile{ID: "general"}}}
	rep, _ := e.lastTarget(ch.c.choices)
	g.noteSeeds(ch, rep)
	wch, _ := toWire(ch.c.choices).(map[string]any)
	rs := e.noteRelations(g.mr, wch, witnessConn{}, ch.c.choices["entry"])
	e.noteFixIn(g.mr, wch, []*evaluate.Result{leafWith(evaluate.True, "rb")}, rs)
	g.mr.UntracedWitnesses = int(ch.tDropped)
	pr := &PathRun{Models: []*ModelRun{g.mr}}
	finishFixes(pr)
	p := pr.Relations
	if !p.Complete() || p.Untraced != 4 || len(p.Items) != 5 {
		t.Fatalf("plan %+v", p)
	}
	for src, tgt := range map[string]string{"Pod lab/b": "Secret lab/y", "Pod lab/d": "Secret lab/y",
		"Pod lab/c": "Secret lab/x", "Pod lab/f": "Secret lab/x"} {
		r := relItem(t, p, src, tgt)
		if r.Untraced != 1 || r.Witnesses != 0 || r.Basis != BasisLastStep || len(r.Points) != 0 {
			t.Fatalf("%s -> %s: %+v", src, tgt, r)
		}
	}
	if r := relItem(t, p, "Pod lab/a", "Secret lab/x"); r.Witnesses != 1 || r.Untraced != 0 {
		t.Fatalf("representative: %+v", r)
	}
}

// A shared prefix is searched once for every path of the definition that
// starts with it: a seed keeps the target of each path's last step, so a
// path whose last step comes later takes its representative's target, not
// the one the prefix's own last step chose.
func TestRelationsSeedsOfASharedPrefix(t *testing.T) {
	steps := func(ids ...string) map[string]any {
		var s []any
		for _, id := range ids {
			s = append(s, map[string]any{"id": id})
		}
		return map[string]any{"steps": s}
	}
	def := &catalog.Definition{Paths: []catalog.PathDecl{{ID: "p001", Doc: steps("s01", "s02")}, {ID: "p002", Doc: steps("s01", "s02", "s03")}}}
	short := &pathEval{def: def, path: def.Paths[0]}
	long := &pathEval{def: def, path: def.Paths[1]}
	a := tNode(short, map[string]any{"entry": relPod("a"), "s02.target": relSecret("x")})
	a.nRep = maxWitnessReps
	merge(a, tNode(short, map[string]any{"entry": relPod("b"), "s02.target": relSecret("y")}))
	for _, c := range []struct {
		e    *pathEval
		rep  *RelEnd
		want string
	}{{short, &RelEnd{Label: "Secret lab/x"}, "Secret lab/y"}, {long, &RelEnd{Label: "Secret lab/z"}, "Secret lab/z"}} {
		g := &graphRun{e: c.e, mr: &ModelRun{}}
		g.noteSeeds(a, c.rep)
		if len(g.mr.rel.list) != 1 || endLabel(g.mr.rel.list[0].target) != c.want {
			t.Fatalf("%s: %+v", c.e.path.ID, g.mr.rel.list[0].target)
		}
	}
}

// Seeds are told apart by start and by the target of the searching path's
// last step: lineages that differ only at another path's last step are one
// seed, and that path cannot name its target (unseeded, not a guess).
func TestRelationsMixedSeedTargets(t *testing.T) {
	steps := func(ids ...string) map[string]any {
		var s []any
		for _, id := range ids {
			s = append(s, map[string]any{"id": id})
		}
		return map[string]any{"steps": s}
	}
	def := &catalog.Definition{Paths: []catalog.PathDecl{{ID: "p001", Doc: steps("s01")}, {ID: "p002", Doc: steps("s01", "s02")},
		{ID: "p003", Doc: steps("s01", "s02", "s03")}}}
	one, two, three := &pathEval{def: def, path: def.Paths[0]}, &pathEval{def: def, path: def.Paths[1]}, &pathEval{def: def, path: def.Paths[2]}
	entry := relPod("b") // one entry row: one start
	a := tNode(three, map[string]any{"entry": relPod("a")})
	a.nRep = maxWitnessReps
	merge(a, tNode(three, map[string]any{"entry": entry, "s01.target": relSecret("x1"), "s02.target": relSecret("y")}))
	merge(a, tNode(three, map[string]any{"entry": entry, "s01.target": relSecret("x2"), "s02.target": relSecret("y")}))
	if len(a.seeds.list) != 1 || a.seeds.list[0].n != 2 || fmt.Sprint(a.seeds.list[0].mixed) != "[s01]" {
		t.Fatalf("seeds %+v", a.seeds.list)
	}
	for _, c := range []struct {
		e        *pathEval
		want     string
		unseeded uint64
	}{{one, "", 2}, {two, "Secret lab/y", 0}, {three, "Secret lab/z", 0}} {
		g := &graphRun{e: c.e, mr: &ModelRun{}}
		g.noteSeeds(a, &RelEnd{Label: "Secret lab/z"})
		if g.mr.rel.unseeded != c.unseeded || (c.want != "" && endLabel(g.mr.rel.list[0].target) != c.want) || (c.want == "" && len(g.mr.rel.list) != 0) {
			t.Fatalf("%s: unseeded %d relations %+v", c.e.path.ID, g.mr.rel.unseeded, g.mr.rel.list)
		}
	}
}

// Past maxSeeds a state only counts the lineages: the list is not complete.
func TestRelationsSeedBound(t *testing.T) {
	e := relEval("s01", "s02")
	a := tNode(e, map[string]any{"entry": relPod("a"), "s02.target": relSecret("x")})
	a.nRep = maxWitnessReps
	for i := 0; i < maxSeeds+2; i++ {
		merge(a, tNode(e, map[string]any{"entry": relPod(fmt.Sprint("p", i))}))
	}
	g := &graphRun{e: e, mr: &ModelRun{Profile: ModelProfile{ID: "general"}}}
	rep, _ := e.lastTarget(a.c.choices)
	g.noteSeeds(a, rep)
	if g.mr.rel.unseeded != 2 || len(g.mr.rel.list) != maxSeeds {
		t.Fatalf("unseeded %d relations %d", g.mr.rel.unseeded, len(g.mr.rel.list))
	}
}

// KubeSeek-019 on the privileged fixture: every witness's relation is
// recorded (the foothold to the node it targets), and the list is
// complete.
func TestRelationsOfPrivilegedWorkloadPath(t *testing.T) {
	pr := runBuiltin(t, privilegedCluster(t, nil), "KubeSeek-019", "p001")
	p := pr.Relations
	if pr.Result.Value != evaluate.True || p == nil || len(p.Items) == 0 || !p.Complete() {
		t.Fatalf("path %s relations %+v", pr.Result.Value.Letter(), p)
	}
	var w uint64
	pointed := false
	for _, r := range p.Items {
		if r.Target == nil || r.Source.Label == "" || len(r.Models) == 0 {
			t.Fatalf("relation %+v", r)
		}
		w += r.Witnesses
		pointed = pointed || len(r.Points) > 0
	}
	if w < pr.Fixes.Witnesses || !pointed {
		t.Fatalf("relations hold %d of %d witnesses (points: %v)", w, pr.Fixes.Witnesses, pointed)
	}
}
