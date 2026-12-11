package checks

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	ch "github.com/kubeseek-project/kubeseek/contracts/checks"
	"github.com/kubeseek-project/kubeseek/contracts/observation"
)

// A cluster with the owner shapes of docs/posture-checks-design.md 4.4.
func unitsCtx(t *testing.T) *observation.Context {
	t.Helper()
	priv := `{"containers":[{"name":"a","securityContext":{"privileged":true}}]}`
	plain := `{"serviceAccountName":"app","containers":[{"name":"a"}]}`
	host := `{"hostNetwork":true,"containers":[{"name":"cni"}]}`
	var objs []*observation.Resource
	add := func(apiVersion, kind, ns, name, uid string, props map[string]any, owner *observation.Resource) *observation.Resource {
		r := res(apiVersion, kind, ns, name, props)
		r.Ref.UID = uid
		if owner != nil {
			r.Row["owner_references"] = []any{map[string]any{"apiVersion": owner.Ref.APIVersion, "kind": owner.Ref.Kind,
				"name": owner.Ref.Name, "uid": owner.Ref.UID, "controller": true}}
		}
		objs = append(objs, r)
		return r
	}
	pod := func(ns, name, uid, spec string, owner *observation.Resource) *observation.Resource {
		return add("v1", "Pod", ns, name, uid, map[string]any{"spec": decode(t, spec)}, owner)
	}
	tmpl := func(spec string) map[string]any {
		return map[string]any{"spec": map[string]any{"template": map[string]any{"spec": decode(t, spec)}}}
	}
	// a Deployment with two Pods, one privileged
	web := add("apps/v1", "Deployment", "app", "web", "d-web", tmpl(plain), nil)
	rs := add("apps/v1", "ReplicaSet", "app", "web-1", "rs-web", tmpl(plain), web)
	pod("app", "web-1-a", "pod-web-a", priv, rs)
	pod("app", "web-1-b", "pod-web-b", plain, rs)
	// scaled to zero: judged from the template, not through its ReplicaSet
	idle := add("apps/v1", "Deployment", "app", "idle", "d-idle", tmpl(priv), nil)
	add("apps/v1", "ReplicaSet", "app", "idle-1", "rs-idle", tmpl(priv), idle)
	// a CronJob between runs: judged from the template, not through its Job
	cron := add("batch/v1", "CronJob", "app", "nightly", "cj", map[string]any{"spec": map[string]any{"jobTemplate": map[string]any{
		"spec": map[string]any{"template": map[string]any{"spec": decode(t, plain)}}}}}, nil)
	add("batch/v1", "Job", "app", "nightly-1", "job", tmpl(plain), cron)
	// a per-node daemon with host access
	ds := add("apps/v1", "DaemonSet", "net", "cni", "ds-cni", tmpl(host), nil)
	pod("net", "cni-a", "pod-cni-a", host, ds)
	// a static Pod's mirror
	node := add("v1", "Node", "", "cp", "node-cp", map[string]any{}, nil)
	etcd := pod("kube-system", "etcd-cp", "pod-etcd", `{"containers":[{"name":"etcd"}]}`, node)
	etcd.Labels["component"] = "etcd"
	// no owner; and an owner the snapshot does not have
	pod("app", "debug", "pod-debug", priv, nil)
	pod("app", "ghost-1-a", "pod-ghost", plain, res("apps/v1", "ReplicaSet", "app", "ghost-1", map[string]any{}))
	// RBAC: a reconciled default role and a custom one
	admin := add("rbac.authorization.k8s.io/v1", "ClusterRole", "", "cluster-admin", "cr-admin",
		decode(t, `{"rules":[{"apiGroups":["*"],"resources":["*"],"verbs":["*"]}]}`), nil)
	admin.Labels["kubernetes.io/bootstrapping"] = "rbac-defaults"
	add("rbac.authorization.k8s.io/v1", "ClusterRole", "", "ops", "cr-ops", decode(t, `{"rules":[{"apiGroups":[""],"resources":["*"],"verbs":["get"]}]}`), nil)

	snap := &observation.Snapshot{Doc: map[string]any{"collector": map[string]any{"posture_fields": PostureFieldsMarker}},
		ByUID: map[string]*observation.Resource{}, Collections: map[string]*observation.Collection{}}
	for _, r := range objs {
		snap.Resources = append(snap.Resources, r)
		snap.ByUID[r.Ref.UID] = r
	}
	for _, k := range append([]string{podCollection, targetCollections["ClusterRole"], targetCollections["Role"]}, templateWorkloads...) {
		snap.Collections[k] = &observation.Collection{Key: k, Status: observation.CollectionComplete}
	}
	return &observation.Context{Snapshot: snap, SnapshotSHA: strings.Repeat("a", 64)}
}

func objectsByName(c ch.Check) map[string]ch.Object {
	m := map[string]ch.Object{}
	for _, o := range c.Objects {
		m[o.Kind+"/"+o.Name] = o
	}
	return m
}

func TestUnits(t *testing.T) {
	r := run(t, unitsCtx(t), "pod.privileged", "pod.host-namespaces", "sa.default-account")
	priv := objectsByName(r.Checks[1])
	if len(priv) != 7 {
		t.Fatalf("objects %v", priv)
	}
	web := priv["Deployment/web"]
	if web.Result != ch.Fail || web.Pods == nil || *web.Pods != (ch.Pods{Total: 2, Fail: 1}) || web.FromTemplate || *web.Namespace != "app" {
		t.Fatalf("web %+v", web)
	}
	idle := priv["Deployment/idle"]
	if idle.Result != ch.Fail || idle.Pods != nil || !idle.FromTemplate {
		t.Fatalf("idle %+v", idle)
	}
	if cron := priv["CronJob/nightly"]; cron.Result != ch.Pass || !cron.FromTemplate {
		t.Fatalf("cronjob %+v", cron)
	}
	for _, gone := range []string{"ReplicaSet/web-1", "ReplicaSet/idle-1", "Job/nightly-1", "Pod/web-1-a"} {
		if _, ok := priv[gone]; ok {
			t.Fatalf("%s is reported under its owner", gone)
		}
	}
	if d := priv["Pod/debug"]; d.Result != ch.Fail || d.Pods != nil || d.FromTemplate {
		t.Fatalf("bare Pod %+v", d)
	}
	if g := priv["ReplicaSet/ghost-1"]; g.UID != "ReplicaSet/app/ghost-1" || g.Pods == nil || g.Pods.Total != 1 {
		t.Fatalf("owner missing from the snapshot %+v", g)
	}
	etcd := priv["Pod/etcd-cp"]
	if etcd.Pods != nil || etcd.Infrastructure == nil || *etcd.Infrastructure != "control_plane" {
		t.Fatalf("mirror Pod %+v", etcd)
	}
	cni := objectsByName(r.Checks[0])["DaemonSet/cni"]
	if cni.Result != ch.Fail || cni.Infrastructure == nil || *cni.Infrastructure != "daemonset_host_access" {
		t.Fatalf("cni %+v", cni)
	}
	if w := objectsByName(r.Checks[0])["Deployment/web"]; w.Infrastructure != nil {
		t.Fatalf("web is not node infrastructure: %+v", w)
	}
	// a static Pod has no service account
	sa := objectsByName(r.Checks[2])
	if sa["Pod/etcd-cp"].Result != ch.Pass || sa["Pod/debug"].Result != ch.Fail {
		t.Fatalf("default account %+v %+v", sa["Pod/etcd-cp"], sa["Pod/debug"])
	}
	// the order: namespace, kind, name
	var order []string
	for _, o := range r.Checks[1].Objects {
		order = append(order, o.Kind+"/"+o.Name)
	}
	want := []string{"CronJob/nightly", "Deployment/idle", "Deployment/web", "Pod/debug", "ReplicaSet/ghost-1", "Pod/etcd-cp", "DaemonSet/cni"}
	if !reflect.DeepEqual(order, want) {
		t.Fatalf("order %v", order)
	}

	// the reconciled default role is not a target
	r = run(t, unitsCtx(t), "rbac.wildcard")
	if objs := objectsByName(r.Checks[0]); len(objs) != 1 || objs["ClusterRole/ops"].Result != ch.Fail {
		t.Fatalf("wildcard %+v", r.Checks[0].Objects)
	}

	// a workload collection that is not complete leaves passing checks unknown
	ctx := unitsCtx(t)
	delete(ctx.Snapshot.Collections, "K8S::batch::CronJob")
	r = run(t, ctx, "pod.windows-hostprocess")
	if r.Checks[0].Result != ch.Unknown || *r.Checks[0].Reason != reasonTargetsIncomplete {
		t.Fatalf("incomplete workloads %+v", r.Checks[0])
	}
}

func TestLinks(t *testing.T) {
	ctx := unitsCtx(t)
	doc := map[string]any{"snapshot_sha256": ctx.SnapshotSHA, "supplement_sha256": nil, "results": []any{
		map[string]any{"id": "S1", "paths": []any{
			map[string]any{"id": "p001", "result": map[string]any{"value": true}, "candidates": []any{
				map[string]any{"result": map[string]any{"value": true}, "choices": map[string]any{"entry": map[string]any{
					"source": map[string]any{"pod_ref": map[string]any{"kind": "Pod", "uid": "pod-web-a"}}}}},
				// a witness that does not hold names no step
				map[string]any{"result": map[string]any{"value": false}, "choices": map[string]any{"uid": "pod-debug"}},
			}},
			// fix points name the objects to change
			map[string]any{"id": "p002", "result": map[string]any{"value": true}, "witness_coverage": map[string]any{
				"fix_points": map[string]any{"points": []any{map[string]any{"alternatives": []any{
					map[string]any{"object": map[string]any{"kind": "Deployment", "uid": "d-web"}}}}}}}},
			// a path that does not hold
			map[string]any{"id": "p003", "result": map[string]any{"value": false}, "candidates": []any{
				map[string]any{"result": map[string]any{"value": true}, "choices": map[string]any{"uid": "d-idle"}}}},
		}},
	}}
	links, err := ParseLinks(doc, strings.Repeat("c", 64), ctx.SnapshotSHA, "")
	if err != nil {
		t.Fatal(err)
	}
	cat, err := LoadCatalog()
	if err != nil {
		t.Fatal(err)
	}
	r, err := Evaluate(Input{Ctx: ctx, Catalog: cat, Only: []string{"pod.privileged", "pod.windows-hostprocess"}, EngineVersion: "test", Links: links})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Encode(r); err != nil {
		t.Fatal(err)
	}
	if r.ReportSHA256 == nil || *r.ReportSHA256 != strings.Repeat("c", 64) {
		t.Fatalf("report sha %v", r.ReportSHA256)
	}
	priv := objectsByName(r.Checks[1])
	if got := priv["Deployment/web"].Paths; !reflect.DeepEqual(got, []string{"S1/p001", "S1/p002"}) {
		t.Fatalf("web paths %v", got)
	}
	for _, name := range []string{"Deployment/idle", "Pod/debug"} {
		if got := priv[name].Paths; len(got) != 0 {
			t.Fatalf("%s paths %v", name, got)
		}
	}
	// only failing objects carry paths
	for _, o := range r.Checks[0].Objects {
		if len(o.Paths) != 0 {
			t.Fatalf("passing object with paths %+v", o)
		}
	}
	// a report of another snapshot or supplement is an input error
	if _, err := ParseLinks(doc, "x", strings.Repeat("b", 64), ""); !errors.As(err, new(*LinkError)) {
		t.Fatalf("snapshot mismatch: %v", err)
	}
	if _, err := ParseLinks(doc, "x", ctx.SnapshotSHA, strings.Repeat("d", 64)); !errors.As(err, new(*LinkError)) {
		t.Fatalf("supplement mismatch: %v", err)
	}
}
