package collect

import (
	"context"
	"reflect"
	"testing"

	"github.com/kubeseek-project/kubeseek/collector/internal/collect/fakeapi"
	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

// selfCluster runs KubeSeek in namespace kubeseek as ServiceAccount
// kubeseek, next to objects that only look like it.
func selfCluster() *fakeapi.API {
	f := &fakeapi.API{Version: map[string]any{"major": "1", "minor": "36", "gitVersion": "v1.36.6"}}
	f.Add("", "v1", "namespaces", "Namespace", false,
		map[string]any{"metadata": fakeapi.Meta("kube-system", "", "ns-ks")},
		map[string]any{"metadata": fakeapi.Meta("kubeseek", "", "ns-kubeseek")})
	f.Add("", "v1", "serviceaccounts", "ServiceAccount", true,
		map[string]any{"metadata": fakeapi.Meta("kubeseek", "kubeseek", "sa-self")},
		map[string]any{"metadata": fakeapi.Meta("default", "kubeseek", "sa-default")},
		map[string]any{"metadata": fakeapi.Meta("kubeseek", "other", "sa-other")})
	podAs := func(name, ns, uid, sa string) map[string]any {
		spec := map[string]any{"containers": []any{map[string]any{"name": "c", "image": "i"}}}
		if sa != "" {
			spec["serviceAccountName"] = sa
		}
		return map[string]any{"metadata": fakeapi.Meta(name, ns, uid), "spec": spec, "status": map[string]any{"phase": "Running"}}
	}
	f.Add("", "v1", "pods", "Pod", true,
		podAs("kubeseek-scan-x", "kubeseek", "pod-self", "kubeseek"),
		podAs("kubeseek-results-reader", "kubeseek", "pod-reader", ""), // runs as default
		podAs("kubeseek-scan-x", "other", "pod-other", "kubeseek"))
	template := map[string]any{"spec": map[string]any{"serviceAccountName": "kubeseek", "containers": []any{map[string]any{"name": "c", "image": "i"}}}}
	f.Add("batch", "v1", "jobs", "Job", true,
		map[string]any{"metadata": fakeapi.Meta("kubeseek-scan", "kubeseek", "job-self"), "spec": map[string]any{"template": template}})
	f.Add("batch", "v1", "cronjobs", "CronJob", true,
		map[string]any{"metadata": fakeapi.Meta("kubeseek-scan", "kubeseek", "cj-self"),
			"spec": map[string]any{"schedule": "0 3 * * *", "jobTemplate": map[string]any{"spec": map[string]any{"template": template}}}})
	// the in-cluster dashboard server
	f.Add("apps", "v1", "deployments", "Deployment", true,
		map[string]any{"metadata": fakeapi.Meta("kubeseek-dashboard", "kubeseek", "deploy-self"), "spec": map[string]any{"template": template}},
		map[string]any{"metadata": fakeapi.Meta("kubeseek-dashboard", "other", "deploy-other"), "spec": map[string]any{"template": template}})
	f.Add("apps", "v1", "replicasets", "ReplicaSet", true,
		map[string]any{"metadata": fakeapi.Meta("kubeseek-dashboard-1", "kubeseek", "rs-self"), "spec": map[string]any{"template": template}})
	subject := func(name, ns string) map[string]any {
		return map[string]any{"kind": "ServiceAccount", "name": name, "namespace": ns}
	}
	roleRef := map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "kubeseek-read"}
	f.Add("rbac.authorization.k8s.io", "v1", "clusterrolebindings", "ClusterRoleBinding", false,
		map[string]any{"metadata": fakeapi.Meta("kubeseek-read", "", "crb-self"), "roleRef": roleRef,
			"subjects": []any{subject("kubeseek", "kubeseek")}},
		map[string]any{"metadata": fakeapi.Meta("shared", "", "crb-shared"), "roleRef": roleRef,
			"subjects": []any{subject("kubeseek", "kubeseek"), subject("ops", "other")}})
	f.Add("rbac.authorization.k8s.io", "v1", "rolebindings", "RoleBinding", true,
		map[string]any{"metadata": fakeapi.Meta("kubeseek", "kubeseek", "rb-self"), "roleRef": roleRef,
			"subjects": []any{subject("kubeseek", "kubeseek")}})
	return f
}

func collectSelf(t *testing.T, self *Self) (map[string]any, *observation.Snapshot) {
	t.Helper()
	o := fixedOptions()
	o.Self = self
	r, err := Collect(context.Background(), selfCluster(), o)
	if err != nil {
		t.Fatal(err)
	}
	doc, _ := roundTrip(t, r.Snapshot)
	snap, err := observation.ParseSnapshot(doc)
	if err != nil {
		t.Fatalf("engine rejects the snapshot: %v", err)
	}
	return doc, snap
}

// The snapshot names the identity KubeSeek ran as and the objects that
// carry it (its ServiceAccount and the Pods, Jobs, CronJobs, Deployments
// and ReplicaSets that run as it in its namespace); every object stays in
// the inventory.
func TestSelfRecorded(t *testing.T) {
	doc, snap := collectSelf(t, &Self{Namespace: "kubeseek", ServiceAccount: "kubeseek"})
	got, _ := get(doc, "collector", "self").(map[string]any)
	want := map[string]any{"namespace": "kubeseek", "service_account": "kubeseek", "handling": "marked",
		"principals": []any{"cj-self", "deploy-self", "job-self", "pod-self", "rs-self", "sa-self"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("collector.self = %v, want %v", got, want)
	}
	for _, uid := range []string{"sa-self", "pod-self", "job-self", "cj-self", "deploy-self", "rs-self", "crb-self", "rb-self",
		"pod-reader", "pod-other", "sa-other", "deploy-other"} {
		if snap.ByUID[uid] == nil {
			t.Errorf("%s left the inventory", uid)
		}
	}

	doc, _ = collectSelf(t, nil)
	if get(doc, "collector", "self") != nil {
		t.Error("collector.self without a self identity")
	}
}

// Excluded, the objects that carry the self identity and the bindings that
// grant it alone leave the snapshot and the supplement; the snapshot says
// how many of each kind left. Look-alikes and shared bindings stay.
func TestSelfExcluded(t *testing.T) {
	o := fixedOptions()
	o.Self = &Self{Namespace: "kubeseek", ServiceAccount: "kubeseek", Exclude: true}
	r, err := Collect(context.Background(), selfCluster(), o)
	if err != nil {
		t.Fatal(err)
	}
	doc, _ := roundTrip(t, r.Snapshot)
	supDoc, _ := roundTrip(t, r.Supplement)
	snap, err := observation.ParseSnapshot(doc)
	if err != nil {
		t.Fatalf("engine rejects the snapshot: %v", err)
	}
	sup, err := observation.ParseSupplement(supDoc)
	if err != nil {
		t.Fatalf("engine rejects the supplement: %v", err)
	}
	if err := observation.Bind(snap, sup); err != nil {
		t.Fatalf("engine cannot bind the supplement: %v", err)
	}
	got, err := wire.Canonical(get(doc, "collector", "self"))
	if err != nil {
		t.Fatal(err)
	}
	want := `{"excluded":{"ClusterRoleBinding":1,"CronJob":1,"Deployment":1,"Job":1,"Pod":1,"ReplicaSet":1,"RoleBinding":1,"ServiceAccount":1},` +
		`"handling":"excluded","namespace":"kubeseek","service_account":"kubeseek"}`
	if string(got) != want {
		t.Fatalf("collector.self = %s, want %s", got, want)
	}
	for _, uid := range []string{"sa-self", "pod-self", "job-self", "cj-self", "deploy-self", "rs-self", "crb-self", "rb-self"} {
		if snap.ByUID[uid] != nil {
			t.Errorf("%s still in the inventory", uid)
		}
	}
	for _, uid := range []string{"pod-reader", "pod-other", "sa-other", "sa-default", "crb-shared", "ns-kubeseek", "deploy-other"} {
		if snap.ByUID[uid] == nil {
			t.Errorf("%s left the inventory", uid)
		}
	}
	for _, it := range asList(supDoc["items"]) {
		if str(get(it, "resource_ref", "uid")) == "pod-self" {
			t.Error("supplement item of an excluded Pod")
		}
	}
	if c := snap.Collections["K8S::core::Pod"]; c == nil || c.Status != "COMPLETE" {
		t.Errorf("Pod collection %+v", c)
	}
}
