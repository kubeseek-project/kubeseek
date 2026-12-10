package facts

import "testing"

// KubeSeek-017·033: scaling a Deployment to zero affects the running Pods its
// controller runs; one row per request, by fingerprint.
func TestAffectedExecutionSets(t *testing.T) {
	pod := func(name, node string, owners ...any) map[string]any {
		p := obj("Pod", "app", name, map[string]any{"spec": map[string]any{"nodeName": node, "containers": []any{map[string]any{"name": "c"}}},
			"status": running()})
		if owners != nil {
			p["owner_references"] = owners
		}
		return p
	}
	ref := func(kind, name string) map[string]any {
		return map[string]any{"kind": kind, "name": name, "uid": "uid-" + name, "controller": true}
	}
	dep := obj("Deployment", "app", "shop", map[string]any{})
	dep["api_version"] = "apps/v1"
	rs := obj("ReplicaSet", "app", "shop-1", map[string]any{})
	rs["owner_references"] = []any{ref("Deployment", "shop")}
	oc := clusterContext(t, map[string]any{}, obj("Node", "", "n1", map[string]any{}), dep, rs,
		pod("shop-a", "n1", ref("ReplicaSet", "shop-1")), pod("shop-b", "n1", ref("ReplicaSet", "shop-1")), pod("solo", "n1"))
	req := map[string]any{"verb": "patch", "api_group": "apps", "resource": "deployments", "subresource": "scale",
		"namespace": "app", "name": "shop", "fingerprint": "fp", "target": map[string]any{"kind": "Deployment", "namespace": "app", "name": "shop"}}
	env := &Env{Ctx: oc, Index: IndexOf(oc), State: Observed(oc), Requests: map[string]any{"selected": req}}
	res := affectedExecutionSets(env)
	if len(res.Rows) != 1 || res.Rows[0]["request_fingerprint"] != "fp" || len(res.Rows[0]["members"].([]any)) != 2 {
		t.Fatalf("affected set: %+v", res.Rows)
	}
}
