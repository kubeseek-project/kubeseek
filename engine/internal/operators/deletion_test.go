package operators

import (
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
)

func eventContext(t *testing.T, events ...any) *observation.Context {
	cols := map[string]any{"K8S::core::Event": map[string]any{"status": "COMPLETE", "count": wire.NewInt(0), "reason": nil}}
	doc := map[string]any{"format": "kubeseek.snapshot.v1", "snapshot_id": "s", "cluster_id": "c", "collected_at": "x",
		"sources": map[string]any{}, "resources": map[string]any{}, "datasets": map[string]any{},
		"inventory": map[string]any{"collections": cols, "resources": events}}
	if _, err := wire.Seal(doc); err != nil {
		t.Fatal(err)
	}
	snap, err := observation.ParseSnapshot(doc)
	if err != nil {
		t.Fatal(err)
	}
	return &observation.Context{Snapshot: snap, SnapshotSHA: snap.SHA256, ContextSHA: snap.SHA256}
}

func event(name string, md map[string]any) map[string]any {
	r := row("Event", "app", name, map[string]any{"metadata": md})
	r["api_version"] = "v1"
	return r
}

// A delete removes the object only when no finalizer holds it.
func TestResourceDeletionPossible(t *testing.T) {
	oc := eventContext(t,
		event("free", map[string]any{"finalizers": []any{}}),
		event("held", map[string]any{"finalizers": []any{"example.com/keep"}}),
		event("omitted", map[string]any{}),
		event("odd", map[string]any{"finalizers": "example.com/keep"}),
		event("dying", map[string]any{"finalizers": []any{}, "deletionTimestamp": "2026-01-01T00:00:00Z"}))
	ref := func(name string) map[string]any {
		return map[string]any{"kind": "Event", "namespace": "app", "name": name, "uid": "Event-app-" + name}
	}
	call := func(name, verb string, target map[string]any) *evaluate.Result {
		return resourceDeletionPossible(testEnv{oc}, map[string]any{
			"target":  map[string]any{"resource_ref": ref(name)},
			"request": map[string]any{"verb": verb, "target": target},
		})
	}
	cases := []struct {
		name string
		r    *evaluate.Result
		want evaluate.Value
	}{
		{"no finalizers", call("free", "delete", ref("free")), evaluate.True},
		{"finalizer holds", call("held", "delete", ref("held")), evaluate.Unknown},
		// the API omits an empty list: no field in an observed object is none
		{"finalizers omitted", call("omitted", "delete", ref("omitted")), evaluate.True},
		{"finalizers not a list", call("odd", "delete", ref("odd")), evaluate.Unknown},
		{"already deleting", call("dying", "delete", ref("dying")), evaluate.False},
		{"not a delete", call("free", "patch", ref("free")), evaluate.False},
		{"other object", call("free", "delete", ref("held")), evaluate.False},
		{"not in state", call("gone", "delete", ref("gone")), evaluate.Unknown},
	}
	for _, c := range cases {
		if c.r.Value != c.want {
			t.Errorf("%s: got %s (%s)", c.name, c.r.Value.Letter(), c.r.Reason)
		}
	}
}

// Distinct members of a node set.
func TestSetsDistinctNodes(t *testing.T) {
	node := func(uid string) any { return map[string]any{"kind": "Node", "cluster_id": "c", "uid": uid} }
	call := func(set map[string]any, count int64) *evaluate.Result {
		return setsDistinctNodes(testEnv{}, map[string]any{"nodes": set, "count": wire.NewInt(count),
			"distinct_by": []any{"cluster_id", "uid"}})
	}
	if r := call(map[string]any{"resource_refs": []any{node("a"), node("b")}}, 2); r.Value != evaluate.True {
		t.Fatalf("two nodes: %s", r.Reason)
	}
	if r := call(map[string]any{"resource_refs": []any{node("a"), node("a")}}, 2); r.Value != evaluate.False {
		t.Fatalf("duplicate members are one node: %s", r.Reason)
	}
	if r := call(map[string]any{"resource_refs": []any{node("a")}}, 2); r.Value != evaluate.False {
		t.Fatalf("one node: %s", r.Reason)
	}
	if r := call(map[string]any{"resource_refs": []any{node("a"), map[string]any{"kind": "Node", "cluster_id": "c"}}}, 2); r.Value != evaluate.Unknown {
		t.Fatalf("unobserved uid must stay unknown: %s", r.Reason)
	}
	if r := call(map[string]any{}, 2); r.Value != evaluate.Unknown {
		t.Fatalf("unobserved members: %s", r.Reason)
	}
}

// Contention needs a shared node; without explicit criteria a shared
// node stays U.
func TestResourceCapacityAllows(t *testing.T) {
	node := func(uid, name string) map[string]any { return map[string]any{"kind": "Node", "uid": uid, "name": name} }
	exec := func(n map[string]any) map[string]any { return map[string]any{"node_ref": n} }
	set := func(complete bool, ns ...map[string]any) map[string]any {
		var m []any
		for _, n := range ns {
			m = append(m, exec(n))
		}
		return map[string]any{"kind": "ResultSet", "members": m, "complete": complete}
	}
	victim := func(unresolved int64, ns ...map[string]any) map[string]any {
		var refs []any
		for _, n := range ns {
			refs = append(refs, n)
		}
		return map[string]any{"resource_ref": map[string]any{"kind": "WorkloadSet", "name": "Deployment/shop"}, "node_refs": refs,
			"members_unresolved": wire.NewInt(unresolved)}
	}
	a, b, c := node("ua", "a"), node("ub", "b"), node("uc", "c")
	criteria := Missing{Ref: "$context.resource_consumption_criteria", Reason: "reference_unresolved"}
	call := func(execs any, tgt map[string]any) *evaluate.Result {
		return resourceCapacityAllows(testEnv{}, map[string]any{"executions": execs, "target": tgt, "criteria": criteria})
	}
	cases := []struct {
		name   string
		r      *evaluate.Result
		want   evaluate.Value
		reason string
	}{
		{"shared node", call(set(true, a, b), victim(0, b, c)), evaluate.Unknown, "resource_consumption_criteria_not_provided"},
		{"no shared node", call(set(true, a, b), victim(0, c)), evaluate.False, "no_shared_node_with_workload_set"},
		{"incomplete executions", call(set(false, a), victim(0, c)), evaluate.Unknown, "shared_nodes_not_fully_observed"},
		{"unresolved victim members", call(set(true, a), victim(1, c)), evaluate.Unknown, "shared_nodes_not_fully_observed"},
		{"name-only node ref matches uid ref", call(set(true, map[string]any{"kind": "Node", "name": "c"}), victim(0, c)), evaluate.Unknown, "resource_consumption_criteria_not_provided"},
		{"single execution", call(exec(c), victim(0, c)), evaluate.Unknown, "resource_consumption_criteria_not_provided"},
	}
	for _, k := range cases {
		if k.r.Value != k.want || k.r.Reason != k.reason {
			t.Errorf("%s: got %s %s", k.name, k.r.Value.Letter(), k.r.Reason)
		}
	}
}

// A static Pod may not refer to API objects.
func TestStaticRuntimeAllows(t *testing.T) {
	oc := kubeletContext(t, nil, nil)
	exec := map[string]any{"node_ref": map[string]any{"kind": "Node", "name": "n1"}}
	pod := func(spec map[string]any) map[string]any {
		return map[string]any{"apiVersion": "v1", "kind": "Pod", "spec": spec}
	}
	ctr := []any{map[string]any{"name": "c"}}
	cases := []struct {
		name   string
		spec   map[string]any
		reason string
	}{
		{"secret volume", map[string]any{"automountServiceAccountToken": false, "containers": ctr,
			"volumes": []any{map[string]any{"name": "s", "secret": map[string]any{"secretName": "x"}}}}, "static_pod_refers_to_api_object:volume.secret"},
		{"secret env", map[string]any{"containers": []any{map[string]any{"name": "c", "env": []any{map[string]any{"name": "x",
			"valueFrom": map[string]any{"secretKeyRef": map[string]any{"name": "s", "key": "k"}}}}}}}, "static_pod_refers_to_api_object:env.valueFrom.secretKeyRef"},
		{"no containers", map[string]any{"automountServiceAccountToken": false}, "manifest_without_containers"},
	}
	for _, c := range cases {
		if r := staticRuntimeAllows(testEnv{oc}, map[string]any{"execution": exec, "proposal": pod(c.spec)}); r.Value != evaluate.False || r.Reason != c.reason {
			t.Errorf("%s: got %s %s", c.name, r.Value.Letter(), r.Reason)
		}
	}
	// no token is injected into a static Pod, fieldRef is local
	// and a ServiceAccount name only affects the mirror Pod — none refutes
	for name, spec := range map[string]map[string]any{
		"automount unset": {"containers": ctr},
		"service account": {"serviceAccountName": "builder", "containers": ctr},
		"fieldRef environment": {"containers": []any{map[string]any{"name": "c", "env": []any{map[string]any{"name": "n",
			"valueFrom": map[string]any{"fieldRef": map[string]any{"fieldPath": "spec.nodeName"}}}}}}},
	} {
		if r := staticRuntimeAllows(testEnv{oc}, map[string]any{"execution": exec, "proposal": pod(spec)}); r.Value == evaluate.False {
			t.Errorf("%s must not be refuted: %s", name, r.Reason)
		}
	}
	// readiness is not observed in this fixture
	if r := staticRuntimeAllows(testEnv{oc}, map[string]any{"execution": exec, "proposal": pod(map[string]any{"automountServiceAccountToken": false, "containers": ctr})}); r.Value != evaluate.Unknown {
		t.Errorf("unobserved readiness must stay U: %s %s", r.Value.Letter(), r.Reason)
	}
}
