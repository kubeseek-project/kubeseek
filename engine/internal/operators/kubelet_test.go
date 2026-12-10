package operators

import (
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
)

func kubeletConfigField(enabled bool) map[string]any {
	return map[string]any{"state": "PRESENT", "value": map[string]any{
		"field_states": map[string]any{"authentication.anonymous.enabled": "PRESENT", "authorization.mode": "PRESENT"},
		"settings":     map[string]any{"authentication.anonymous.enabled": enabled, "authorization.mode": "AlwaysAllow"}}}
}

// kubeletContext builds nodes n1, n2 (with optional node-bound effective
// configurations) and an optional cluster kubelet-config source.
func kubeletContext(t *testing.T, cluster *bool, perNode map[string]bool) *observation.Context {
	cols := map[string]any{}
	for _, k := range []string{"K8S::core::Node", "K8S::core::ConfigMap", "K8S::core::Pod"} {
		cols[k] = map[string]any{"status": "COMPLETE", "count": wire.NewInt(0), "reason": nil}
	}
	res := []any{row("Node", "", "n1", map[string]any{}), row("Node", "", "n2", map[string]any{}),
		row("ConfigMap", "kube-system", "kubelet-config", map[string]any{}),
		row("Pod", "app", "web", map[string]any{"spec": map[string]any{"nodeName": "n2"}})}
	doc := map[string]any{"format": "kubeseek.snapshot.v1", "snapshot_id": "s", "cluster_id": "c", "collected_at": "x",
		"sources": map[string]any{}, "resources": map[string]any{}, "datasets": map[string]any{},
		"inventory": map[string]any{"collections": cols, "resources": res}}
	if _, err := wire.Seal(doc); err != nil {
		t.Fatal(err)
	}
	snap, err := observation.ParseSnapshot(doc)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range snap.Resources {
		switch {
		case r.Ref.Kind == "ConfigMap" && cluster != nil:
			r.Supplement = &observation.SupplementItem{Ref: r.Ref, Fields: map[string]any{"scenarioCapturedKubeletConfiguration": kubeletConfigField(*cluster)}}
		case r.Ref.Kind == "Node":
			if v, ok := perNode[r.Ref.Name]; ok {
				r.Supplement = &observation.SupplementItem{Ref: r.Ref, Fields: map[string]any{"scenarioCapturedKubeletConfiguration": kubeletConfigField(v)}}
			}
		}
	}
	return &observation.Context{Snapshot: snap, SnapshotSHA: snap.SHA256, ContextSHA: snap.SHA256}
}

func anonKubelet(t *testing.T, oc *observation.Context, target map[string]any) *evaluate.Result {
	return authnAnonymous(testEnv{oc}, map[string]any{"target": target})
}

func endpointOf(node string) map[string]any {
	return map[string]any{"node_ref": map[string]any{"kind": "Node", "name": node}, "port": wire.NewInt(10250), "protocol": "TCP"}
}

// Only the configuration bound to the target node decides.
func TestKubeletAnonymousNodeBound(t *testing.T) {
	off := false
	cases := []struct {
		name    string
		cluster *bool
		perNode map[string]bool
		target  map[string]any
		want    evaluate.Value
		reason  string
	}{
		{"cluster source only", &off, nil, endpointOf("n1"), evaluate.Unknown, "kubelet_anonymous_auth_only_in_cluster_configuration_source"},
		{"nothing observed", nil, nil, endpointOf("n1"), evaluate.Unknown, "kubelet_anonymous_auth_not_observed"},
		{"effective denial on node", nil, map[string]bool{"n1": false}, endpointOf("n1"), evaluate.False, "kubelet_anonymous_disabled_on_node"},
		{"nodes differ: n1 denies", nil, map[string]bool{"n1": false, "n2": true}, endpointOf("n1"), evaluate.False, "kubelet_anonymous_disabled_on_node"},
		{"nodes differ: n2 allows", nil, map[string]bool{"n1": false, "n2": true}, endpointOf("n2"), evaluate.True, "kubelet_anonymous_enabled_authorization_alwaysallow"},
		{"node overrides cluster source", &off, map[string]bool{"n2": true}, endpointOf("n2"), evaluate.True, "kubelet_anonymous_enabled_authorization_alwaysallow"},
		{"cluster denies, other node unbound", &off, map[string]bool{"n2": true}, endpointOf("n1"), evaluate.Unknown, "kubelet_anonymous_auth_only_in_cluster_configuration_source"},
		{"pod target resolves its node", nil, map[string]bool{"n2": false}, map[string]any{"resource_ref": map[string]any{"kind": "Pod", "namespace": "app", "name": "web"}}, evaluate.False, "kubelet_anonymous_disabled_on_node"},
		{"target wrapping an endpoint", nil, map[string]bool{"n1": false}, map[string]any{"kubelet_endpoint": endpointOf("n1")}, evaluate.False, "kubelet_anonymous_disabled_on_node"},
		{"unknown node", &off, nil, endpointOf("n9"), evaluate.Unknown, "kubelet_target_node_unresolved"},
	}
	for _, c := range cases {
		oc := kubeletContext(t, c.cluster, c.perNode)
		r := anonKubelet(t, oc, c.target)
		if r.Value != c.want || r.Reason != c.reason {
			t.Errorf("%s: got %s %s, want %s %s", c.name, r.Value.Letter(), r.Reason, c.want.Letter(), c.reason)
		}
	}
}

// An anonymous request the node's kubelet accepts is authorized by its
// mode — Webhook asks RBAC for system:anonymous on nodes/proxy (denied
// without a grant: the authorizer chain is unobserved here, so undecided
// unless RBAC allows); an unobserved mode is undecided.
func TestKubeletAnonymousAuthorizationMode(t *testing.T) {
	oc := kubeletContext(t, nil, map[string]bool{"n2": true})
	set := func(mode any) {
		for _, r := range oc.Snapshot.Resources {
			if r.Ref.Kind == "Node" && r.Ref.Name == "n2" {
				f := r.Supplement.Fields["scenarioCapturedKubeletConfiguration"].(map[string]any)
				v := f["value"].(map[string]any)
				if mode == nil {
					delete(v["field_states"].(map[string]any), "authorization.mode")
					delete(v["settings"].(map[string]any), "authorization.mode")
				} else {
					v["settings"].(map[string]any)["authorization.mode"] = mode
				}
			}
		}
	}
	req := map[string]any{"endpoint": "/run", "http_method": "POST"}
	set("Webhook")
	if r := authnAnonymous(testEnv{oc}, map[string]any{"target": endpointOf("n2"), "request": req}); r.Value == evaluate.True {
		t.Errorf("Webhook without an RBAC grant for system:anonymous: %s %s", r.Value.Letter(), r.Reason)
	}
	set(nil)
	if r := authnAnonymous(testEnv{oc}, map[string]any{"target": endpointOf("n2"), "request": req}); r.Value != evaluate.Unknown || r.Reason != "kubelet_authorization_mode_not_observed" {
		t.Errorf("unobserved mode: %s %s", r.Value.Letter(), r.Reason)
	}
}

// A true check over an execution whose run state is unresolved is
// withheld; a false one stands.
func TestRunStateGate(t *testing.T) {
	ex := map[string]any{"observed": "UNRESOLVED"}
	if r := runStateGate(map[string]any{"execution": ex}, evaluate.Decided(true, "x", nil)); r.Value != evaluate.Unknown || r.Reason != "execution_run_state_not_observed" {
		t.Fatalf("got %s %s", r.Value.Letter(), r.Reason)
	}
	if r := runStateGate(map[string]any{"execution": ex}, evaluate.Decided(false, "x", nil)); r.Value != evaluate.False {
		t.Fatal("a false result must stand")
	}
	if r := runStateGate(map[string]any{"execution": map[string]any{"observed": true}}, evaluate.Decided(true, "x", nil)); r.Value != evaluate.True {
		t.Fatal("a running execution must pass")
	}
}
