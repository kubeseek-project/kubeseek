package operators

import (
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

// kubeletNode is one node of a mixed-version cluster: its kubelet version
// (status.nodeInfo) and the featureGates of its effective configuration
// (nil: absent in the configuration; "unobserved": not captured).
type kubeletNode struct {
	name, version string
	gates         any
}

func mixedKubeletContext(t *testing.T, nodes []kubeletNode, grant []any) *observation.Context {
	cols := map[string]any{}
	for _, k := range []string{"K8S::core::Node", "K8S::core::Pod", "K8S::x::Role", "K8S::x::ClusterRole", "K8S::x::RoleBinding", "K8S::x::ClusterRoleBinding"} {
		cols[k] = map[string]any{"status": "COMPLETE", "count": wire.NewInt(0), "reason": nil}
	}
	res := []any{
		row("ClusterRole", "", "anon-kubelet", map[string]any{"rules": []any{map[string]any{"apiGroups": []any{""}, "resources": grant, "verbs": []any{"get"}}}}),
		row("ClusterRoleBinding", "", "anon-kubelet", map[string]any{
			"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "anon-kubelet"},
			"subjects": []any{map[string]any{"kind": "User", "name": "system:anonymous"}}}),
	}
	for _, n := range nodes {
		status := map[string]any{}
		if n.version != "" {
			status["nodeInfo"] = map[string]any{"kubeletVersion": n.version}
		}
		res = append(res, row("Node", "", n.name, map[string]any{"status": status}))
	}
	doc := map[string]any{"format": "kubeseek.snapshot.v1", "snapshot_id": "s", "cluster_id": "c", "collected_at": "x",
		"sources": map[string]any{}, "resources": map[string]any{}, "datasets": authModes(),
		"inventory": map[string]any{"collections": cols, "resources": res}}
	if _, err := wire.Seal(doc); err != nil {
		t.Fatal(err)
	}
	snap, err := observation.ParseSnapshot(doc)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range snap.Resources {
		for _, n := range nodes {
			if r.Ref.Kind != "Node" || r.Ref.Name != n.name {
				continue
			}
			states := map[string]any{"authentication.anonymous.enabled": "PRESENT", "authorization.mode": "PRESENT"}
			settings := map[string]any{"authentication.anonymous.enabled": true, "authorization.mode": "Webhook"}
			switch g := n.gates.(type) {
			case nil:
				states["featureGates"] = "ABSENT_IN_API"
			case string: // "unobserved"
			default:
				states["featureGates"] = "PRESENT"
				settings["featureGates"] = g
			}
			r.Supplement = &observation.SupplementItem{Ref: r.Ref, Fields: map[string]any{"scenarioCapturedKubeletConfiguration": map[string]any{
				"state": "PRESENT", "value": map[string]any{"field_states": states, "settings": settings}}}}
		}
	}
	oc := &observation.Context{Snapshot: snap, SnapshotSHA: snap.SHA256, ContextSHA: snap.SHA256}
	withAPIServerVersion(oc, "v1.37.2", "37") // mixed-version snapshot: the API server is 1.37.2
	return oc
}

// Mixed versions per operation: the kubelet authorizes
// /pods with nodes/pods before nodes/proxy only under KubeletFineGrainedAuthz,
// which each node's own kubelet version and settings decide (beta from 1.33,
// locked on from 1.36). system:anonymous may get nodes/pods, not nodes/proxy.
func TestKubeletFineGrainedAuthzPerNode(t *testing.T) {
	off := map[string]any{"KubeletFineGrainedAuthz": false}
	pods := map[string]any{"endpoint": "/pods", "http_method": "GET"}
	cases := []struct {
		name  string
		nodes []kubeletNode
		node  string
		req   map[string]any
		want  string
	}{
		{"A 1.34 turned off: proxy only", []kubeletNode{{"a", "v1.34.13", off}, {"b", "v1.35.10", nil}}, "a", pods, "F"},
		{"B 1.35.10 default on: nodes/pods", []kubeletNode{{"a", "v1.34.13", off}, {"b", "v1.35.10", nil}}, "b", pods, "T"},
		{"A 1.35 default on", []kubeletNode{{"a", "v1.35.10", nil}, {"b", "v1.36.6", nil}}, "a", pods, "T"},
		{"A version missing: A undecided", []kubeletNode{{"a", "", nil}, {"b", "v1.35.10", nil}}, "a", pods, "U:INPUT_MISSING"},
		{"A version missing: B unchanged", []kubeletNode{{"a", "", nil}, {"b", "v1.35.10", nil}}, "b", pods, "T"},
		{"A unverified patch: A undecided", []kubeletNode{{"a", "v1.34.14", nil}, {"b", "v1.35.10", nil}}, "a", pods, "U:ENGINE_UNSUPPORTED"},
		{"A unverified patch: B unchanged", []kubeletNode{{"a", "v1.34.14", nil}, {"b", "v1.35.10", nil}}, "b", pods, "T"},
		{"A settings not captured, 1.35", []kubeletNode{{"a", "v1.35.10", "unobserved"}, {"b", "v1.36.6", nil}}, "a", pods, "U:INPUT_MISSING"},
		{"A settings not captured, 1.36 locked", []kubeletNode{{"a", "v1.36.6", "unobserved"}}, "a", pods, "T"},
		// /run and /spec are nodes/proxy in every version
		{"/run is proxy", []kubeletNode{{"b", "v1.36.6", nil}}, "b", map[string]any{"endpoint": "/run", "http_method": "POST"}, "F"},
		{"/spec is proxy", []kubeletNode{{"b", "v1.36.6", nil}}, "b", map[string]any{"endpoint": "/spec", "http_method": "GET"}, "F"},
	}
	for _, c := range cases {
		oc := mixedKubeletContext(t, c.nodes, []any{"nodes/pods"})
		r := authnAnonymous(testEnv{oc}, map[string]any{"target": endpointOf(c.node), "request": c.req})
		got := r.Value.Letter()
		if got == "U" {
			got += ":" + r.Status
		}
		if got != c.want {
			t.Errorf("%s: got %s (%s), want %s", c.name, got, r.Reason, c.want)
		}
	}
}
