package operators

import (
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
)

// KubeSeek-043: the declared start capability to write into a node's
// static Pod manifest directory covers a file directly inside that
// directory on that node. With the node's staticPodPath captured it is
// decided; unobserved, it is undecided (no model plan here); another node
// is not covered.
func TestStaticManifestWriteCapability(t *testing.T) {
	oc := admissionContext(t, row("Node", "", "n1", map[string]any{}), row("Node", "", "n2", map[string]any{}))
	for _, r := range oc.Snapshot.Resources {
		if r.Ref.Kind == "Node" && r.Ref.Name == "n2" {
			r.Supplement = &observation.SupplementItem{Ref: r.Ref, Fields: map[string]any{"scenarioCapturedKubeletConfiguration": map[string]any{
				"state": "PRESENT", "value": map[string]any{"field_states": map[string]any{"staticPodPath": "PRESENT"},
					"settings": map[string]any{"staticPodPath": "/srv/static"}}}}}
		}
	}
	env := testEnv{oc}
	capOn := func(node string) map[string]any {
		return map[string]any{"kind": "NodeFileWrite", "capability": "STATIC_POD_MANIFEST_WRITE",
			"file": map[string]any{"node_ref": map[string]any{"kind": "Node", "name": node}}}
	}
	file := func(node, p string) map[string]any {
		return map[string]any{"node_ref": map[string]any{"kind": "Node", "name": node}, "host_path": p}
	}
	write := map[string]any{"operation": "write_static_manifest"}
	exec := map[string]any{"node_ref": map[string]any{"kind": "Node", "name": "n2"}, "attacker_defined": true, "hypothetical": true}
	call := func(c, f map[string]any) string {
		r := hostFileAccess(env, map[string]any{"execution": exec, "target": f, "request": write, "state": facts.Observed(oc), "capability": c})
		return r.Value.Letter() + ":" + r.Reason
	}
	if got := call(capOn("n2"), file("n2", "/srv/static/x.yaml")); got != "T:static_manifest_write_capability" {
		t.Errorf("captured static pod path: %s", got)
	}
	if got := staticManifestWriteCapability(env, capOn("n2"), file("n2", "/etc/other/x.yaml")); got != nil {
		t.Errorf("a file outside the directory is not covered: %s", got.Reason)
	}
	if got := call(capOn("n1"), file("n1", "/etc/kubernetes/manifests/x.yaml")); got != "U:node_static_pod_path_not_observed" {
		t.Errorf("unobserved static pod path: %s", got)
	}
	if got := staticManifestWriteCapability(env, capOn("n1"), file("n2", "/srv/static/x.yaml")); got != nil {
		t.Error("another node's file is not covered")
	}
	// KubeSeek-043: a manifest write creates a new file in
	// the static Pod directory; a row elsewhere or without a collected path
	// only places it on its node
	unrecorded := map[string]any{"node_ref": map[string]any{"kind": "Node", "name": "n2"}, "path_collected": false}
	if got := call(capOn("n2"), unrecorded); got != "T:static_manifest_write_capability" {
		t.Errorf("a row without a collected path: %s", got)
	}
	if got := call(capOn("n2"), file("n2", "/etc/other/x.yaml")); got != "T:static_manifest_write_capability" {
		t.Errorf("a row outside the directory: %s", got)
	}
	r := hostFileAccess(coreTestEnv{env, map[string]bool{"STATIC_POD_CONFIG": true}}, map[string]any{"execution": exec,
		"target": file("n1", "/var/log/x"), "request": write, "state": facts.Observed(oc), "capability": capOn("n1")})
	if r.Value.Letter() != "T" || !has(r.Assumptions, "STATIC_POD_CONFIG") {
		t.Errorf("kubeadm directory under STATIC_POD_CONFIG: %s %s %v", r.Value.Letter(), r.Reason, r.Assumptions)
	}
}
