package operators

import (
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
)

// Static manifest consumption on a node the host file collection does not cover (KubeSeek-044):
// writing a static manifest creates a new file, so only the static Pod
// directory decides — the node's observed staticPodPath, or the kubeadm
// directory under the model plan's STATIC_POD_CONFIG. A file of a covered
// node whose path was not collected stays undecided.
func TestStaticManifestOnUncoveredNode(t *testing.T) {
	ctx := func(staticPodPath any) *observation.Context {
		oc := objectsContext(t, []string{"Node"}, row("Node", "", "n1", map[string]any{}))
		if staticPodPath != nil {
			for _, r := range oc.Snapshot.Resources {
				r.Supplement = &observation.SupplementItem{Ref: r.Ref, Fields: map[string]any{"scenarioCapturedKubeletConfiguration": map[string]any{
					"state": "PRESENT", "value": map[string]any{"field_states": map[string]any{"staticPodPath": "PRESENT"},
						"settings": map[string]any{"staticPodPath": staticPodPath}}}}}
			}
		}
		return oc
	}
	exec := map[string]any{"node_ref": map[string]any{"kind": "Node", "name": "n1"}}
	manifest := map[string]any{"apiVersion": "v1", "kind": "Pod"}
	uncovered := map[string]any{"node_ref": map[string]any{"kind": "Node", "name": "n1"}, "path_collected": false,
		"coverage": "node_not_covered_by_host_files"}
	unrecorded := map[string]any{"node_ref": map[string]any{"kind": "Node", "name": "n1"}, "path_collected": false}
	elsewhere := map[string]any{"node_ref": map[string]any{"kind": "Node", "name": "n1"}, "host_path": "/var/log/x"}
	manifestRow := map[string]any{"node_ref": map[string]any{"kind": "Node", "name": "n1"}, "host_path": "/etc/kubernetes/manifests/kube-apiserver.yaml"}
	otherNode := map[string]any{"node_ref": map[string]any{"kind": "Node", "name": "n2"}, "path_collected": false}
	cases := []struct {
		name string
		env  Env
		file map[string]any
		want string
	}{
		{"observed staticPodPath", testEnv{ctx("/etc/kubernetes/manifests")}, uncovered, "T:kubelet_reads_static_pod_path"},
		{"static Pods disabled", testEnv{ctx("")}, uncovered, "F:static_pods_disabled_on_node"},
		{"staticPodPath unobserved, no model", testEnv{ctx(nil)}, uncovered, "U:node_static_pod_path_not_observed"},
		{"staticPodPath unobserved, STATIC_POD_CONFIG", coreTestEnv{testEnv{ctx(nil)}, map[string]bool{"STATIC_POD_CONFIG": true}},
			uncovered, "T:kubeadm_static_pod_path_assumed"},
		// KubeSeek-043, KubeSeek-044: the writer creates a
		// new manifest file in the directory whatever row placed the write
		{"covered node, path not recorded", testEnv{ctx("/etc/kubernetes/manifests")}, unrecorded, "T:kubelet_reads_static_pod_path"},
		{"row outside the directory", testEnv{ctx("/etc/kubernetes/manifests")}, elsewhere, "T:kubelet_reads_static_pod_path"},
		{"observed manifest in the directory", testEnv{ctx("/etc/kubernetes/manifests")}, manifestRow, "T:kubelet_reads_static_pod_path"},
		{"row on another node", testEnv{ctx("/etc/kubernetes/manifests")}, otherNode, "F:manifest_on_other_node"},
	}
	for _, c := range cases {
		r := staticManifestConsumed(c.env, map[string]any{"execution": exec, "target": c.file, "proposal": manifest})
		if got := r.Value.Letter() + ":" + r.Reason; got != c.want {
			t.Errorf("%s: got %s, want %s", c.name, got, c.want)
		}
	}
	// the observed manifest is overwritten; any other row writes a new file
	oc := ctx("/etc/kubernetes/manifests")
	if f, _ := staticManifestFile(testEnv{oc}, manifestRow); f["host_path"] != "/etc/kubernetes/manifests/kube-apiserver.yaml" || f["new_file"] == true {
		t.Errorf("overwrite: %v", f)
	}
	if f, _ := staticManifestFile(testEnv{oc}, elsewhere); f["host_path"] != "/etc/kubernetes/manifests/"+newStaticManifestName || f["new_file"] != true {
		t.Errorf("new file: %v", f)
	}
}
