package facts

import "testing"

// When a later step reads host files, each attacker workload proposal
// has a variant mounting the node root (KubeSeek-014/p001, p002: without
// it the same-node combinations fail with no_hostpath_mount_in_execution);
// the variant's labels, selector and name stay consistent.
func TestHostPathVariants(t *testing.T) {
	env := roleContext(t, obj("Namespace", "", "app", map[string]any{}), obj("ServiceAccount", "app", "web", map[string]any{}))
	gen := createWithSA("create_workload", []workloadKind{kindPod, kindDeployment})
	plain := gen(env, map[string]any{"kind": "Namespace", "name": "app"})
	env.Hints["$host_path_variant"] = true
	with := gen(env, map[string]any{"kind": "Namespace", "name": "app"})
	if len(with.Rows) != 2*len(plain.Rows) {
		t.Fatalf("one variant per proposal: %d vs %d", len(with.Rows), len(plain.Rows))
	}
	for _, r := range with.Rows[len(plain.Rows):] {
		body, _ := r["body"].(map[string]any)
		spec := templateSpecOf(body)
		if !mountsHostPath(spec) {
			t.Fatalf("variant without hostPath: %v", r["name"])
		}
		name := strOf(r["name"])
		if strOf(get(body, "metadata", "name")) != name {
			t.Fatal("object name follows the variant name")
		}
		if strOf(body["kind"]) == "Deployment" && (get(body, "spec", "selector", "matchLabels", "app") != name ||
			get(body, "spec", "template", "metadata", "labels", "app") != name) {
			t.Fatal("selector and template labels agree")
		}
	}
	for _, r := range plain.Rows {
		if mountsHostPath(templateSpecOf(r["body"].(map[string]any))) {
			t.Fatal("without the hint no proposal mounts the host")
		}
	}
}
