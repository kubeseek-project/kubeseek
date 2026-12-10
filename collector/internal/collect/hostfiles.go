package collect

// host.files without node access: for every Node, one row per
// file purpose the engine binds host-file steps to, with the path not
// collected. The rows name the target files of each node (control plane
// purposes on a node labelled control-plane or master); existence, path,
// mode and owner stay unobserved, so a step that needs them stays U. Without
// the dataset the engine cannot bind host-file targets at all and leaves
// every lineage through them undecided.

var hostControlPurposes = []string{"apiserver_manifest", "controller_manager_manifest", "scheduler_manifest", "etcd_manifest",
	"cni_config", "etcd_data_directory", "administrative_kubeconfig", "scheduler_kubeconfig", "controller_manager_kubeconfig",
	"kubernetes_pki_tree", "kubernetes_pki_certificate", "kubernetes_pki_private_key"}

var hostWorkerPurposes = []string{"kubelet_service_unit", "kube_proxy_kubeconfig", "kubelet_kubeconfig", "kubelet_client_ca",
	"kubelet_config", "kubelet_dropin"}

const notCollectedPath = "<not-collected>"

func hostFiles(cols []*collected, clusterID string) map[string]any {
	nodes := find(cols, "", "Node")
	ref := "inventory:" + canonical("", "Node")
	col := map[string]any{"status": "complete", "coverage": "complete", "scope": "cluster", "cluster_id": clusterID,
		"fields_complete": true, "source_refs": []any{ref}}
	items := []any{}
	if nodes == nil || !nodes.lr.Complete {
		col["status"], col["coverage"], col["fields_complete"] = "partial", "partial", false
		col["reason"] = "node_collection_incomplete"
		return map[string]any{"collection": col, "items": items}
	}
	control := map[string]bool{}
	for _, p := range hostControlPurposes {
		control[p] = true
	}
	for _, n := range sortedByUID(nodes.lr.Items) {
		uid := str(get(n, "metadata", "uid"))
		labels, _ := get(n, "metadata", "labels").(map[string]any)
		_, cp := labels["node-role.kubernetes.io/control-plane"]
		_, master := labels["node-role.kubernetes.io/master"]
		purposes := hostWorkerPurposes
		if cp || master {
			purposes = append(append([]string(nil), hostControlPurposes...), hostWorkerPurposes...)
		}
		for _, p := range purposes {
			role := "worker"
			if control[p] {
				role = "control-plane"
			}
			id := uid + ":" + p + ":" + notCollectedPath
			items = append(items, map[string]any{
				"metadata":    map[string]any{"name": id, "uid": id},
				"labels":      map[string]any{"purpose": p, "node_role": role},
				"node_uid":    uid,
				"path":        notCollectedPath,
				"resolution":  map[string]any{"status": "resolved"},
				"source_refs": []any{ref},
			})
		}
	}
	return map[string]any{"collection": col, "items": items}
}
