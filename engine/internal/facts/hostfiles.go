package facts

import "github.com/kubeseek-project/kubeseek/contracts/observation"

func init() { Register("facts.host_files", cachedHostFiles) }

// cachedHostFiles returns the context's facts.host_files result, built once
// (the source is state-free). The rows are shared: callers read them only,
// and the slice has no spare capacity, so an append copies it.
func cachedHostFiles(env *Env) Result {
	ix := env.Index
	if ix == nil || ix.ctx != env.Ctx {
		return hostFiles(env)
	}
	ix.hostFilesOnce.Do(func() {
		ix.hostFilesRes = hostFiles(env)
		rows := ix.hostFilesRes.Rows
		ix.hostFilesRes.Rows = rows[:len(rows):len(rows)]
		ix.hostFilesByUID = make(map[string]map[string]any, len(rows))
		for _, r := range rows {
			if uid := strOf(get(r, "resource_ref", "uid")); uid != "" {
				if _, dup := ix.hostFilesByUID[uid]; !dup {
					ix.hostFilesByUID[uid] = r
				}
			}
		}
	})
	return ix.hostFilesRes
}

// HostPathFileBasis marks a host file observed through a hostPath volume of
// type File that a running container mounts: the kubelet only sets up such
// a volume (and so only starts the container) when a regular file exists at
// the path on the Pod's node.
const HostPathFileBasis = "HOSTPATH_TYPE_FILE_MOUNTED_BY_RUNNING_CONTAINER"

// hostFiles implements facts.host_files: host file observations bound
// to their Node, from two sources (plus the kubelet Pod token files derived
// from the Pod specs, tokenfiles.go):
//
//   - the host.files dataset (collector records). Paths and existence the
//     collector did not record stay unobserved (no `exists` field); only an
//     approved model assumption can bridge them.
//   - hostPath volumes of type File of observed Pods: the exact path
//     and its existence on the Pod's node are observed while a container
//     that mounts the volume runs. Other hostPath types prove nothing about
//     individual files (a Directory mount does not name its files).
//
// Mode, owner and read permission are never inferred from either source.
func hostFiles(env *Env) Result {
	cid := env.Ctx.Snapshot.ClusterID
	var rows []map[string]any
	seen := map[[2]string]bool{} // (node uid, path)
	complete := true
	reason := ""
	ds, _ := get(env.Ctx.Snapshot.Doc, "datasets", "host.files").(map[string]any)
	if ds == nil {
		complete, reason = false, "host_files_dataset_not_collected"
	} else {
		col, _ := ds["collection"].(map[string]any)
		if strOf(col["status"]) != "complete" {
			complete, reason = false, "host_files_collection_incomplete"
		}
		items, _ := ds["items"].([]any)
		for _, it := range items {
			im, _ := it.(map[string]any)
			md, _ := im["metadata"].(map[string]any)
			nodeUID := strOf(im["node_uid"])
			var nodeRef map[string]any
			if n := env.Ctx.Snapshot.ByUID[nodeUID]; n != nil {
				nodeRef = n.Ref.Wire()
			} else {
				nodeRef = map[string]any{"cluster_id": cid, "apiVersion": "v1", "kind": "Node", "namespace": "", "name": "", "uid": nodeUID}
			}
			labels, _ := im["labels"].(map[string]any)
			row := map[string]any{
				"resource_ref": map[string]any{"cluster_id": cid, "apiVersion": "kubeseek.io/v1", "kind": "HostFile",
					"namespace": "", "name": strOf(md["name"]), "uid": strOf(md["uid"])},
				"node_ref": nodeRef, "purpose": labels["purpose"], "labels": labels,
			}
			if p := strOf(im["path"]); p != "" && p != "<not-collected>" {
				row["host_path"] = p
				seen[[2]string{nodeUID, p}] = true
				if e, ok := im["exists"].(bool); ok {
					row["exists"] = e
				}
			} else {
				row["path_collected"] = false
			}
			// observed DAC metadata (never inferred): mode and numeric owner
			if m, ok := im["mode"].(string); ok && m != "" {
				row["mode"] = m
			}
			if o, ok := im["owner"].(map[string]any); ok {
				row["owner"] = o
			}
			if res, _ := im["resolution"].(map[string]any); strOf(res["status"]) != "resolved" {
				row["resolution"] = res
			}
			rows = append(rows, row)
		}
	}
	rows = append(rows, hostPathFileRows(env, seen)...)
	rows = append(rows, tokenFileRows(env)...)
	// The dataset is a selected list of target files of the
	// nodes it covers; it does not prove that a node it does not cover lacks
	// them. Such a node gets a row whose file is not collected, so a lineage
	// on it stays undecided instead of meeting an empty domain.
	covered := map[string]bool{}
	for _, r := range rows {
		if uid := strOf(get(r, "node_ref", "uid")); uid != "" && r["basis"] != HostPathFileBasis && r["basis"] != TokenFileBasis {
			covered[uid] = true
		}
	}
	for _, n := range env.Index.Kind("Node") {
		if covered[n.Ref.UID] {
			continue
		}
		rows = append(rows, map[string]any{
			"resource_ref": map[string]any{"cluster_id": cid, "apiVersion": "kubeseek.io/v1", "kind": "HostFile",
				"namespace": "", "name": "<not-collected>", "uid": "host-files-not-covered:" + n.Ref.UID},
			"node_ref": n.Ref.Wire(), "labels": map[string]any{}, "path_collected": false,
			"coverage": "node_not_covered_by_host_files",
		})
	}
	if ok, why := env.Index.CollectionComplete("Node"); !ok && complete {
		complete, reason = false, why
	}
	if ok, why := env.Index.CollectionComplete("Pod"); !ok && complete {
		complete, reason = false, why
	}
	if !complete {
		return Incomplete("INPUT_MISSING", reason, rows...)
	}
	return Complete(rows...)
}

// hostPathFileRows: one row per (node, path) of a hostPath volume of type
// File mounted by a running container of an observed Pod.
func hostPathFileRows(env *Env, seen map[[2]string]bool) []map[string]any {
	cid := env.Ctx.Snapshot.ClusterID
	var rows []map[string]any
	for _, pod := range env.Index.Kind("Pod") {
		spec := PodSpec(pod)
		node := env.Index.Find("Node", "", strOf(get(spec, "nodeName")))
		if spec == nil || node == nil {
			continue
		}
		files := map[string]string{} // volume name -> path
		vols, _ := spec["volumes"].([]any)
		for _, v := range vols {
			vm, _ := v.(map[string]any)
			hp, _ := vm["hostPath"].(map[string]any)
			if hp != nil && strOf(hp["type"]) == "File" && strOf(hp["path"]) != "" {
				files[strOf(vm["name"])] = strOf(hp["path"])
			}
		}
		if len(files) == 0 {
			continue
		}
		for _, c := range RunningContainerSpecs(spec) {
			if ContainerRunState(pod, strOf(c["name"])) != RunRunning {
				continue
			}
			mounts, _ := c["volumeMounts"].([]any)
			for _, m := range mounts {
				mm, _ := m.(map[string]any)
				path, ok := files[strOf(mm["name"])]
				key := [2]string{node.Ref.UID, path}
				if !ok || seen[key] {
					continue
				}
				seen[key] = true
				rows = append(rows, hostPathFileRow(cid, node, pod, strOf(c["name"]), path))
			}
		}
	}
	return rows
}

func hostPathFileRow(cid string, node, pod *observation.Resource, container, path string) map[string]any {
	uid := "hostpath:" + node.Ref.UID + ":" + path
	return map[string]any{
		"resource_ref": map[string]any{"cluster_id": cid, "apiVersion": "kubeseek.io/v1", "kind": "HostFile",
			"namespace": "", "name": path, "uid": uid},
		"node_ref": node.Ref.Wire(), "host_path": path, "exists": true, "labels": map[string]any{},
		"basis":       HostPathFileBasis,
		"observed_by": map[string]any{"pod_ref": pod.Ref.Wire(), "container": container},
	}
}
