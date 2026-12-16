package facts

import (
	"fmt"
	"path"
	"strings"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

// Kubelet Pod token files.
//
// The kubelet writes a Pod's ServiceAccount token into the Pod's volume
// directory on its node:
//
//	<root>/pods/<Pod UID>/volumes/kubernetes.io~projected/<volume>/<path>
//	<root>/pods/<Pod UID>/volumes/kubernetes.io~secret/<volume>/<key>
//
// on a memory-backed volume, which is torn down after the Pod's containers
// stop: a token file exists only for a Pod that runs on the node. The
// kubelet creates <root>, <root>/pods, the Pod directory and its volumes
// directory with mode 0750 and does not change their owner (the kubelet's
// user, root). The token file's mode and owner follow the Pod spec
// (pkg/volume/projected, pkg/volume/secret, pkg/volume/volume_linux.go):
//
//   - projected: defaultMode (0644 when unset); 0600 when the Pod has a
//     volume user (every container runs as the same runAsUser) or an
//     fsGroup, owned by that user; an fsGroup then sets the group and the
//     read-only mask 0440 (0640).
//   - secret: the key's mode or defaultMode (0644 when unset), root-owned;
//     an fsGroup sets the group and adds 0440.
//
// These rows let the host file scenarios read the tokens of the other
// Pods of a node through a hostPath mount; host.file_access decides the
// read from the directory and file modes above.
const (
	TokenFileBasis   = "KUBELET_POD_TOKEN_VOLUME"
	TokenFilePurpose = "service_account_token"
	// KubeletRootDir is the kubelet's default --root-dir. The directory is
	// a kubelet flag (not a KubeletConfiguration field) and no collected
	// input records it, so the default always applies.
	KubeletRootDir = "/var/lib/kubelet"
	// KubeletDirMode is the mode of the kubelet directories above a token
	// volume (root-owned).
	KubeletDirMode = 0o750
)

// KubeletPodDirs are the root-owned 0750 directories on the way to a Pod's
// token files, outermost first.
func KubeletPodDirs(podUID string) []string {
	return []string{KubeletRootDir, KubeletRootDir + "/pods", KubeletRootDir + "/pods/" + podUID,
		KubeletRootDir + "/pods/" + podUID + "/volumes"}
}

// TokenFileOf parses a kubelet Pod token file path: the Pod UID, the
// volume plugin ("projected" or "secret") and the volume name.
func TokenFileOf(p string) (podUID, plugin, volume string, ok bool) {
	rest, found := strings.CutPrefix(path.Clean(p), KubeletRootDir+"/pods/")
	if !found {
		return "", "", "", false
	}
	parts := strings.Split(rest, "/")
	if len(parts) < 5 || parts[1] != "volumes" {
		return "", "", "", false
	}
	switch parts[2] {
	case "kubernetes.io~projected":
		plugin = "projected"
	case "kubernetes.io~secret":
		plugin = "secret"
	default:
		return "", "", "", false
	}
	return parts[0], plugin, parts[3], true
}

// tokenFileRows: the token files of the observed Pods on observed nodes not
// known to run another OS than Linux. A Pod none of whose containers may run
// holds no token file; one that runs gives an existing file; an undecided
// run state leaves the existence unobserved.
//
// Files a read cannot tell apart share one row: the same node, the same
// ServiceAccount, the same mode and owner, and the same existence. They lie
// under the same kubelet directories, so a reader's DAC decision and the
// identity it gains are the same for each; only a host mount narrower than
// the pods directory may cover some of them, so the row lists every
// member's path (member_paths) and the read takes a covered one. The row
// is named after its first member (Pods in UID order).
func tokenFileRows(env *Env) []map[string]any {
	var rows []map[string]any
	byKey := map[string]map[string]any{}
	for _, r := range tokenFileMembers(env) {
		tf := r["token_file"].(map[string]any)
		k := fmt.Sprint(get(r, "node_ref", "uid"), "\x00", get(r, "service_account", "namespace"), "\x00",
			get(r, "service_account", "name"), "\x00", tf["mode"], "\x00", get(tf, "owner", "uid"), "\x00",
			get(tf, "owner", "gid"), "\x00", r["exists"])
		first := byKey[k]
		if first == nil {
			r["member_paths"] = []any{r["host_path"]}
			r["pod_refs"] = []any{r["pod_ref"]}
			byKey[k] = r
			rows = append(rows, r)
			continue
		}
		first["member_paths"] = append(first["member_paths"].([]any), r["host_path"])
		first["pod_refs"] = append(first["pod_refs"].([]any), r["pod_ref"])
	}
	return rows
}

// TokenFilePaths lists the host paths a host file row stands for: a token
// row's members, else its own path.
func TokenFilePaths(file map[string]any) []string {
	var out []string
	for _, p := range asAnyList(file["member_paths"]) {
		if s := strOf(p); s != "" {
			out = append(out, s)
		}
	}
	if len(out) == 0 && strOf(file["host_path"]) != "" {
		out = append(out, strOf(file["host_path"]))
	}
	return out
}

// tokenFileMembers: one row per token file, before grouping.
func tokenFileMembers(env *Env) []map[string]any {
	cid := env.Ctx.Snapshot.ClusterID
	var rows []map[string]any
	for _, pod := range env.Index.Kind("Pod") {
		spec := PodSpec(pod)
		if spec == nil || isUnknown(spec) || pod.Ref.UID == "" {
			continue
		}
		node := env.Index.Find("Node", "", strOf(get(spec, "nodeName")))
		if node == nil {
			continue
		}
		if os := NodeOS(env.Index, node.Ref.Name); os != "" && os != "linux" {
			continue // another layout (Windows: C:\var\lib\kubelet)
		}
		running, live := podRunSummary(pod)
		if !live {
			continue
		}
		for _, tf := range podTokenFiles(env, pod, spec) {
			p := KubeletRootDir + "/pods/" + pod.Ref.UID + "/volumes/kubernetes.io~" + tf.plugin + "/" + tf.volume + "/" + tf.file
			row := map[string]any{
				"resource_ref": map[string]any{"cluster_id": cid, "apiVersion": "kubeseek.io/v1", "kind": "HostFile",
					"namespace": "", "name": p, "uid": "kubelet-token:" + node.Ref.UID + ":" + pod.Ref.UID + ":" + tf.plugin + ":" + tf.volume},
				"node_ref": node.Ref.Wire(), "host_path": p, "purpose": TokenFilePurpose,
				"labels": map[string]any{"purpose": TokenFilePurpose},
				"basis":  TokenFileBasis, "pod_ref": pod.Ref.Wire(),
				"service_account": map[string]any{"namespace": pod.Ref.Namespace, "name": tf.sa},
				// derived from the kubelet's behaviour and the Pod spec, not
				// observed on the node (kept apart from observed mode/owner)
				"token_file": tf.dac,
			}
			if running {
				row["exists"] = true
			}
			rows = append(rows, row)
		}
	}
	return rows
}

type tokenFile struct {
	plugin, volume, file, sa string
	dac                      map[string]any
}

// podTokenFiles lists the token files of a Pod spec: projected volumes with
// a serviceAccountToken source (the Pod's ServiceAccount) and Secret volumes
// of a valid ServiceAccount token Secret (its ServiceAccount), each only
// when some container mounts the volume.
func podTokenFiles(env *Env, pod *observation.Resource, spec map[string]any) []tokenFile {
	mounted := map[string]bool{}
	for _, k := range []string{"containers", "initContainers"} {
		for _, c := range asAnyList(spec[k]) {
			cm, _ := c.(map[string]any)
			for _, m := range asAnyList(cm["volumeMounts"]) {
				mounted[strOf(get(m.(map[string]any), "name"))] = true
			}
		}
	}
	fsUser, hasUser := podVolumeUser(spec)
	fsGroup, hasGroup := wire.AsInt64(get(spec, "securityContext", "fsGroup"))
	var out []tokenFile
	for _, v := range asAnyList(spec["volumes"]) {
		vm, _ := v.(map[string]any)
		name := strOf(vm["name"])
		if !mounted[name] {
			continue
		}
		if pj, ok := vm["projected"].(map[string]any); ok {
			for _, src := range asAnyList(pj["sources"]) {
				sat, _ := get(src.(map[string]any), "serviceAccountToken").(map[string]any)
				if sat == nil {
					continue
				}
				file := strOf(sat["path"])
				if file == "" {
					continue
				}
				mode := int64(0o644)
				if dm, ok := wire.AsInt64(pj["defaultMode"]); ok {
					mode = dm
				}
				uid, gid := int64(0), int64(0)
				if hasUser || hasGroup {
					mode = 0o600
				}
				if hasUser {
					uid = fsUser
				}
				if hasGroup {
					gid, mode = fsGroup, mode|0o440
				}
				out = append(out, tokenFile{plugin: "projected", volume: name, file: file, sa: ServiceAccountOf(pod),
					dac: tokenDAC(mode, uid, gid)})
			}
			continue
		}
		sec, _ := vm["secret"].(map[string]any)
		sname := strOf(sec["secretName"])
		if sname == "" {
			continue
		}
		sa := SecretTokenServiceAccount(env, pod.Ref.Namespace, sname)
		if sa == "" {
			continue
		}
		mode := int64(0o644)
		if dm, ok := wire.AsInt64(sec["defaultMode"]); ok {
			mode = dm
		}
		file := "token"
		if items := asAnyList(sec["items"]); len(items) > 0 {
			file = ""
			for _, it := range items {
				im, _ := it.(map[string]any)
				if strOf(im["key"]) == "token" {
					file = strOf(im["path"])
					if m, ok := wire.AsInt64(im["mode"]); ok {
						mode = m
					}
				}
			}
			if file == "" {
				continue // the token key is not projected into the volume
			}
		}
		gid := int64(0)
		if hasGroup {
			gid, mode = fsGroup, mode|0o440
		}
		out = append(out, tokenFile{plugin: "secret", volume: name, file: file, sa: sa, dac: tokenDAC(mode, 0, gid)})
	}
	return out
}

func tokenDAC(mode, uid, gid int64) map[string]any {
	return map[string]any{"mode": fmt.Sprintf("%04o", mode), "owner": map[string]any{"uid": uid, "gid": gid}}
}

// podVolumeUser is the kubelet's volume user of a Pod (volume/util
// FsUserFrom): the runAsUser every container of the spec runs as, when
// all of them set the same one (container value, else the Pod's).
func podVolumeUser(spec map[string]any) (int64, bool) {
	psc, _ := spec["securityContext"].(map[string]any)
	podUID, podHas := wire.AsInt64(psc["runAsUser"])
	var user int64
	n := 0
	for _, k := range []string{"initContainers", "containers"} {
		for _, c := range asAnyList(spec[k]) {
			cm, _ := c.(map[string]any)
			u, ok := wire.AsInt64(get(cm, "securityContext", "runAsUser"))
			if !ok {
				if !podHas {
					return 0, false
				}
				u = podUID
			}
			if n > 0 && u != user {
				return 0, false
			}
			user = u
			n++
		}
	}
	return user, n > 0
}
