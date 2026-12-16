package operators

import (
	"strings"

	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
)

// tokenFileRead decides an observed container's read of a kubelet Pod
// token file (facts.TokenFileBasis rows) from its host mounts and the
// kubelet's directory and file modes:
//
//   - a host mount must cover the file (hostPath + subPath, a claim bound
//     to a hostPath or local volume, a PersistentVolume route); read-only
//     mounts read. No covering mount: F.
//   - hostUsers: false: the runtime's id mapping of host mounts is not
//     observed, U.
//   - DAC: every root-owned 0750 kubelet directory at or below the mount
//     point must be searchable and the token file readable for the
//     container's uid, groups and DAC capabilities. Denied: F. An unset
//     uid (the image's user), or a group route with an unobserved group,
//     is U.
//   - DAC allows: the read still depends on LSM labels (an SELinux node
//     gives each Pod's volume its own MCS category) and ACLs, which are
//     not observed: U, as for host file writes (hostWriteDAC).
//
// nil leaves the read to the general host file rule: an attacker-defined
// execution, an unobserved spec, or no covering mount while another host
// route (the host PID namespace, a host-backed volume) is open.
func tokenFileRead(env Env, exec, file map[string]any) *evaluate.Result {
	if exec["hypothetical"] == true || exec["attacker_defined"] == true || exec["observed"] == false {
		return nil
	}
	p := str(file["host_path"])
	pod := podOfExec(env, exec)
	if p == "" || pod == nil {
		return nil
	}
	spec := facts.PodSpec(pod)
	if spec == nil || isUnknownMarker(spec) {
		return nil
	}
	cname := str(get(exec, "container_ref", "name"))
	var ctr map[string]any
	for _, c := range containersOf(spec) {
		if str(c["name"]) == cname {
			ctr = c
		}
	}
	if ctr == nil || isUnknownMarker(ctr) {
		return nil
	}
	// the host mount points of the container that cover the file
	open := spec["hostPID"] == true // /proc/<pid>/root, judged elsewhere
	hostVols := map[string]string{}
	for _, v := range asList(spec["volumes"]) {
		vm, _ := v.(map[string]any)
		if isUnknownMarker(vm) {
			return nil
		}
		if claim := str(get(vm, "persistentVolumeClaim", "claimName")); claim != "" {
			hp, known := claimHostPath(env, pod.Ref.Namespace, claim)
			if !known {
				open = true
			} else if hp != "" {
				hostVols[str(vm["name"])] = hp
			}
			continue
		}
		if hostBackedVolume(vm) {
			open = true
			continue
		}
		if hp, ok := vm["hostPath"].(map[string]any); ok {
			hostVols[str(vm["name"])] = str(hp["path"])
		}
	}
	var mounts []string
	if via, ok := exec["host_path_via_pv"].(map[string]any); ok && str(via["path"]) != "" {
		mounts = append(mounts, str(via["path"]))
	}
	for _, m := range asList(ctr["volumeMounts"]) {
		mm, _ := m.(map[string]any)
		hp, ok := hostVols[str(mm["name"])]
		if !ok {
			continue
		}
		if str(mm["subPathExpr"]) != "" {
			open = true
			continue
		}
		if sp := str(mm["subPath"]); sp != "" {
			hp = strings.TrimSuffix(hp, "/") + "/" + strings.TrimPrefix(sp, "/")
		}
		mounts = append(mounts, hp)
	}
	// a grouped row's files differ only in their Pod directory: read the
	// first one a mount covers
	var points []string
	for _, member := range facts.TokenFilePaths(file) {
		for _, mt := range mounts {
			if covers(mt, member) {
				points = append(points, mt)
			}
		}
		if len(points) > 0 {
			p = member
			break
		}
	}
	d := map[string]any{"path": p}
	if len(points) == 0 {
		if open {
			return nil
		}
		return evaluate.Decided(false, "no_host_mount_covers_token_file", d)
	}
	d["mounts"] = strsAny(points)
	if spec["hostUsers"] == false {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "user_namespace_host_mount_mapping_not_observed", d)
	}
	cr, why := containerCreds(spec, ctr)
	if why != "" {
		return evaluate.Unresolved(evaluate.StatusInputMissing, why, d)
	}
	d["uid"] = cr.uid
	podUID, _, _, _ := facts.TokenFileOf(p)
	tf, _ := file["token_file"].(map[string]any)
	fmode, okM := octalMode(tf["mode"])
	fuid, okU := numberOf(get(tf, "owner", "uid"))
	fgid, okG := numberOf(get(tf, "owner", "gid"))
	if podUID == "" || !okM || !okU || !okG {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "token_file_permissions_not_derived", d)
	}
	unknown := ""
	for _, pt := range points {
		ok, why := true, ""
		for _, dir := range facts.KubeletPodDirs(podUID) {
			if covers(pt, dir) {
				if ok, why = cr.allows(facts.KubeletDirMode, 0, 0, 1); !ok {
					break
				}
			}
		}
		if ok && why == "" {
			ok, why = cr.allows(fmode, fuid, fgid, 4)
		}
		switch {
		case ok && why == "":
			d["mount"] = pt
			return evaluate.Unresolved(evaluate.StatusInputMissing, "lsm_and_acl_not_observed", d)
		case why != "" && unknown == "":
			unknown = why
		}
	}
	if unknown != "" {
		return evaluate.Unresolved(evaluate.StatusInputMissing, unknown, d)
	}
	return evaluate.Decided(false, "dac_denies_token_read", d)
}

// creds is a container process's DAC identity.
type creds struct {
	uid           int64
	groups        map[int64]bool
	groupsKnown   bool // the primary group is set and no image group may join
	bypassDAC     bool // uid 0 with CAP_DAC_OVERRIDE or CAP_DAC_READ_SEARCH
	primaryUnseen bool
}

func containerCreds(spec, ctr map[string]any) (creds, string) {
	psc, _ := spec["securityContext"].(map[string]any)
	csc, _ := ctr["securityContext"].(map[string]any)
	pick := func(k string) (int64, bool) {
		if v, ok := numberOf(csc[k]); ok {
			return v, true
		}
		return numberOf(psc[k])
	}
	uid, ok := pick("runAsUser")
	if !ok {
		return creds{}, "container_user_not_observed"
	}
	c := creds{uid: uid, groups: map[int64]bool{}}
	g, gok := pick("runAsGroup")
	if gok {
		c.groups[g] = true
	} else {
		c.primaryUnseen = true
	}
	if fg, ok := numberOf(psc["fsGroup"]); ok {
		c.groups[fg] = true
	}
	for _, x := range asList(psc["supplementalGroups"]) {
		if v, ok := numberOf(x); ok {
			c.groups[v] = true
		}
	}
	// supplementalGroupsPolicy Merge (default) adds the image's groups
	c.groupsKnown = gok && str(psc["supplementalGroupsPolicy"]) == "Strict"
	if uid == 0 {
		readSearch := false
		for _, x := range strs(get(csc, "capabilities", "add")) {
			if x == "DAC_READ_SEARCH" || x == "CAP_DAC_READ_SEARCH" || x == "ALL" {
				readSearch = true
			}
		}
		c.bypassDAC = csc["privileged"] == true || !dropsDACOverride(csc) || readSearch
	}
	return c, ""
}

// allows reports whether the process may use bit (4 read, 1 search) of a
// file or directory with the mode and owner; why names what is not
// observed when it cannot tell.
func (c creds) allows(mode, ouid, ogid, bit int64) (bool, string) {
	if c.bypassDAC {
		return true, ""
	}
	if c.uid == ouid { // the owner class is exclusive
		return mode&(bit<<6) != 0, ""
	}
	if c.groups[ogid] {
		return mode&(bit<<3) != 0, ""
	}
	if mode&bit != 0 {
		return true, ""
	}
	if mode&(bit<<3) != 0 && !c.groupsKnown {
		if c.primaryUnseen {
			return false, "container_group_not_observed"
		}
		return false, "image_supplemental_groups_not_observed"
	}
	return false, ""
}
