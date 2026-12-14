package facts

import (
	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

// ProjectedTokenReadable tells whether the process of the named container
// can read the projected ServiceAccount token file of the given audience that
// the container mounts. The kubelet writes the file (Linux):
//   - with the projected volume's defaultMode, 0644 when unset;
//   - owned by the runAsUser every container of the Pod shares, mode 0600,
//     when they all set the same one and the Pod sets no fsGroup;
//   - owned by the fsGroup group and readable by it when the Pod sets one,
//     and every container process carries that group.
//
// It never refutes: a mode that leaves others without read permission, for a
// process that is not root and not the file's owner or group, only leaves
// the read undecided (the image's USER and group are not collected).
// ok reports a readable file with its basis; otherwise why is the reason.
func ProjectedTokenReadable(spec map[string]any, cname, audience string) (ok bool, why string, d map[string]any) {
	if spec == nil {
		return true, "token_file_mode_not_restricted", nil
	}
	if isUnknown(spec["volumes"]) || isUnknown(spec["securityContext"]) {
		return false, "token_file_mode_not_observed", nil
	}
	if strOf(get(spec, "os", "name")) == "windows" {
		return true, "token_file_windows_pod", nil
	}
	container := ContainerOf(spec, cname)
	if container == nil {
		return true, "token_file_mode_not_restricted", nil
	}
	mounted := map[string]bool{}
	for _, m := range asAnyList(container["volumeMounts"]) {
		if mm, ok := m.(map[string]any); ok {
			mounted[strOf(mm["name"])] = true
		}
	}
	restricted := false
	var modes []any
	for _, v := range asAnyList(spec["volumes"]) {
		vm, _ := v.(map[string]any)
		if !mounted[strOf(vm["name"])] {
			continue
		}
		proj, _ := vm["projected"].(map[string]any)
		if proj == nil || !hasTokenSource(proj, audience) {
			continue
		}
		mode := int64(0o644)
		if raw, has := proj["defaultMode"]; has && raw != nil {
			n, ok := wire.AsInt64(raw)
			if !ok {
				return false, "token_file_mode_not_observed", nil
			}
			mode = n
		}
		modes = append(modes, mode)
		if mode&0o004 != 0 {
			// one readable copy is enough
			return true, "token_file_world_readable_mode", map[string]any{"mode": mode}
		}
		restricted = true
	}
	if !restricted {
		return true, "token_file_mode_not_restricted", nil
	}
	d = map[string]any{"modes": modes}
	psc, _ := spec["securityContext"].(map[string]any)
	if psc["fsGroup"] != nil {
		d["fs_group"] = psc["fsGroup"]
		return true, "token_file_fsgroup_readable", d
	}
	if ContainerUID(spec, container, false) == UIDRoot {
		return true, "token_file_read_by_root", d
	}
	if uid, ok := commonRunAsUser(spec); ok {
		d["run_as_user"] = uid
		return true, "token_file_owned_by_common_run_as_user", d
	}
	return false, "token_file_mode_may_block_read", d
}

func hasTokenSource(proj map[string]any, audience string) bool {
	for _, s := range asAnyList(proj["sources"]) {
		sm, _ := s.(map[string]any)
		if sat, ok := sm["serviceAccountToken"].(map[string]any); ok && strOf(sat["audience"]) == audience {
			return true
		}
	}
	return false
}

// commonRunAsUser: the runAsUser every regular and init container runs as
// (its own, else the Pod's), when all set one and it is the same.
func commonRunAsUser(spec map[string]any) (int64, bool) {
	psc, _ := spec["securityContext"].(map[string]any)
	var uid int64
	n := 0
	for _, k := range []string{"containers", "initContainers"} {
		for _, c := range asAnyList(spec[k]) {
			cm, _ := c.(map[string]any)
			csc, _ := cm["securityContext"].(map[string]any)
			raw, has := csc["runAsUser"]
			if !has {
				raw, has = psc["runAsUser"]
			}
			if !has {
				return 0, false
			}
			u, ok := wire.AsInt64(raw)
			if !ok || (n > 0 && u != uid) {
				return 0, false
			}
			uid = u
			n++
		}
	}
	return uid, n > 0
}
