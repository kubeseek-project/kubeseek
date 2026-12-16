package operators

import (
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/wire"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
)

// A container reads another Pod's kubelet token file only through a host
// mount covering it and the kubelet's 0750 root-owned directories; when the
// DAC allows it, LSM labels and ACLs (not observed) keep it undecided and
// only HOST_FILE_ACCESS bridges it.
func TestTokenFileRead(t *testing.T) {
	n := wire.NewInt
	reader := func(name, hostPath, subPath string, sc map[string]any, extra map[string]any) map[string]any {
		mount := map[string]any{"name": "h", "mountPath": "/h", "readOnly": true}
		if subPath != "" {
			mount["subPath"] = subPath
		}
		spec := map[string]any{"nodeName": "n1",
			"volumes":    []any{map[string]any{"name": "h", "hostPath": map[string]any{"path": hostPath}}},
			"containers": []any{map[string]any{"name": "c", "securityContext": sc, "volumeMounts": []any{mount}}}}
		for k, v := range extra {
			spec[k] = v
		}
		return row("Pod", "app", name, map[string]any{"spec": spec})
	}
	oc := routeContext(t,
		reader("agent", "/", "", map[string]any{"runAsUser": n(0)}, nil),
		reader("dropall", "/var", "", map[string]any{"runAsUser": n(0), "capabilities": map[string]any{"drop": []any{"ALL"}}}, nil),
		reader("nonroot", "/var", "", map[string]any{"runAsUser": n(1000), "runAsGroup": n(1000)}, nil),
		reader("strict", "/var", "", map[string]any{"runAsUser": n(1000), "runAsGroup": n(1000)},
			map[string]any{"securityContext": map[string]any{"supplementalGroupsPolicy": "Strict"}}),
		reader("group0", "/var/lib/kubelet/pods", "", map[string]any{"runAsUser": n(1000), "runAsGroup": n(0)}, nil),
		reader("nouser", "/var/lib/kubelet/pods", "", map[string]any{}, nil),
		reader("narrow", "/var/log", "", map[string]any{"runAsUser": n(0)}, nil),
		reader("subpath", "/", "etc", map[string]any{"runAsUser": n(0)}, nil),
		reader("userns", "/", "", map[string]any{"runAsUser": n(0)}, map[string]any{"hostUsers": false}),
		reader("pidns", "/var/log", "", map[string]any{"runAsUser": n(0)}, map[string]any{"hostPID": true}),
		reader("onepod", "/var/lib/kubelet/pods/uid-w", "", map[string]any{"runAsUser": n(0)}, nil),
	)
	env := testEnv{oc}
	token := func(mode string, uid, gid int64) map[string]any {
		return map[string]any{"basis": facts.TokenFileBasis, "purpose": facts.TokenFilePurpose,
			"host_path":  "/var/lib/kubelet/pods/uid-v/volumes/kubernetes.io~projected/kube-api-access-x/token",
			"node_ref":   map[string]any{"name": "n1"},
			"pod_ref":    map[string]any{"kind": "Pod", "namespace": "app", "name": "victim", "uid": "uid-v"},
			"token_file": map[string]any{"mode": mode, "owner": map[string]any{"uid": uid, "gid": gid}}}
	}
	read := map[string]any{"operation": "read"}
	check := func(e Env, name string, file map[string]any, want evaluate.Value, reason string) {
		t.Helper()
		r := Call(e, "host.file_access", map[string]any{"execution": podExec(name), "target": file, "request": read, "state": map[string]any{}})
		if r.Value != want || r.Reason != reason {
			t.Errorf("%s: got %s %s, want %s %s", name, r.Value.Letter(), r.Reason, want.Letter(), reason)
		}
	}
	def := token("0644", 0, 0)
	check(env, "agent", def, evaluate.Unknown, "lsm_and_acl_not_observed")
	// root owns the kubelet directories: no capability needed for 0644
	check(env, "dropall", def, evaluate.Unknown, "lsm_and_acl_not_observed")
	// a token of a Pod that runs as uid 1000 (0600): root needs DAC_OVERRIDE
	check(env, "dropall", token("0600", 1000, 0), evaluate.False, "dac_denies_token_read")
	check(env, "agent", token("0600", 1000, 0), evaluate.Unknown, "lsm_and_acl_not_observed")
	// a non-root user passes the 0750 root:root directories only through
	// group 0: the image's /etc/group may add it (supplementalGroupsPolicy
	// Merge, the default), unless the policy is Strict
	check(env, "nonroot", def, evaluate.Unknown, "image_supplemental_groups_not_observed")
	check(env, "strict", def, evaluate.False, "dac_denies_token_read")
	check(env, "group0", def, evaluate.Unknown, "lsm_and_acl_not_observed")
	check(env, "group0", token("0640", 1000, 2000), evaluate.Unknown, "lsm_and_acl_not_observed") // the owner
	check(env, "nouser", def, evaluate.Unknown, "container_user_not_observed")
	check(env, "narrow", def, evaluate.False, "no_host_mount_covers_token_file")
	check(env, "subpath", def, evaluate.False, "no_host_mount_covers_token_file")
	check(env, "userns", def, evaluate.Unknown, "user_namespace_host_mount_mapping_not_observed")
	// the host PID namespace is another route: the general rule decides
	check(env, "pidns", def, evaluate.Unknown, "host_file_permissions_not_observed")
	// a grouped row: a mount covering only one member's Pod directory reads
	// that member
	group := token("0644", 0, 0)
	group["member_paths"] = []any{group["host_path"], "/var/lib/kubelet/pods/uid-w/volumes/kubernetes.io~projected/kube-api-access-y/token"}
	check(env, "onepod", def, evaluate.False, "no_host_mount_covers_token_file")
	check(env, "onepod", group, evaluate.Unknown, "lsm_and_acl_not_observed")
	// the vulnerable model's HOST_FILE_ACCESS bridges an undecided read only
	v := coreTestEnv{env, map[string]bool{"HOST_FILE_ACCESS": true}}
	check(v, "agent", def, evaluate.True, "host_file_access_assumed:lsm_and_acl_not_observed")
	check(v, "strict", def, evaluate.False, "dac_denies_token_read")
	check(v, "narrow", def, evaluate.False, "no_host_mount_covers_token_file")
}
