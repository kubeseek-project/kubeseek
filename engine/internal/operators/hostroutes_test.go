package operators

import (
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
)

// routeContext: a Linux node and Pods with different host routes.
func routeContext(t *testing.T, pods ...map[string]any) *observation.Context {
	t.Helper()
	node := row("Node", "", "n1", map[string]any{})
	node["labels"] = map[string]any{"kubernetes.io/os": "linux"}
	res := []any{node}
	for _, p := range pods {
		res = append(res, p)
	}
	doc := map[string]any{"format": "kubeseek.snapshot.v1", "snapshot_id": "s", "cluster_id": "c", "collected_at": "x",
		"sources": map[string]any{}, "resources": map[string]any{}, "datasets": map[string]any{},
		"inventory": map[string]any{"collections": map[string]any{}, "resources": res}}
	if _, err := wire.Seal(doc); err != nil {
		t.Fatal(err)
	}
	snap, err := observation.ParseSnapshot(doc)
	if err != nil {
		t.Fatal(err)
	}
	return &observation.Context{Snapshot: snap, SnapshotSHA: snap.SHA256, ContextSHA: snap.SHA256}
}

func routePod(name string, vols []any, mounts []any) map[string]any {
	return row("Pod", "app", name, map[string]any{"spec": map[string]any{"nodeName": "n1", "volumes": vols,
		"containers": []any{map[string]any{"name": "c", "securityContext": map[string]any{}, "volumeMounts": mounts}}}})
}

func podExec(name string) map[string]any {
	return map[string]any{"pod_ref": map[string]any{"kind": "Pod", "namespace": "app", "name": name}, "container_ref": map[string]any{"name": "c"},
		"node_ref": map[string]any{"name": "n1"}, "observed": true}
}

// A claim, generic ephemeral or inline CSI volume may be host-backed, so
// a container mounting one is not proven to lack host access; with no
// writable host route at all, a write to a file whose path is not collected
// is refuted.
func TestHostRoutes(t *testing.T) {
	m := []any{map[string]any{"name": "v", "mountPath": "/v"}}
	oc := routeContext(t,
		routePod("empty", []any{map[string]any{"name": "v", "emptyDir": map[string]any{}}}, m),
		routePod("pvc", []any{map[string]any{"name": "v", "persistentVolumeClaim": map[string]any{"claimName": "x"}}}, m),
		routePod("eph", []any{map[string]any{"name": "v", "ephemeral": map[string]any{}}}, m),
		routePod("csi", []any{map[string]any{"name": "v", "csi": map[string]any{"driver": "d"}}}, m),
		routePod("hostro", []any{map[string]any{"name": "v", "hostPath": map[string]any{"path": "/var/log"}}},
			[]any{map[string]any{"name": "v", "mountPath": "/v", "readOnly": true}}),
		routePod("hostrw", []any{map[string]any{"name": "v", "hostPath": map[string]any{"path": "/var/log"}}}, m),
	)
	env := testEnv{oc}
	for name, want := range map[string]bool{"empty": true, "pvc": false, "eph": false, "csi": false} {
		if got, _ := hostFilesystemUnreachable(env, podExec(name)); got != want {
			t.Errorf("unreachable %s: got %v want %v", name, got, want)
		}
	}
	unknownPath := map[string]any{"path_collected": false}
	for name, want := range map[string]string{"empty": "F:no_writable_host_mount", "hostro": "F:no_writable_host_mount",
		"hostrw": "", "pvc": "", "csi": ""} {
		r := hostWriteRefuted(env, podExec(name), unknownPath)
		got := ""
		if r != nil {
			got = r.Value.Letter() + ":" + r.Reason
		}
		if got != want {
			t.Errorf("write refuted %s: got %q want %q", name, got, want)
		}
	}
}

// KubeSeek-044: an observed claim bound to an observed local or hostPath
// volume is a host route to that directory only; a volume of another source
// is none; an unbound or CSI-backed claim stays possibly host-backed.
func TestHostWriteThroughObservedClaim(t *testing.T) {
	m := []any{map[string]any{"name": "v", "mountPath": "/v"}}
	pvc := func(name, volume string) map[string]any {
		r := row("PersistentVolumeClaim", "app", name, map[string]any{"spec": map[string]any{"volumeName": volume}})
		r["api_version"] = "v1"
		return r
	}
	pv := func(name string, spec map[string]any) map[string]any {
		r := row("PersistentVolume", "", name, map[string]any{"spec": spec})
		r["api_version"] = "v1"
		return r
	}
	claimPod := func(name, claim string) map[string]any {
		return routePod(name, []any{map[string]any{"name": "v", "persistentVolumeClaim": map[string]any{"claimName": claim}}}, m)
	}
	oc := routeContext(t,
		pvc("local", "pv-local"), pv("pv-local", map[string]any{"local": map[string]any{"path": "/srv/shop/data"}}),
		pvc("nfs", "pv-nfs"), pv("pv-nfs", map[string]any{"nfs": map[string]any{"server": "s", "path": "/e"}}),
		pvc("csi", "pv-csi"), pv("pv-csi", map[string]any{"csi": map[string]any{"driver": "d"}}),
		pvc("unbound", ""),
		claimPod("local", "local"), claimPod("nfs", "nfs"), claimPod("csi", "csi"), claimPod("unbound", "unbound"))
	env := testEnv{oc}
	manifest := map[string]any{"host_path": "/etc/kubernetes/manifests/kubeseek-static.yaml"}
	inside := map[string]any{"host_path": "/srv/shop/data/x"}
	cases := []struct {
		pod  string
		file map[string]any
		want string
	}{
		{"local", manifest, "F:no_hostpath_mount_covers_file"},
		{"local", inside, ""},
		{"nfs", manifest, "F:no_hostpath_mount_covers_file"},
		{"csi", manifest, ""},
		{"unbound", manifest, ""},
	}
	for _, c := range cases {
		got := ""
		if r := hostWriteRefuted(env, podExec(c.pod), c.file); r != nil {
			got = r.Value.Letter() + ":" + r.Reason
		}
		if got != c.want {
			t.Errorf("%s %v: got %q want %q", c.pod, c.file["host_path"], got, c.want)
		}
	}
}

// KubeSeek-044 (privileged-root scope): a privileged container without a writable
// mount covering the file writes it only as host root. Its user decides;
// unconfirmed, only HOST_ROOT_CAPABILITY or HOST_ESCAPE_PROFILE bridges it,
// never HOST_WRITE_ACCESS (the permissions of an existing writable mount).
func TestHostRootWriteRoute(t *testing.T) {
	priv := func(name string, sc map[string]any) map[string]any {
		sc["privileged"] = true
		return row("Pod", "app", name, map[string]any{"spec": map[string]any{"nodeName": "n1", "volumes": []any{},
			"containers": []any{map[string]any{"name": "c", "securityContext": sc, "volumeMounts": []any{}}}}})
	}
	oc := routeContext(t, priv("unknown", map[string]any{}), priv("root", map[string]any{"runAsUser": wire.NewInt(0)}),
		priv("user", map[string]any{"runAsUser": wire.NewInt(1000)}))
	file := map[string]any{"host_path": "/etc/kubernetes/manifests/kubeseek-static.yaml", "node_ref": map[string]any{"name": "n1"}}
	write := map[string]any{"operation": "write_static_manifest"}
	call := func(env Env, pod string) string {
		r := hostFileAccessTo(env, map[string]any{"execution": podExec(pod), "target": file, "request": write}, podExec(pod), file)
		return r.Value.Letter() + ":" + r.Reason
	}
	plain := testEnv{oc}
	if got := call(plain, "root"); got != "T:privileged_host_root_file_access" {
		t.Errorf("observed root: %s", got)
	}
	if got := call(plain, "user"); got[0] != 'F' {
		t.Errorf("observed non-root: %s", got)
	}
	if got := call(plain, "unknown"); got != "U:host_root_write_user_not_observed" {
		t.Errorf("unconfirmed user: %s", got)
	}
	if got := call(coreTestEnv{plain, map[string]bool{"HOST_WRITE_ACCESS": true}}, "unknown"); got != "U:host_root_write_user_not_observed" {
		t.Errorf("HOST_WRITE_ACCESS must not bridge the host-root route: %s", got)
	}
	if got := call(coreTestEnv{plain, map[string]bool{"HOST_ROOT_CAPABILITY": true}}, "unknown"); got != "T:host_root_write_assumed" {
		t.Errorf("HOST_ROOT_CAPABILITY: %s", got)
	}
}

// Dropping ALL and adding DAC_OVERRIDE keeps the capability.
func TestDropsDACOverride(t *testing.T) {
	caps := func(add, drop []any) map[string]any {
		return map[string]any{"capabilities": map[string]any{"add": add, "drop": drop}}
	}
	if !dropsDACOverride(caps(nil, []any{"ALL"})) {
		t.Fatal("drop ALL")
	}
	if dropsDACOverride(caps([]any{"DAC_OVERRIDE"}, []any{"ALL"})) {
		t.Fatal("drop ALL + add DAC_OVERRIDE keeps it")
	}
	if dropsDACOverride(caps(nil, nil)) {
		t.Fatal("default set keeps it")
	}
}

// The core_pattern sysctl is writable through a writable hostPath of
// the host's /proc/sys with CAP_SYS_ADMIN, not only when privileged; CNI
// plugin binaries are a host-control tree.
func TestKernelCorePatternAndCNI(t *testing.T) {
	oc := testContext(t)
	exec := hostExec(map[string]any{
		"volumes": []any{map[string]any{"name": "p", "hostPath": map[string]any{"path": "/proc/sys"}}},
		"containers": []any{map[string]any{"name": "c", "securityContext": map[string]any{"capabilities": map[string]any{"add": []any{"SYS_ADMIN"}}},
			"volumeMounts": []any{map[string]any{"name": "p", "mountPath": "/p"}}}}})
	r := kernelMethod("core_pattern")(testEnv{oc}, map[string]any{"inputs": map[string]any{"execution": exec}})
	if r.Value == evaluate.False {
		t.Fatalf("core_pattern through /proc/sys: %s", r.Reason)
	}
	cni := hostExec(map[string]any{
		"volumes": []any{map[string]any{"name": "b", "hostPath": map[string]any{"path": "/opt/cni/bin"}}},
		"containers": []any{map[string]any{"name": "c", "securityContext": map[string]any{},
			"volumeMounts": []any{map[string]any{"name": "b", "mountPath": "/b"}}}}})
	if r := hostRootCapability(testEnv{oc}, map[string]any{"execution": cni}); r.Value == evaluate.False {
		t.Fatalf("writable CNI binaries reach host root: %s", r.Reason)
	}
}

// Privileged-root rule: a privileged root container reads and writes host files without a
// hostPath and opens raw sockets.
func TestPrivilegedRootFileAccessAndCapture(t *testing.T) {
	oc := routeContext(t)
	env := testEnv{oc}
	exec := map[string]any{"pod_spec": map[string]any{"containers": []any{map[string]any{"name": "c",
		"securityContext": map[string]any{"privileged": true, "runAsUser": wire.NewInt(0)}}}},
		"container_ref": map[string]any{"name": "c"}, "node_ref": map[string]any{"name": "n1"}, "hypothetical": true, "attacker_defined": true}
	file := map[string]any{"host_path": "/etc/kubernetes/admin.conf"}
	if r := hostFileAccess(env, map[string]any{"target": file, "execution": exec, "state": map[string]any{}}); r.Value != evaluate.True {
		t.Fatalf("read: %s %s", r.Value.Letter(), r.Reason)
	}
	write := map[string]any{"operation": "write_file"}
	if r := hostFileAccess(env, map[string]any{"target": file, "execution": exec, "state": map[string]any{}, "request": write}); r.Value != evaluate.True {
		t.Fatalf("write: %s %s", r.Value.Letter(), r.Reason)
	}
	if r := trafficCaptureAllowed(env, map[string]any{"execution": exec}); r.Value != evaluate.True {
		t.Fatalf("capture: %s %s", r.Value.Letter(), r.Reason)
	}
	// uid not observed (an observed privileged container): undecided
	noUID := map[string]any{"pod_spec": map[string]any{"containers": []any{map[string]any{"name": "c",
		"securityContext": map[string]any{"privileged": true}}}}, "container_ref": map[string]any{"name": "c"}, "node_ref": map[string]any{"name": "n1"}}
	if r := trafficCaptureAllowed(env, map[string]any{"execution": noUID}); r.Value != evaluate.Unknown {
		t.Fatalf("capture without uid: %s %s", r.Value.Letter(), r.Reason)
	}
}
