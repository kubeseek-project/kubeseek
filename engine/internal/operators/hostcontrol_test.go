package operators

import (
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
)

func hostExec(spec map[string]any) map[string]any {
	return map[string]any{"pod_spec": spec, "container_ref": map[string]any{"name": "c"}}
}

func hostSpec(sc map[string]any, extra map[string]any) map[string]any {
	spec := map[string]any{"containers": []any{map[string]any{"name": "c", "securityContext": sc}}}
	for k, v := range extra {
		spec[k] = v
	}
	return spec
}

func TestHostRootCapability(t *testing.T) {
	oc := testContext(t)
	plain, open := testEnv{oc}, coreTestEnv{testEnv{oc}, map[string]bool{"HOST_ROOT_CAPABILITY": true}}
	priv := hostExec(hostSpec(map[string]any{"privileged": true}, nil))
	cases := []struct {
		name string
		env  Env
		exec map[string]any
		want string
	}{
		{"no feature", open, hostExec(hostSpec(map[string]any{}, nil)), "F:no_host_control_feature"},
		{"user namespace", open, hostExec(hostSpec(map[string]any{"privileged": true}, map[string]any{"hostUsers": false})), "F:user_namespace_isolates_host"},
		{"privileged unobserved isolation", plain, priv, "U:host_isolation_not_observed"},
		{"privileged assumed", open, priv, "T:host_control_method_assumed"},
		{"runtime socket mount", plain, hostExec(map[string]any{
			"volumes": []any{map[string]any{"name": "sock", "hostPath": map[string]any{"path": "/run/containerd"}}},
			"containers": []any{map[string]any{"name": "c", "securityContext": map[string]any{},
				"volumeMounts": []any{map[string]any{"name": "sock", "mountPath": "/s"}}}}}), "U:host_isolation_not_observed"},
		{"spec unobserved", open, map[string]any{}, "U:execution_spec_not_observed"},
		// the socket file itself (here k3s containerd)
		{"runtime socket file mount", plain, hostExec(map[string]any{
			"volumes": []any{map[string]any{"name": "sock", "hostPath": map[string]any{"path": "/run/k3s/containerd/containerd.sock"}}},
			"containers": []any{map[string]any{"name": "c", "securityContext": map[string]any{},
				"volumeMounts": []any{map[string]any{"name": "sock", "mountPath": "/s"}}}}}), "U:host_isolation_not_observed"},
		// capabilities.add ALL
		{"all capabilities", plain, hostExec(hostSpec(map[string]any{"capabilities": map[string]any{"add": []any{"ALL"}}}, nil)), "U:host_isolation_not_observed"},
		// writable static Pod manifest directory; read-only stays harmless
		{"writable manifests", plain, hostExec(map[string]any{
			"volumes": []any{map[string]any{"name": "m", "hostPath": map[string]any{"path": "/etc/kubernetes/manifests"}}},
			"containers": []any{map[string]any{"name": "c", "securityContext": map[string]any{},
				"volumeMounts": []any{map[string]any{"name": "m", "mountPath": "/m"}}}}}), "U:host_isolation_not_observed"},
		{"read-only manifests", plain, hostExec(map[string]any{
			"volumes": []any{map[string]any{"name": "m", "hostPath": map[string]any{"path": "/etc/kubernetes/manifests"}}},
			"containers": []any{map[string]any{"name": "c", "securityContext": map[string]any{},
				"volumeMounts": []any{map[string]any{"name": "m", "mountPath": "/m", "readOnly": true}}}}}), "F:no_host_control_feature"},
	}
	for _, c := range cases {
		r := hostRootCapability(c.env, map[string]any{"execution": c.exec})
		if got := r.Value.Letter() + ":" + r.Reason; got != c.want {
			t.Errorf("%s: got %s, want %s", c.name, got, c.want)
		}
	}
	if r := hostRootCapability(open, map[string]any{"execution": priv}); len(r.Assumptions) != 1 || r.Assumptions[0] != "HOST_ROOT_CAPABILITY" {
		t.Errorf("the assumption must be recorded: %v", r.Assumptions)
	}
}

// The privileged-root rule (privileged root on a standard runtime) and host PID with
// CAP_SYS_PTRACE in host.root_capability.
func TestPrivilegedRootCapability(t *testing.T) {
	linux := row("Node", "", "n1", map[string]any{})
	linux["labels"] = map[string]any{"kubernetes.io/os": "linux"}
	win := row("Node", "", "w1", map[string]any{})
	win["labels"] = map[string]any{"kubernetes.io/os": "windows"}
	kata := row("RuntimeClass", "", "kata", map[string]any{"handler": "kata-qemu"})
	doc := map[string]any{"format": "kubeseek.snapshot.v1", "snapshot_id": "s", "cluster_id": "c", "collected_at": "x",
		"sources": map[string]any{}, "resources": map[string]any{}, "datasets": map[string]any{},
		"inventory": map[string]any{"collections": map[string]any{}, "resources": []any{linux, win, kata}}}
	if _, err := wire.Seal(doc); err != nil {
		t.Fatal(err)
	}
	snap, err := observation.ParseSnapshot(doc)
	if err != nil {
		t.Fatal(err)
	}
	oc := &observation.Context{Snapshot: snap, SnapshotSHA: snap.SHA256, ContextSHA: snap.SHA256}
	plain := testEnv{oc}
	ptrace := coreTestEnv{testEnv{oc}, map[string]bool{"PTRACE_POLICY": true, "PTRACE_HOST_TARGET": true}}
	on := func(node string, sc, extra map[string]any) map[string]any {
		e := hostExec(hostSpec(sc, extra))
		e["node_ref"] = map[string]any{"name": node}
		return e
	}
	root := map[string]any{"privileged": true, "runAsUser": wire.NewInt(0)}
	cases := []struct {
		name string
		env  Env
		exec map[string]any
		want string
	}{
		{"privileged root on linux", plain, on("n1", root, nil), "T:privileged_host_root"},
		{"privileged uid unknown", plain, on("n1", map[string]any{"privileged": true}, nil), "U:host_isolation_not_observed"},
		{"privileged on windows", plain, on("w1", root, nil), "F:windows_node_has_no_host_root_container"},
		{"privileged in kata", plain, on("n1", root, map[string]any{"runtimeClassName": "kata"}), "F:sandbox_runtime_handler:kata-qemu"},
		{"ptrace root, assumptions approved", ptrace, on("n1", map[string]any{"runAsUser": wire.NewInt(0),
			"capabilities": map[string]any{"add": []any{"SYS_PTRACE"}}}, map[string]any{"hostPID": true}), "T:ptrace_host_root_assumed"},
		{"ptrace uid unknown", ptrace, on("n1", map[string]any{"capabilities": map[string]any{"add": []any{"SYS_PTRACE"}}},
			map[string]any{"hostPID": true}), "U:host_isolation_not_observed"},
	}
	for _, c := range cases {
		r := hostRootCapability(c.env, map[string]any{"execution": c.exec})
		if got := r.Value.Letter() + ":" + r.Reason; got != c.want {
			t.Errorf("%s: got %s, want %s", c.name, got, c.want)
		}
	}
	// the attacker's own privileged container runs as root
	e := on("n1", map[string]any{"privileged": true}, nil)
	e["attacker_defined"] = true
	if r := hostRootCapability(plain, map[string]any{"execution": e}); r.Value != evaluate.True || len(r.Assumptions) != 0 {
		t.Errorf("attacker-defined privileged: %s %s %v", r.Value.Letter(), r.Reason, r.Assumptions)
	}
}

func TestKernelMethods(t *testing.T) {
	oc := testContext(t)
	plain := testEnv{oc}
	ptrace := coreTestEnv{testEnv{oc}, map[string]bool{"PTRACE_POLICY": true, "PTRACE_HOST_TARGET": true}}
	half := coreTestEnv{testEnv{oc}, map[string]bool{"PTRACE_POLICY": true}}
	in := func(exec map[string]any) map[string]any {
		return map[string]any{"inputs": map[string]any{"execution": exec}}
	}
	caps := func(c ...any) map[string]any { return map[string]any{"capabilities": map[string]any{"add": c}} }
	cases := []struct {
		name, method string
		env          Env
		exec         map[string]any
		want         string
	}{
		{"module without cap", "module_load", plain, hostExec(hostSpec(caps("NET_ADMIN"), nil)), "F:method_requirement_missing:CAP_SYS_MODULE"},
		{"module with cap", "module_load", plain, hostExec(hostSpec(caps("CAP_SYS_MODULE"), nil)), "U:kernel_method_policy_not_observed:module_load"},
		{"module with ALL", "module_load", plain, hostExec(hostSpec(caps("ALL"), nil)), "U:kernel_method_policy_not_observed:module_load"},
		{"cgroup privileged", "cgroup_v1", plain, hostExec(hostSpec(map[string]any{"privileged": true}, nil)), "U:kernel_method_policy_not_observed:cgroup_v1"},
		{"core_pattern unprivileged", "core_pattern", plain, hostExec(hostSpec(caps("SYS_ADMIN"), nil)), "F:method_requirement_missing:writable_procfs"},
		{"ptrace without host pid", "ptrace", ptrace, hostExec(hostSpec(caps("SYS_PTRACE"), nil)), "F:method_requirement_missing:host_pid_namespace"},
		{"ptrace without cap", "ptrace", ptrace, hostExec(hostSpec(map[string]any{}, map[string]any{"hostPID": true})), "F:method_requirement_missing:CAP_SYS_PTRACE"},
		{"ptrace one assumption", "ptrace", half, hostExec(hostSpec(caps("SYS_PTRACE"), map[string]any{"hostPID": true})), "U:ptrace_policy_not_observed"},
		{"ptrace assumed", "ptrace", ptrace, hostExec(hostSpec(caps("SYS_PTRACE"), map[string]any{"hostPID": true})), "T:ptrace_policy_assumed"},
	}
	for _, c := range cases {
		r := kernelMethod(c.method)(c.env, in(c.exec))
		if got := r.Value.Letter() + ":" + r.Reason; got != c.want {
			t.Errorf("%s: got %s, want %s", c.name, got, c.want)
		}
	}
}

func nsIndex(t *testing.T, labels map[string]any) *facts.Index {
	ns := row("Namespace", "", "lab", map[string]any{})
	ns["labels"] = labels
	apiserver := row("Pod", "kube-system", "kube-apiserver-n1", map[string]any{"spec": map[string]any{"nodeName": "n1"}})
	cols := map[string]any{"K8S::x::Namespace": map[string]any{"status": "COMPLETE", "count": wire.NewInt(1), "reason": nil}}
	doc := map[string]any{"format": "kubeseek.snapshot.v1", "snapshot_id": "s", "cluster_id": "c", "collected_at": "x",
		"sources": map[string]any{}, "resources": map[string]any{}, "datasets": map[string]any{},
		"inventory": map[string]any{"collections": cols, "resources": []any{ns, apiserver}}}
	if _, err := wire.Seal(doc); err != nil {
		t.Fatal(err)
	}
	snap, err := observation.ParseSnapshot(doc)
	if err != nil {
		t.Fatal(err)
	}
	// the API server options are captured and reference no admission
	// configuration file: the namespace labels decide Pod Security
	value := apiserverValue("ABSENT_IN_API", nil, nil)
	value["component"] = "kube-apiserver"
	for _, r := range snap.Resources {
		if r.Ref.Name == "kube-apiserver-n1" {
			r.Supplement = &observation.SupplementItem{Ref: r.Ref, Fields: map[string]any{"scenarioCapturedComponentOptions": map[string]any{
				"state": "PRESENT", "value": value}}}
		}
	}
	return facts.IndexOf(&observation.Context{Snapshot: snap, SnapshotSHA: snap.SHA256, ContextSHA: snap.SHA256})
}

// PSA in a successor state: namespace label changes applied by an earlier
// step decide the level the next workload is admitted under.
func TestPSACheckInState(t *testing.T) {
	ix := nsIndex(t, map[string]any{"pod-security.kubernetes.io/enforce": "restricted"})
	priv := hostSpec(map[string]any{"privileged": true}, nil)
	nsReq := func(verb string, body any) map[string]any {
		return map[string]any{"verb": verb, "api_group": "", "resource": "namespaces", "name": "lab", "body": body}
	}
	labels := func(l map[string]any) map[string]any {
		return map[string]any{"metadata": map[string]any{"labels": l}}
	}
	cases := []struct {
		name    string
		applied []map[string]any
		want    string
	}{
		{"observed restricted", nil, "F:psa_restricted_denied"},
		{"patch to privileged", []map[string]any{nsReq("patch", labels(map[string]any{"pod-security.kubernetes.io/enforce": "privileged"}))}, "T:psa_privileged"},
		{"patch removes label", []map[string]any{nsReq("patch", labels(map[string]any{"pod-security.kubernetes.io/enforce": nil}))}, "T:psa_unset_default_privileged"},
		{"patch of other label", []map[string]any{nsReq("patch", labels(map[string]any{"team": "x"}))}, "F:psa_restricted_denied"},
		{"update drops labels", []map[string]any{nsReq("update", labels(map[string]any{}))}, "T:psa_unset_default_privileged"},
		{"update without labels", []map[string]any{nsReq("update", map[string]any{})}, "U:namespace_labels_in_state_unresolved"},
		{"patch to baseline", []map[string]any{nsReq("patch", labels(map[string]any{"pod-security.kubernetes.io/enforce": "baseline"}))}, "F:psa_baseline_denied"},
		{"deleted", []map[string]any{nsReq("delete", nil)}, "F:namespace_deleted_in_state"},
	}
	for _, c := range cases {
		r := psaCheckIn(ix, facts.State{Applied: c.applied}, "lab", priv)
		if got := r.Value.Letter() + ":" + r.Reason; got != c.want {
			t.Errorf("%s: got %s, want %s", c.name, got, c.want)
		}
	}
	if r := psaCheckIn(ix, facts.State{}, "other", priv); r.Value != evaluate.Unknown {
		t.Errorf("unobserved namespace must be U: %s", r.Reason)
	}
}
