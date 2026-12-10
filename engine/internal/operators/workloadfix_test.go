package operators

import (
	"reflect"
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
)

// fixWorkloadContext: Deployment web (ReplicaSet web-1) runs a privileged
// root container with a writable hostPath /etc and a read-only /var/log;
// Pod tracer (bare) shares the host PID namespace with SYS_PTRACE; Pod sniff
// (bare) is on the host network; Pod reader (bare) mounts /var/lib/kubelet
// read-only.
func fixWorkloadContext(t *testing.T) *observation.Context {
	t.Helper()
	owned := func(r map[string]any, kind, name string) map[string]any {
		r["owner_references"] = []any{map[string]any{"apiVersion": "apps/v1", "kind": kind, "name": name,
			"uid": kind + "-app-" + name, "controller": true}}
		return r
	}
	apps := func(r map[string]any) map[string]any {
		r["api_version"] = "apps/v1"
		return r
	}
	root := func(sc map[string]any) map[string]any {
		sc["runAsUser"] = wire.NewInt(0)
		return sc
	}
	pod := func(name string, spec map[string]any) map[string]any {
		spec["nodeName"] = "n1"
		return row("Pod", "app", name, map[string]any{"spec": spec})
	}
	return routeContext(t,
		apps(row("Deployment", "app", "web", map[string]any{})),
		owned(apps(row("ReplicaSet", "app", "web-1", map[string]any{})), "Deployment", "web"),
		owned(pod("web-1-a", map[string]any{
			"volumes": []any{map[string]any{"name": "etc", "hostPath": map[string]any{"path": "/etc"}},
				map[string]any{"name": "log", "hostPath": map[string]any{"path": "/var/log"}}},
			"containers": []any{map[string]any{"name": "c", "securityContext": root(map[string]any{"privileged": true}),
				"volumeMounts": []any{map[string]any{"name": "etc", "mountPath": "/h"},
					map[string]any{"name": "log", "mountPath": "/l", "readOnly": true}}}}}), "ReplicaSet", "web-1"),
		pod("tracer", map[string]any{"hostPID": true, "volumes": []any{},
			"containers": []any{map[string]any{"name": "c", "securityContext": root(map[string]any{
				"capabilities": map[string]any{"add": []any{"SYS_PTRACE"}}}), "volumeMounts": []any{}}}}),
		pod("sniff", map[string]any{"hostNetwork": true, "volumes": []any{},
			"containers": []any{map[string]any{"name": "c", "securityContext": map[string]any{}, "volumeMounts": []any{}}}}),
		pod("reader", map[string]any{
			"volumes": []any{map[string]any{"name": "kl", "hostPath": map[string]any{"path": "/var/lib/kubelet"}}},
			"containers": []any{map[string]any{"name": "c", "securityContext": map[string]any{},
				"volumeMounts": []any{map[string]any{"name": "kl", "mountPath": "/k", "readOnly": true}}}}}),
	)
}

func onlyEnabler(t *testing.T, what string, r *evaluate.Result) *evaluate.Enabler {
	t.Helper()
	if r.Value != evaluate.True || len(r.EnablerList()) != 1 {
		t.Fatalf("%s: %s %s, enablers %v", what, r.Value.Letter(), r.Reason, enablerKeys(r))
	}
	return r.EnablerList()[0]
}

func settingsOf(e *evaluate.Enabler) []string {
	var out []string
	for _, s := range e.Detail["settings"].([]any) {
		out = append(out, s.(string))
	}
	return out
}

// Fix points: a true host-side result of an observed container
// names the settings of its workload controller that give the route (all
// must change to refute it, following the operator's own refutation); an
// execution the attacker defined names none (its admission let it in).
func TestWorkloadSecurityFixPoints(t *testing.T) {
	env := testEnv{fixWorkloadContext(t)}
	web := podExec("web-1-a")
	write := map[string]any{"operation": "write_file"}
	file := map[string]any{"host_path": "/etc/kubernetes/manifests/x.yaml", "node_ref": map[string]any{"name": "n1"}}
	r := Call(env, "host.file_access", map[string]any{"execution": web, "target": file, "request": write, "state": map[string]any{}})
	e := onlyEnabler(t, "file write", r)
	if e.Kind != "WORKLOAD_SECURITY" || str(e.Objects[0]["kind"]) != "Deployment" || str(e.Objects[0]["name"]) != "web" ||
		e.Detail["container"] != "c" || e.Request != "write host file /etc/kubernetes/manifests/x.yaml" {
		t.Fatalf("file write enabler: %+v", e)
	}
	// the read-only /var/log neither covers nor writes the file
	if got, want := settingsOf(e), []string{"privileged", "hostPath /etc (volume etc)"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("file write settings: %v, want %v", got, want)
	}
	r = Call(env, "host.root_capability", map[string]any{"execution": web})
	if got, want := settingsOf(onlyEnabler(t, "host root", r)), []string{"privileged", "hostPath /etc (volume etc)"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("host root settings: %v, want %v", got, want)
	}
	r = Call(env, "traffic.capture_allowed", map[string]any{"execution": web})
	if got, want := settingsOf(onlyEnabler(t, "capture", r)), []string{"privileged", "capabilities.drop without NET_RAW"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("capture settings: %v, want %v", got, want)
	}
	r = Call(env, "traffic.capture_scope_matches", map[string]any{"execution": podExec("sniff"),
		"capture_scope": map[string]any{"node_ref": map[string]any{"name": "n1"}}})
	if e := onlyEnabler(t, "host network", r); !reflect.DeepEqual(settingsOf(e), []string{"hostNetwork"}) || str(e.Objects[0]["kind"]) != "Pod" {
		t.Fatalf("host network: %+v", e)
	}
	// ptrace needs both the host PID namespace and CAP_SYS_PTRACE: each is a
	// fix point of its own
	ptrace := coreTestEnv{env, map[string]bool{"PTRACE_POLICY": true, "PTRACE_HOST_TARGET": true}}
	r = Call(ptrace, "kernel.host_ptrace_permitted", map[string]any{"inputs": map[string]any{"execution": podExec("tracer")}})
	if r.Value != evaluate.True || len(r.EnablerList()) != 2 ||
		!reflect.DeepEqual(settingsOf(r.EnablerList()[0]), []string{"hostPID"}) ||
		!reflect.DeepEqual(settingsOf(r.EnablerList()[1]), []string{"capabilities.add SYS_PTRACE"}) {
		t.Fatalf("ptrace: %s %v", r.Value.Letter(), enablerKeys(r))
	}
	// a read-only mount covering the file provides it
	kl := map[string]any{"kind": "HostFile", "host_path": "/var/lib/kubelet/pki/kubelet-client-current.pem"}
	r = Call(env, "credential.provided", map[string]any{"credential": kl, "execution": podExec("reader")})
	if got := settingsOf(onlyEnabler(t, "provided", r)); !reflect.DeepEqual(got, []string{"hostPath /var/lib/kubelet (volume kl, read-only)"}) {
		t.Fatalf("provided settings: %v", got)
	}
	// the attacker's own container: no workload setting to fix
	attacker := map[string]any{"pod_spec": map[string]any{"containers": []any{map[string]any{"name": "c",
		"securityContext": map[string]any{"privileged": true, "runAsUser": wire.NewInt(0)}}}},
		"container_ref": map[string]any{"name": "c"}, "node_ref": map[string]any{"name": "n1"}, "hypothetical": true, "attacker_defined": true}
	r = Call(env, "host.file_access", map[string]any{"execution": attacker, "target": file, "request": write, "state": map[string]any{}})
	if r.Value != evaluate.True || len(r.EnablerList()) != 0 {
		t.Fatalf("attacker container: %s %v", r.Value.Letter(), enablerKeys(r))
	}
	// the graph node does not see enablers
	r = Call(env, "host.root_capability", map[string]any{"execution": web})
	plain := r.Clone()
	plain.Enablers = nil
	if evaluate.NewGraph(false).Intern(r) != evaluate.NewGraph(false).Intern(plain) {
		t.Fatal("enablers changed the result node id")
	}
}

// NODE_SETTING: a static manifest is consumed because the node's kubelet
// has a static Pod directory (an empty staticPodPath disables it); an
// unobserved directory assumed by the path's model plan says so.
func TestStaticPodPathFixPoint(t *testing.T) {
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
	args := map[string]any{"execution": map[string]any{"node_ref": map[string]any{"kind": "Node", "name": "n1"}},
		"target":   map[string]any{"node_ref": map[string]any{"kind": "Node", "name": "n1"}, "path_collected": false},
		"proposal": map[string]any{"apiVersion": "v1", "kind": "Pod"}}
	e := onlyEnabler(t, "observed", staticManifestConsumed(testEnv{ctx("/srv/static")}, args))
	if e.Kind != "NODE_SETTING" || e.Key != "NODE_SETTING|Node//n1|staticPodPath=/srv/static" || e.Detail["assumed"] != nil ||
		str(e.Objects[0]["name"]) != "n1" || e.Fix != "disable_static_pod_path" {
		t.Fatalf("observed: %+v", e)
	}
	e = onlyEnabler(t, "assumed", staticManifestConsumed(coreTestEnv{testEnv{ctx(nil)}, map[string]bool{"STATIC_POD_CONFIG": true}}, args))
	if e.Key != "NODE_SETTING|Node//n1|staticPodPath=/etc/kubernetes/manifests" || e.Detail["assumed"] != "STATIC_POD_CONFIG" {
		t.Fatalf("assumed: %+v", e)
	}
}
