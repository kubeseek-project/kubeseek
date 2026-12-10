package recommend

import (
	"reflect"
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/recommend/adapter"
	"github.com/kubeseek-project/kubeseek/recommend/candidate"
	"github.com/kubeseek-project/kubeseek/recommend/cluster"
)

// Node infrastructure start scope.

func TestHostAccess(t *testing.T) {
	ctr := func(sc map[string]any) map[string]any {
		return map[string]any{"containers": []any{map[string]any{"name": "c", "securityContext": sc}}}
	}
	caps := func(add ...any) map[string]any {
		return ctr(map[string]any{"capabilities": map[string]any{"add": add}})
	}
	cases := []struct {
		name string
		spec map[string]any
		want []string
	}{
		{"none", map[string]any{"containers": []any{map[string]any{"name": "c"}}}, []string{}},
		{"nil", nil, nil},
		{"host namespaces", map[string]any{"hostPID": true, "hostIPC": true, "hostNetwork": true, "hostUsers": false},
			[]string{"hostIPC", "hostNetwork", "hostPID"}},
		{"false is not set", map[string]any{"hostPID": false}, []string{}},
		{"privileged", ctr(map[string]any{"privileged": true}), []string{"privileged"}},
		{"privileged init container", map[string]any{"initContainers": []any{map[string]any{"securityContext": map[string]any{"privileged": true}}}},
			[]string{"privileged"}},
		{"hostPath", map[string]any{"volumes": []any{map[string]any{"name": "r", "hostPath": map[string]any{"path": "/"}},
			map[string]any{"name": "e", "emptyDir": map[string]any{}}}}, []string{"hostPath /"}},
		{"host capabilities", caps("SYS_ADMIN", "cap_sys_ptrace", "NET_RAW", "CHOWN"),
			[]string{"capabilities.add SYS_ADMIN", "capabilities.add SYS_PTRACE"}},
		{"ALL", caps("ALL"), []string{"capabilities.add ALL"}},
		{"other capabilities only", caps("NET_BIND_SERVICE", "NET_RAW"), []string{}},
		{"hostProcess", map[string]any{"securityContext": map[string]any{"windowsOptions": map[string]any{"hostProcess": true}}},
			[]string{"hostProcess"}},
	}
	for _, c := range cases {
		got := cluster.HostAccess(c.spec)
		if len(got) == 0 && len(c.want) == 0 {
			continue
		}
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

func infraSnapshot() *observation.Snapshot {
	hostSpec := map[string]any{"hostNetwork": true, "containers": []any{map[string]any{"name": "cni",
		"securityContext": map[string]any{"privileged": true}}}}
	plain := map[string]any{"containers": []any{map[string]any{"name": "logger"}}}
	ds := func(name, uid string) []any {
		return []any{map[string]any{"kind": "DaemonSet", "name": name, "uid": uid, "controller": true}}
	}
	return snapshot(
		obj{kind: "Node", name: "cp", uid: "node-cp"},
		obj{kind: "DaemonSet", ns: "net", name: "cni", uid: "ds-cni", props: map[string]any{"template": map[string]any{"spec": hostSpec}}},
		obj{kind: "Pod", ns: "net", name: "cni-a", uid: "pod-cni-a", props: map[string]any{"spec": hostSpec}, owners: ds("cni", "ds-cni")},
		obj{kind: "DaemonSet", ns: "obs", name: "logger", uid: "ds-logger", props: map[string]any{"template": map[string]any{"spec": plain}}},
		obj{kind: "Pod", ns: "obs", name: "logger-a", uid: "pod-logger-a", props: map[string]any{"spec": plain}, owners: ds("logger", "ds-logger")},
		// a privileged Pod that no DaemonSet owns is an ordinary workload
		obj{kind: "Pod", ns: "app", name: "web-a", uid: "pod-web-a", props: map[string]any{"spec": hostSpec}},
		obj{kind: "Pod", ns: "kube-system", name: "kube-apiserver-cp", uid: "pod-apiserver",
			labels: map[string]any{"component": "kube-apiserver", "tier": "control-plane"},
			owners: []any{map[string]any{"kind": "Node", "name": "cp", "uid": "node-cp", "controller": true}}},
	)
}

func infraReport(t *testing.T) *adapter.Report {
	t.Helper()
	cniPod, logger := podRef("net", "cni-a", "pod-cni-a"), podRef("obs", "logger-a", "pod-logger-a")
	web, apiserver := podRef("app", "web-a", "pod-web-a"), podRef("kube-system", "kube-apiserver-cp", "pod-apiserver")
	ws := func(object map[string]any, container string, settings ...string) map[string]any {
		return settingAlt("WORKLOAD_SECURITY", "remove_host_access_settings", object,
			map[string]any{"container": container, "settings": settingsOf(settings...)}, "host control: root")
	}
	cni := ws(ref("DaemonSet", "net", "cni", "ds-cni"), "cni", "privileged")
	log := ws(ref("DaemonSet", "obs", "logger", "ds-logger"), "logger", "hostPath /var/log (volume log)")
	api := ws(ref("Pod", "kube-system", "kube-apiserver-cp", "pod-apiserver"), "kube-apiserver", "hostPath /etc/kubernetes/pki (volume certs, read-only)")
	gap := map[string]any{"kind": "ADMISSION_GAP", "fix": "set_psa_enforce", "objects": []any{ref("Namespace", "", "app", "ns-app")},
		"requests": []any{"create pods in app"}}
	node := map[string]any{"operator": map[string]any{"kind": "User", "authentication": map[string]any{
		"kind": "NODE_CLIENT_CREDENTIAL", "state": "OBSERVED", "source_pod_ref": cniPod}}}
	incomplete := tpath("p007", 2, point(2, cni))
	incomplete["enumeration_complete"] = false
	return parseDoc(t, map[string]any{
		"format": "kubeseek.scenario-report.v1", "snapshot_sha256": snapSHA, "supplement_sha256": nil,
		"results": []any{map[string]any{"id": "S1", "definition_ref": "builtin:S1", "scenario_sha256": "h1", "paths": []any{
			// DaemonSet with host access and a control plane Pod: node infrastructure
			withCandidates(tpath("p001", 3, point(3, cni, api)),
				witness("a", execEntry(cniPod), 1), witness("b", execEntry(cniPod), 1), witness("c", execEntry(apiserver), 1)),
			// one witness starts in an app Pod
			withCandidates(tpath("p002", 2, point(2, cni)), witness("a", execEntry(cniPod), 1), witness("b", execEntry(web), 1)),
			// a DaemonSet without host access is not node infrastructure
			withCandidates(tpath("p003", 1, point(1, log)), witness("a", execEntry(logger), 1)),
			// no witness detail
			tpath("p004", 1, point(1, cni)),
			// a node credential is not a Pod start
			withCandidates(tpath("p005", 1, point(1, cni)), witness("a", node, 1)),
			// fewer witnesses in detail than the path has
			withCandidates(tpath("p006", 3, point(3, cni)), witness("a", execEntry(cniPod), 1)),
			// enumeration not complete: grouped, with the observed-witness limitation
			withCandidates(incomplete, witness("a", execEntry(cniPod), 1), witness("b", execEntry(cniPod), 1)),
			// no candidate (only a fix kind without a variant): still listed in the summary
			withCandidates(tpath("p008", 1, point(1, gap)), witness("a", execEntry(cniPod), 1)),
		}}},
	})
}

func TestStartScope(t *testing.T) {
	o := buildLikely(t, infraSnapshot(), infraReport(t), loadLikelihood(t, nil))
	want := map[string][2]string{
		"S1/p001": {StartScopeNodeInfra, ""},
		"S1/p002": {StartScopeWorkload, StartReasonNotInfra},
		"S1/p003": {StartScopeWorkload, StartReasonNotInfra},
		"S1/p004": {StartScopeWorkload, StartReasonNoDetail},
		"S1/p005": {StartScopeWorkload, StartReasonNotInfra},
		"S1/p006": {StartScopeWorkload, StartReasonDetailPartial},
		"S1/p007": {StartScopeNodeInfra, ""},
	}
	for id, w := range want {
		s := pathOf(o, id).StartScope
		if s.Scope != w[0] || s.Reason != w[1] || s.Basis != StartBasisObserved {
			t.Errorf("%s: %+v, want %v", id, s, w)
		}
	}
	p1 := pathOf(o, "S1/p001").StartScope
	if len(p1.Starts) != 2 || p1.Limitations != nil {
		t.Fatalf("p001 starts = %+v", p1)
	}
	if s := p1.Starts[0]; s.Start != "net/cni-a" || s.Witnesses != 2 || s.Infrastructure != cluster.InfraDaemonSet ||
		s.Owner == nil || s.Owner.Name != "cni" || !reflect.DeepEqual(s.Settings, []string{"hostNetwork", "privileged"}) {
		t.Fatalf("p001 cni start = %+v", s)
	}
	if s := p1.Starts[1]; s.Start != "kube-system/kube-apiserver-cp" || s.Infrastructure != cluster.InfraControlPlane || s.Owner != nil {
		t.Fatalf("p001 control plane start = %+v", s)
	}
	if s := pathOf(o, "S1/p002").StartScope.Starts; len(s) != 2 || s[0].Start != "app/web-a" || s[0].Infrastructure != "" {
		t.Fatalf("p002 starts = %+v", s)
	}
	if l := pathOf(o, "S1/p007").StartScope.Limitations; !reflect.DeepEqual(l, []string{LimitStartObservedWitnesses}) {
		t.Fatalf("p007 limitations = %v", l)
	}
	if pathOf(o, "S1/p008").PathID != "" {
		t.Fatal("p008 has no candidate and no path result")
	}
	if got := o.Summary.NodeInfrastructurePaths; !reflect.DeepEqual(got, []string{"S1/p001", "S1/p007", "S1/p008"}) {
		t.Fatalf("summary node infrastructure paths = %v", got)
	}
	// scores are not changed: p001 and p002 have the same risk
	if r1, r2 := pathOf(o, "S1/p001").Risk.Score, pathOf(o, "S1/p002").Risk.Score; r1 == nil || r2 == nil || *r1 != *r2 {
		t.Fatalf("risk p001 %v p002 %v", r1, r2)
	}
	for _, code := range []string{LimitStartObservedWitnesses, candidate.LimitNodeInfrastructure} {
		if o.Limitations[code] == "" {
			t.Fatalf("%s not explained", code)
		}
	}
}

func TestInfrastructureCandidates(t *testing.T) {
	o := buildLikely(t, infraSnapshot(), infraReport(t), loadLikelihood(t, nil))
	has := func(c CandidateOut, l string) bool {
		for _, x := range c.Limitations {
			if x == l {
				return true
			}
		}
		return false
	}
	cni := candidateOf(o, "workload.security|WORKLOAD_SECURITY|DaemonSet/net/cni|cni|privileged")
	if cni.Infrastructure != cluster.InfraDaemonSet || !has(cni, candidate.LimitNodeInfrastructure) {
		t.Fatalf("cni = %q %v", cni.Infrastructure, cni.Limitations)
	}
	api := candidateOf(o, "workload.security|WORKLOAD_SECURITY|Pod/kube-system/kube-apiserver-cp|kube-apiserver|hostPath /etc/kubernetes/pki (volume certs, read-only)")
	if api.Infrastructure != cluster.InfraControlPlane || has(api, candidate.LimitNodeInfrastructure) || !has(api, candidate.LimitControlPlane) {
		t.Fatalf("apiserver = %q %v", api.Infrastructure, api.Limitations)
	}
	logger := candidateOf(o, "workload.security|WORKLOAD_SECURITY|DaemonSet/obs/logger|logger|hostPath /var/log (volume log)")
	if logger.Infrastructure != "" || has(logger, candidate.LimitNodeInfrastructure) {
		t.Fatalf("logger = %q %v", logger.Infrastructure, logger.Limitations)
	}
	// the flag does not change the ranking: the cni candidate is ranked like any other
	if _, ok := cni.Metrics["RISK"]; !ok {
		t.Fatalf("cni metrics = %v", cni.Metrics)
	}
}
