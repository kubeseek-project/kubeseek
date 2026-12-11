package checks

import (
	"testing"

	ch "github.com/kubeseek-project/kubeseek/contracts/checks"
	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

// The cases follow the Pod Security Standards page and the Pod Security
// Admission rules of each version; none is taken from a fixture's expected
// output.

type podCase struct {
	name    string
	spec    string // JSON of the Pod spec
	minor   int    // PSS version 1.minor; 0 unknown
	posture bool   // the snapshot keeps the posture fields
	want    string
	reason  string // for UNKNOWN
}

func podOf(t *testing.T, tc podCase) *podView {
	t.Helper()
	// decoded like a snapshot (integers are wire.Int)
	v, err := wire.Decode([]byte(tc.spec), wire.Limits{})
	if err != nil {
		t.Fatalf("%s: %v", tc.name, err)
	}
	spec, _ := v.(map[string]any)
	r := &observation.Resource{
		Ref:        observation.ResourceRef{APIVersion: "v1", Kind: "Pod", Namespace: "ns", Name: "p", UID: "u1"},
		Properties: map[string]any{"spec": spec},
	}
	return newPodView(r, testEnv(tc.posture, tc.minor))
}

func runCases(t *testing.T, id string, cases []podCase) {
	t.Helper()
	j := judges[id]
	if j == nil {
		t.Fatalf("no judge %s", id)
	}
	for _, tc := range cases {
		got := j(podOf(t, tc))
		if got.result != tc.want || got.reason != tc.reason {
			t.Errorf("%s / %s: got %s %s %+v, want %s %s", id, tc.name, got.result, got.reason, got.evidence, tc.want, tc.reason)
		}
		if got.result == ch.Fail && len(got.evidence) == 0 {
			t.Errorf("%s / %s: a failure without evidence", id, tc.name)
		}
	}
}

// c wraps container JSON in a spec with one regular container.
func c(container string) string { return `{"containers":[` + container + `]}` }

const P, F, U = ch.Pass, ch.Fail, ch.Unknown

func TestHostProcess(t *testing.T) {
	runCases(t, "pod.windows-hostprocess", []podCase{
		{name: "unset", spec: c(`{"name":"a"}`), minor: 36, posture: true, want: P},
		{name: "false", spec: c(`{"name":"a","securityContext":{"windowsOptions":{"hostProcess":false}}}`), minor: 36, posture: true, want: P},
		{name: "container", spec: c(`{"name":"a","securityContext":{"windowsOptions":{"hostProcess":true}}}`), minor: 36, posture: true, want: F},
		{name: "pod", spec: `{"securityContext":{"windowsOptions":{"hostProcess":true}},"containers":[{"name":"a"}]}`, minor: 36, posture: true, want: F},
		{name: "gmsa withheld, hostProcess read", spec: c(`{"name":"a","securityContext":{"windowsOptions":{"gmsaCredentialSpec":{"$kubeseek_unknown":true}}}}`), minor: 36, posture: true, want: P},
		{name: "options withheld", spec: c(`{"name":"a","securityContext":{"windowsOptions":{"$kubeseek_unknown":true}}}`), minor: 36, posture: true, want: U, reason: reasonWithheld},
	})
}

func TestHostNamespaces(t *testing.T) {
	runCases(t, "pod.host-namespaces", []podCase{
		{name: "unset", spec: c(`{"name":"a"}`), minor: 36, want: P},
		{name: "all false", spec: `{"hostNetwork":false,"hostPID":false,"hostIPC":false,"containers":[{"name":"a"}]}`, minor: 36, want: P},
		{name: "network", spec: `{"hostNetwork":true,"containers":[{"name":"a"}]}`, minor: 36, want: F},
		{name: "pid", spec: `{"hostPID":true,"containers":[{"name":"a"}]}`, minor: 36, want: F},
		{name: "ipc", spec: `{"hostIPC":true,"containers":[{"name":"a"}]}`, minor: 36, want: F},
	})
}

func TestPrivileged(t *testing.T) {
	runCases(t, "pod.privileged", []podCase{
		{name: "unset", spec: c(`{"name":"a"}`), minor: 36, want: P},
		{name: "false", spec: c(`{"name":"a","securityContext":{"privileged":false}}`), minor: 36, want: P},
		{name: "true", spec: c(`{"name":"a","securityContext":{"privileged":true}}`), minor: 36, want: F},
		{name: "init container", spec: `{"initContainers":[{"name":"i","securityContext":{"privileged":true}}],"containers":[{"name":"a"}]}`, minor: 36, want: F},
		{name: "ephemeral container", spec: `{"ephemeralContainers":[{"name":"e","securityContext":{"privileged":true}}],"containers":[{"name":"a"}]}`, minor: 36, want: F},
		{name: "withheld value", spec: c(`{"name":"a","securityContext":{"privileged":{"$kubeseek_unknown":true}}}`), minor: 36, want: U, reason: reasonWithheld},
		{name: "withheld context", spec: c(`{"name":"a","securityContext":{"$kubeseek_unknown":true}}`), minor: 36, want: U, reason: reasonWithheld},
		{name: "failure outranks unknown", spec: `{"containers":[{"name":"a","securityContext":{"privileged":true}},{"name":"b","securityContext":{"$kubeseek_unknown":true}}]}`, minor: 36, want: F},
	})
}

func TestCapabilitiesBaseline(t *testing.T) {
	runCases(t, "pod.capabilities-added", []podCase{
		{name: "none", spec: c(`{"name":"a"}`), minor: 36, want: P},
		{name: "default set", spec: c(`{"name":"a","securityContext":{"capabilities":{"add":["CHOWN","NET_BIND_SERVICE","SYS_CHROOT","AUDIT_WRITE"]}}}`), minor: 36, want: P},
		{name: "drop only", spec: c(`{"name":"a","securityContext":{"capabilities":{"drop":["ALL"]}}}`), minor: 36, want: P},
		{name: "sys admin", spec: c(`{"name":"a","securityContext":{"capabilities":{"add":["SYS_ADMIN"]}}}`), minor: 36, want: F},
		{name: "net raw is not in the list", spec: c(`{"name":"a","securityContext":{"capabilities":{"add":["NET_RAW"]}}}`), minor: 36, want: F},
	})
}

func TestHostPath(t *testing.T) {
	runCases(t, "pod.hostpath-volume", []podCase{
		{name: "no volumes", spec: c(`{"name":"a"}`), minor: 36, want: P},
		{name: "secret", spec: `{"volumes":[{"name":"s","secret":{"secretName":"x"}}],"containers":[{"name":"a"}]}`, minor: 36, want: P},
		{name: "hostPath", spec: `{"volumes":[{"name":"h","hostPath":{"path":"/var/run"}}],"containers":[{"name":"a"}]}`, minor: 36, want: F},
		{name: "withheld volume", spec: `{"volumes":[{"$kubeseek_unknown":true}],"containers":[{"name":"a"}]}`, minor: 36, want: U, reason: reasonWithheld},
	})
}

func TestHostPorts(t *testing.T) {
	runCases(t, "pod.host-ports", []podCase{
		{name: "no ports", spec: c(`{"name":"a"}`), minor: 36, posture: true, want: P},
		{name: "container port only", spec: c(`{"name":"a","ports":[{"containerPort":8080}]}`), minor: 36, posture: true, want: P},
		{name: "host port 0", spec: c(`{"name":"a","ports":[{"containerPort":8080,"hostPort":0}]}`), minor: 36, posture: true, want: P},
		{name: "host port", spec: c(`{"name":"a","ports":[{"containerPort":8080,"hostPort":8080}]}`), minor: 36, posture: true, want: F},
		{name: "older snapshot", spec: c(`{"name":"a","ports":[{"containerPort":8080}]}`), minor: 36, want: U, reason: reasonNotCollected},
		{name: "older snapshot, no ports", spec: c(`{"name":"a"}`), minor: 36, want: P},
	})
}

func TestAppArmor(t *testing.T) {
	runCases(t, "pod.apparmor-unconfined", []podCase{
		{name: "unset", spec: c(`{"name":"a"}`), minor: 36, want: P},
		{name: "runtime default", spec: c(`{"name":"a","securityContext":{"appArmorProfile":{"type":"RuntimeDefault"}}}`), minor: 36, want: P},
		{name: "localhost", spec: c(`{"name":"a","securityContext":{"appArmorProfile":{"type":"Localhost","localhostProfile":"x"}}}`), minor: 36, want: P},
		{name: "unconfined pod", spec: `{"securityContext":{"appArmorProfile":{"type":"Unconfined"}},"containers":[{"name":"a"}]}`, minor: 36, want: F},
		{name: "unconfined container", spec: c(`{"name":"a","securityContext":{"appArmorProfile":{"type":"Unconfined"}}}`), minor: 36, want: F},
	})
}

func TestSELinux(t *testing.T) {
	runCases(t, "pod.selinux", []podCase{
		{name: "unset", spec: c(`{"name":"a"}`), minor: 36, want: P},
		{name: "level only", spec: c(`{"name":"a","securityContext":{"seLinuxOptions":{"level":"s0:c1,c2"}}}`), minor: 36, want: P},
		{name: "allowed types", spec: `{"securityContext":{"seLinuxOptions":{"type":"container_t"}},"containers":[{"name":"a","securityContext":{"seLinuxOptions":{"type":"container_engine_t"}}}]}`, minor: 36, want: P},
		{name: "spc_t", spec: c(`{"name":"a","securityContext":{"seLinuxOptions":{"type":"spc_t"}}}`), minor: 36, want: F},
		{name: "user", spec: c(`{"name":"a","securityContext":{"seLinuxOptions":{"user":"system_u"}}}`), minor: 36, want: F},
		{name: "role on pod", spec: `{"securityContext":{"seLinuxOptions":{"role":"object_r"}},"containers":[{"name":"a"}]}`, minor: 36, want: F},
	})
}

func TestProcMount(t *testing.T) {
	unmasked := c(`{"name":"a","securityContext":{"procMount":"Unmasked"}}`)
	userns := `{"hostUsers":false,"containers":[{"name":"a","securityContext":{"procMount":"Unmasked"}}]}`
	runCases(t, "pod.proc-mount", []podCase{
		{name: "default", spec: c(`{"name":"a","securityContext":{"procMount":"Default"}}`), minor: 36, want: P},
		{name: "unmasked", spec: unmasked, minor: 36, want: F},
		{name: "user namespace 1.35", spec: userns, minor: 35, want: P},
		{name: "user namespace 1.34", spec: userns, minor: 34, want: F},
		{name: "user namespace, version unknown", spec: userns, minor: 0, want: U, reason: reasonVersion},
		{name: "hostUsers true", spec: `{"hostUsers":true,"containers":[{"name":"a","securityContext":{"procMount":"Unmasked"}}]}`, minor: 36, want: F},
		{name: "no user namespace, version unknown", spec: unmasked, minor: 0, want: F},
	})
	runCases(t, "pod.proc-mount-restricted", []podCase{
		{name: "default", spec: c(`{"name":"a","securityContext":{"procMount":"Default"}}`), minor: 36, want: P},
		{name: "unmasked", spec: unmasked, minor: 36, want: F},
		{name: "user namespace keeps the block", spec: userns, minor: 36, want: F},
	})
}

func TestSeccompBaseline(t *testing.T) {
	runCases(t, "pod.seccomp-unconfined", []podCase{
		{name: "unset", spec: c(`{"name":"a"}`), minor: 36, want: P},
		{name: "runtime default", spec: `{"securityContext":{"seccompProfile":{"type":"RuntimeDefault"}},"containers":[{"name":"a"}]}`, minor: 36, want: P},
		{name: "unconfined pod", spec: `{"securityContext":{"seccompProfile":{"type":"Unconfined"}},"containers":[{"name":"a"}]}`, minor: 36, want: F},
		{name: "unconfined container", spec: c(`{"name":"a","securityContext":{"seccompProfile":{"type":"Unconfined"}}}`), minor: 36, want: F},
	})
}

func TestSysctls(t *testing.T) {
	with := func(names ...string) string {
		s := `{"securityContext":{"sysctls":[`
		for i, n := range names {
			if i > 0 {
				s += ","
			}
			s += `{"name":"` + n + `","value":"1"}`
		}
		return s + `]},"containers":[{"name":"a"}]}`
	}
	runCases(t, "pod.unsafe-sysctls", []podCase{
		{name: "none", spec: c(`{"name":"a"}`), minor: 36, want: P},
		{name: "base list", spec: with("kernel.shm_rmid_forced", "net.ipv4.ip_unprivileged_port_start"), minor: 33, want: P},
		{name: "1.32 names at 1.33", spec: with("net.ipv4.tcp_rmem", "net.ipv4.tcp_keepalive_time"), minor: 33, want: P},
		{name: "unsafe", spec: with("kernel.msgmax"), minor: 36, want: F},
		{name: "1.37 names at 1.36", spec: with("net.ipv4.tcp_notsent_lowat"), minor: 36, want: F},
		{name: "1.37 names at 1.37", spec: with("net.ipv4.tcp_notsent_lowat", "net.ipv4.tcp_slow_start_after_idle"), minor: 37, want: P},
		{name: "version-dependent name, version unknown", spec: with("net.ipv4.tcp_rmem"), minor: 0, want: U, reason: reasonVersion},
		{name: "base name, version unknown", spec: with("net.ipv4.ping_group_range"), minor: 0, want: P},
		{name: "unsafe, version unknown", spec: with("kernel.msgmax"), minor: 0, want: U, reason: reasonVersion},
	})
}

func TestHostProbes(t *testing.T) {
	probe := c(`{"name":"a","readinessProbe":{"httpGet":{"host":"10.0.0.9"}}}`)
	hook := c(`{"name":"a","lifecycle":{"preStop":{"tcpSocket":{"host":"metadata.internal"}}}}`)
	runCases(t, "pod.host-probes", []podCase{
		{name: "no probes", spec: c(`{"name":"a"}`), minor: 36, posture: true, want: P},
		{name: "probe without host", spec: c(`{"name":"a","livenessProbe":{"httpGet":{}}}`), minor: 36, posture: true, want: P},
		{name: "empty host", spec: c(`{"name":"a","livenessProbe":{"tcpSocket":{"host":""}}}`), minor: 36, posture: true, want: P},
		{name: "probe host", spec: probe, minor: 36, posture: true, want: F},
		{name: "hook host", spec: hook, minor: 34, posture: true, want: F},
		{name: "before 1.34", spec: probe, minor: 33, posture: true, want: P},
		{name: "version unknown", spec: probe, minor: 0, posture: true, want: U, reason: reasonVersion},
		{name: "older snapshot", spec: c(`{"name":"a"}`), minor: 36, want: U, reason: reasonNotCollected},
		{name: "older snapshot, 1.33", spec: c(`{"name":"a"}`), minor: 33, want: P},
	})
}

func TestVolumeTypes(t *testing.T) {
	vols := func(v string) string { return `{"volumes":[` + v + `],"containers":[{"name":"a"}]}` }
	runCases(t, "pod.volume-types", []podCase{
		{name: "allowed", spec: vols(`{"name":"a","configMap":{}},{"name":"b","emptyDir":{}},{"name":"c","projected":{}},{"name":"d","persistentVolumeClaim":{}},{"name":"e","image":{}},{"name":"f","ephemeral":{}}`), minor: 36, posture: true, want: P},
		{name: "hostPath", spec: vols(`{"name":"a","hostPath":{"path":"/"}}`), minor: 36, posture: true, want: F},
		{name: "nfs", spec: vols(`{"name":"a","nfs":{}}`), minor: 36, posture: true, want: F},
		{name: "cloud disk", spec: vols(`{"name":"a","awsElasticBlockStore":{}}`), minor: 36, posture: true, want: F},
		{name: "type not kept", spec: vols(`{"name":"a"}`), minor: 36, posture: true, want: U, reason: reasonNotCollected},
		{name: "failure outranks a type not kept", spec: vols(`{"name":"a"},{"name":"b","gitRepo":{}}`), minor: 36, posture: true, want: F},
	})
}

func TestPrivilegeEscalation(t *testing.T) {
	runCases(t, "pod.privilege-escalation", []podCase{
		{name: "false", spec: c(`{"name":"a","securityContext":{"allowPrivilegeEscalation":false}}`), minor: 36, posture: true, want: P},
		{name: "unset", spec: c(`{"name":"a"}`), minor: 36, posture: true, want: F},
		{name: "true", spec: c(`{"name":"a","securityContext":{"allowPrivilegeEscalation":true}}`), minor: 36, posture: true, want: F},
		{name: "windows", spec: `{"os":{"name":"windows"},"containers":[{"name":"a"}]}`, minor: 36, posture: true, want: P},
		{name: "linux", spec: `{"os":{"name":"linux"},"containers":[{"name":"a"}]}`, minor: 36, posture: true, want: F},
		{name: "older snapshot, OS not collected", spec: c(`{"name":"a"}`), minor: 36, want: U, reason: reasonNotCollected},
		{name: "older snapshot, passing", spec: c(`{"name":"a","securityContext":{"allowPrivilegeEscalation":false}}`), minor: 36, want: P},
	})
}

func TestRunAsNonRoot(t *testing.T) {
	runCases(t, "pod.run-as-non-root", []podCase{
		{name: "pod true", spec: `{"securityContext":{"runAsNonRoot":true},"containers":[{"name":"a"}]}`, minor: 36, want: P},
		{name: "every container true", spec: `{"containers":[{"name":"a","securityContext":{"runAsNonRoot":true}},{"name":"b","securityContext":{"runAsNonRoot":true}}]}`, minor: 36, want: P},
		{name: "one container unset", spec: `{"containers":[{"name":"a","securityContext":{"runAsNonRoot":true}},{"name":"b"}]}`, minor: 36, want: F},
		{name: "pod true, container false", spec: `{"securityContext":{"runAsNonRoot":true},"containers":[{"name":"a","securityContext":{"runAsNonRoot":false}}]}`, minor: 36, want: F},
		{name: "pod false", spec: `{"securityContext":{"runAsNonRoot":false},"containers":[{"name":"a","securityContext":{"runAsNonRoot":true}}]}`, minor: 36, want: F},
		{name: "unset, user namespace 1.35", spec: `{"hostUsers":false,"containers":[{"name":"a"}]}`, minor: 35, want: P},
		{name: "unset, user namespace 1.34", spec: `{"hostUsers":false,"containers":[{"name":"a"}]}`, minor: 34, want: F},
		{name: "unset, user namespace, version unknown", spec: `{"hostUsers":false,"containers":[{"name":"a"}]}`, minor: 0, want: U, reason: reasonVersion},
	})
}

func TestRunAsUser(t *testing.T) {
	runCases(t, "pod.run-as-root-user", []podCase{
		{name: "unset", spec: c(`{"name":"a"}`), minor: 36, want: P},
		{name: "non-zero", spec: `{"securityContext":{"runAsUser":1000},"containers":[{"name":"a","securityContext":{"runAsUser":1001}}]}`, minor: 36, want: P},
		{name: "pod zero", spec: `{"securityContext":{"runAsUser":0},"containers":[{"name":"a"}]}`, minor: 36, want: F},
		{name: "container zero", spec: c(`{"name":"a","securityContext":{"runAsUser":0}}`), minor: 36, want: F},
		{name: "zero, user namespace 1.36", spec: `{"hostUsers":false,"containers":[{"name":"a","securityContext":{"runAsUser":0}}]}`, minor: 36, want: P},
	})
}

func TestSeccompRestricted(t *testing.T) {
	runCases(t, "pod.seccomp-required", []podCase{
		{name: "pod runtime default", spec: `{"securityContext":{"seccompProfile":{"type":"RuntimeDefault"}},"containers":[{"name":"a"}]}`, minor: 36, posture: true, want: P},
		{name: "every container localhost", spec: c(`{"name":"a","securityContext":{"seccompProfile":{"type":"Localhost","localhostProfile":"p"}}}`), minor: 36, posture: true, want: P},
		{name: "unset", spec: c(`{"name":"a"}`), minor: 36, posture: true, want: F},
		{name: "pod set, container unconfined", spec: `{"securityContext":{"seccompProfile":{"type":"RuntimeDefault"}},"containers":[{"name":"a","securityContext":{"seccompProfile":{"type":"Unconfined"}}}]}`, minor: 36, posture: true, want: F},
		{name: "windows", spec: `{"os":{"name":"windows"},"containers":[{"name":"a"}]}`, minor: 36, posture: true, want: P},
	})
}

func TestCapabilitiesRestricted(t *testing.T) {
	runCases(t, "pod.capabilities-not-dropped", []podCase{
		{name: "drop all", spec: c(`{"name":"a","securityContext":{"capabilities":{"drop":["ALL"]}}}`), minor: 36, posture: true, want: P},
		{name: "drop all, add net bind", spec: c(`{"name":"a","securityContext":{"capabilities":{"drop":["ALL"],"add":["NET_BIND_SERVICE"]}}}`), minor: 36, posture: true, want: P},
		{name: "unset", spec: c(`{"name":"a"}`), minor: 36, posture: true, want: F},
		{name: "drop some", spec: c(`{"name":"a","securityContext":{"capabilities":{"drop":["NET_RAW"]}}}`), minor: 36, posture: true, want: F},
		{name: "add chown", spec: c(`{"name":"a","securityContext":{"capabilities":{"drop":["ALL"],"add":["CHOWN"]}}}`), minor: 36, posture: true, want: F},
		{name: "windows", spec: `{"os":{"name":"windows"},"containers":[{"name":"a"}]}`, minor: 36, posture: true, want: P},
	})
}

// Every judge has a test above (the catalog test checks judges against the
// catalog).
func TestEveryJudgeTested(t *testing.T) {
	tested := map[string]bool{
		"pod.windows-hostprocess": true, "pod.host-namespaces": true, "pod.privileged": true, "pod.capabilities-added": true,
		"pod.hostpath-volume": true, "pod.host-ports": true, "pod.apparmor-unconfined": true, "pod.selinux": true,
		"pod.proc-mount": true, "pod.proc-mount-restricted": true, "pod.seccomp-unconfined": true, "pod.unsafe-sysctls": true,
		"pod.host-probes": true, "pod.volume-types": true, "pod.privilege-escalation": true, "pod.run-as-non-root": true,
		"pod.run-as-root-user": true, "pod.seccomp-required": true, "pod.capabilities-not-dropped": true,
		// nsa_test.go
		"pod.writable-root-fs": true, "pod.resource-limits": true, "sa.token-automount": true, "sa.default-account": true,
		"image.unpinned-tag": true, "secret.env-injection": true,
		"ns.pod-security-label": true, "ns.resource-quota": true, "ns.no-network-policy": true, "ns.no-default-deny": true,
		"svc.unrestricted-exposure": true, "rbac.cluster-admin-binding": true, "rbac.wildcard": true, "rbac.secret-read": true,
		"rbac.pod-create-exec": true, "rbac.escalation-verbs": true, "rbac.nodes-proxy": true, "rbac.anonymous-binding": true,
	}
	all := keys(judges)
	for id := range objectJudges {
		all[id] = true
	}
	for id := range all {
		if !tested[id] {
			t.Errorf("judge %s has no test", id)
		}
	}
	if len(tested) != len(all) {
		t.Errorf("%d tested ids, %d judges", len(tested), len(all))
	}
}

// testEnv is an environment with no other objects.
func testEnv(posture bool, minor int) *env {
	return newEnv(&observation.Snapshot{ByUID: map[string]*observation.Resource{}, Collections: map[string]*observation.Collection{}}, posture, minor)
}

func TestBlockedPod(t *testing.T) {
	for _, tc := range []struct {
		props map[string]any
		state string
	}{
		{map[string]any{}, ch.NotCollected},
		{map[string]any{"spec": map[string]any{"$kubeseek_unknown": true}}, ch.Withheld},
		{map[string]any{"spec": map[string]any{"containers": map[string]any{"$kubeseek_unknown": true}}}, ch.Withheld},
	} {
		p := newPodView(&observation.Resource{Properties: tc.props}, testEnv(true, 36))
		if p.blockedState != tc.state {
			t.Errorf("%v: blocked %q %q, want state %s", tc.props, p.blocked, p.blockedState, tc.state)
		}
	}
}
