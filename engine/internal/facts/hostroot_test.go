package facts

import (
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

// Privileged-root rule: which held Pods reach their node's kubelet credential, and how
// surely.
func TestHostAccessEvidence(t *testing.T) {
	linux := obj("Node", "", "n1", map[string]any{"status": map[string]any{"nodeInfo": map[string]any{"operatingSystem": "linux"}}})
	linux["labels"] = map[string]any{"kubernetes.io/os": "linux"}
	win := obj("Node", "", "w1", map[string]any{})
	win["labels"] = map[string]any{"kubernetes.io/os": "windows"}
	gvisor := obj("RuntimeClass", "", "gvisor", map[string]any{"handler": "runsc"})
	runc := obj("RuntimeClass", "", "plain", map[string]any{"handler": "runc"})
	oc := clusterContext(t, map[string]any{}, linux, win, gvisor, runc)
	ix := IndexOf(oc)
	priv := func(extra map[string]any) map[string]any {
		sc := map[string]any{"privileged": true}
		for k, v := range extra {
			sc[k] = v
		}
		return map[string]any{"name": "c", "securityContext": sc}
	}
	mount := func(path, sub string, uid any) map[string]any {
		c := map[string]any{"name": "c", "volumeMounts": []any{map[string]any{"name": "h", "mountPath": "/h", "subPath": sub}}}
		if uid != nil {
			c["securityContext"] = map[string]any{"runAsUser": uid}
		}
		return map[string]any{"nodeName": "n1", "containers": []any{c},
			"volumes": []any{map[string]any{"name": "h", "hostPath": map[string]any{"path": path}}}}
	}
	cases := []struct {
		name  string
		spec  map[string]any
		state string
	}{
		{"privileged root", map[string]any{"nodeName": "n1", "containers": []any{priv(map[string]any{"runAsUser": wire.NewInt(0)})}}, "OBSERVED"},
		{"privileged uid unknown", map[string]any{"nodeName": "n1", "containers": []any{priv(nil)}}, "UNRESOLVED"},
		{"privileged non-root", map[string]any{"nodeName": "n1", "containers": []any{priv(map[string]any{"runAsUser": wire.NewInt(1000)})}}, "UNRESOLVED"},
		{"privileged on windows", map[string]any{"nodeName": "w1", "containers": []any{priv(map[string]any{"runAsUser": wire.NewInt(0)})}}, ""},
		{"privileged in gvisor", map[string]any{"nodeName": "n1", "runtimeClassName": "gvisor", "containers": []any{priv(map[string]any{"runAsUser": wire.NewInt(0)})}}, ""},
		{"privileged runc class", map[string]any{"nodeName": "n1", "runtimeClassName": "plain", "containers": []any{priv(map[string]any{"runAsUser": wire.NewInt(0)})}}, "OBSERVED"},
		{"privileged unknown class", map[string]any{"nodeName": "n1", "runtimeClassName": "nope", "containers": []any{priv(map[string]any{"runAsUser": wire.NewInt(0)})}}, "UNRESOLVED"},
		{"privileged init container finished", map[string]any{"nodeName": "n1", "containers": []any{map[string]any{"name": "app"}},
			"initContainers": []any{priv(map[string]any{"runAsUser": wire.NewInt(0)})}}, ""},
		{"privileged native sidecar", map[string]any{"nodeName": "n1", "containers": []any{map[string]any{"name": "app"}},
			"initContainers": []any{map[string]any{"name": "s", "restartPolicy": "Always", "securityContext": map[string]any{"privileged": true, "runAsUser": wire.NewInt(0)}}}}, "OBSERVED"},
		{"key dir as root", mount("/var/lib/kubelet", "", wire.NewInt(0)), "OBSERVED"},
		{"key dir uid unknown", mount("/var/lib/kubelet", "", nil), "UNRESOLVED"},
		{"/etc/kubernetes only", mount("/etc/kubernetes", "", wire.NewInt(0)), "UNRESOLVED"},
		{"root with subPath elsewhere", mount("/", "var/log", wire.NewInt(0)), ""},
		{"root with subPath to keys", mount("/", "var/lib/kubelet/pki", wire.NewInt(0)), "OBSERVED"},
		{"unrelated hostPath", mount("/var/log", "", wire.NewInt(0)), ""},
	}
	for _, c := range cases {
		_, st := hostAccessEvidence(ix, nil, c.spec)
		if st != c.state {
			t.Errorf("%s: state %q, want %q", c.name, st, c.state)
		}
	}
}

// The privileged-root rule on its own: uid, runtime and OS decide; the attacker's own container
// runs as root unless something forbids it.
func TestPrivilegedHostRoot(t *testing.T) {
	linux := obj("Node", "", "n1", map[string]any{})
	linux["labels"] = map[string]any{"kubernetes.io/os": "linux"}
	oc := clusterContext(t, map[string]any{}, linux)
	ix := IndexOf(oc)
	spec := map[string]any{"nodeName": "n1"}
	c := map[string]any{"name": "c", "securityContext": map[string]any{"privileged": true}}
	if v, _ := PrivilegedHostRoot(ix, spec, c, true); v != "T" {
		t.Fatalf("attacker-defined privileged container: %s", v)
	}
	c["securityContext"].(map[string]any)["runAsNonRoot"] = true
	if v, why := PrivilegedHostRoot(ix, spec, c, true); v != "U" || why != "privileged_non_root_process" {
		t.Fatalf("runAsNonRoot is not a refutation: %s %s", v, why)
	}
	if v, why := PrivilegedHostRoot(ix, map[string]any{"nodeName": "zz"}, c, true); v != "U" || why != "node_os_not_observed" {
		t.Fatalf("node not observed: %s %s", v, why)
	}
}
