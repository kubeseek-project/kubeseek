package operators

import "testing"

func TestPSAViolations(t *testing.T) {
	compliant := map[string]any{
		"securityContext": map[string]any{"runAsNonRoot": true, "seccompProfile": map[string]any{"type": "RuntimeDefault"}},
		"containers": []any{map[string]any{"name": "a", "securityContext": map[string]any{"allowPrivilegeEscalation": false,
			"capabilities": map[string]any{"drop": []any{"ALL"}}}}},
	}
	if v := psaViolations(compliant, "restricted"); len(v) != 0 {
		t.Fatalf("compliant spec rejected: %v", v)
	}
	plain := map[string]any{"containers": []any{map[string]any{"name": "a"}}}
	if v := psaViolations(plain, "baseline"); len(v) != 0 {
		t.Fatalf("plain spec must pass baseline: %v", v)
	}
	if v := psaViolations(plain, "restricted"); len(v) == 0 {
		t.Fatal("plain spec must fail restricted")
	}
	priv := map[string]any{"hostPID": true, "volumes": []any{map[string]any{"name": "h", "hostPath": map[string]any{"path": "/"}}},
		"containers": []any{map[string]any{"name": "a", "securityContext": map[string]any{"privileged": true}}}}
	v := psaViolations(priv, "baseline")
	want := map[string]bool{"host_namespaces:hostPID": true, "host_path_volumes": true, "privileged": true}
	for _, x := range v {
		delete(want, x)
	}
	if len(want) != 0 {
		t.Fatalf("missing baseline violations %v in %v", want, v)
	}
}

// Admission rule matching: resource entries split into
// resource and subresource, streaming subresources are CONNECT, scope
// narrows the match.
func TestAdmissionRulesMatch(t *testing.T) {
	rule := func(ops, resources []any, scope string) []any {
		r := map[string]any{"operations": ops, "apiGroups": []any{""}, "apiVersions": []any{"v1"}, "resources": resources}
		if scope != "" {
			r["scope"] = scope
		}
		return []any{r}
	}
	exec := map[string]any{"verb": "create", "api_group": "", "resource": "pods", "subresource": "exec", "namespace": "lab"}
	pod := map[string]any{"verb": "create", "api_group": "", "resource": "pods", "namespace": "lab"}
	node := map[string]any{"verb": "update", "api_group": "", "resource": "nodes"}
	cases := []struct {
		name  string
		rules []any
		req   map[string]any
		want  bool
	}{
		{"*/* covers a subresource", rule([]any{"*"}, []any{"*/*"}, ""), exec, true},
		{"* excludes subresources", rule([]any{"*"}, []any{"*"}, ""), exec, false},
		{"pods/* covers pods itself", rule([]any{"CREATE"}, []any{"pods/*"}, ""), pod, true},
		{"exec is CONNECT", rule([]any{"CONNECT"}, []any{"pods/exec"}, ""), exec, true},
		{"exec is not CREATE", rule([]any{"CREATE"}, []any{"pods/exec"}, ""), exec, false},
		{"Namespaced scope skips nodes", rule([]any{"UPDATE"}, []any{"nodes"}, "Namespaced"), node, false},
		{"Cluster scope matches nodes", rule([]any{"UPDATE"}, []any{"nodes"}, "Cluster"), node, true},
	}
	for _, c := range cases {
		if got := rulesMatch(c.rules, c.req); got != c.want {
			t.Errorf("%s: got %v", c.name, got)
		}
	}
}

// Pod Security controls for AppArmor, SELinux, sysctls, hostProcess, host
// ports, restricted runAsUser 0 and source-less volumes: each case violates
// exactly the listed control.
func TestPSAViolationsReviewControls(t *testing.T) {
	ctr := func(sc map[string]any) []any {
		return []any{map[string]any{"name": "a", "securityContext": sc}}
	}
	restrictedPod := func(extra map[string]any) map[string]any {
		s := map[string]any{"securityContext": map[string]any{"runAsNonRoot": true, "seccompProfile": map[string]any{"type": "RuntimeDefault"}},
			"containers": ctr(map[string]any{"allowPrivilegeEscalation": false, "capabilities": map[string]any{"drop": []any{"ALL"}}})}
		for k, v := range extra {
			s[k] = v
		}
		return s
	}
	cases := []struct {
		name  string
		spec  map[string]any
		level string
		want  []string
	}{
		{"apparmor unconfined (field)", map[string]any{"containers": ctr(map[string]any{"appArmorProfile": map[string]any{"type": "Unconfined"}})}, "baseline", []string{"apparmor"}},
		{"apparmor runtime default", map[string]any{"containers": ctr(map[string]any{"appArmorProfile": map[string]any{"type": "RuntimeDefault"}})}, "baseline", nil},
		{"apparmor annotation", map[string]any{"containers": ctr(nil), psaPodAnnotations: map[string]any{
			"container.apparmor.security.beta.kubernetes.io/a": "unconfined"}}, "baseline", []string{"apparmor_annotation"}},
		{"selinux type", map[string]any{"securityContext": map[string]any{"seLinuxOptions": map[string]any{"type": "spc_t"}},
			"containers": ctr(nil)}, "baseline", []string{"selinux"}},
		{"selinux container type", map[string]any{"containers": ctr(map[string]any{"seLinuxOptions": map[string]any{"type": "container_t", "level": "s0:c1"}})}, "baseline", nil},
		{"selinux user", map[string]any{"containers": ctr(map[string]any{"seLinuxOptions": map[string]any{"user": "system_u"}})}, "baseline", []string{"selinux"}},
		{"unsafe sysctl", map[string]any{"securityContext": map[string]any{"sysctls": []any{map[string]any{"name": "kernel.msgmax", "value": "1"}}},
			"containers": ctr(nil)}, "baseline", []string{"sysctls:kernel.msgmax"}},
		{"safe sysctl", map[string]any{"securityContext": map[string]any{"sysctls": []any{map[string]any{"name": "net.ipv4.tcp_syncookies", "value": "1"}}},
			"containers": ctr(nil)}, "baseline", nil},
		{"host process", map[string]any{"containers": ctr(map[string]any{"windowsOptions": map[string]any{"hostProcess": true}})}, "baseline", []string{"host_process"}},
		{"hostPort 0 allowed", map[string]any{"containers": []any{map[string]any{"name": "a", "ports": []any{
			map[string]any{"containerPort": 80, "hostPort": 0}}}}}, "baseline", nil},
		{"hostPort set", map[string]any{"containers": []any{map[string]any{"name": "a", "ports": []any{
			map[string]any{"containerPort": 80, "hostPort": 8080}}}}}, "baseline", []string{"host_ports"}},
		{"restricted runAsUser 0", restrictedPod(map[string]any{"securityContext": map[string]any{"runAsNonRoot": true, "runAsUser": 0,
			"seccompProfile": map[string]any{"type": "RuntimeDefault"}}}), "restricted", []string{"run_as_user"}},
		{"restricted source-less volume", restrictedPod(map[string]any{"volumes": []any{map[string]any{"name": "scratch"}}}), "restricted", nil},
	}
	for _, c := range cases {
		got := psaViolations(c.spec, c.level)
		if len(got) != len(c.want) {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
			continue
		}
		for i := range got {
			if got[i] != c.want[i] {
				t.Errorf("%s: got %v, want %v", c.name, got, c.want)
			}
		}
	}
}
