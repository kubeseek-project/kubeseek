package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// Collector modes of the credential (fakeCollector's target and check):
// a reader token expiring in two days with one kind not allowed, and an
// expired one the server refuses.
const (
	collectorExpiring = "expiring"
	collectorExpired  = "expired"
)

func fakeCred(mode string) string {
	switch mode {
	case collectorExpiring:
		return `{"kind":"token","identity":"kubeseek/kubeseek-reader","expires":"2026-12-08T12:00:00Z"}`
	case collectorExpired:
		return `{"kind":"token","identity":"kubeseek/kubeseek-reader","expires":"2026-12-01T12:00:00Z"}`
	}
	return `{"kind":"client-certificate","identity":"kubernetes-admin","expires":"2027-06-01T12:00:00Z"}`
}

func fakeTarget(mode string) string {
	return `{"context":"test","server":"https://127.0.0.1:6443","credential":` + fakeCred(mode) + `}`
}

func fakeCheck(mode string) string {
	head := `{"context":"test","server":"https://127.0.0.1:6443","credential":` + fakeCred(mode)
	switch mode {
	case collectorExpired:
		return head + `,"version_error":"unauthorized"}`
	case collectorExpiring:
		return head + `,"version":"v1.31.2","kinds":[{"group":"","kind":"Pod","state":"readable"},{"group":"","kind":"Secret","state":"readable"},` +
			`{"group":"apps","kind":"Deployment","state":"forbidden"},{"group":"resource.k8s.io","kind":"DeviceClass","state":"not_served"}]}`
	}
	return head + `,"version":"v1.31.2","kinds":[{"group":"","kind":"Pod","state":"readable"},{"group":"","kind":"Secret","state":"readable"},` +
		`{"group":"resource.k8s.io","kind":"DeviceClass","state":"not_served"}]}`
}

// noKubectl is a setup without kubectl.
func noKubectl(t *testing.T) func(*app) {
	return func(a *app) {
		get := a.getenv
		a.getenv = func(k string) string {
			if k == toolEnv[kubectlTool] || k == toolEnv[serverTool] {
				return filepath.Join(t.TempDir(), "missing", k)
			}
			return get(k)
		}
	}
}

// TestDoctor: each line, its level and what to do; exit 3 only when a
// scan cannot run.
func TestDoctor(t *testing.T) {
	// the way to install kubectl named is the one of this computer's system
	install := map[string]string{"windows": "winget install", "darwin": "brew install kubectl"}[runtime.GOOS]
	if install == "" {
		install = "curl -LO"
	}
	for _, c := range []struct {
		collector   string
		code        int
		wants, nots []string
	}{
		{collectorOK, exitOK, []string{"KubeSeek environment check", "ok    scenario-engine", "problem", "note  kubectl", install,
			"ok    Context", "test (https://127.0.0.1:6443)", "client certificate, user kubernetes-admin, expires 2027-06-01",
			"ok    API server   v1.31.2", "all 2 kinds a scan reads", "0 problems, 3 notes"}, []string{"kubeseek access"}},
		{collectorExpiring, exitOK, []string{"note  Credential", "token, service account kubeseek/kubeseek-reader, expires 2026-12-08 (2 days left)",
			"Get a new kubeconfig (on the computer with the admin kubeconfig):  kubeseek access", "2 of 3 kinds; not allowed: Deployment",
			"kubeseek install --agentless"}, nil},
		{collectorExpired, exitRuntime, []string{"problem  Credential", "expired 2026-12-01", "the credential was refused", "kubeseek access"}, []string{"Read access"}},
		{collectorFails, exitRuntime, []string{"the kubeconfig cannot be used: collection failed: connection refused", "kubectl config get-contexts"}, nil},
	} {
		r := runAppWith(t, c.collector, "", noKubectl(t), "doctor")
		if r.code != c.code {
			t.Errorf("%s: exit %d, want %d\n%s%s", c.collector, r.code, c.code, r.stdout, r.stderr)
		}
		out := oneSpace(r.stdout)
		for _, w := range c.wants {
			if !strings.Contains(out, oneSpace(w)) {
				t.Errorf("%s: lacks %q:\n%s", c.collector, w, r.stdout)
			}
		}
		for _, w := range c.nots {
			if strings.Contains(out, oneSpace(w)) {
				t.Errorf("%s: has %q:\n%s", c.collector, w, r.stdout)
			}
		}
	}

	// with kubectl: its version against the server's, what is installed
	r, _ := runKubectl(t, "existing", "", false, "doctor")
	for _, w := range []string{"note kubectl", "v1.28.4, the server v1.31.2: more than one minor version apart", "Install scheduled scan · dashboard"} {
		if !strings.Contains(oneSpace(r.stdout), w) {
			t.Errorf("kubectl: lacks %q:\n%s", w, r.stdout)
		}
	}
}

// TestScanCredential: a scan warns of a credential about to expire and
// stops on an expired one before reading anything; a failed collection
// points at kubeseek doctor.
func TestScanCredential(t *testing.T) {
	r := runApp(t, collectorExpiring, "scan", "-o", filepath.Join(t.TempDir(), "out"), "--scenario", scenario)
	if r.code != exitOK || !strings.Contains(r.stderr, "Warning: the credential of the context expires soon: expires 2026-12-08 (2 days left)") ||
		!strings.Contains(r.stderr, "kubeseek access") {
		t.Errorf("expiring: exit %d\n%s", r.code, r.stderr)
	}
	out := filepath.Join(t.TempDir(), "out")
	r = runApp(t, collectorExpired, "scan", "-o", out, "--scenario", scenario)
	if r.code != exitRuntime || !strings.Contains(r.stderr, "the credential of the context has expired, a scan cannot sign in: expired 2026-12-01") ||
		!strings.Contains(r.stderr, "kubeseek access") {
		t.Errorf("expired: exit %d\n%s", r.code, r.stderr)
	}
	if _, err := os.Stat(filepath.Join(out, snapshotFile)); err == nil {
		t.Error("expired: collected")
	}
	r = runApp(t, collectorFails, "scan", "--scenario", scenario)
	if r.code != exitRuntime || !strings.Contains(r.stderr, "kubeseek doctor") {
		t.Errorf("failed collection: exit %d\n%s", r.code, r.stderr)
	}
}

// TestHomeCredential: the first screen warns of a credential about to
// expire, with where a new one comes from, and offers kubeseek doctor.
func TestHomeCredential(t *testing.T) {
	t.Chdir(t.TempDir())
	a, _ := homeApp(t, "ok")
	self, _ := os.Executable()
	get := a.getenv
	a.getenv = func(k string) string {
		if k == toolEnv[collectorTool] {
			return self
		}
		return get(k)
	}
	a.toolEnv = append(a.toolEnv, fakeCollectorEnv+"="+collectorExpiring)
	m := newExplorer(a, a.homePage(&homeState{}), false)
	m.w, m.h = 140, 30
	settle(m, m.Init())
	v := m.render()
	for _, w := range []string{"자격 증명 2026-12-08 만료 (", "→ 새 kubeconfig 받기", "kubeseek access", "환경 점검"} {
		if !strings.Contains(oneSpace(v), w) {
			t.Errorf("lacks %q:\n%s", w, v)
		}
	}
	// a credential with time left: no line
	a.toolEnv[len(a.toolEnv)-1] = fakeCollectorEnv + "=" + collectorOK
	m = newExplorer(a, a.homePage(&homeState{}), false)
	m.w, m.h = 140, 30
	settle(m, m.Init())
	if v := m.render(); strings.Contains(v, "자격 증명") {
		t.Errorf("ok: warned:\n%s", v)
	}
}

// oneSpace is s with each run of white space one space (columns differ
// from section to section).
func oneSpace(s string) string { return strings.Join(strings.Fields(s), " ") }
