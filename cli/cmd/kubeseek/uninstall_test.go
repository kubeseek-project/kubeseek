package main

import (
	"slices"
	"strings"
	"testing"
)

// deleted is the type/name arguments of the one delete call (nil: none).
func deleted(t *testing.T, calls []kubectlCall) []string {
	t.Helper()
	del := callsOf(calls, "delete")
	if len(del) == 0 {
		return nil
	}
	if len(del) > 1 {
		t.Fatalf("%d delete calls", len(del))
	}
	i := slices.Index(del[0].Args, "--ignore-not-found")
	return del[0].Args[i+1:]
}

// TestUninstallAsk: at a terminal without flags, uninstall asks first for
// all of it, else part by part, and keeps what stays in use.
func TestUninstallAsk(t *testing.T) {
	// all of both installs, back to before the install
	r, calls := runKubectl(t, "inv-both", "y\ny\n", true, "uninstall")
	want := []string{
		"cronjob/kubeseek-scan", "clusterrolebinding/kubeseek-secrets-list", "clusterrolebinding/kubeseek-read", "serviceaccount/kubeseek",
		"deployment/kubeseek-dashboard", "service/kubeseek-dashboard",
		"clusterrolebinding/kubeseek-secrets-list-group", "clusterrolebinding/kubeseek-read-group", "serviceaccount/kubeseek-reader",
		"persistentvolumeclaim/kubeseek-results", "persistentvolumeclaim/kubeseek-server-data",
		"clusterrole/kubeseek-secrets-list", "clusterrole/kubeseek-read", "namespace/kubeseek",
	}
	if got := deleted(t, calls); r.code != exitOK || !slices.Equal(got, want) {
		t.Fatalf("all (exit %d):\n got %q\nwant %q\n%s", r.code, got, want, r.stderr)
	}
	for _, s := range []string{"Delete all of it, back to before the install?", "Continue?"} {
		if !strings.Contains(r.stderr, s) {
			t.Errorf("stderr lacks %q: %s", s, r.stderr)
		}
	}
	if strings.Contains(r.stderr, ": delete?") {
		t.Errorf("all asked part by part: %s", r.stderr)
	}
	for _, s := range []string{"KubeSeek in this cluster:", "Scheduled scan", "Read access for other computers", "Scan results volume", "Namespace kubeseek", "Removed."} {
		if !strings.Contains(r.stdout, s) {
			t.Errorf("stdout lacks %q:\n%s", s, r.stdout)
		}
	}

	// part by part: the scan and the dashboard go (Enter), the volumes stay
	// (Enter), so the namespace stays and is not asked; the roles go
	r, calls = runKubectl(t, "ok", "n\n\n\n\n\ny\n", true, "uninstall")
	want = []string{
		"cronjob/kubeseek-scan", "clusterrolebinding/kubeseek-secrets-list", "clusterrolebinding/kubeseek-read", "serviceaccount/kubeseek",
		"deployment/kubeseek-dashboard", "service/kubeseek-dashboard",
		"clusterrole/kubeseek-secrets-list", "clusterrole/kubeseek-read",
	}
	if got := deleted(t, calls); r.code != exitOK || !slices.Equal(got, want) {
		t.Fatalf("parts (exit %d):\n got %q\nwant %q\n%s", r.code, got, want, r.stderr)
	}
	if strings.Contains(r.stderr, "Namespace kubeseek (anything else left in it goes too): delete?") ||
		!strings.Contains(r.stdout, "The namespace kubeseek stays: the scan results volume, the dashboard data volume stay in it.") {
		t.Errorf("namespace kept:\n%s\n%s", r.stdout, r.stderr)
	}

	// the read access and a volume kept earlier: both go, then the namespace is asked (Enter: yes)
	r, calls = runKubectl(t, "inv-results", "n\n\ny\n\ny\n", true, "uninstall")
	want = []string{
		"clusterrolebinding/kubeseek-secrets-list-group", "clusterrolebinding/kubeseek-read-group", "serviceaccount/kubeseek-reader",
		"persistentvolumeclaim/kubeseek-results", "clusterrole/kubeseek-secrets-list", "clusterrole/kubeseek-read", "namespace/kubeseek",
	}
	if got := deleted(t, calls); r.code != exitOK || !slices.Equal(got, want) {
		t.Fatalf("inv-results (exit %d):\n got %q\nwant %q\n%s", r.code, got, want, r.stderr)
	}

	// only the read access goes: the in-cluster install keeps the roles
	r, calls = runKubectl(t, "inv-both", "n\nn\nn\ny\nn\nn\ny\n", true, "uninstall")
	want = []string{"clusterrolebinding/kubeseek-secrets-list-group", "clusterrolebinding/kubeseek-read-group", "serviceaccount/kubeseek-reader"}
	if got := deleted(t, calls); r.code != exitOK || !slices.Equal(got, want) {
		t.Fatalf("read access only (exit %d):\n got %q\nwant %q\n%s", r.code, got, want, r.stderr)
	}
	if !strings.Contains(r.stdout, "Kept because what stays still uses them: clusterrole/kubeseek-secrets-list, clusterrole/kubeseek-read") {
		t.Errorf("roles not kept:\n%s", r.stdout)
	}

	// nothing there; nothing chosen; the end of input; no to Continue
	if r, calls := runKubectl(t, "inv-none", "", true, "uninstall"); r.code != exitOK || deleted(t, calls) != nil || !strings.Contains(r.stdout, "Nothing of KubeSeek") {
		t.Errorf("inv-none (exit %d): %s", r.code, r.stdout)
	}
	if r, calls := runKubectl(t, "inv-agentless", "n\nn\n", true, "uninstall"); r.code != exitOK || deleted(t, calls) != nil || !strings.Contains(r.stdout, "Nothing chosen") {
		t.Errorf("nothing chosen (exit %d): %s", r.code, r.stdout)
	}
	if r, calls := runKubectl(t, "ok", "n\n\n", true, "uninstall"); r.code != exitOK || deleted(t, calls) != nil || !strings.Contains(r.stdout, "Cancelled") {
		t.Errorf("end of input (exit %d): %s", r.code, r.stdout)
	}
	if r, calls := runKubectl(t, "ok", "y\nn\n", true, "uninstall"); r.code != exitOK || deleted(t, calls) != nil || !strings.Contains(r.stdout, "Cancelled") {
		t.Errorf("no to continue (exit %d): %s", r.code, r.stdout)
	}
}

// TestUninstallFlags: --all, and the namespace with --agentless and
// --delete-results.
func TestUninstallFlags(t *testing.T) {
	r, calls := runKubectl(t, "ok", "", false, "uninstall", "--all", "--yes")
	if got := deleted(t, calls); r.code != exitOK || !slices.Equal(got, allTargets()) || !strings.Contains(r.stdout, "every scan result") {
		t.Errorf("--all (exit %d): %q\n%s", r.code, got, r.stdout)
	}
	if r, _ := runKubectl(t, "ok", "", false, "uninstall", "--all", "--agentless", "--yes"); r.code != exitUsage {
		t.Errorf("--all --agentless: exit %d", r.code)
	}
	if r, _ := runKubectl(t, "ok", "", false, "uninstall", "--all"); r.code != exitUsage || !strings.Contains(r.stderr, "kubeseek uninstall --all --yes") {
		t.Errorf("--all without --yes: exit %d %s", r.code, r.stderr)
	}

	// --agentless alone in the cluster: the namespace it made goes too
	r, calls = runKubectl(t, "inv-agentless", "", false, "uninstall", "--agentless", "--yes")
	if got := deleted(t, calls); r.code != exitOK || !slices.Contains(got, "namespace/kubeseek") || got[len(got)-1] != "namespace/kubeseek" {
		t.Errorf("--agentless alone: %q", got)
	}
	// a results volume is left: the namespace stays, and says why
	r, calls = runKubectl(t, "inv-results", "", false, "uninstall", "--agentless", "--yes")
	if got := deleted(t, calls); slices.Contains(got, "namespace/kubeseek") || !strings.Contains(r.stdout, "stays: the scan results volume stay") {
		t.Errorf("--agentless with a volume: %q\n%s", got, r.stdout)
	}

	// --delete-results with the read access there: the volumes go, not the namespace
	r, calls = runKubectl(t, "inv-both", "", false, "uninstall", "--delete-results", "--yes")
	got := deleted(t, calls)
	if slices.Contains(got, "namespace/kubeseek") || !slices.Contains(got, "persistentvolumeclaim/kubeseek-results") ||
		!slices.Contains(got, "persistentvolumeclaim/kubeseek-server-data") || !strings.Contains(r.stdout, "stays: the read access stay") {
		t.Errorf("--delete-results with read access: %q\n%s", got, r.stdout)
	}
}
