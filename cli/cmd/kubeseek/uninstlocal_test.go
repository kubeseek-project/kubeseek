package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestUninstallLocal: after the read access is deleted, what this computer
// has of the cluster and KubeSeek's settings are listed; at a terminal one
// question deletes all of it but the results; how to delete what is left
// comes last.
func TestUninstallLocal(t *testing.T) {
	const server = "https://127.0.0.1:6443"
	setup := func(t *testing.T) (dir, cfg string, more func(*app)) {
		dir, cfg = t.TempDir(), t.TempDir()
		t.Chdir(dir)
		write := func(name, body string) {
			t.Helper()
			p := filepath.Join(dir, filepath.FromSlash(name))
			if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		kc := func(s string) string {
			return "apiVersion: v1\nkind: Config\nclusters:\n- name: kubeseek\n  cluster:\n    server: \"" + s + "\"\n"
		}
		write("kubeseek-reader-prod.kubeconfig", kc(server))
		write("kubeseek-reader-other.kubeconfig", kc("https://10.9.9.9:6443"))
		write("kubeseek-results/prod-20261201-100000/report.json", "{}")
		write("kubeseek-results/prod-20261201-100000/target.json", `{"context":"prod","server":"`+server+`"}`)
		write("kubeseek-results/other-20261201-100000/report.json", "{}")
		write("kubeseek-results/other-20261201-100000/target.json", `{"context":"other","server":"https://10.9.9.9:6443"}`)
		for _, n := range []string{"prefs.json", "asff.json"} {
			if err := os.WriteFile(filepath.Join(cfg, n), []byte("{}"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(cfg, "scan-options.json"), []byte(`{"clusters":{"`+server+`":{"html":true},"https://10.9.9.9:6443":{"html":true}}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		more = func(a *app) {
			get := a.getenv
			a.getenv = func(k string) string {
				if k == "KUBESEEK_CONFIG_DIR" {
					return cfg
				}
				return get(k)
			}
		}
		return dir, cfg, more
	}
	result := filepath.Join("kubeseek-results", "prod-20261201-100000")

	// at a terminal: continue, then Enter (the default: delete)
	dir, cfg, more := setup(t)
	r, _ := runKubectlWith(t, dir, "ok", "y\n\n", true, more, "uninstall", "--agentless")
	if r.code != exitOK {
		t.Fatalf("exit %d: %s", r.code, r.stderr)
	}
	if os.Getenv("KUBESEEK_SHOW") != "" {
		t.Log("\n" + r.stdout + r.stderr)
	}
	abs, _ := filepath.Abs(result)
	out := r.stdout
	for _, w := range []string{"Left on this computer for this cluster (" + server + "):", "kubeconfig for scans (its token no longer works)",
		"Deleted: " + filepath.Join(dir, "kubeseek-reader-prod.kubeconfig"),
		"KubeSeek's settings (language and the kubeconfig file picked, ASFF export target, scan options)", "Deleted: " + filepath.Join(cfg, "prefs.json"), "Deleted: " + filepath.Join(cfg, "scan-options.json"),
		"The scan results are not deleted", "To delete what is left on this computer:", removeCmd(abs)} {
		if !strings.Contains(out, w) {
			t.Errorf("lacks %q:\n%s", w, out)
		}
	}
	if strings.Index(out, "To delete what is left") < strings.LastIndex(out, "Deleted:") || strings.Index(out, "Left on this computer") < strings.Index(out, "Removed.") {
		t.Errorf("the commands are not last:\n%s", out)
	}
	if strings.Contains(out, "reader-other") || strings.Contains(out, "other-2026") || strings.Contains(out, removeCmd(filepath.Join(dir, "kubeseek-reader-prod.kubeconfig"))) {
		t.Errorf("another cluster's, or a deleted file, in the commands:\n%s", out)
	}
	if exists(filepath.Join(dir, "kubeseek-reader-prod.kubeconfig")) || !exists(filepath.Join(dir, "kubeseek-reader-other.kubeconfig")) || !exists(abs) {
		t.Error("deleted the wrong files")
	}
	if exists(cfg) {
		t.Errorf("the settings folder stays: %s", cfg)
	}

	// --yes: nothing on this computer is deleted, only shown
	dir, cfg2, more := setup(t)
	r, _ = runKubectlWith(t, dir, "ok", "", false, more, "uninstall", "--agentless", "--yes")
	kcFile := filepath.Join(dir, "kubeseek-reader-prod.kubeconfig")
	if r.code != exitOK || !exists(kcFile) || strings.Contains(r.stdout, "Deleted:") || !strings.Contains(r.stdout, removeCmd(kcFile)) ||
		!strings.Contains(r.stdout, removeCmd(filepath.Join(cfg2, "prefs.json"))) || !strings.Contains(r.stdout, removeCmd(filepath.Join(cfg2, "scan-options.json"))) {
		t.Errorf("--yes: exit %d\n%s%s", r.code, r.stdout, r.stderr)
	}

	// asked part by part, all of it with the read access in it: the same
	// questions after (with no read access in the cluster, none)
	dir, _, more = setup(t)
	r, _ = runKubectlWith(t, dir, "ok", "y\ny\n", true, more, "uninstall")
	if !strings.Contains(r.stdout, "Removed.") || strings.Contains(r.stdout, "Left on this computer") {
		t.Errorf("asked, no read access: exit %d\n%s%s", r.code, r.stdout, r.stderr)
	}
	r, _ = runKubectlWith(t, dir, "inv-both", "y\ny\n\n", true, more, "uninstall")
	if !strings.Contains(r.stdout, "Removed.") || exists(filepath.Join(dir, "kubeseek-reader-prod.kubeconfig")) || !strings.Contains(r.stdout, "To delete what is left") {
		t.Errorf("asked: exit %d\n%s%s", r.code, r.stdout, r.stderr)
	}

	// the in-cluster part only: the read access stays, so nothing of this
	r, _ = runKubectlWith(t, dir, "ok", "", false, more, "uninstall", "--yes")
	if strings.Contains(r.stdout, "Left on this computer") {
		t.Errorf("in-cluster uninstall listed the local files:\n%s", r.stdout)
	}
}
