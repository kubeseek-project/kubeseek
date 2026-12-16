package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestServeImport: kubeseek serve puts the scan results of the cluster it
// scans that are not in the data directory yet into it, oldest first, at
// most mostImports; not another cluster's, not one already put in, not
// with --no-import or --snapshot; a failed one is a warning, the server
// still starts and the result is not tried again.
func TestServeImport(t *testing.T) {
	const server = "https://127.0.0.1:6443"
	// KUBECONFIG: a missing file, then one whose current context reaches
	// server (kubectl is not run)
	kcDir := t.TempDir()
	kubeconfig := filepath.Join(kcDir, "missing") + string(os.PathListSeparator) + filepath.Join(kcDir, "config")
	kcFile := func(name, current, srv string) string {
		p := filepath.Join(kcDir, name)
		y := "apiVersion: v1\nkind: Config\ncurrent-context: " + current + "\ncontexts:\n- name: " + current + "\n  context:\n    cluster: c\n    user: u\nclusters:\n- name: c\n  cluster:\n    server: " + srv + "\nusers:\n- name: u\n  user:\n    token: t\n"
		if err := os.WriteFile(p, []byte(y), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	kcFile("config", "test-ctx", server)
	base := time.Date(2026, 12, 10, 9, 0, 0, 0, time.Local)
	saved := func(t *testing.T, name, srv string, made time.Time, extra ...string) {
		t.Helper()
		d := filepath.Join(resultsBase, name)
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
		tg, _ := json.Marshal(targetDoc{Context: "test-ctx", Server: srv})
		for f, b := range map[string][]byte{targetFile: tg, snapshotFile: []byte("{}"), reportFile: []byte(`{"name":"` + name + `"}`)} {
			if err := os.WriteFile(filepath.Join(d, f), b, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		for _, f := range extra {
			if err := os.WriteFile(filepath.Join(d, f), []byte("{}"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Chtimes(filepath.Join(d, reportFile), made, made); err != nil {
			t.Fatal(err)
		}
	}
	// data: a data directory that has prod-20261209-090000 in
	data := func(t *testing.T) string {
		t.Helper()
		d := filepath.Join(t.TempDir(), "srv-data")
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
		sum, err := fileSHA256(filepath.Join(resultsBase, "prod-20261209-090000", reportFile))
		if err != nil {
			t.Fatal(err)
		}
		if err := writeImported(d, map[string]bool{sum: true}); err != nil {
			t.Fatal(err)
		}
		return d
	}
	run := func(t *testing.T, mode string, args ...string) (result, [][]string) {
		t.Helper()
		self, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		tmp := t.TempDir()
		logFile := filepath.Join(tmp, "server-log.json")
		var out, errb bytes.Buffer
		env := map[string]string{"KUBESEEK_LANG": "en", toolEnv[serverTool]: self, "KUBECONFIG": kubeconfig, "KUBESEEK_CONFIG_DIR": filepath.Join(tmp, "cfg")}
		a := &app{ctx: context.Background(), stdout: &out, stderr: &errb,
			getenv:  func(k string) string { return env[k] },
			now:     time.Now,
			toolEnv: []string{fakeServerEnv + "=" + mode, fakeServerLogEnv + "=" + logFile},
		}
		code := a.run(append([]string{"serve"}, args...))
		var imports [][]string
		if f, err := os.Open(logFile + ".imports"); err == nil {
			sc := bufio.NewScanner(f)
			for sc.Scan() {
				var args []string
				json.Unmarshal(sc.Bytes(), &args)
				imports = append(imports, args)
			}
			f.Close()
		}
		return result{code: code, stdout: out.String(), stderr: errb.String()}, imports
	}
	flag := func(args []string, name string) string {
		for i, a := range args {
			if a == name && i+1 < len(args) {
				return args[i+1]
			}
		}
		return ""
	}

	t.Chdir(t.TempDir())
	saved(t, "prod-20261209-090000", server, base.Add(-time.Hour))                     // in already
	saved(t, "prod-20261211-090000", server, base.Add(24*time.Hour), checksFile)       // not in yet
	saved(t, "prod-20261212-090000", server, base.Add(48*time.Hour), supplementFile)   // not in yet, the newest
	saved(t, "other-20261212-100000", "https://10.9.9.9:6443", base.Add(49*time.Hour)) // another cluster
	dir := data(t)
	r, imports := run(t, "ok", "--data", dir)
	if r.code != exitOK {
		t.Fatalf("exit %d\n%s\n%s", r.code, r.stdout, r.stderr)
	}
	if len(imports) != 2 {
		t.Fatalf("imports %v, want the two results of this cluster not in yet", imports)
	}
	if !strings.HasSuffix(flag(imports[0], "--report"), filepath.Join("prod-20261211-090000", reportFile)) ||
		!strings.HasSuffix(flag(imports[1], "--report"), filepath.Join("prod-20261212-090000", reportFile)) {
		t.Errorf("not oldest first: %v", imports)
	}
	if flag(imports[0], "--data") != dir || flag(imports[0], "--checks") == "" || flag(imports[0], "--supplement") != "" ||
		flag(imports[1], "--supplement") == "" || flag(imports[1], "--checks") != "" || !filepath.IsAbs(flag(imports[1], "--snapshot")) {
		t.Errorf("import flags: %v", imports)
	}
	wantIn(t, "stdout", r.stdout, "Putting 2 scan results of this cluster into the dashboard:", "(1/2)", "(2/2)", "Dashboard: http://127.0.0.1:8080")
	if strings.Index(r.stdout, "(2/2)") > strings.Index(r.stdout, "Dashboard:") {
		t.Errorf("the server is announced before the imports:\n%s", r.stdout)
	}
	// the next start: nothing new; a result made while the server ran (its
	// report older than the data directory) still goes in
	if _, imports = run(t, "ok", "--data", dir); len(imports) != 0 {
		t.Errorf("again: %v", imports)
	}
	saved(t, "prod-20261210-090000", server, base.Add(-48*time.Hour))
	if _, imports = run(t, "ok", "--data", dir); len(imports) != 1 || !strings.Contains(flag(imports[0], "--report"), "prod-20261210-090000") {
		t.Errorf("an older one not in yet: %v", imports)
	}

	// a new data directory takes them all; --no-import and --snapshot none
	r, imports = run(t, "ok", "--data", filepath.Join(t.TempDir(), "new"))
	if len(imports) != 4 {
		t.Errorf("new data directory: %d imports, want 4\n%s", len(imports), r.stdout)
	}
	if _, imports = run(t, "ok", "--data", data(t), "--no-import"); len(imports) != 0 {
		t.Errorf("--no-import: %v", imports)
	}
	if _, imports = run(t, "ok", "--data", data(t), "--snapshot", filepath.Join(resultsBase, "prod-20261212-090000")); len(imports) != 0 {
		t.Errorf("--snapshot: %v", imports)
	}

	// --kubeconfig names another cluster: its results
	r, imports = run(t, "ok", "--data", data(t), "--kubeconfig", kcFile("other", "other-ctx", "https://10.9.9.9:6443"))
	if len(imports) != 1 || !strings.Contains(flag(imports[0], "--report"), "other-20261212-100000") {
		t.Errorf("--kubeconfig of another cluster: %v\n%s", imports, r.stdout)
	}

	// a failed one is a warning; the server still starts
	failDir := data(t)
	r, imports = run(t, "import-fail", "--data", failDir)
	if r.code != exitOK || len(imports) != 3 {
		t.Fatalf("import-fail: exit %d, %d imports\n%s\n%s", r.code, len(imports), r.stdout, r.stderr)
	}
	wantIn(t, "stderr", r.stderr, "could not put prod-20261211-090000 into the dashboard: evaluation e1: failed: the report does not match the snapshot")
	wantIn(t, "stdout", r.stdout, "Dashboard:")
	wantIn(t, "stderr", r.stderr, "It is not tried again. To try again, delete "+filepath.Join(failDir, importedFile)+".")
	if _, imports = run(t, "ok", "--data", failDir); len(imports) != 0 {
		t.Errorf("the failed ones again: %v", imports)
	}

	// at most mostImports, the newest
	for i := 0; i < mostImports+1; i++ {
		saved(t, fmt.Sprintf("prod-20261213-%02d0000", i), server, base.Add(time.Duration(72+i)*time.Hour))
	}
	r, imports = run(t, "ok", "--data", data(t))
	if len(imports) != mostImports {
		t.Fatalf("%d imports, want %d", len(imports), mostImports)
	}
	if !strings.HasSuffix(flag(imports[mostImports-1], "--report"), filepath.Join(fmt.Sprintf("prod-20261213-%02d0000", mostImports), reportFile)) {
		t.Errorf("the newest is not last: %v", imports[mostImports-1])
	}
	wantIn(t, "stdout", r.stdout, fmt.Sprintf("The 4 older ones are left out: at most the newest %d go in.", mostImports))
}
