package main

import (
	"archive/tar"
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// The results volume the fake kubectl serves: two finished scans and one
// still running (no report.json).
var fakeVolume = []struct {
	name string
	done bool
}{
	{"k8s-a-20261209-030000", true},
	{"k8s-a-20261210-030000", true},
	{"k8s-a-20261210-040000", false},
}

// fakeReaderExec answers kubectl exec in the reader Pod: the folder list
// (sh -c), or a folder as tar (tar cf -). Mode noresults has no results
// folder; eviltar sends an entry outside the folder.
func fakeReaderExec(mode string, args []string) int {
	i := slices.Index(args, "--")
	if i < 0 || i+1 >= len(args) {
		fmt.Fprintln(os.Stderr, "error: no command")
		return 1
	}
	cmd := args[i+1:]
	switch cmd[0] {
	case "sh":
		if mode == "noresults" {
			return 3
		}
		for _, v := range fakeVolume {
			state := "partial"
			if v.done {
				state = "done"
			}
			fmt.Println(v.name + " " + state)
		}
		fmt.Println("lost+found partial")
		return 0
	case "tar":
		name := cmd[len(cmd)-1]
		var b bytes.Buffer
		tw := tar.NewWriter(&b)
		tw.WriteHeader(&tar.Header{Name: name + "/", Typeflag: tar.TypeDir, Mode: 0o755})
		for _, f := range []string{reportFile, snapshotFile} {
			body := []byte(`{"from":"` + name + `"}`)
			tw.WriteHeader(&tar.Header{Name: name + "/" + f, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(body))})
			tw.Write(body)
		}
		if mode == "eviltar" {
			body := []byte("x")
			tw.WriteHeader(&tar.Header{Name: name + "/../../evil", Typeflag: tar.TypeReg, Mode: 0o644, Size: 1})
			tw.Write(body)
		}
		tw.Close()
		os.Stdout.Write(b.Bytes())
		return 0
	}
	fmt.Fprintf(os.Stderr, "error: %q not found\n", cmd[0])
	return 126
}

// TestResults: results lists the volume through the temporary Pod and
// deletes the Pod afterwards.
func TestResults(t *testing.T) {
	t.Chdir(t.TempDir())
	r, calls := runKubectl(t, "ok", "", false, "results", "--lang", "en", "--context", "prod")
	if r.code != exitOK {
		t.Fatalf("results: exit %d\n%s\n%s", r.code, r.stdout, r.stderr)
	}
	for _, want := range []string{"Results on the volume  3 (2 finished)", "k8s-a-20261209-030000", "no report.json", "kubeseek results pull"} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("no %q:\n%s", want, r.stdout)
		}
	}
	if strings.Contains(r.stdout, "lost+found") {
		t.Errorf("a name that is not a folder name is listed:\n%s", r.stdout)
	}
	apply := callsOf(calls, "apply")
	if len(apply) != 1 || !strings.Contains(apply[0].Stdin, "name: "+readerPod) || !strings.Contains(apply[0].Stdin, "image: "+readerImage) {
		t.Errorf("apply: %+v", apply)
	}
	if del := callsOf(calls, "delete"); len(del) != 1 || !slices.Contains(del[0].Args, readerPod) || !slices.Contains(del[0].Args, "prod") {
		t.Errorf("the Pod is not deleted in the context: %+v", del)
	}

	r, calls = runKubectl(t, "ok", "", false, "results", "--reader-image", "reg.local/busybox:1")
	if apply := callsOf(calls, "apply"); r.code != exitOK || len(apply) != 1 || !strings.Contains(apply[0].Stdin, "image: reg.local/busybox:1\n") {
		t.Errorf("--reader-image: exit %d %+v", r.code, apply)
	}
	if r, _ := runKubectl(t, "noresults", "", false, "results", "--lang", "en"); r.code != exitOK || !strings.Contains(r.stdout, "No results on the volume yet") {
		t.Errorf("no results: exit %d\n%s", r.code, r.stdout)
	}
	r, calls = runKubectl(t, "waitfail", "", false, "results", "--lang", "en")
	if r.code != exitRuntime || !strings.Contains(r.stderr, "ReadWriteOnce") || len(callsOf(calls, "delete")) != 1 {
		t.Errorf("Pod not starting: exit %d, deletes %d\n%s", r.code, len(callsOf(calls, "delete")), r.stderr)
	}
	for _, args := range [][]string{{"--wait", "soon"}, {"--reader-image", "a b"}} {
		r, calls := runKubectl(t, "ok", "", false, append([]string{"results"}, args...)...)
		if r.code != exitUsage || len(calls) != 0 {
			t.Errorf("results %v: exit %d, %d kubectl calls", args, r.code, len(calls))
		}
	}
	if r, _ := runKubectl(t, "missing", "", false, "results"); r.code != exitRuntime {
		t.Errorf("no kubectl: exit %d", r.code)
	}
}

// TestResultsPull: pull copies the newest finished folder, then with --all
// the others not here yet; it skips one without report.json, never copies
// a folder twice, and writes nothing from a tar entry outside the folder.
func TestResultsPull(t *testing.T) {
	t.Chdir(t.TempDir())
	newest := filepath.Join(resultsBase, "k8s-a-20261210-030000")
	r, _ := runKubectl(t, "ok", "", false, "results", "pull", "--lang", "en")
	if r.code != exitOK || !exists(filepath.Join(newest, reportFile)) || !strings.Contains(r.stdout, "kubeseek report "+newest) || !strings.Contains(r.stdout, "kubeseek diff") {
		t.Fatalf("pull: exit %d\n%s\n%s", r.code, r.stdout, r.stderr)
	}
	if b, _ := os.ReadFile(filepath.Join(newest, snapshotFile)); string(b) != `{"from":"k8s-a-20261210-030000"}` {
		t.Errorf("snapshot copied as %q", b)
	}
	if runtime.GOOS != "windows" {
		for p, want := range map[string]os.FileMode{newest: 0o700, filepath.Join(newest, reportFile): 0o600} {
			if st, err := os.Stat(p); err != nil || st.Mode().Perm() != want {
				t.Errorf("%s: %v %v, want %v", p, st.Mode().Perm(), err, want)
			}
		}
	}
	if r, _ := runKubectl(t, "ok", "", false, "results", "pull", "--lang", "en"); r.code != exitOK || !strings.Contains(r.stdout, "already in") || !strings.Contains(r.stdout, "Nothing new") {
		t.Errorf("pull again: exit %d\n%s", r.code, r.stdout)
	}
	r, _ = runKubectl(t, "ok", "", false, "results", "pull", "--all", "--lang", "en")
	if r.code != exitOK || !exists(filepath.Join(resultsBase, "k8s-a-20261209-030000", reportFile)) || !strings.Contains(r.stderr, "Skipped k8s-a-20261210-040000") || exists(filepath.Join(resultsBase, "k8s-a-20261210-040000")) {
		t.Errorf("pull --all: exit %d\n%s\n%s", r.code, r.stdout, r.stderr)
	}
	entries, _ := os.ReadDir(resultsBase)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".pull-") {
			t.Errorf("temporary folder left: %s", e.Name())
		}
	}

	out := filepath.Join(t.TempDir(), "here")
	if r, _ := runKubectl(t, "ok", "", false, "results", "pull", "k8s-a-20261209-030000", "-o", out, "--lang", "en"); r.code != exitOK || !exists(filepath.Join(out, "k8s-a-20261209-030000", reportFile)) || strings.Contains(r.stdout, "kubeseek diff") {
		t.Errorf("pull NAME -o: exit %d\n%s", r.code, r.stdout)
	}
	evil := filepath.Join(t.TempDir(), "evil", "res")
	r, _ = runKubectl(t, "eviltar", "", false, "results", "pull", "-o", evil, "--lang", "en")
	if r.code != exitRuntime || exists(filepath.Join(evil, "k8s-a-20261210-030000")) || exists(filepath.Join(filepath.Dir(evil), "evil")) {
		t.Errorf("tar entry outside the folder: exit %d\n%s", r.code, r.stderr)
	}
	for _, c := range []struct {
		args  []string
		calls bool
	}{
		{[]string{"k8s-a-20991231-000000"}, true},
		{[]string{"k8s-a-20261209-030000", "--all"}, false},
		{[]string{"../x"}, false},
	} {
		r, calls := runKubectl(t, "ok", "", false, append([]string{"results", "pull"}, c.args...)...)
		if r.code != exitUsage || (len(calls) > 0) != c.calls {
			t.Errorf("pull %v: exit %d, %d kubectl calls\n%s", c.args, r.code, len(calls), r.stderr)
		}
	}
}

// TestUntar: only plain files and folders inside the named folder.
func TestUntar(t *testing.T) {
	mk := func(hs ...tar.Header) *bytes.Buffer {
		var b bytes.Buffer
		tw := tar.NewWriter(&b)
		for _, h := range hs {
			h.Mode = 0o644
			tw.WriteHeader(&h)
			if h.Typeflag == tar.TypeReg {
				tw.Write(make([]byte, h.Size))
			}
		}
		tw.Close()
		return &b
	}
	for name, b := range map[string]*bytes.Buffer{
		"symlink":  mk(tar.Header{Name: "r/", Typeflag: tar.TypeDir}, tar.Header{Name: "r/l", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"}),
		"absolute": mk(tar.Header{Name: "/etc/x", Typeflag: tar.TypeReg, Size: 1}),
		"other":    mk(tar.Header{Name: "s/x", Typeflag: tar.TypeReg, Size: 1}),
		"dotdot":   mk(tar.Header{Name: "r/../../x", Typeflag: tar.TypeReg, Size: 1}),
		"empty":    mk(),
	} {
		dst := t.TempDir()
		if _, err := untar(b, dst, "r"); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	dst := t.TempDir()
	n, err := untar(mk(tar.Header{Name: "./r/", Typeflag: tar.TypeDir}, tar.Header{Name: "./r/a/b.json", Typeflag: tar.TypeReg, Size: 2}), dst, "r")
	if err != nil || n != 1 || !exists(filepath.Join(dst, "r", "a", "b.json")) {
		t.Errorf("plain tar: %d %v", n, err)
	}
	for _, n := range []string{"k8s-a-20261210-030000", "a_b.c"} {
		if !safeName(n) {
			t.Errorf("safeName(%q) = false", n)
		}
	}
	for _, n := range []string{"", ".", "..", "a/b", "a b", "lost+found", "a;b", `a\b`} {
		if safeName(n) {
			t.Errorf("safeName(%q) = true", n)
		}
	}
}
