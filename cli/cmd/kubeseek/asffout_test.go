package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestASFFOut: an ASFF document is only the findings; to a file more than
// 100 are split into files of 100, each with its import command; to stdout
// they stay one document, with a warning.
func TestASFFOut(t *testing.T) {
	findings := func(n int) []byte {
		fs := make([]map[string]any, n)
		for i := range fs {
			fs[i] = map[string]any{"SchemaVersion": "2018-10-08", "Id": fmt.Sprintf("kubeseek/c/%03d", i)}
		}
		doc, err := asffDoc(fs)
		if err != nil {
			t.Fatal(err)
		}
		return doc
	}
	run := func(output string, doc []byte) (stdout, stderr string) {
		t.Helper()
		var o, e bytes.Buffer
		a := &app{lang: "en", stdout: &o, stderr: &e}
		if err := a.asffOut(output, doc, "ap-northeast-2"); err != nil {
			t.Fatal(err)
		}
		return o.String(), e.String()
	}
	// read is a file's findings' ids; the file holds Findings alone, no BOM
	read := func(file string) []string {
		t.Helper()
		b, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		var top map[string]json.RawMessage
		if err := json.Unmarshal(b, &top); err != nil || len(top) != 1 || bytes.HasPrefix(b, []byte("\xef\xbb\xbf")) {
			t.Fatalf("%s: %v\n%.200s", file, err, b)
		}
		var d struct{ Findings []struct{ Id string } }
		json.Unmarshal(b, &d)
		var ids []string
		for _, f := range d.Findings {
			ids = append(ids, f.Id)
		}
		return ids
	}

	dir := t.TempDir()
	out := filepath.Join(dir, "asff.json")
	// a part an earlier, larger export left
	stale := filepath.Join(dir, "asff-4.json")
	os.WriteFile(stale, []byte(`{"Findings":[]}`), 0o600)

	_, stderr := run(out, findings(250))
	var all []string
	for i, want := range []int{100, 100, 50} {
		file := asffPart(out, i+1)
		ids := read(file)
		if len(ids) != want {
			t.Errorf("%s: %d findings, want %d", file, len(ids), want)
		}
		all = append(all, ids...)
		wantIn(t, "split", stderr, fmt.Sprintf("%s: %d findings", file, want), asffImport(file, "ap-northeast-2"))
	}
	if len(all) != 250 || all[0] != "kubeseek/c/000" || all[100] != "kubeseek/c/100" || all[249] != "kubeseek/c/249" {
		t.Errorf("findings in order across the files: %d, %v", len(all), all)
	}
	wantIn(t, "split", stderr, "Wrote 3 files", stale+" is left from an earlier export")
	if !strings.Contains(asffImport(out, "ap-northeast-2"), "batch-import-findings --cli-input-json") {
		t.Errorf("import command: %s", asffImport(out, "ap-northeast-2"))
	}

	// 100 or fewer: the file as it is, one command
	os.Remove(stale)
	one := filepath.Join(dir, "one.json")
	_, stderr = run(one, findings(100))
	if len(read(one)) != 100 || exists(asffPart(one, 2)) || strings.Contains(stderr, "Wrote") || strings.Count(stderr, "batch-import-findings") != 1 {
		t.Errorf("100 findings:\n%s", stderr)
	}
	// none: nothing to import
	if _, stderr = run(filepath.Join(dir, "none.json"), findings(0)); !strings.Contains(stderr, "No findings") || strings.Contains(stderr, "batch-import") {
		t.Errorf("no findings:\n%s", stderr)
	}

	// stdout: one document whatever the number, a warning past 100
	stdout, stderr := run("", findings(150))
	if f, err := readASFF([]byte(stdout)); err != nil || len(f) != 150 || !strings.Contains(stderr, "150 findings in one document") {
		t.Errorf("stdout: %d findings, %v\n%s", len(f), err, stderr)
	}
	if _, stderr = run("-", findings(100)); stderr != "" {
		t.Errorf("stdout with 100: %s", stderr)
	}

	// the number goes before the extension
	for in, want := range map[string]string{"a/asff.json": "a/asff-2.json", "out": "out-2", "x.y/z": "x.y/z-2"} {
		if got := filepath.ToSlash(asffPart(filepath.FromSlash(in), 2)); got != want {
			t.Errorf("part 2 of %s: %s, want %s", in, got, want)
		}
	}
}
