package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/wire"
	"github.com/kubeseek-project/kubeseek/engine/internal/report"
)

const sample = "../../../validation/sample"

func abs(t *testing.T, rel string) string {
	p, err := filepath.Abs(filepath.Join(sample, rel))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(p); err != nil {
		t.Skip("validation/sample not available")
	}
	return p
}

func sampleArgs(t *testing.T, extra ...string) []string {
	return append([]string{"run", "--snapshot", abs(t, "snapshot.json"), "--selection", abs(t, "selection.json"),
		"--scenarios", abs(t, "cases"), "--models", "NONE", "--workers", "1", "--max-candidates", "4", "--timeout", "30s"}, extra...)
}

func TestRunFlagErrors(t *testing.T) {
	bad := [][]string{
		{"run"},
		sampleArgs(t, "--max-candidates", "-1"),
		sampleArgs(t, "--max-candidates", "10001"),
		sampleArgs(t, "--workers", "3"),
		sampleArgs(t, "--timeout", "0s"),
		sampleArgs(t, "--report-format", "xml"),
		sampleArgs(t, "--execution-kind", "SCENARIO"),
		sampleArgs(t, "--evaluation-mode", "EXECUTION"),
		sampleArgs(t, "--models", "BOTH"),
		sampleArgs(t, "--native-v136-sha256", strings.Repeat("a", 64)),
	}
	for _, a := range bad {
		var out, errb bytes.Buffer
		if code := runMain(a, &out, &errb); code != 1 || !strings.Contains(errb.String(), "error:") {
			t.Errorf("%v: exit %d stderr %q", a[1:], code, errb.String())
		}
	}
}

func TestDefaultOutputAndStdout(t *testing.T) {
	dir := t.TempDir()
	wd, _ := os.Getwd()
	defer os.Chdir(wd)
	args := sampleArgs(t)
	_ = os.Chdir(dir)
	var out, errb bytes.Buffer
	if code := runMain(args, &out, &errb); code != 0 {
		t.Fatalf("run failed: %s", errb.String())
	}
	for _, f := range []string{"findings.json", "findings.json.summary.txt", "findings.json.progress.jsonl"} {
		if _, err := os.Stat(f); err != nil {
			t.Errorf("missing %s", f)
		}
	}
	errb.Reset()
	if code := runMain(args, &out, &errb); code != 1 || !strings.Contains(errb.String(), "default_report_already_exists: use --out") {
		t.Errorf("second default run must fail, got %d %q", code, errb.String())
	}
	out.Reset()
	errb.Reset()
	if code := runMain(sampleArgs(t, "--out", "-"), &out, &errb); code != 0 {
		t.Fatalf("stdout run failed: %s", errb.String())
	}
	v, err := wire.Decode(out.Bytes(), wire.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	if err := report.Verify(v.(map[string]any)); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(errb.String(), `"phase":"path_completed"`) || strings.Contains(errb.String(), `"path":{`) {
		t.Error("stderr must carry progress events without path bodies")
	}
	if _, err := os.Stat("-.progress.jsonl"); err == nil {
		t.Error("--out - must not create progress files")
	}
}

func TestTemplate(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "t.yaml")
	var out, errb bytes.Buffer
	if code := runMain([]string{"template", "--out", p}, &out, &errb); code != 0 {
		t.Fatalf("template: %s", errb.String())
	}
	if code := runMain([]string{"template", "--out", p}, &out, &errb); code != 1 {
		t.Fatal("template must refuse to overwrite")
	}
	out.Reset()
	if code := runMain([]string{"catalog", "--scenarios", dir}, &out, &errb); code != 0 || !strings.Contains(out.String(), `"user:KubeSeek-900:user"`) {
		t.Fatalf("catalog must register the template: %s", errb.String())
	}
}

func TestPublishFailureLogsErrorEvent(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "report.json")
	if err := os.Mkdir(out, 0o755); err != nil { // a directory where the report must go
		t.Fatal(err)
	}
	var stdout, errb bytes.Buffer
	if code := runMain(sampleArgs(t, "--out", out), &stdout, &errb); code != 1 {
		t.Fatalf("publish over a directory must fail, exit %d", code)
	}
	raw, err := os.ReadFile(out + ".progress.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if !strings.Contains(lines[len(lines)-1], `"phase":"error"`) {
		t.Fatalf("last progress event must be error, got %s", lines[len(lines)-1])
	}
	if !strings.Contains(errb.String(), `"phase":"resource_control"`) {
		t.Fatal("terminal resource_control event missing on failure")
	}
}
