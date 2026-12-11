package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/checks"
)

// exampleChecks is a results directory holding the contract's example
// checks.json and the report it links to (no snapshot).
func exampleChecks(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for _, f := range []string{checksFile, reportFile} {
		b, err := os.ReadFile(filepath.Join("..", "..", "..", "contracts", "examples", "checks", f))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, f), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func wantIn(t *testing.T, what, s string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(s, w) {
			t.Errorf("%s lacks %q:\n%s", what, w, s)
		}
	}
}

func wantNot(t *testing.T, what, s string, not ...string) {
	t.Helper()
	for _, w := range not {
		if strings.Contains(s, w) {
			t.Errorf("%s has %q:\n%s", what, w, s)
		}
	}
}

// TestCheckRates: rounded down, so one failure never shows 100%; — with
// nothing to divide.
func TestCheckRates(t *testing.T) {
	for _, c := range []struct {
		n, d int
		want string
	}{{0, 0, "—"}, {199, 200, "99%"}, {1, 3, "33%"}, {5, 5, "100%"}, {0, 4, "0%"}} {
		if got := pct(c.n, c.d); got != c.want {
			t.Errorf("pct(%d, %d) = %s, want %s", c.n, c.d, got, c.want)
		}
	}
	if r, n, d := passRate(3, 1); r != "75%" || n != 3 || d != 4 {
		t.Errorf("passRate(3, 1) = %s %d/%d", r, n, d)
	}
	if r, n, d := coverage(3, 1, 4); r != "50%" || n != 4 || d != 8 {
		t.Errorf("coverage(3, 1, 4) = %s %d/%d", r, n, d)
	}
}

// TestCheckCounts: without filters kubeseek's counts are the file's
// summary, with node infrastructure objects set apart or not.
func TestCheckCounts(t *testing.T) {
	a := &app{lang: "en"}
	v, err := a.loadChecks(exampleChecks(t))
	if err != nil {
		t.Fatal(err)
	}
	if !v.paths {
		t.Error("the example's path links are not trusted")
	}
	for _, infra := range []bool{false, true} {
		got := tally(v.rows(infra))
		if got.checks != v.res.Summary.Checks || got.objects != v.res.Summary.Objects {
			t.Errorf("include-infra %v: counts %+v, the file says %+v", infra, got, v.res.Summary)
		}
	}
	// the gate counts every failing object, node infrastructure too
	if f, u := checkGate(v.res, "high"); f != 3 || u != 1 {
		t.Errorf("gate high: %d failing, %d unknown; want 3, 1", f, u)
	}
	if f, u := checkGate(v.res, "medium"); f != 5 || u != 1 {
		t.Errorf("gate medium: %d failing, %d unknown; want 5, 1", f, u)
	}
	// sorted: failing with a path first, then by severity
	rows := v.rows(false)
	sortRows(rows)
	if rows[0].c.ID != "pod.privileged" || rows[len(rows)-1].result != checks.NotApplicable {
		t.Errorf("order: first %s, last %s", rows[0].c.ID, rows[len(rows)-1].c.ID)
	}
}

func TestChecksList(t *testing.T) {
	dir := exampleChecks(t)
	r := runApp(t, "", "checks", dir)
	if r.code != exitOK {
		t.Fatalf("checks DIR: exit %d\n%s", r.code, r.stderr)
	}
	wantIn(t, "list", r.stdout, "Posture checks  "+dir+" · PSS v1.33 · 7 checks", "3 fail · 1 unknown · 2 pass · 1 not applicable",
		"pass rate 40% (2/5) · coverage 83% (5/6)", "pass rate 54% (6/11) · coverage 78% (11/14)",
		"pod.privileged", "path holds", "pod.host-ports", "2 passed and 1 not applicable are hidden: --result all",
		"1 failing objects of node infrastructure components (1 checks)", "kubeseek checks "+dir+" pod.privileged")
	wantNot(t, "list", r.stdout, "rbac.wildcard", "secret.env-injection")

	r = runApp(t, "", "checks", dir, "--result", "PASS,na")
	wantIn(t, "--result pass,na", r.stdout, "rbac.wildcard", "secret.env-injection", "Filtered: result pass, na")
	wantNot(t, "--result pass,na", r.stdout, "pod.privileged ", "hidden")

	// --namespace decides the checks again from that namespace's objects;
	// cluster-scoped ones are left out
	r = runApp(t, "", "checks", dir, "-n", "batch", "--result", "all")
	wantIn(t, "-n batch", r.stdout, "1 fail · 0 unknown · 1 pass · 4 not applicable", "1 cluster-scoped checks are left out by --namespace")

	r = runApp(t, "", "checks", dir, "--group", "rbac", "--level", "baseline")
	wantIn(t, "two filters", r.stdout, "No check to show.")

	for _, args := range [][]string{
		{"--result", "bad"}, {"--level", "privileged"}, {"--severity", "critical"}, {"--format", "yaml"},
		{"--framework", "iso-27001"}, {"--framework", "isms-p", "--group", "rbac"}, {"--format", "json", "--group", "rbac"},
		{"--format", "csv", "pod.privileged"}, {"Not_A_Check"},
	} {
		if r := runApp(t, "", append([]string{"checks", dir}, args...)...); r.code != exitUsage {
			t.Errorf("checks DIR %q: exit %d, want 2\n%s", args, r.code, r.stderr)
		}
	}
	if r := runApp(t, "", "checks", "Not_A_Check"); r.code != exitUsage || !strings.Contains(r.stderr, "neither a results directory nor a check id") {
		t.Errorf("checks with a bad argument: exit %d\n%s", r.code, r.stderr)
	}
}

func TestChecksDetail(t *testing.T) {
	dir := exampleChecks(t)
	r := runApp(t, "", "checks", dir, "pod.privileged")
	if r.code != exitOK {
		t.Fatalf("checks DIR ID: exit %d\n%s", r.code, r.stderr)
	}
	wantIn(t, "detail", r.stdout, "severity HIGH · PSS baseline · Pod security · result Fail (3/4 objects)",
		`Basis: PSS "Privileged Containers" · NSA/CISA "Kubernetes Pod security"`,
		"Related references (not a compliance verdict): ISMS-P 2.5.5", "Failing objects (2)", "Deployment shop/api", "3 of 3 Pods",
		"path holds CUSTOM-900/p001", "sidecar  securityContext.privileged = true", "CronJob batch/cleanup", "from the template (no Pod)",
		"Node infrastructure components (1)", "DaemonSet kube-system/calico-node", "1 objects pass",
		"kubeseek report "+dir+" --path CUSTOM-900/p001")
	r = runApp(t, "", "checks", dir, "pod.privileged", "--include-infra")
	wantIn(t, "detail --include-infra", r.stdout, "Failing objects (3)", "[node infrastructure]")
	wantNot(t, "detail --include-infra", r.stdout, "Node infrastructure components")

	// an alias finds the check and says its new id
	r = runApp(t, "", "checks", dir, "pod.run-as-nonroot")
	if r.code != exitOK || !strings.Contains(r.stderr, "pod.run-as-nonroot is now pod.run-as-non-root") || !strings.Contains(r.stdout, "Unknown objects (1)") {
		t.Errorf("checks by alias: exit %d\n%s\n%s", r.code, r.stdout, r.stderr)
	}
	r = runApp(t, "", "checks", dir, "pod.privilegd")
	if r.code != exitUsage || !strings.Contains(r.stderr, "kubeseek checks "+dir+" pod.privileged") {
		t.Errorf("checks with a near id: exit %d\n%s", r.code, r.stderr)
	}
	// one argument that is an id: the last scan's results
	r = runAppWith(t, "", "", func(a *app) { a.lastDir = dir }, "checks", "pod.host-ports")
	if r.code != exitOK || !strings.Contains(r.stderr, "Results: "+dir) || !strings.Contains(r.stdout, "Why unknown: Not collected") {
		t.Errorf("checks ID after a scan: exit %d\n%s\n%s", r.code, r.stdout, r.stderr)
	}
}

func TestChecksFramework(t *testing.T) {
	dir := exampleChecks(t)
	r := runApp(t, "", "checks", dir, "--framework", "NIST-800-53")
	if r.code != exitOK {
		t.Fatalf("--framework: exit %d\n%s", r.code, r.stderr)
	}
	wantIn(t, "framework", r.stdout, "NIST SP 800-53 related references", "Not a certification or compliance verdict", "AC-6", "pod.privileged")
}

func TestChecksFormats(t *testing.T) {
	dir := exampleChecks(t)
	want, _ := os.ReadFile(filepath.Join(dir, checksFile))
	if r := runApp(t, "", "checks", dir, "--format", "json"); r.code != exitOK || r.stdout != string(want) {
		t.Errorf("--format json is not checks.json as it is: exit %d\n%s", r.code, r.stderr)
	}
	out := filepath.Join(t.TempDir(), "checks.csv")
	if r := runApp(t, "", "checks", dir, "--result", "all", "--format", "csv", "-o", out); r.code != exitOK {
		t.Fatalf("--format csv: exit %d\n%s", r.code, r.stderr)
	}
	b, _ := os.ReadFile(out)
	if !bytes.HasPrefix(b, []byte("\uFEFF\"check\",\"title\"")) {
		t.Errorf("csv file starts %q", b[:min(40, len(b))])
	}
	lines := strings.Split(strings.TrimRight(string(b), "\r\n"), "\r\n")
	// a row per check and object, one for a check without objects
	if len(lines) != 1+4+2+2+2+2+2+1 {
		t.Errorf("csv has %d lines:\n%s", len(lines), b)
	}
	wantIn(t, "csv", string(b), `"pod.privileged","Privileged containers"`, `"Deployment","shop","api","FAIL","3","3","false","sidecar:securityContext.privileged=true"`,
		`"CUSTOM-900/p001"`, `"secret.env-injection"`)
}

// TestChecksBinding: another snapshot is an error, another report hides
// the path links, another format is not read, a missing file says how to
// add it.
func TestChecksBinding(t *testing.T) {
	dir := exampleChecks(t)
	rep := filepath.Join(dir, reportFile)
	b, _ := os.ReadFile(rep)
	if err := os.WriteFile(rep, append(b, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	r := runApp(t, "", "checks", dir)
	wantIn(t, "another report", r.stdout, "Path links of the checks are not shown")
	wantNot(t, "another report", r.stdout, "path holds")

	if err := os.WriteFile(rep, []byte(`{"snapshot_sha256":"`+strings.Repeat("0", 64)+`","supplement_sha256":null}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if r := runApp(t, "", "checks", dir); r.code != exitRuntime || !strings.Contains(r.stderr, "not from the same snapshot") {
		t.Errorf("another snapshot: exit %d\n%s", r.code, r.stderr)
	}
	chk := filepath.Join(dir, checksFile)
	if err := os.WriteFile(chk, []byte(`{"schema":"kubeseek.checks.v2"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if r := runApp(t, "", "checks", dir); r.code != exitRuntime || !strings.Contains(r.stderr, `unsupported checks format "kubeseek.checks.v2"`) {
		t.Errorf("another format: exit %d\n%s", r.code, r.stderr)
	}
	os.Remove(chk)
	if r := runApp(t, "", "checks", dir); r.code != exitRuntime || !strings.Contains(r.stderr, "has no checks.json") || strings.Contains(r.stderr, "--run") {
		t.Errorf("no checks.json, no snapshot: exit %d\n%s", r.code, r.stderr)
	}
	if r := runApp(t, "", "checks", dir, "--run"); r.code != exitRuntime || !strings.Contains(r.stderr, "has no snapshot.json") {
		t.Errorf("--run without a snapshot: exit %d\n%s", r.code, r.stderr)
	}
	if r := runApp(t, "", "checks", exampleChecks(t), "--run"); r.code != exitUsage || !strings.Contains(r.stderr, "already has checks.json") {
		t.Errorf("--run over checks.json: exit %d\n%s", r.code, r.stderr)
	}
}

// TestChecksScan: scan checks after evaluating, shows the block, links the
// HTML chapter and gates; --no-checks leaves them out and checks --run adds
// them later.
func TestChecksScan(t *testing.T) {
	out := filepath.Join(t.TempDir(), "out")
	r := runApp(t, "", "scan", "-o", out, "--scenario", scenario, "--html")
	if r.code != exitOK && r.code != exitPaths {
		t.Fatalf("scan: exit %d\n%s", r.code, r.stderr)
	}
	res, err := readChecks(filepath.Join(out, checksFile))
	if err != nil {
		t.Fatalf("scan wrote no valid checks.json: %v\n%s", err, r.stderr)
	}
	if len(res.Frameworks) != 2 || res.ReportSHA256 == nil {
		t.Errorf("checks.json: %d frameworks, report linked %v", len(res.Frameworks), res.ReportSHA256 != nil)
	}
	s := res.Summary.Checks
	rate, _, _ := passRate(s.Pass, s.Fail)
	cov, _, _ := coverage(s.Pass, s.Fail, s.Unknown)
	wantIn(t, "scan stderr", r.stderr, "[3/4] Check", "checks · "+strconv.Itoa(s.Fail)+" fail")
	wantIn(t, "scan summary", r.stdout, "Posture checks\n", strconv.Itoa(s.Fail)+" fail · "+strconv.Itoa(s.Unknown)+" unknown · pass rate "+rate+" (coverage "+cov+")",
		"kubeseek checks "+out)
	page, _ := os.ReadFile(filepath.Join(out, htmlFile))
	if !bytes.Contains(page, []byte(res.Checks[0].ID)) {
		t.Errorf("report.html has no posture check chapter")
	}
	// report DIR shows the block too, not for one scenario
	wantIn(t, "report", runApp(t, "", "report", out).stdout, "Posture checks\n")
	wantNot(t, "report --scenario", runApp(t, "", "report", out, "--scenario", scenario).stdout, "Posture checks\n")

	// the gate counts every failing object of that severity or higher
	failing, _ := checkGate(res, "low")
	r = runApp(t, "", "scan", out, "-o", t.TempDir(), "--scenario", scenario, "--fail-on-checks", "LOW")
	if want := failing > 0; (r.code == exitPaths) != want || r.code > exitPaths {
		t.Errorf("--fail-on-checks low with %d failing objects: exit %d\n%s", failing, r.code, r.stderr)
	}
	if failing > 0 {
		wantIn(t, "gate", r.stderr, "Gate: LOW or higher checks fail on "+strconv.Itoa(failing)+" objects")
	}
	for _, args := range [][]string{{"--fail-on-checks", "urgent"}, {"--fail-on-checks", "high", "--no-checks"}} {
		if r := runApp(t, "", append([]string{"scan", out, "-o", t.TempDir()}, args...)...); r.code != exitUsage {
			t.Errorf("scan %q: exit %d, want 2\n%s", args, r.code, r.stderr)
		}
	}

	// --no-checks: one step less, a note; checks --run adds them
	plain := t.TempDir()
	r = runApp(t, "", "scan", out, "-o", plain, "--scenario", scenario, "--no-checks")
	if exists(filepath.Join(plain, checksFile)) || !strings.Contains(r.stderr, "[1/2] Evaluate") {
		t.Errorf("--no-checks: checks.json written or wrong steps\n%s", r.stderr)
	}
	wantIn(t, "--no-checks summary", r.stdout, "This result has no posture checks (no checks.json).")
	for _, f := range []string{snapshotFile, supplementFile} {
		b, _ := os.ReadFile(filepath.Join(out, f))
		os.WriteFile(filepath.Join(plain, f), b, 0o600)
	}
	r = runApp(t, "", "checks", plain, "--run", "--result", "all")
	if r.code != exitOK || !strings.Contains(r.stderr, "Added checks.json to "+plain) || !strings.Contains(r.stdout, "Posture checks  "+plain) {
		t.Errorf("checks --run: exit %d\n%s\n%s", r.code, r.stdout, r.stderr)
	}
	if _, err := readChecks(filepath.Join(plain, checksFile)); err != nil {
		t.Errorf("checks --run wrote %v", err)
	}
}
