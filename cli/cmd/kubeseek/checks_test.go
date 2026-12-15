package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/kubeseek-project/kubeseek/contracts/checks"
	"github.com/kubeseek-project/kubeseek/contracts/exceptions"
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
	tl := exceptions.Tally{Pass: 3, Fail: 1, Unknown: 4, Accepted: 2}
	if got := (&app{lang: "en"}).rateLine(tl); got != "pass rate 75% (3/4) · coverage 60% (6/10)" {
		t.Errorf("rateLine(%+v) = %s", tl, got)
	}
}

// checkExc is an exceptions file for the example: one object of
// pod.privileged, the whole of pod.run-as-non-root (by its alias), an
// expired one and one that covers nothing.
const checkExc = `format: kubeseek.exceptions.v1
exceptions:
  - id: api-privileged
    check: pod.privileged
    match: {kind: Deployment, namespace: shop, name: api}
    reason: the sidecar needs it
    expires: 2027-06-30
  - id: nonroot-all
    check: pod.run-as-nonroot
    reason: legacy images
    expires: 2027-06-30
  - id: old
    check: ns.no-network-policy
    reason: expired
    expires: 2026-01-01
  - id: unused
    check: rbac.wildcard
    reason: nothing fails
    expires: 2027-06-30
`

func writeExc(t *testing.T, dir, body string) string {
	t.Helper()
	p := filepath.Join(dir, "exc.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// TestCheckCounts: without filters kubeseek's counts are the shared
// Tallies (the file's summary without exceptions), with node
// infrastructure objects set apart or not; the gate leaves out what the
// exceptions accept.
func TestCheckCounts(t *testing.T) {
	a := &app{lang: "en", now: func() time.Time { return time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC) }}
	dir := exampleChecks(t)
	v, err := a.loadChecks(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !v.paths {
		t.Error("the example's path links are not trusted")
	}
	same := func(what string) {
		t.Helper()
		wc, wo := exceptions.Tallies(v.res, v.exc)
		for _, infra := range []bool{false, true} {
			c, o, na := tally(v.rows(infra))
			if c != wc || o != wo || na != v.res.Summary.Checks.NotApplicable {
				t.Errorf("%s, include-infra %v: counts %+v %+v, Tallies %+v %+v", what, infra, c, o, wc, wo)
			}
		}
	}
	same("no exceptions")
	if c, _ := exceptions.Tallies(v.res, nil); c.Fail != v.res.Summary.Checks.Fail {
		t.Errorf("Tallies without exceptions %+v, summary %+v", c, v.res.Summary.Checks)
	}
	// the gate counts every failing object, node infrastructure too
	if f, u := checkGate(v, "high"); f != 3 || u != 1 {
		t.Errorf("gate high: %d failing, %d unknown; want 3, 1", f, u)
	}
	if f, u := checkGate(v, "medium"); f != 5 || u != 1 {
		t.Errorf("gate medium: %d failing, %d unknown; want 5, 1", f, u)
	}
	// sorted: failing with a path first, then by severity
	rows := v.rows(false)
	sortRows(rows)
	if rows[0].c.ID != "pod.privileged" || rows[len(rows)-1].result != checks.NotApplicable {
		t.Errorf("order: first %s, last %s", rows[0].c.ID, rows[len(rows)-1].c.ID)
	}

	var errb bytes.Buffer
	a.stderr = &errb
	x, err := a.parseExceptions(writeExc(t, dir, checkExc))
	if err != nil {
		t.Fatal(err)
	}
	a.accept(v, x, "")
	same("with exceptions")
	c, o := exceptions.Tallies(v.res, v.exc)
	if c.Fail != 2 || c.Accepted != 1 || o.Fail != 3 || o.Accepted != 2 {
		t.Errorf("with exceptions: %+v %+v", c, o)
	}
	if f, _ := checkGate(v, "high"); f != 2 {
		t.Errorf("gate high with exceptions: %d failing, want 2", f)
	}
	if f, _ := checkGate(v, "medium"); f != 3 {
		t.Errorf("gate medium with exceptions: %d failing, want 3", f)
	}
	if !strings.Contains(errb.String(), "old") {
		t.Errorf("no warning about the expired exception: %q", errb.String())
	}
}

func TestChecksExceptions(t *testing.T) {
	dir := exampleChecks(t)
	exc := writeExc(t, t.TempDir(), checkExc)
	r := runApp(t, "", "checks", dir, "--exceptions", exc)
	if r.code != exitOK {
		t.Fatalf("checks --exceptions: exit %d\n%s", r.code, r.stderr)
	}
	wantIn(t, "list", r.stdout, "2 fail · 1 undetermined · 2 pass · 1 not applicable · 1 accepted",
		"pass rate 50% (2/4) · coverage 83% (5/6)", "pass rate 66% (6/9) · coverage 78% (11/14)",
		"(1 accepted)", "1 accepted are hidden: --result accepted", "2 exceptions cover a whole check: nonroot-all, unused",
		"Check exceptions that cover no failing object (to clean up): unused")
	wantIn(t, "stderr", r.stderr, "exception nonroot-all: pod.run-as-nonroot is now pod.run-as-non-root", "old")

	r = runApp(t, "", "checks", dir, "--exceptions", exc, "--result", "accepted")
	wantIn(t, "--result accepted", r.stdout, "pod.run-as-non-root", "Accepted")
	wantNot(t, "--result accepted", r.stdout, "pod.privileged ")

	r = runApp(t, "", "checks", dir, "pod.privileged", "--exceptions", exc)
	wantIn(t, "detail", r.stdout, "(1 accepted)", "accepted: api-privileged (until 2027-06-30)")

	out := filepath.Join(t.TempDir(), "c.csv")
	runApp(t, "", "checks", dir, "--exceptions", exc, "--format", "csv", "-o", out)
	b, _ := os.ReadFile(out)
	wantIn(t, "csv", string(b), `"exception"`, `"accepted: api-privileged"`)
	// within a check: failing, unknown, accepted, passing
	if s := string(b); strings.Index(s, `"cleanup"`) > strings.Index(s, `"accepted: api-privileged"`) {
		t.Errorf("accepted before failing:\n%s", s)
	}
	out = filepath.Join(t.TempDir(), "a.csv")
	runApp(t, "", "checks", dir, "--exceptions", exc, "--format", "csv", "--result", "fail", "-o", out)
	if b, _ := os.ReadFile(out); strings.Contains(string(b), `"accepted: `) {
		t.Errorf("--result fail has accepted rows:\n%s", b)
	}

	// the copy in the results directory is used without --exceptions
	if err := os.WriteFile(filepath.Join(dir, exceptionsFile), []byte(checkExc), 0o600); err != nil {
		t.Fatal(err)
	}
	wantIn(t, "folder exceptions", runApp(t, "", "checks", dir).stdout, "· 1 accepted")

	bad := writeExc(t, t.TempDir(), "format: kubeseek.exceptions.v1\nexceptions:\n  - id: x\n    check: pod.nope\n    reason: r\n    expires: 2027-01-01\n")
	if r := runApp(t, "", "checks", dir, "--exceptions", bad); r.code != exitUsage || !strings.Contains(r.stderr, `names check "pod.nope"`) {
		t.Errorf("unknown check in exceptions: exit %d\n%s", r.code, r.stderr)
	}
	for body, want := range map[string]string{
		"  - {id: a, scenario: S, check: pod.privileged, reason: r, expires: 2027-01-01}\n": "exception a must give exactly one of scenario and check",
		"  - {id: b, reason: r, expires: 2027-01-01}\n":                                     "exception b: give scenario or check",
		"  - {id: c, check: pod.privileged, path: p001, reason: r, expires: 2027-01-01}\n":  "exception c gives a path, which is for scenario exceptions only",
	} {
		p := writeExc(t, t.TempDir(), "format: kubeseek.exceptions.v1\nexceptions:\n"+body)
		if r := runApp(t, "", "checks", dir, "--exceptions", p); r.code != exitUsage || !strings.Contains(r.stderr, want) {
			t.Errorf("%q: exit %d, want 2 and %q\n%s", body, r.code, want, r.stderr)
		}
	}
	neither := writeExc(t, t.TempDir(), "format: kubeseek.exceptions.v1\nexceptions:\n  - {id: b, reason: r, expires: 2027-01-01}\n")
	if _, err := (&app{lang: "ko"}).parseExceptions(neither); err == nil || !strings.Contains(err.Error(), "예외 b에는 scenario와 check 중 하나를 적어야 합니다") {
		t.Errorf("neither in Korean: %v", err)
	}
	if r := runApp(t, "", "checks", dir, "--exceptions", exc, "--format", "json"); r.code != exitUsage {
		t.Errorf("--format json --exceptions: exit %d", r.code)
	}
}
func TestChecksList(t *testing.T) {
	dir := exampleChecks(t)
	r := runApp(t, "", "checks", dir)
	if r.code != exitOK {
		t.Fatalf("checks DIR: exit %d\n%s", r.code, r.stderr)
	}
	wantIn(t, "list", r.stdout, "Posture checks  "+dir+" · PSS v1.33 · 7 checks", "3 fail · 1 undetermined · 2 pass · 1 not applicable",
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
	wantIn(t, "-n batch", r.stdout, "1 fail · 0 undetermined · 1 pass · 4 not applicable", "1 cluster-scoped checks are left out by --namespace")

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
	if r.code != exitOK || !strings.Contains(r.stderr, "pod.run-as-nonroot is now pod.run-as-non-root") || !strings.Contains(r.stdout, "Undetermined objects (1)") {
		t.Errorf("checks by alias: exit %d\n%s\n%s", r.code, r.stdout, r.stderr)
	}
	r = runApp(t, "", "checks", dir, "pod.privilegd")
	if r.code != exitUsage || !strings.Contains(r.stderr, "kubeseek checks "+dir+" pod.privileged") {
		t.Errorf("checks with a near id: exit %d\n%s", r.code, r.stderr)
	}
	// one argument that is an id: the last scan's results
	r = runAppWith(t, "", "", func(a *app) { a.lastDir = dir }, "checks", "pod.host-ports")
	if r.code != exitOK || !strings.Contains(r.stderr, "Results: "+dir) || !strings.Contains(r.stdout, "Why undetermined: Not collected") {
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

	// --result picks the rows as for the standard findings: by default the
	// failing (accepted too) and unknown objects, and checks without objects
	// only when their result is picked
	lines = csvLines(t, runApp(t, "", "checks", dir, "--format", "csv"))
	if len(lines) != 1+5+3 || strings.Contains(strings.Join(lines, "\n"), `"PASS"`) {
		t.Errorf("default csv has %d lines:\n%s", len(lines), strings.Join(lines, "\n"))
	}
	lines = csvLines(t, runApp(t, "", "checks", dir, "--format", "csv", "--result", "pass"))
	if len(lines) != 1+6 {
		t.Errorf("--result pass csv has %d lines:\n%s", len(lines), strings.Join(lines, "\n"))
	}
	for _, l := range lines[1:] {
		if cells := strings.Split(l, `","`); len(cells) < 10 || cells[9] != "PASS" { // object_result
			t.Errorf("--result pass row: %s", l)
		}
	}
	if lines = csvLines(t, runApp(t, "", "checks", dir, "--format", "csv", "--result", "na")); len(lines) != 1+1 {
		t.Errorf("--result na csv has %d lines:\n%s", len(lines), strings.Join(lines, "\n"))
	}
	// --exclude-infra leaves out calico-node; its check stays, still FAIL
	lines = csvLines(t, runApp(t, "", "checks", dir, "--format", "csv", "--exclude-infra"))
	all := strings.Join(lines, "\n")
	if len(lines) != 1+4+3 || strings.Contains(all, "calico-node") || !strings.Contains(all, `"pod.privileged"`) {
		t.Errorf("csv --exclude-infra has %d lines:\n%s", len(lines), all)
	}
	if !strings.Contains(strings.Join(csvLines(t, runApp(t, "", "checks", dir, "--format", "csv")), "\n"), "calico-node") {
		t.Error("csv leaves out calico-node by default")
	}
}

func csvLines(t *testing.T, r result) []string {
	t.Helper()
	if r.code != exitOK {
		t.Fatalf("exit %d\n%s", r.code, r.stderr)
	}
	return strings.Split(strings.TrimRight(r.stdout, "\r\n"), "\r\n")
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
	r := runApp(t, "", "scan", "-o", out, "--scenario", scenario, "--html", "--full")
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
	rate := pct(s.Pass, s.Pass+s.Fail)
	cov := pct(s.Pass+s.Fail, s.Pass+s.Fail+s.Unknown)
	wantIn(t, "scan stderr", r.stderr, "[3/4] Check", "checks · "+strconv.Itoa(s.Fail)+" fail")
	wantIn(t, "scan summary", r.stdout, "Posture checks\n", strconv.Itoa(s.Fail)+" fail · "+strconv.Itoa(s.Unknown)+" undetermined · pass rate "+rate+" (coverage "+cov+")",
		"kubeseek checks "+out)
	page, _ := os.ReadFile(filepath.Join(out, htmlFile))
	if !bytes.Contains(page, []byte(res.Checks[0].ID)) {
		t.Errorf("report.html has no posture check chapter")
	}
	// report DIR shows the block too, not for one scenario
	wantIn(t, "report", runApp(t, "", "report", out, "--full").stdout, "Posture checks\n")
	// the short summary counts the failing checks in its one line
	wantIn(t, "report (short)", runApp(t, "", "report", out).stdout, "failing posture checks: "+strconv.Itoa(s.Fail), "kubeseek checks "+out)
	wantNot(t, "report --scenario", runApp(t, "", "report", out, "--scenario", scenario).stdout, "Posture checks\n")

	// the gate counts every failing object of that severity or higher
	failing, _ := checkGate(&chkView{res: res}, "low")
	r = runApp(t, "", "scan", out, "-o", t.TempDir(), "--scenario", scenario, "--fail-on-checks", "LOW")
	if want := failing > 0; (r.code == exitPaths) != want || r.code > exitPaths {
		t.Errorf("--fail-on-checks low with %d failing objects: exit %d\n%s", failing, r.code, r.stderr)
	}
	if failing > 0 {
		wantIn(t, "gate", r.stderr, "Gate: LOW or higher checks fail on "+strconv.Itoa(failing)+" objects")
	}
	// exceptions accepting every failing check: the gate has nothing left
	var all strings.Builder
	all.WriteString("format: kubeseek.exceptions.v1\nexceptions:\n")
	for _, c := range res.Checks {
		if c.Counts.Fail > 0 {
			all.WriteString("  - id: all-" + strings.ReplaceAll(c.ID, ".", "-") + "\n    check: " + c.ID + "\n    reason: test\n    expires: 2027-06-30\n")
		}
	}
	if failing > 0 {
		r = runApp(t, "", "scan", out, "-o", t.TempDir(), "--scenario", scenario, "--fail-on-checks", "low",
			"--exceptions", writeExc(t, t.TempDir(), all.String()))
		if r.code != exitOK || !strings.Contains(r.stdout, "accepted") {
			t.Errorf("--fail-on-checks low with every failure accepted: exit %d\n%s\n%s", r.code, r.stdout, r.stderr)
		}
	}
	bad := writeExc(t, t.TempDir(), "format: kubeseek.exceptions.v1\nexceptions:\n  - id: x\n    check: pod.nope\n    reason: r\n    expires: 2027-01-01\n")
	if r := runApp(t, "", "scan", "-o", filepath.Join(t.TempDir(), "o"), "--exceptions", bad); r.code != exitUsage || !strings.Contains(r.stderr, `names check "pod.nope"`) || strings.Contains(r.stderr, "Collect") {
		t.Errorf("scan with an unknown check exception: exit %d\n%s", r.code, r.stderr)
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

	// --custom-checks on scan, with exceptions, and on checks --run
	customFile := filepath.Join(t.TempDir(), "org-checks.yaml")
	customYAML := `format: kubeseek.custom-checks.v1
checks:
  - id: custom.pod-label-team
    group: custom
    severity: MEDIUM
    target: [Pod]
    title:
      ko: 팀 라벨 지정
      en: Require team label
    description:
      ko: Pod에 team 라벨이 있어야 한다.
      en: Pods should define a team label.
    remediation:
      ko: metadata.labels.team을 추가한다.
      en: Add metadata.labels.team.
    basis:
      - source: custom
        control: ORG-01
    rule:
      language: cel
      expression: has(object.metadata.labels) && ("team" in object.metadata.labels)
`
	if err := os.WriteFile(customFile, []byte(customYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	excCustom := writeExc(t, t.TempDir(), "format: kubeseek.exceptions.v1\nexceptions:\n  - id: allow-custom\n    check: custom.pod-label-team\n    reason: legacy pods\n    expires: 2027-06-30\n")
	custOut := filepath.Join(t.TempDir(), "custom-out")
	r = runApp(t, "", "scan", out, "-o", custOut, "--scenario", scenario, "--custom-checks", customFile, "--exceptions", excCustom)
	if r.code != exitOK && r.code != exitPaths {
		t.Fatalf("scan --custom-checks: exit %d\n%s", r.code, r.stderr)
	}
	cres, err := readChecks(filepath.Join(custOut, checksFile))
	if err != nil {
		t.Fatalf("read custom checks.json: %v", err)
	}
	if c, _ := findCheck(cres, "custom.pod-label-team"); c == nil {
		t.Fatalf("custom.pod-label-team missing from checks.json")
	}
	det := runApp(t, "", "checks", custOut, "custom.pod-label-team")
	if det.code != exitOK {
		t.Fatalf("checks detail custom: exit %d\n%s", det.code, det.stderr)
	}
	wantIn(t, "custom check detail", det.stdout, "custom.pod-label-team", "Require team label", "Basis: Custom")

	// --custom-checks error cases
	badCustom := filepath.Join(t.TempDir(), "bad.yaml")
	if err := os.WriteFile(badCustom, []byte("format: kubeseek.custom-checks.v1\nchecks: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if r := runApp(t, "", "scan", "-o", filepath.Join(t.TempDir(), "o"), "--custom-checks", badCustom); r.code != exitUsage || strings.Contains(r.stderr, "Collect") {
		t.Errorf("scan invalid --custom-checks: exit %d, want 2 before collect\n%s", r.code, r.stderr)
	}
	if r := runApp(t, "", "scan", out, "-o", t.TempDir(), "--no-checks", "--custom-checks", customFile); r.code != exitUsage {
		t.Errorf("scan --no-checks --custom-checks: exit %d, want 2\n%s", r.code, r.stderr)
	}
	if r := runApp(t, "", "checks", custOut, "--custom-checks", customFile); r.code != exitUsage {
		t.Errorf("checks --custom-checks without --run: exit %d, want 2\n%s", r.code, r.stderr)
	}

	// checks --run --custom-checks
	plainCustom := t.TempDir()
	r = runApp(t, "", "scan", out, "-o", plainCustom, "--scenario", scenario, "--no-checks")
	if r.code != exitOK && r.code != exitPaths {
		t.Fatalf("scan --no-checks for custom --run: exit %d\n%s", r.code, r.stderr)
	}
	for _, f := range []string{snapshotFile, supplementFile} {
		b, _ := os.ReadFile(filepath.Join(out, f))
		os.WriteFile(filepath.Join(plainCustom, f), b, 0o600)
	}
	r = runApp(t, "", "checks", plainCustom, "--run", "--custom-checks", customFile, "--result", "all")
	if r.code != exitOK {
		t.Fatalf("checks --run --custom-checks: exit %d\n%s", r.code, r.stderr)
	}
	wantIn(t, "checks --run --custom-checks", r.stdout, "custom.pod-label-team")
}
