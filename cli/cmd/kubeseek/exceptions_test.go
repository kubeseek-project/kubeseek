package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kubeseek-project/kubeseek/contracts/exceptions"
)

func excFrom(t *testing.T, doc string) *excIn {
	t.Helper()
	set, err := exceptions.Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	return &excIn{file: "exceptions.yaml", raw: []byte(doc), set: set}
}

func complete() *exceptions.Retention {
	yes, no, zero := true, false, int64(0)
	return &exceptions.Retention{Status: "COMPLETE", EnumerationComplete: &yes, StoppedOnWitness: &no, Untraced: &zero, Unprojected: &zero}
}

// excDigestDoc: two paths hold. KubeSeek-015 starts from Pod shop/app only;
// KubeSeek-016 also from Pod shop/web.
func excDigestDoc() *digestDoc {
	d := &digestDoc{ClusterID: "k8s:abc", ObjectNames: true,
		Names: map[string]struct{ Kind, Namespace, Name string }{
			"app": {"Pod", "shop", "app"}, "web": {"Pod", "shop", "web"}, "db": {"Secret", "shop", "db"}}}
	conn := func(src string) digestConn {
		return digestConn{Effect: "SECRET_READ", Source: map[string]any{"kind": "Pod", "uid": src}, Target: map[string]any{"kind": "Secret", "uid": "db"}}
	}
	d.Paths = []digestPath{
		{Scenario: "KubeSeek-015", Name: "Secret", Path: "p001", Value: "TRUE", Retention: complete(), Connections: []digestConn{conn("app")}},
		{Scenario: "KubeSeek-016", Name: "Exec", Path: "p001", Value: "TRUE", Retention: complete(), Connections: []digestConn{conn("app"), conn("web")}},
		{Scenario: "KubeSeek-017", Name: "x", Path: "p001", Value: "FALSE"},
	}
	return d
}

const excDoc = `format: kubeseek.exceptions.v1
exceptions:
  - id: app-db
    scenario: KubeSeek-015
    reason: app reads its own DB password
    expires: 2027-03-31
  - id: app-only
    scenario: KubeSeek-016
    match: {source: {kind: Pod, namespace: shop, name: app}}
    reason: app is reviewed
    expires: 2027-01-31
  - id: old
    scenario: KubeSeek-017
    reason: r
    expires: 2026-01-01
`

// TestSummaryExceptions: accepted paths stay in the list with a tag; the
// count summary() returns (the --fail-on-paths gate) leaves them out.
func TestSummaryExceptions(t *testing.T) {
	var errb bytes.Buffer
	a := &app{lang: "en", stderr: &errb, now: func() time.Time { return time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC) }}
	var out bytes.Buffer
	open, err := a.writeSummary(&out, excDigestDoc(), summaryIn{shown: "res", exc: excFrom(t, excDoc)})
	if err != nil {
		t.Fatal(err)
	}
	if open != 1 {
		t.Errorf("open paths %d, want 1 (KubeSeek-016 is only partly covered)", open)
	}
	s := out.String()
	for _, want := range []string{"Risk accepted  1 accepted · 1 partially accepted · 0 open  (exceptions.yaml)",
		"KubeSeek-015", "accepted 1", "KubeSeek-016", "partially accepted 1", "exceptions cover only some connections of 1 paths"} {
		if !strings.Contains(s, want) {
			t.Errorf("summary lacks %q:\n%s", want, s)
		}
	}
	if !strings.Contains(errb.String(), "not applied: old") {
		t.Errorf("no expiry warning: %q", errb.String())
	}

	// without exceptions every path that holds counts
	out.Reset()
	if n, _ := a.writeSummary(&out, excDigestDoc(), summaryIn{shown: "res"}); n != 2 || strings.Contains(out.String(), "Risk accepted") {
		t.Errorf("no exceptions: %d\n%s", n, out.String())
	}
}

// TestExportExceptions: csv gets the exception column; ocsf and asff
// export an accepted path as suppressed, as the server does.
func TestExportExceptions(t *testing.T) {
	a := &app{lang: "en", stderr: &bytes.Buffer{}, now: func() time.Time { return time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC) }}
	dir := t.TempDir()
	report := filepath.Join(dir, reportFile)
	os.WriteFile(report, []byte("{}"), 0o600)
	exc := excFrom(t, excDoc)
	export := func(format string) string {
		t.Helper()
		var buf bytes.Buffer
		in := exportIn{report: report, exc: exc, asff: asffTarget{"123456789012", "ap-northeast-2", "arn:aws:securityhub:ap-northeast-2:123456789012:product/123456789012/default"}}
		if err := a.writeExport(&buf, format, excDigestDoc(), in); err != nil {
			t.Fatal(err)
		}
		return buf.String()
	}

	rows := strings.Split(strings.TrimSuffix(export("csv"), "\r\n"), "\r\n")
	if !strings.HasSuffix(rows[0], `"reasons","exception"`) || !strings.HasSuffix(rows[1], `"accepted: app-db"`) ||
		!strings.HasSuffix(rows[2], `"partially_accepted: app-only"`) || !strings.HasSuffix(rows[3], `""`) {
		t.Errorf("csv:\n%s", strings.Join(rows, "\n"))
	}

	var ocsf struct {
		Suppressed int              `json:"suppressed"`
		SHA        string           `json:"exceptions_sha256"`
		Findings   []map[string]any `json:"findings"`
	}
	if err := json.Unmarshal([]byte(export("ocsf")), &ocsf); err != nil {
		t.Fatal(err)
	}
	if ocsf.Suppressed != 1 || ocsf.SHA != exc.set.SHA256 || len(ocsf.Findings) != 2 {
		t.Fatalf("ocsf head: %+v", ocsf)
	}
	f, g := ocsf.Findings[0], ocsf.Findings[1]
	if f["status"] != "Suppressed" || f["status_id"] != float64(3) ||
		f["comment"] != "Risk accepted until 2027-04-01T00:00:00Z: app reads its own DB password" {
		t.Errorf("accepted finding: %v", f)
	}
	if g["status"] != "New" || g["comment"] != nil {
		t.Errorf("partially accepted finding is not suppressed: %v", g)
	}

	// asff: the findings only; the counts and the file's sha256 on stderr
	a.stderr.(*bytes.Buffer).Reset()
	var asff struct {
		Findings []map[string]any `json:"Findings"`
	}
	if err := json.Unmarshal([]byte(export("asff")), &asff); err != nil {
		t.Fatal(err)
	}
	if s := a.stderr.(*bytes.Buffer).String(); !strings.Contains(s, "2 findings (one per path that holds), 1 of them suppressed") ||
		!strings.Contains(s, "Exceptions file sha256 "+exc.set.SHA256) {
		t.Errorf("asff summary:\n%s", s)
	}
	if asff.Findings[0]["Workflow"].(map[string]any)["Status"] != "SUPPRESSED" ||
		asff.Findings[0]["ProductFields"].(map[string]any)["kubeseek/exceptions"] != "app-db" ||
		asff.Findings[1]["Workflow"].(map[string]any)["Status"] != "NEW" {
		t.Errorf("asff: %+v", asff.Findings)
	}
}

// TestScanExceptions: scan --exceptions gates only on the paths no
// exception accepts, keeps a copy that report DIR applies, and refuses a bad
// file before evaluating.
func TestScanExceptions(t *testing.T) {
	in := collected(t)
	file := filepath.Join(t.TempDir(), "accept.yaml")
	write := func(doc string) {
		t.Helper()
		if err := os.WriteFile(file, []byte("format: kubeseek.exceptions.v1\nexceptions:\n"+doc), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// the scenario holds: without an exception the gate fails
	plain := filepath.Join(t.TempDir(), "plain")
	if r := runApp(t, "", "scan", in, "-o", plain, "--scenario", recScenario, "--fail-on-paths"); r.code != exitPaths {
		t.Fatalf("no exceptions: exit %d\n%s", r.code, r.stderr)
	}

	// the whole scenario accepted: the gate passes, the copy is kept
	write("  - {id: lab, scenario: " + recScenario + ", reason: lab cluster, expires: 2099-01-01}\n")
	out := filepath.Join(t.TempDir(), "accepted")
	r := runApp(t, "", "scan", in, "-o", out, "--scenario", recScenario, "--fail-on-paths", "--exceptions", file)
	if r.code != exitOK || !strings.Contains(r.stdout, "Risk accepted  1 accepted · 0 partially accepted · 0 open  (accept.yaml)") {
		t.Fatalf("accepted: exit %d\n%s\n%s", r.code, r.stdout, r.stderr)
	}
	if b, _ := os.ReadFile(filepath.Join(out, exceptionsFile)); !bytes.Contains(b, []byte("id: lab")) || !strings.Contains(r.stderr, exceptionsFile) {
		t.Errorf("copy not kept in %s:\n%s", out, r.stderr)
	}
	// report DIR applies the copy; --exceptions overrides it
	if r := runApp(t, "", "report", out, "--full"); !strings.Contains(r.stdout, "(exceptions.yaml)") || !strings.Contains(r.stdout, "accepted 1") {
		t.Errorf("report DIR without --exceptions:\n%s", r.stdout)
	}
	if r := runApp(t, "", "report", out, "--format", "ocsf"); !strings.Contains(r.stdout, `"status": "Suppressed"`) {
		t.Errorf("report DIR --format ocsf:\n%s", r.stdout)
	}
	if r := runApp(t, "", "report", plain); strings.Contains(r.stdout, "Risk accepted") {
		t.Errorf("report of a run without exceptions:\n%s", r.stdout)
	}

	// an exception on a connection that does not start there covers nothing
	write("  - {id: elsewhere, scenario: " + recScenario + ", match: {source: {namespace: no-such-ns}}, reason: r, expires: 2099-01-01}\n")
	r = runApp(t, "", "report", out, "--exceptions", file)
	if !strings.Contains(r.stdout, "0 accepted · 0 partially accepted · 1 open") || !strings.Contains(r.stdout, "cover nothing (to clean up): elsewhere") {
		t.Errorf("unmatched condition:\n%s", r.stdout)
	}

	// refused before anything runs
	for name, doc := range map[string]string{
		"no expiry":        "  - {id: a, scenario: " + recScenario + ", reason: r}\n",
		"unknown scenario": "  - {id: a, scenario: KubeSeek-999, reason: r, expires: 2099-01-01}\n",
		"unknown path":     "  - {id: a, scenario: " + recScenario + ", path: p999, reason: r, expires: 2099-01-01}\n",
	} {
		write(doc)
		if r := runApp(t, "", "scan", in, "-o", filepath.Join(t.TempDir(), "x"), "--scenario", recScenario, "--exceptions", file); r.code != exitUsage {
			t.Errorf("%s: exit %d\n%s", name, r.code, r.stderr)
		}
	}
	if r := runApp(t, "", "report", out, "--format", "json", "--exceptions", file); r.code != exitUsage {
		t.Errorf("report --format json --exceptions: exit %d", r.code)
	}
}
