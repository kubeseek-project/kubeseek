package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/spf13/pflag"
)

// scenario keeps the end-to-end runs short: one definition.
const scenario = "KubeSeek-014"

// kubeseek runs two tools. The tests build scenario-engine (or take
// KUBESEEK_ENGINE) and stand in for kubeseek-collector with this test
// binary, which answers from testdata when fakeCollectorEnv is set.
const (
	fakeCollectorEnv = "KUBESEEK_TEST_FAKE_COLLECTOR" // ok | fail
	fakeDataEnv      = "KUBESEEK_TEST_FAKE_DATA"      // testdata directory
	fakeRecommendEnv = "KUBESEEK_TEST_FAKE_RECOMMEND" // ok | criteria[-run] | unknown[-run] | input | fail
	collectorOK      = "ok"
	collectorFails   = "fail"
	// collectorExcludeSelf collects only when given --exclude-self
	collectorExcludeSelf = "exclude-self"
	// collectorHang collects for a minute: for stopping a command
	collectorHang = "hang"
)

var enginePath, testdata string

func TestMain(m *testing.M) {
	if log := os.Getenv(fakeMCPLogEnv); log != "" && len(os.Args) > 1 && os.Args[1] == "mcp" { // kubeseek-mcp or claude mcp
		os.Exit(fakeMCP(os.Args[1:], log))
	}
	if mode := os.Getenv(fakeServerEnv); mode != "" && len(os.Args) > 1 && (os.Args[1] == "import" || os.Args[1] == "--listen") { // not the kubectl beside it
		os.Exit(fakeServer(mode, os.Args[1:], os.Getenv(fakeServerLogEnv)))
	}
	if mode := os.Getenv(fakeKubectlEnv); mode != "" { // first: its runs also carry fakeCollectorEnv
		os.Exit(fakeKubectl(mode, os.Args[1:], os.Getenv(fakeKubectlLogEnv)))
	}
	if mode := os.Getenv(fakeRecommendEnv); mode != "" && len(os.Args) > 1 && strings.HasPrefix(os.Args[1], "--") {
		os.Exit(fakeRecommend(mode, os.Args[1:], os.Getenv(fakeDataEnv)))
	}
	if mode := os.Getenv(fakeCollectorEnv); mode != "" {
		os.Exit(fakeCollector(mode, os.Args[1:], os.Getenv(fakeDataEnv)))
	}
	os.Exit(buildAndRun(m))
}

func buildAndRun(m *testing.M) int {
	var err error
	if testdata, err = filepath.Abs("testdata"); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if enginePath = os.Getenv(toolEnv[engineTool]); enginePath != "" {
		return m.Run()
	}
	dir, err := os.MkdirTemp("", "kubeseek-test-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer os.RemoveAll(dir)
	enginePath = filepath.Join(dir, engineTool)
	if runtime.GOOS == "windows" {
		enginePath += ".exe"
	}
	gobin, err := exec.LookPath("go")
	if err != nil {
		gobin = filepath.Join(runtime.GOROOT(), "bin", "go")
	}
	build := exec.Command(gobin, "build", "-o", enginePath, "github.com/kubeseek-project/kubeseek/engine/cmd/scenario-engine")
	build.Stdout, build.Stderr = os.Stderr, os.Stderr
	if err := build.Run(); err != nil {
		fmt.Fprintf(os.Stderr, "building %s: %v (or set %s)\n", engineTool, err, toolEnv[engineTool])
		return 1
	}
	return m.Run()
}

// fakeCollector is kubeseek-collector for the tests: target names a fixed
// cluster, collect copies the testdata snapshot; mode fail fails both as
// the collector does when the API server cannot be reached.
func fakeCollector(mode string, args []string, data string) int {
	if mode == collectorFails {
		fmt.Fprintln(os.Stderr, collectorTool+": collection failed: connection refused")
		return 1
	}
	if len(args) == 0 {
		return 2
	}
	switch args[0] {
	case "target":
		fmt.Println(fakeTarget(mode))
		return 0
	case "check": // doctor_test.go
		fmt.Println(fakeCheck(mode))
		return 0
	case "collect":
		if mode == collectorExcludeSelf && !slices.Contains(args, "--exclude-self") && !slices.Contains(args, "--exclude-self=true") {
			fmt.Fprintln(os.Stderr, collectorTool+": --exclude-self expected")
			return 2
		}
		if mode == collectorHang {
			time.Sleep(time.Minute)
			return 1
		}
		files := map[string]string{"--out": "snapshot.json", "--supplement-out": "supplement.json"}
		for i := 1; i+1 < len(args); i++ {
			src, ok := files[args[i]]
			if !ok {
				continue
			}
			b, err := os.ReadFile(filepath.Join(data, src))
			if err == nil {
				err = os.WriteFile(args[i+1], b, 0o600)
			}
			if err != nil {
				fmt.Fprintf(os.Stderr, "%s: %v\n", collectorTool, err)
				return 1
			}
		}
		fmt.Println(`{"cluster_id":"k8s:ns-ks","collections_complete":12,"collections_incomplete":0}`)
		return 0
	case "collect-aws":
		// the AWS data of a cluster reached through a tunnel, with a
		// kubeconfig that signs in as a role
		for i := 1; i+1 < len(args); i++ {
			if args[i] == "--out" {
				if err := os.WriteFile(args[i+1], []byte("{}"), 0o600); err != nil {
					fmt.Fprintf(os.Stderr, "%s: %v\n", collectorTool, err)
					return 1
				}
			}
		}
		fmt.Println(`{"endpoint_check":"not_eks_host","expected_endpoint":"https://127.0.0.1:6443","kubeconfig_role_arn":"arn:aws:iam::123456789012:role/eks-reader","collections":{"cluster":"COMPLETE","access_entries":"NOT_COLLECTED"}}`)
		return 0
	}
	fmt.Fprintf(os.Stderr, "%s: unknown command %q\n", collectorTool, args[0])
	return 2
}

// fakeRecommend is action-recommendation for the tests: ok copies the
// testdata output to --out; criteria, input and fail fail as the tool does
// on a bad criteria file, a report of another snapshot and a defect.
func fakeRecommend(mode string, args []string, data string) int {
	out, sel, check := "", "", false
	for i := 0; i+1 < len(args); i++ {
		switch args[i] {
		case "--out":
			out = args[i+1]
		case "--select":
			sel = args[i+1]
		case "--check-criteria":
			check = true
		}
	}
	// --check-criteria fails in modes criteria and unknown only; the
	// "-run" modes pass the check and fail the run
	if check {
		if mode == "old" { // a tool from before --check-criteria
			fmt.Fprintln(os.Stderr, "flag provided but not defined: -check-criteria")
			fmt.Fprintln(os.Stderr, "Usage of action-recommendation:")
			return 2
		}
		if mode != "criteria" && mode != "unknown" {
			fmt.Fprintln(os.Stderr, recommendTool+": 기준 파일 정상")
			return 0
		}
	}
	switch strings.TrimSuffix(mode, "-run") {
	case "unknown":
		fmt.Fprintf(os.Stderr, "%s: unknown_criterion: --select %q is not a criterion of this run\n", recommendTool, sel)
		return 2
	case "criteria":
		fmt.Fprintln(os.Stderr, recommendTool+": criteria_invalid: criteria[0].kind: unknown kind \"sum\"")
		return 2
	case "input":
		fmt.Fprintln(os.Stderr, recommendTool+": input_binding_mismatch: snapshot_sha256")
		return 2
	case "fail":
		fmt.Fprintln(os.Stderr, recommendTool+": output_contract_violation: candidates[0].key")
		return 1
	}
	b, err := os.ReadFile(filepath.Join(data, recommendFile))
	if err == nil && sel != "" {
		// the output records the chosen criterion
		var doc map[string]any
		if err = json.Unmarshal(b, &doc); err == nil {
			doc["selected_criterion"] = sel
			b, err = json.Marshal(doc)
		}
	}
	if err == nil {
		err = os.WriteFile(out, b, 0o600)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, recommendTool+":", err)
		return 1
	}
	fmt.Fprintln(os.Stderr, recommendTool+": T 경로 3, 후보 4 -> "+out)
	return 0
}

type result struct {
	code           int
	stdout, stderr string
}

// runApp runs kubeseek with the built engine and the fake collector in
// mode collector ("" is ok). action-recommendation is not found.
func runApp(t *testing.T, collector string, args ...string) result {
	t.Helper()
	return runAppRec(t, collector, "", args...)
}

// runAppRec is runApp with action-recommendation: the fake one in mode
// recommend, or the program at that path.
func runAppRec(t *testing.T, collector, recommend string, args ...string) result {
	t.Helper()
	return runAppWith(t, collector, recommend, nil, args...)
}

// runAppWith is runAppRec with setup changing the app first (a terminal,
// colors).
func runAppWith(t *testing.T, collector, recommend string, setup func(*app), args ...string) result {
	t.Helper()
	if collector == "" {
		collector = collectorOK
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// KUBESEEK_CONFIG_DIR: never the saved values of the user running the
	// tests; KUBECONFIG: a file there, as the fake collector reads none
	conf := filepath.Join(t.TempDir(), "config")
	if err := os.WriteFile(conf, []byte("apiVersion: v1\nkind: Config\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{toolEnv[engineTool]: enginePath, toolEnv[collectorTool]: self, "KUBESEEK_CONFIG_DIR": t.TempDir(), "KUBECONFIG": conf}
	fake := []string{fakeCollectorEnv + "=" + collector, fakeDataEnv + "=" + testdata}
	switch {
	case recommend == "":
		env[toolEnv[recommendTool]] = filepath.Join(t.TempDir(), "missing", recommendTool)
	case filepath.IsAbs(recommend):
		env[toolEnv[recommendTool]] = recommend
	default:
		env[toolEnv[recommendTool]] = self
		fake = append(fake, fakeRecommendEnv+"="+recommend)
	}
	var out, errb bytes.Buffer
	a := &app{ctx: context.Background(), stdout: &out, stderr: &errb,
		getenv:  func(k string) string { return env[k] },
		toolEnv: fake,
		now:     func() time.Time { return time.Date(2026, 12, 6, 10, 15, 0, 0, time.Local) }}
	if setup != nil {
		setup(a)
	}
	code := a.run(append([]string{"--lang=en"}, args...)) // first: a flag at the end may need its value
	return result{code, out.String(), errb.String()}
}

func TestMessages(t *testing.T) {
	for k, m := range messages {
		if m[0] == "" || m[1] == "" {
			t.Errorf("message %q lacks a language: %q", k, m)
		}
		if strings.Count(m[0], "%") != strings.Count(m[1], "%") {
			t.Errorf("message %q: the two languages take different arguments", k)
		}
	}
}

func TestDetectLang(t *testing.T) {
	cfg := t.TempDir() // no language picked on the first screen, unless below
	env := func(kv ...string) func(string) string {
		kv = append(kv, "KUBESEEK_CONFIG_DIR", cfg)
		return func(k string) string {
			for i := 0; i+1 < len(kv); i += 2 {
				if kv[i] == k {
					return kv[i+1]
				}
			}
			return ""
		}
	}
	for _, c := range []struct {
		args []string
		env  func(string) string
		want string
	}{
		{[]string{"scan", "--lang", "ko"}, env("LANG", "en_US.UTF-8"), "ko"},
		{[]string{"--lang=en"}, env("KUBESEEK_LANG", "ko"), "en"},
		{nil, env("KUBESEEK_LANG", "ko", "LANG", "en_US"), "ko"},
		{nil, env("LC_ALL", "ko_KR.UTF-8", "LANG", "en_US"), "ko"},
		{nil, env("LC_MESSAGES", "C", "LANG", "ko_KR"), "en"},
		{nil, env("LANG", "ko_KR.UTF-8"), "ko"},
		{[]string{"--", "--lang", "ko"}, env("LANG", "en"), "en"},
	} {
		if got := detectLang(c.args, c.env); got != c.want {
			t.Errorf("%v: %s, want %s", c.args, got, c.want)
		}
	}
	// picked on the first screen: before the locale, after --lang and
	// KUBESEEK_LANG
	if err := saveLang(env(), "en"); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		args []string
		env  func(string) string
		want string
	}{
		{nil, env("LANG", "ko_KR.UTF-8"), "en"},
		{nil, env("KUBESEEK_LANG", "ko"), "ko"},
		{[]string{"--lang", "ko"}, env(), "ko"},
	} {
		if got := detectLang(c.args, c.env); got != c.want {
			t.Errorf("saved en, %v: %s, want %s", c.args, got, c.want)
		}
	}
}

// TestScanAnalyzeReport runs scan against the fake API, then analyze and
// every report format on its results directory.
func TestScanAnalyzeReport(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "res")
	r := runApp(t, "", "scan", "-o", dir, "--scenario", scenario, "--html")
	if r.code != exitOK {
		t.Fatalf("scan: exit %d\n%s", r.code, r.stderr)
	}
	for _, f := range []string{snapshotFile, supplementFile, reportFile, reportFile + ".summary.txt", reportFile + ".progress.jsonl", htmlFile} {
		if !exists(filepath.Join(dir, f)) {
			t.Errorf("scan did not write %s", f)
		}
	}
	if !strings.Contains(r.stdout, "KubeSeek attack paths") || !strings.HasSuffix(strings.TrimSpace(r.stdout), "Results: "+dir) {
		t.Errorf("scan stdout:\n%s", r.stdout)
	}
	if strings.Contains(r.stderr, `"phase"`) {
		t.Errorf("JSON progress events on a non-terminal stderr:\n%s", r.stderr)
	}
	html, _ := os.ReadFile(filepath.Join(dir, htmlFile))
	if !bytes.Contains(html, []byte("<html")) || bytes.Contains(html, []byte("스냅샷에 없음")) {
		t.Errorf("report.html is not a page with resolved names")
	}

	// the report holds only the chosen scenario
	js := runApp(t, "", "report", dir, "--format", "json")
	var doc reportDoc
	if err := json.Unmarshal([]byte(js.stdout), &doc); err != nil {
		t.Fatalf("report --format json: %v\n%s", err, js.stderr)
	}
	holding := 0
	for _, row := range doc.Results {
		if row.ID != scenario {
			t.Errorf("report holds %v, want only %s", row.ID, scenario)
		}
		for _, p := range row.Paths {
			if bucket(p.Result.Value) == "TRUE" {
				holding++
			}
		}
	}
	if !strings.Contains(r.stderr, "https://127.0.0.1:6443") {
		t.Errorf("scan does not name the target cluster:\n%s", r.stderr)
	}

	// one line per step, on stderr
	for _, s := range []string{"[1/4] Collect", "[2/4] Evaluate", "[3/4] Check", "[4/4] Report", "report.json, checks.json, report.html"} {
		if !strings.Contains(r.stderr, s) {
			t.Errorf("scan stderr lacks %q:\n%s", s, r.stderr)
		}
	}

	// scan DIR evaluates the saved collection: it refuses to overwrite and
	// says what to do instead, writes elsewhere with -o, and gates
	if r := runApp(t, "", "scan", dir, "--scenario", scenario); r.code != exitUsage || !strings.Contains(r.stderr, "kubeseek report "+dir) || !strings.Contains(r.stderr, "kubeseek scan "+dir+" -o") {
		t.Errorf("scan DIR over an existing report: exit %d\n%s", r.code, r.stderr)
	}
	if r := runApp(t, "", "scan", dir, "--context", "prod"); r.code != exitUsage || !strings.Contains(r.stderr, "--context is for collecting") {
		t.Errorf("scan DIR with a collection flag: exit %d\n%s", r.code, r.stderr)
	}
	if r := runApp(t, "", "scan", "-o", dir); r.code != exitUsage || !strings.Contains(r.stderr, "-o <another DIR>") {
		t.Errorf("scan into a results directory: exit %d\n%s", r.code, r.stderr)
	}
	if r := runApp(t, "", "scan", dir, "-o", t.TempDir(), "--scenario", scenario, "--timeout", "1ns"); r.code != exitRuntime || !strings.Contains(r.stderr, "--timeout 10m") {
		t.Errorf("scan DIR past --timeout: exit %d\n%s", r.code, r.stderr)
	}
	other := filepath.Join(t.TempDir(), "again")
	r = runApp(t, "", "scan", dir, "-o", other, "--scenario", scenario, "--fail-on-paths")
	want := exitOK
	if holding > 0 {
		want = exitPaths
	}
	if r.code != want {
		t.Errorf("scan DIR --fail-on-paths with %d holding paths: exit %d, want %d\n%s", holding, r.code, want, r.stderr)
	}
	if !exists(filepath.Join(other, reportFile)) || exists(filepath.Join(other, snapshotFile)) {
		t.Errorf("scan DIR -o: report not written to %s alone", other)
	}
	if !strings.Contains(r.stderr, "[1/3] Evaluate") {
		t.Errorf("scan DIR steps:\n%s", r.stderr)
	}
	// analyze is the hidden former name of scan DIR
	if r := runApp(t, "", "analyze", dir, "-o", t.TempDir(), "--scenario", scenario); r.code != exitOK && r.code != exitPaths {
		t.Errorf("analyze DIR: exit %d\n%s", r.code, r.stderr)
	}

	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"report", dir}, "KubeSeek attack paths"},
		{[]string{"report", filepath.Join(dir, reportFile), "--format", "json"}, `"results"`},
		{[]string{"report", dir, "--format", "json", "--scenario", strings.ToLower(scenario)}, `"definition_ref"`},
		{[]string{"report", dir, "--format", "csv"}, `"scenario","path","name","value","severity","risk_score"`},
		{[]string{"report", dir, "--format", "ocsf"}, `"format": "kubeseek.ocsf-export.v1"`},
		{[]string{"report", dir, "--format", "asff", "--aws-account-id", "123456789012", "--aws-region", "ap-northeast-2",
			"--aws-product-arn", "arn:aws:securityhub:ap-northeast-2:123456789012:product/123456789012/default"}, `"format": "kubeseek.asff-export.v1"`},
	} {
		r := runApp(t, "", c.args...)
		if r.code != exitOK || !strings.Contains(r.stdout, c.want) {
			t.Errorf("%v: exit %d, stdout lacks %q\n%s", c.args, r.code, c.want, r.stderr)
		}
	}
	page := filepath.Join(t.TempDir(), "p.html")
	if r := runApp(t, "", "report", dir, "--format", "html", "-o", page); r.code != exitOK || !exists(page) {
		t.Errorf("report --format html: exit %d\n%s", r.code, r.stderr)
	}
}

// collected copies the testdata collection into a new directory, for
// scan DIR.
func collected(t *testing.T) string {
	t.Helper()
	in := t.TempDir()
	for _, f := range []string{snapshotFile, supplementFile} {
		b, err := os.ReadFile(filepath.Join(testdata, f))
		if err == nil {
			err = os.WriteFile(filepath.Join(in, f), b, 0o600)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	return in
}

// recScenario holds a path on the testdata snapshot, so the summary has
// the recommendation section.
const recScenario = "KubeSeek-043"

// TestRecommend: scan writes action-recommendations.json after the report
// and shows, for every path that holds, the first candidate by each
// criterion, or with --criterion that criterion's ranks. A failure is a
// warning, a bad --criteria a usage error; the report stays either way.
func TestRecommend(t *testing.T) {
	in := collected(t)
	scan := func(rec string, args ...string) (result, string) {
		out := filepath.Join(t.TempDir(), "out")
		return runAppRec(t, "", rec, append([]string{"scan", in, "-o", out, "--scenario", recScenario}, args...)...), out
	}
	contains := func(what, s string, want ...string) {
		t.Helper()
		for _, w := range want {
			if !strings.Contains(s, w) {
				t.Errorf("%s lacks %q:\n%s", what, w, s)
			}
		}
	}

	r, out := scan("ok", "--full")
	if r.code != exitOK || !exists(filepath.Join(out, recommendFile)) {
		t.Fatalf("scan: exit %d, %s written: %v\n%s", r.code, recommendFile, exists(filepath.Join(out, recommendFile)), r.stderr)
	}
	contains("scan stderr", r.stderr, "report.json, checks.json, action-recommendations.json")
	if strings.Contains(r.stderr, "T 경로") || strings.Contains(r.stderr, "Warning") {
		t.Errorf("the tool's summary line or a warning on stderr:\n%s", r.stderr)
	}
	contains("scan stdout", r.stdout,
		"Action recommendations  3 paths that hold · first by each criterion · highest risk first",
		"KubeSeek-043/p001  Static Pod manifest  risk 72 (impact 9 × likelihood 8)",
		"KubeSeek-014/p001  Host file access  risk 35 (impact 5 × likelihood 7)",
		"KubeSeek-015/p001  Secret read  risk not graded",
		"KubeSeek-014/p001  Host file access",
		"Highest risk first", "Remove RBAC binding  RoleBinding shop/edit-binding  and 1 tied",
		"undetermined (a metric is unknown)",
		"Easiest first", "Narrow RBAC rule  Role shop/edit",
		"Least change (user)",
		"Change node kubelet setting  Node n1  assumes the node setting",
		"KubeSeek-015/p001", "(no candidate: no fix point was found)",
		"scan again after the fix to know whether the path is really cut")
	if i, j, k := strings.Index(r.stdout, "Attack paths that hold"), strings.Index(r.stdout, "Action recommendations"), strings.Index(r.stdout, "Notes"); !(i < j && j < k) {
		t.Errorf("the recommendation is not between the paths that hold and the notes:\n%s", r.stdout)
	}
	if i, j, k := strings.Index(r.stdout, "KubeSeek-043/p001"), strings.Index(r.stdout, "KubeSeek-014/p001"), strings.Index(r.stdout, "KubeSeek-015/p001"); !(i < j && j < k) {
		t.Errorf("paths not by scenario risk:\n%s", r.stdout)
	}
	// without --full: the short summary, its fixes from the same file
	r, short := scan("ok")
	contains("scan stdout (short)", r.stdout, "! attack paths hold: 1   ", "Fix first", "kubeseek report "+short+" --full")
	if strings.Contains(r.stdout, "Action recommendations") || strings.Count(r.stdout, "\n") > 22 {
		t.Errorf("the short summary has the whole recommendation or is long:\n%s", r.stdout)
	}

	// one criterion: its ranks, tied candidates each on a line, and the
	// metric that decided them; it goes to the tool as --select, and
	// report DIR shows the chosen criterion again without --criterion
	r, chosen := scan("ok", "--criterion", "ease")
	contains("scan --criterion ease", r.stdout, "3 paths that hold · by Easiest first",
		"1.  Narrow RBAC rule  Role shop/edit",
		"2.  Remove RBAC binding  RoleBinding shop/edit-binding",
		"2.  Remove RBAC binding  RoleBinding shop/view-binding",
		"ranks decided by: procedure grade")
	if strings.Contains(r.stdout, "Highest risk first") {
		t.Errorf("--criterion ease shows other criteria:\n%s", r.stdout)
	}
	contains("report of scan --criterion ease", runApp(t, "", "report", chosen, "--full").stdout, "by Easiest first")
	contains("report --criterion risk of scan --criterion ease", runApp(t, "", "report", chosen, "--criterion", "risk").stdout, "by Highest risk first")
	// a path's own metric, not in metric_catalog
	contains("report --criterion blocking-effect", runApp(t, "", "report", chosen, "--criterion", "blocking-effect").stdout, "ranks decided by: cuts this path alone")

	// report DIR shows it too; the criterion may be a user one
	rr := runApp(t, "", "report", out, "--criterion", "least-change")
	contains("report --criterion least-change", rr.stdout, "by Least change", "1.  Narrow RBAC rule")
	rr = runApp(t, "", "report", out, "--scenario", "kubeseek-043")
	if !strings.Contains(rr.stdout, "1 paths that hold") || strings.Contains(rr.stdout, "KubeSeek-014/p001") {
		t.Errorf("report --scenario does not narrow the recommendation:\n%s", rr.stdout)
	}
	if rr := runApp(t, "", "report", out, "--criterion", "bogus"); rr.code != exitUsage || !strings.Contains(rr.stderr, "least-change") {
		t.Errorf("report --criterion bogus: exit %d\n%s", rr.code, rr.stderr)
	}

	// a criteria file for the checks before evaluating
	dir := t.TempDir()
	cf := filepath.Join(dir, "criteria.json")
	bad := filepath.Join(dir, "bad.json")
	os.WriteFile(cf, []byte(`{"format":"kubeseek.recommend.criteria.v1","criteria":[{"id":"mine"}]}`), 0o600)
	os.WriteFile(bad, []byte(`{"criteria":[`), 0o600)

	// action-recommendation --check-criteria refuses the criteria file or
	// the criterion before anything is evaluated
	r, out = scan("criteria", "--criteria", cf, "--criterion", "mine")
	if r.code != exitUsage || exists(filepath.Join(out, reportFile)) {
		t.Errorf("scan with a criteria file the check refuses: exit %d\n%s", r.code, r.stderr)
	}
	contains("checked criteria", r.stderr, "the criteria file "+cf+" is not valid: criteria[0].kind")
	r, out = scan("unknown", "--criteria", cf, "--criterion", "mine")
	if r.code != exitUsage || exists(filepath.Join(out, reportFile)) {
		t.Errorf("scan with a criterion the check does not know: exit %d\n%s", r.code, r.stderr)
	}
	contains("checked criterion", r.stderr, `unknown criterion "mine"`, "risk, service-impact, blocking-effect, ease, mine")

	// the check passes but the run refuses them: usage error after the
	// summary, the report stays
	r, out = scan("criteria-run", "--criteria", cf, "--criterion", "mine")
	if r.code != exitUsage || !exists(filepath.Join(out, reportFile)) || exists(filepath.Join(out, recommendFile)) {
		t.Errorf("scan with a criteria file the tool refuses: exit %d\n%s", r.code, r.stderr)
	}
	contains("refused criteria", r.stderr, "the criteria file "+cf+" is not valid: criteria[0].kind", "The report is kept")
	contains("refused criteria", r.stdout, "KubeSeek attack paths")
	r, out = scan("unknown-run", "--criteria", cf, "--criterion", "mine")
	if r.code != exitUsage || !exists(filepath.Join(out, reportFile)) || !strings.Contains(r.stderr, `unknown criterion "mine"`) {
		t.Errorf("scan with a criterion the tool does not know: exit %d\n%s", r.code, r.stderr)
	}
	// a tool without --check-criteria: no refusal, its flag error not shown
	if r, out := scan("old", "--criteria", cf); r.code != exitOK || !exists(filepath.Join(out, recommendFile)) || strings.Contains(r.stderr, "flag provided") {
		t.Errorf("scan --criteria with a tool without --check-criteria: exit %d\n%s", r.code, r.stderr)
	}
	// without the tool there is no check: the scan goes on and warns
	if r, out := scan("", "--criteria", cf); r.code != exitOK || !exists(filepath.Join(out, reportFile)) || !strings.Contains(r.stderr, "not found") {
		t.Errorf("scan --criteria without the tool: exit %d\n%s", r.code, r.stderr)
	}

	// other failures: a warning, the scan's own exit code
	for _, c := range []struct {
		mode string
		args []string
		want string
	}{
		{"input", nil, "Warning: no action recommendation: input error (exit 2): input_binding_mismatch"},
		{"input", []string{"--criteria", cf}, "input error (exit 2)"},
		{"fail", nil, "report or recommendation fault (exit 1): output_contract_violation"},
		{"", nil, "action-recommendation"},
	} {
		r, out := scan(c.mode, c.args...)
		if r.code != exitOK || !exists(filepath.Join(out, reportFile)) || strings.Contains(r.stdout, "Action recommendations") {
			t.Errorf("recommendation %q: exit %d\n%s", c.mode, r.code, r.stderr)
		}
		contains("recommendation "+c.mode, r.stderr, c.want)
		if c.mode == "" {
			contains("missing tool", r.stderr, "not found", toolEnv[recommendTool], "--no-recommend")
		}
	}
	r, out = scan("fail", "--no-recommend")
	if r.code != exitOK || exists(filepath.Join(out, recommendFile)) || strings.Contains(r.stderr, "Warning") {
		t.Errorf("scan --no-recommend: exit %d\n%s", r.code, r.stderr)
	}

	// refused before anything is evaluated
	for _, args := range [][]string{
		{"--criterion", "bogus"},
		{"--criterion", "mine"},
		{"--no-recommend", "--criterion", "risk"},
		{"--no-recommend", "--criteria", cf},
		{"--criteria", filepath.Join(dir, "none.json")},
		{"--criteria", bad},
	} {
		r, out := scan("ok", args...)
		if r.code != exitUsage || exists(filepath.Join(out, reportFile)) {
			t.Errorf("scan %v: exit %d\n%s", args, r.code, r.stderr)
		}
	}
	if r, _ := scan("ok", "--criterion", "bogus"); !strings.Contains(r.stderr, "risk, service-impact, blocking-effect, ease") {
		t.Errorf("unknown criterion without the values:\n%s", r.stderr)
	}

	// scan DIR does not write next to an older recommendation
	stale := collected(t)
	os.WriteFile(filepath.Join(stale, recommendFile), []byte("{}"), 0o600)
	if r := runAppRec(t, "", "ok", "scan", stale, "--scenario", recScenario); r.code != exitUsage || !strings.Contains(r.stderr, recommendFile) {
		t.Errorf("scan DIR over an older recommendation: exit %d\n%s", r.code, r.stderr)
	}
	if r := runApp(t, "", "report", in, "--criterion", "risk"); r.code != exitRuntime {
		t.Errorf("report --criterion without a recommendation: exit %d\n%s", r.code, r.stderr)
	}
}

// TestRecommendTop: scan shows the 10 paths of highest risk (the same
// score by more witnesses, then by path id; ungraded last) and points to
// report DIR for the rest. The output here has only impact, as before
// path risk; risk is in TestRecommend.
func TestRecommendTop(t *testing.T) {
	type path struct {
		PathID    string         `json:"path_id"`
		Scenario  string         `json:"scenario_id"`
		Name      string         `json:"scenario_name"`
		Witnesses int            `json:"witnesses"`
		Impact    map[string]any `json:"impact"`
		Keys      []string       `json:"candidate_keys"`
	}
	scores := []any{2, 9, nil, 7, 5, 9, 4, 7, 2, 5, 9, 7}
	witnesses := []int{1, 3, 50, 2, 1, 3, 1, 5, 1, 1, 8, 2}
	doc := map[string]any{}
	var paths []path
	for i, s := range scores {
		p := path{PathID: fmt.Sprintf("KubeSeek-%03d/p001", i+1), Scenario: fmt.Sprintf("KubeSeek-%03d", i+1), Name: "n", Witnesses: witnesses[i]}
		if s == nil {
			p.Impact = map[string]any{"score": nil, "reason": "scenario_not_in_impact_table"}
		} else {
			p.Impact = map[string]any{"score": s, "severity": "X"}
		}
		paths = append(paths, p)
	}
	doc["path_results"] = paths
	b, _ := json.Marshal(doc)
	file := filepath.Join(t.TempDir(), recommendFile)
	os.WriteFile(file, b, 0o600)

	var out bytes.Buffer
	a := &app{lang: "en"}
	if err := a.recSection(&out, recIn{file: file, limit: 10, shown: "DIR"}, nil, func(_, s string) string { return s }); err != nil {
		t.Fatal(err)
	}
	var order []string
	for _, l := range strings.Split(out.String(), "\n") {
		if f := strings.Fields(l); len(f) > 0 && strings.HasPrefix(f[0], "KubeSeek-") {
			order = append(order, strings.TrimSuffix(strings.TrimPrefix(f[0], "KubeSeek-"), "/p001"))
		}
	}
	// 9: 011 (8 witnesses), 002 006 (3 each, by id); 7: 008 (5), 004 012
	// (2 each); 5: 005 010; 4: 007; 2: 001 (009 and the ungraded 003, with
	// the most witnesses, are past 10)
	if got, want := strings.Join(order, " "), "011 002 006 008 004 012 005 010 007 001"; got != want {
		t.Errorf("paths shown: %s, want %s\n%s", got, want, out.String())
	}
	if !strings.Contains(out.String(), "... and 2 more paths: kubeseek report DIR") {
		t.Errorf("no pointer to the rest:\n%s", out.String())
	}
}

// TestRecommendUnclassified: candidates whose settings are not in the
// setting impact table (RISK unknown, setting_unclassified) show as not
// graded, apart from the ranks, not as undecided; the new RISK metrics have
// their own names.
func TestRecommendUnclassified(t *testing.T) {
	doc := `{"metric_catalog": [{"name": "risk.setting_score", "criterion": "RISK", "description": "d"}],
 "candidates": [{"key": "a", "family": "X"}, {"key": "b", "family": "Y"}],
 "path_results": [
  {"path_id": "KubeSeek-001/p001", "scenario_id": "KubeSeek-001", "scenario_name": "one", "candidate_keys": ["a"],
   "criteria": [{"criterion": "RISK", "ranked": [], "top_candidates": [], "unknown": [{"key": "a", "reason": "setting_unclassified"}],
     "selection_reason": {"status": "UNKNOWN"}}]},
  {"path_id": "KubeSeek-002/p001", "scenario_id": "KubeSeek-002", "scenario_name": "two", "candidate_keys": ["a", "b"],
   "criteria": [{"criterion": "RISK", "ranked": [["b"], ["c"]], "top_candidates": ["b"], "unknown": [{"key": "a", "reason": "setting_unclassified"}],
     "selection_reason": {"status": "UNIQUE_TOP", "deciding_metric": "setting_score"}}]}]}`
	file := filepath.Join(t.TempDir(), recommendFile)
	os.WriteFile(file, []byte(doc), 0o600)
	show := func(lang, criterion string) string {
		var out bytes.Buffer
		a := &app{lang: lang}
		if err := a.recSection(&out, recIn{file: file, criterion: criterion}, nil, func(_, s string) string { return s }); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	all := show("ko", "")
	if !strings.Contains(all, "등급 없음 (미분류 설정)") || strings.Contains(all, "판단 불가") {
		t.Errorf("unclassified shown as undecided:\n%s", all)
	}
	one := show("ko", "RISK")
	for _, want := range []string{"등급 없음 (미분류 설정)", "등급 없는 후보 1개 (미분류 설정)", "순위를 가른 지표: 없애는 설정의 최고 영향 점수"} {
		if !strings.Contains(one, want) {
			t.Errorf("no %q:\n%s", want, one)
		}
	}
	if en := show("en", "RISK"); !strings.Contains(en, "1 more not graded") {
		t.Errorf("English:\n%s", en)
	}
}

// TestRecommendTool runs the real action-recommendation (built from
// github.com/kubeseek-project/kubeseek/recommend, or KUBESEEK_RECOMMEND) on the report of scan DIR.
func TestRecommendTool(t *testing.T) {
	tool := os.Getenv(toolEnv[recommendTool])
	if tool == "" {
		tool = filepath.Join(t.TempDir(), recommendTool)
		if runtime.GOOS == "windows" {
			tool += ".exe"
		}
		gobin, err := exec.LookPath("go")
		if err != nil {
			gobin = filepath.Join(runtime.GOROOT(), "bin", "go")
		}
		if b, err := exec.Command(gobin, "build", "-o", tool, "github.com/kubeseek-project/kubeseek/recommend/cmd/action-recommendation").CombinedOutput(); err != nil {
			t.Skipf("cannot build %s (set %s): %v\n%s", recommendTool, toolEnv[recommendTool], err, b)
		}
	}
	out := filepath.Join(t.TempDir(), "out")
	r := runAppRec(t, "", tool, "scan", collected(t), "-o", out, "--scenario", recScenario, "--criterion", "risk")
	if r.code != exitOK || !exists(filepath.Join(out, recommendFile)) {
		t.Fatalf("scan with %s: exit %d\n%s", recommendTool, r.code, r.stderr)
	}
	if !strings.Contains(r.stdout, "by Highest risk first") || !strings.Contains(r.stdout, recScenario+"/p001") || strings.Contains(r.stderr, "Warning") {
		t.Errorf("scan with %s:\n%s\n%s", recommendTool, r.stdout, r.stderr)
	}
	// a criteria file that is JSON but not valid is refused before evaluating
	cf := filepath.Join(t.TempDir(), "criteria.json")
	os.WriteFile(cf, []byte(`{"format":"kubeseek.recommend.criteria.v1","criteria":[{"id":"x","kind":"sum"}]}`), 0o600)
	out = filepath.Join(t.TempDir(), "out")
	r = runAppRec(t, "", tool, "scan", collected(t), "-o", out, "--scenario", recScenario, "--criteria", cf)
	if r.code != exitUsage || exists(filepath.Join(out, reportFile)) || !strings.Contains(r.stderr, "is not valid") {
		t.Errorf("scan with an invalid criteria file: exit %d\n%s", r.code, r.stderr)
	}
}

// TestDefaultResultsDir: without -o, scan makes
// kubeseek-results/<cluster>-<time> and a second run the next free name.
func TestDefaultResultsDir(t *testing.T) {
	t.Chdir(t.TempDir())
	for _, want := range []string{"k8s-ns-ks-20261206-101500", "k8s-ns-ks-20261206-101500-2"} {
		r := runApp(t, "", "collect")
		if r.code != exitOK {
			t.Fatalf("collect: exit %d\n%s", r.code, r.stderr)
		}
		if !exists(filepath.Join(resultsBase, want, snapshotFile)) {
			t.Errorf("no %s/%s; stdout %q", want, snapshotFile, r.stdout)
		}
	}
}

func TestExitCodes(t *testing.T) {
	empty := t.TempDir()
	for _, c := range []struct {
		args []string
		want int
	}{
		{[]string{"bogus"}, exitUsage},
		{[]string{"scan", "--bogus"}, exitUsage},
		{[]string{"scan", "a", "b"}, exitUsage},
		{[]string{"scan", empty, "--probe-admission"}, exitUsage},
		{[]string{"scan", "--workers", "3"}, exitUsage},
		{[]string{"scan", "--detail", "brief"}, exitUsage},
		{[]string{"scan", "--scenario", "KubeSeek-999"}, exitUsage},
		{[]string{"scan", "--page-size", "0"}, exitUsage},
		{[]string{"analyze"}, exitUsage},
		{[]string{"report"}, exitUsage},
		{[]string{"report", empty, "--format", "pdf"}, exitUsage},
		{[]string{"report", empty, "--format", "connections"}, exitUsage},
		{[]string{"report", empty, "--format", "asff"}, exitUsage},
		{[]string{"report", empty, "--format", "asff", "--aws-account-id", "1234", "--aws-region", "ap-northeast-2",
			"--aws-product-arn", "arn:aws:securityhub:ap-northeast-2:123456789012:product/123456789012/default"}, exitUsage},
		{[]string{"report", empty, "--format", "ocsf", "--aws-region", "ap-northeast-2"}, exitUsage},
		{[]string{"report", empty, "--format", "csv", "--criterion", "risk"}, exitUsage},
		{[]string{"scenarios", "KubeSeek-999"}, exitUsage},
		{[]string{"scenarios", "show", "KubeSeek-999"}, exitUsage},
		{[]string{"scenarios", "--format", "yaml"}, exitUsage},
		{[]string{"scenarios", "a", "b"}, exitUsage},
		{[]string{"probe", "admission", empty, "--request-timeout", "0s"}, exitUsage},
		{[]string{"scan", empty}, exitRuntime},
		{[]string{"analyze", empty}, exitRuntime},
		{[]string{"report", empty}, exitRuntime},
		{[]string{"probe", "admission", empty}, exitRuntime},
		{[]string{"scan", "-o", filepath.Join(empty, "x")}, exitRuntime},
		{[]string{"scenarios", "bogus"}, exitUsage},
		{[]string{"probe", "bogus"}, exitUsage},
		{[]string{"version"}, exitOK},
		{nil, exitOK},
	} {
		if r := runApp(t, collectorFails, c.args...); r.code != c.want {
			t.Errorf("%v: exit %d, want %d\n%s", c.args, r.code, c.want, r.stderr)
		}
	}
	if r := runApp(t, collectorFails, "scan", "--detail", "brief"); !strings.Contains(r.stderr, "--detail") {
		t.Errorf("error names the scenario-engine flag: %s", r.stderr)
	}
}

// TestExcludeSelf: --exclude-self reaches kubeseek-collector collect, and is
// refused when scan evaluates a saved collection.
func TestExcludeSelf(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "c")
	if r := runApp(t, collectorExcludeSelf, "collect", "-o", dir, "--exclude-self"); r.code != exitOK {
		t.Fatalf("collect --exclude-self: exit %d\n%s", r.code, r.stderr)
	}
	if r := runApp(t, collectorExcludeSelf, "collect", "-o", filepath.Join(t.TempDir(), "d")); r.code == exitOK {
		t.Error("the fake collector was not asked to exclude")
	}
	if r := runApp(t, collectorOK, "scan", dir, "--exclude-self"); r.code != exitUsage {
		t.Errorf("scan DIR --exclude-self: exit %d, want %d", r.code, exitUsage)
	}
}

// TestErrorHints: cobra's and pflag's errors are reworded, with a
// suggestion for a typo and the next step.
func TestErrorHints(t *testing.T) {
	empty := t.TempDir()
	for _, c := range []struct {
		args []string
		want []string
	}{
		{[]string{"scna"}, []string{`unknown command "scna"`, "Did you mean:", "kubeseek scan"}},
		{[]string{"scenarios", "KubeSeek-99"}, []string{`unknown scenario "KubeSeek-99"`, "kubeseek scenarios"}},
		{[]string{"probe", "bogus"}, []string{`unknown command "bogus"`}},
		{[]string{"scan", "--fial-on-paths"}, []string{"unknown flag --fial-on-paths", "--fail-on-paths"}},
		{[]string{"scan", "-Q"}, []string{"unknown flag -Q", "kubeseek scan --help"}},
		{[]string{"scan", "--workers"}, []string{"--workers needs a value", "--workers N"}},
		{[]string{"scan", "--page-size", "abc"}, []string{`invalid value "abc" for --page-size: not a valid value`}},
		{[]string{"report", "a", "b"}, []string{"kubeseek report takes at most 1 argument(s), got 2", "Usage:", "kubeseek report [DIR|report.json]"}},
		{[]string{"report", empty}, []string{"kubeseek scan"}},
		{[]string{"report", filepath.Join(empty, "none")}, []string{"does not exist", "kubeseek-results/"}},
		{[]string{"scan", empty}, []string{"kubeseek collect -o " + empty}},
		{[]string{"scan", "--scenario", "KubeSeek-999"}, []string{"kubeseek scenarios"}},
	} {
		r := runApp(t, collectorFails, c.args...)
		if r.code == exitOK {
			t.Errorf("%v: exit 0", c.args)
		}
		for _, w := range c.want {
			if !strings.Contains(r.stderr, w) {
				t.Errorf("%v: stderr lacks %q:\n%s", c.args, w, r.stderr)
			}
		}
	}
}

func TestScenarios(t *testing.T) {
	r := runApp(t, "", "scenarios")
	if r.code != exitOK || !strings.Contains(r.stdout, scenario) || !strings.Contains(r.stdout, "64 scenarios · 402 paths") || !strings.Contains(r.stdout, "kubeseek scenarios <ID>") {
		t.Errorf("list: exit %d\n%s%s", r.code, r.stdout, r.stderr)
	}
	r = runApp(t, "", "scenarios", "KubeSeek-072")
	if r.code != exitOK || !strings.Contains(r.stdout, "Paths (7)") {
		t.Errorf("show 072: exit %d\n%s%s", r.code, r.stdout, r.stderr)
	}
	r = runApp(t, "", "scenarios", "KubeSeek-073")
	if r.code != exitOK || !strings.Contains(r.stdout, "Paths (6)") {
		t.Errorf("show 073: exit %d\n%s%s", r.code, r.stdout, r.stderr)
	}
	r = runApp(t, "", "scenarios", "KubeSeek-074")
	if r.code != exitOK || !strings.Contains(r.stdout, "Paths (4)") {
		t.Errorf("show 074: exit %d\n%s%s", r.code, r.stdout, r.stderr)
	}
	r = runApp(t, "", "scenarios")
	// the paths scan evaluates only: 049 has 80, 26 in the default selection
	if !regexp.MustCompile(`(?m)^KubeSeek-049 +26 `).MatchString(r.stdout) || strings.Contains(r.stdout, "DEFAULT") {
		t.Errorf("list: not the evaluated paths\n%s", r.stdout)
	}
	r = runApp(t, "", "scenarios", "KubeSeek-049")
	if !strings.Contains(r.stdout, "Paths (26)") || strings.Contains(r.stdout, "not in the default selection") {
		t.Errorf("show 049: not the evaluated paths\n%s", r.stdout)
	}
	if r := runApp(t, "", "scenarios", "--format", "json"); r.code != exitOK || !strings.Contains(r.stdout, "kubeseek.scenario-catalog.v1") {
		t.Errorf("list --format json: exit %d", r.code)
	}
	if r := runApp(t, "", "scenarios", strings.ToLower(scenario)); r.code != exitOK || !strings.Contains(r.stdout, "builtin:"+scenario) {
		t.Errorf("show: exit %d\n%s%s", r.code, r.stdout, r.stderr)
	}
	if r := runApp(t, "", "scenarios", scenario, "--format", "json"); r.code != exitOK || !strings.Contains(r.stdout, `"definition_ref"`) {
		t.Errorf("show --format json: exit %d\n%s", r.code, r.stderr)
	}
	// the former subcommands, hidden
	if r := runApp(t, "", "scenarios", "list"); r.code != exitOK || !strings.Contains(r.stdout, scenario) {
		t.Errorf("scenarios list: exit %d\n%s", r.code, r.stderr)
	}
	if r := runApp(t, "", "scenarios", "show", scenario); r.code != exitOK || !strings.Contains(r.stdout, "builtin:"+scenario) {
		t.Errorf("scenarios show: exit %d\n%s", r.code, r.stderr)
	}
	r = runApp(t, "", "scenarios", "new", "--id", "KubeSeek-901")
	if r.code != exitOK || !strings.Contains(r.stdout, "KubeSeek-901") {
		t.Errorf("new: exit %d\n%s%s", r.code, r.stdout, r.stderr)
	}
	// the skeleton registers as a user scenario
	sdir := t.TempDir()
	if err := os.WriteFile(filepath.Join(sdir, "KubeSeek-901.yaml"), []byte(r.stdout), 0o644); err != nil {
		t.Fatal(err)
	}
	if r := runApp(t, "", "scenarios", "KubeSeek-901", "--scenarios-dir", sdir); r.code != exitOK {
		t.Errorf("show user scenario: exit %d\n%s", r.code, r.stderr)
	}
}

// TestTimeout: the evaluation has no time limit unless --timeout is given
// (scenario-engine's own 30s is never used), and a timeout suggests twice
// as long, at least 10m.
func TestTimeout(t *testing.T) {
	for _, c := range []struct {
		args []string
		want string
	}{
		{nil, "--timeout " + noLimit},
		{[]string{"--timeout", "0"}, "--timeout " + noLimit},
		{[]string{"--timeout", "0s"}, "--timeout " + noLimit},
		{[]string{"--timeout", "90s", "--detail", "full"}, "--timeout 90s --report-format full"},
	} {
		a := &app{lang: "en"}
		fs := pflag.NewFlagSet("x", pflag.ContinueOnError)
		a.addOptions(fs, engineRun)
		if err := fs.Parse(c.args); err != nil {
			t.Fatal(err)
		}
		if err := checkRun(fs); err != nil {
			t.Errorf("%v: %v", c.args, err)
		}
		if got := strings.Join(toolArgs(fs, engineRun), " "); got != c.want {
			t.Errorf("%v: %q, want %q", c.args, got, c.want)
		}
	}
	if r := runApp(t, "", "scan", "--timeout", "-1s"); r.code != exitUsage {
		t.Errorf("negative --timeout: exit %d", r.code)
	}
	for in, want := range map[string]string{"1ns": "10m", "5m": "10m", "8m": "16m", "45m": "1h30m", "1h": "2h"} {
		if got := moreTime(in); got != want {
			t.Errorf("moreTime(%s) = %s, want %s", in, got, want)
		}
	}
}

func TestSummaryParts(t *testing.T) {
	a := &app{lang: "ko"}
	for in, want := range map[string]string{
		"network_policy_extension_not_collected:policy.networking.k8s.io/ClusterNetworkPolicy": "네트워크 정책 확장을 수집하지 못함 (ClusterNetworkPolicy)",
		"container_user_not_observed": "컨테이너 실행 사용자가 안 보임",
		"some_new_code:x":             "판정에 필요한 정보가 모자람",
		"authentication_unresolved:serviceaccount_carrier_not_observed": "인증 방식을 확정하지 못함 (ServiceAccount 토큰을 가진 Pod가 안 보임)",
		"declared_link_source_unresolved:$s02.outputs.execution":        "앞 단계 결과를 확정하지 못함",
	} {
		if got := a.whyLabel(in); got != want {
			t.Errorf("whyLabel(%s) = %q, want %q", in, got, want)
		}
	}
	d := &digestDoc{Names: map[string]struct{ Kind, Namespace, Name string }{
		"u1": {"Pod", "app", "web"}, "n1": {"Node", "", "cp"},
	}}
	for _, c := range []struct {
		ref  map[string]any
		want string
	}{
		{map[string]any{"kind": "PodContainer", "uid": "u1", "container": "c"}, "Pod app/web (c)"},
		{map[string]any{"kind": "HostFile", "node_uid": "n1", "path": "/etc/x"}, "노드 cp의 /etc/x"},
		{map[string]any{"kind": "Secret", "uid": "0123456789"}, "Secret uid:01234567"},
		{map[string]any{"kind": "Receiver", "name": "r", "port": map[string]any{}}, "외부 수신기 r"},
		{map[string]any{"kind": "Node", "uid": "n1"}, "노드 cp"},
		{map[string]any{"kind": "ExternalNetworkStart"}, "클러스터 외부"},
	} {
		if got := a.objText(d, c.ref); got != c.want {
			t.Errorf("objText(%v) = %q, want %q", c.ref, got, c.want)
		}
	}
	if f, r := bar(1, 382, 30); cellWidth(f+r) != 30 || f != "█" {
		t.Errorf("bar: %q%q", f, r)
	}
}

// TestSummarySelf: connections from KubeSeek's own identity are tagged and
// listed after the others, and the notes say how KubeSeek's own objects
// were handled.
func TestSummarySelf(t *testing.T) {
	a := &app{lang: "ko"}
	d := &digestDoc{Names: map[string]struct{ Kind, Namespace, Name string }{
		"self": {"Pod", "kubeseek", "kubeseek-scan-x"}, "app": {"Pod", "shop", "app"}, "db": {"Secret", "shop", "db"}}}
	d.Self = &digestSelf{Namespace: "kubeseek", ServiceAccount: "kubeseek", Handling: "marked", Connections: 1}
	target := map[string]any{"kind": "Secret", "uid": "db"}
	d.Paths = []digestPath{{Scenario: "KubeSeek-015", Name: "Secret", Path: "p001", Value: "TRUE", Connections: []digestConn{
		{Effect: "SECRET_READ", Source: map[string]any{"kind": "Pod", "uid": "self"}, Target: target, Self: true},
		{Effect: "SECRET_READ", Source: map[string]any{"kind": "Pod", "uid": "app"}, Target: target},
	}}}
	var buf bytes.Buffer
	if _, err := a.writeSummary(&buf, d, summaryIn{shown: "r"}); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	app, self := strings.Index(out, "Pod shop/app"), strings.Index(out, "Pod kubeseek/kubeseek-scan-x")
	if app < 0 || self < app {
		t.Errorf("the self connection must come after the others:\n%s", out)
	}
	if !strings.Contains(out[self:], "[KubeSeek 자신]") || strings.Contains(out[:self], "[KubeSeek 자신]") {
		t.Errorf("only the self connection carries the tag:\n%s", out)
	}
	if !strings.Contains(out, "연결 1개는 KubeSeek 자신의 권한(ServiceAccount kubeseek/kubeseek)") {
		t.Errorf("notes lack the self line:\n%s", out)
	}

	// The engine counts every connection of every path, the same one many
	// times (19 for one kind); the notes count the different tagged
	// lines the summary shows (2).
	saved := d.Paths
	d.Names["sa"] = struct{ Kind, Namespace, Name string }{"ServiceAccount", "kubeseek", "kubeseek"}
	fromPod := digestConn{Effect: "SECRET_READ", Source: map[string]any{"kind": "Pod", "uid": "self"}, Target: target, Self: true}
	many := []digestConn{}
	for range 18 {
		many = append(many, fromPod)
	}
	d.Self.Connections = 19
	d.Paths = []digestPath{
		{Scenario: "KubeSeek-018", Name: "SA", Path: "p001", Value: "TRUE", Connections: []digestConn{
			{Effect: "SECRET_READ", Source: map[string]any{"kind": "ServiceAccount", "uid": "sa"}, Target: target, Self: true}}},
		{Scenario: "KubeSeek-043", Name: "Static Pod", Path: "p001", Value: "TRUE", Connections: many},
		{Scenario: "KubeSeek-015", Name: "Secret", Path: "p001", Value: "TRUE", Connections: []digestConn{fromPod}},
	}
	buf.Reset()
	if _, err := a.writeSummary(&buf, d, summaryIn{shown: "r"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "연결 2개는 KubeSeek 자신의 권한") {
		t.Errorf("notes must count the different tagged lines (2):\n%s", buf.String())
	}
	// --only leaves no tagged line: the notes say nothing of them rather
	// than that there are none.
	buf.Reset()
	if _, err := a.writeSummary(&buf, d, summaryIn{shown: "r", only: []string{"KubeSeek-999"}}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), "ServiceAccount kubeseek/kubeseek") {
		t.Errorf("no tagged line shown, no self line in the notes:\n%s", buf.String())
	}
	d.Paths = saved

	d.Self.Handling, d.Self.Connections, d.Self.Excluded = "excluded", 0, map[string]int64{"Pod": 1, "ClusterRoleBinding": 1}
	buf.Reset()
	if _, err := a.writeSummary(&buf, d, summaryIn{shown: "r"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "수집에서 뺐습니다(ClusterRoleBinding 1, Pod 1)") {
		t.Errorf("notes lack the exclusion:\n%s", buf.String())
	}
}

// TestSummaryRisk: with an action recommendation the scenarios that hold
// go by their highest path risk (ungraded last, then by id) and a
// scenario's riskiest path is shown first; without one, by scenario id.
func TestSummaryRisk(t *testing.T) {
	a := &app{lang: "ko"}
	d := &digestDoc{Names: map[string]struct{ Kind, Namespace, Name string }{
		"low": {"Pod", "shop", "low"}, "high": {"Pod", "shop", "high"}, "db": {"Secret", "shop", "db"}}}
	conn := func(src string) []digestConn {
		return []digestConn{{Effect: "SECRET_READ", Source: map[string]any{"kind": "Pod", "uid": src}, Target: map[string]any{"kind": "Secret", "uid": "db"}}}
	}
	d.Paths = []digestPath{
		{Scenario: "KubeSeek-001", Name: "a", Path: "p001", Value: "TRUE", Connections: conn("low")},
		{Scenario: "KubeSeek-002", Name: "b", Path: "p001", Value: "TRUE", Connections: conn("low")},
		{Scenario: "KubeSeek-002", Name: "b", Path: "p002", Value: "TRUE", Connections: conn("high")},
		{Scenario: "KubeSeek-003", Name: "c", Path: "p001", Value: "TRUE", Connections: conn("low")},
		{Scenario: "KubeSeek-004", Name: "d", Path: "p001", Value: "FALSE"},
	}
	score := func(n int) map[string]any { return map[string]any{"score": n, "basis": "IMPACT_X_LIKELIHOOD"} }
	doc := map[string]any{"path_results": []map[string]any{
		{"path_id": "KubeSeek-001/p001", "scenario_id": "KubeSeek-001", "risk": score(35)},
		{"path_id": "KubeSeek-002/p001", "scenario_id": "KubeSeek-002", "risk": score(20)},
		{"path_id": "KubeSeek-002/p002", "scenario_id": "KubeSeek-002", "risk": score(72)},
		{"path_id": "KubeSeek-003/p001", "scenario_id": "KubeSeek-003", "risk": map[string]any{"score": nil}},
	}}
	b, _ := json.Marshal(doc)
	file := filepath.Join(t.TempDir(), recommendFile)
	os.WriteFile(file, b, 0o600)

	section := func(in summaryIn) string {
		t.Helper()
		var buf bytes.Buffer
		if _, err := a.writeSummary(&buf, d, in); err != nil {
			t.Fatal(err)
		}
		out := buf.String()
		i := strings.Index(out, "성립한 공격 경로")
		j := strings.Index(out, "조치 추천")
		if j < 0 {
			j = strings.Index(out, "참고")
		}
		if i < 0 || j < i {
			t.Fatalf("no paths that hold:\n%s", out)
		}
		return out[i:j]
	}
	order := func(s string, ids ...string) bool {
		last := -1
		for _, id := range ids {
			k := strings.Index(s, id)
			if k <= last {
				return false
			}
			last = k
		}
		return true
	}

	got := section(summaryIn{shown: "r", rec: recIn{file: file}})
	if !order(got, "KubeSeek-002", "KubeSeek-001", "KubeSeek-003") || strings.Contains(got, "KubeSeek-004") {
		t.Errorf("scenarios not by highest risk:\n%s", got)
	}
	for _, want := range []string{"위험도 높은 순", "최고 위험도 72", "최고 위험도 35", "위험도 등급 없음"} {
		if !strings.Contains(got, want) {
			t.Errorf("lacks %q:\n%s", want, got)
		}
	}
	if !order(got, "Pod shop/high", "Pod shop/low") {
		t.Errorf("the riskiest path of a scenario is not first:\n%s", got)
	}

	got = section(summaryIn{shown: "r"})
	if !order(got, "KubeSeek-001", "KubeSeek-002", "KubeSeek-003") || strings.Contains(got, "위험도") {
		t.Errorf("without a recommendation, not by scenario id:\n%s", got)
	}
}

func TestCellWidth(t *testing.T) {
	if got := cellWidth(paint(true, cRed, "성립")); got != 4 {
		t.Errorf("cellWidth of a colored cell = %d, want 4", got)
	}
	for s, want := range map[string]int{"ID": 2, "경로": 4, "Secret 값 접근": 14, "→": 1} {
		if got := cellWidth(s); got != want {
			t.Errorf("cellWidth(%q) = %d, want %d", s, got, want)
		}
	}
	var b bytes.Buffer
	tb := &table{right: map[int]bool{1: true}}
	tb.add("ID", "경로", "이름")
	tb.add("KubeSeek-001", "12", "역할 변경")
	tb.print(&b, "")
	lines := strings.Split(strings.TrimSpace(b.String()), "\n")
	if cellWidth(lines[0][:strings.Index(lines[0], "이름")]) != cellWidth(lines[1][:strings.Index(lines[1], "역할")]) {
		t.Errorf("columns not aligned:\n%s", b.String())
	}
}

// TestStart: kubeseek alone is a short screen, not the help; other words
// are still unknown commands.
func TestStart(t *testing.T) {
	r := runApp(t, "")
	want := []string{"Find Kubernetes attack paths", "Get started:", "kubeseek scan ", "kubeseek report DIR ", "kubeseek scenarios ", "All commands and flags: kubeseek --help"}
	for _, w := range want {
		if !strings.Contains(r.stdout, w) {
			t.Errorf("start screen lacks %q:\n%s", w, r.stdout)
		}
	}
	if n := strings.Count(r.stdout, "\n"); r.code != exitOK || n > 10 || strings.Contains(r.stdout, "Scan commands:") {
		t.Errorf("start screen: exit %d, %d lines:\n%s", r.code, n, r.stdout)
	}
	if r := runApp(t, "", "scna"); r.code != exitUsage || !strings.Contains(r.stderr, "scan") {
		t.Errorf("kubeseek scna: exit %d\n%s", r.code, r.stderr)
	}
}

func TestRootHelp(t *testing.T) {
	r := runApp(t, "", "--help")
	scan, other := strings.Index(r.stdout, "Scan commands:"), strings.Index(r.stdout, "Other commands:")
	if r.code != exitOK || scan < 0 || other < scan || !strings.Contains(r.stdout, "kubeseek <command> [flags]") {
		t.Fatalf("root help:\n%s", r.stdout)
	}
	for _, c := range []string{"scan", "collect", "report", "scenarios", "version", "completion", "help"} {
		if !strings.Contains(r.stdout, "\n  "+c+" ") {
			t.Errorf("root help lacks %s", c)
		}
	}
	for _, c := range []string{"debug", "analyze", "probe"} {
		if strings.Contains(r.stdout, "\n  "+c+" ") {
			t.Errorf("root help shows the hidden %s command", c)
		}
	}
	if r := runApp(t, "", "scenarios", "--help"); !strings.Contains(r.stdout, "kubeseek scenarios [ID] [flags]") || strings.Contains(r.stdout, "\n  new ") {
		t.Errorf("scenarios --help:\n%s", r.stdout)
	}
}

func TestHelpGroups(t *testing.T) {
	r := runApp(t, "", "scan", "--help")
	adv := strings.Index(r.stdout, "Advanced flags:")
	if r.code != exitOK || adv < 0 {
		t.Fatalf("scan --help: exit %d\n%s", r.code, r.stdout)
	}
	basic, advanced := r.stdout[:adv], r.stdout[adv:]
	for _, f := range []string{"--context", "--timeout", "--html", "--fail-on-paths", "--scenario ", "--output"} {
		if !strings.Contains(basic, f) {
			t.Errorf("basic flags lack %s", f)
		}
	}
	for _, f := range []string{"--request-timeout", "--page-size", "--allow-insecure-tls", "--exclude-self", "--probe-admission", "--scenarios-dir"} {
		if !strings.Contains(advanced, f) {
			t.Errorf("advanced flags lack %s", f)
		}
	}
	for _, f := range []string{"--search", "--native-registry", "--execution-kind", "--analysis", "--progress-json",
		"--models", "--selection", "--detail", "--workers", "--max-candidates", "--input-limit-scale", "--controller-catalog"} {
		if strings.Contains(r.stdout, f) {
			t.Errorf("help shows %s", f)
		}
	}
}

// TestProgress: the evaluation and collection progress on a terminal that
// takes cursor movement, from engine and collector events and the
// engine's progress log.
func TestProgress(t *testing.T) {
	var errb bytes.Buffer
	a := &app{lang: "ko", stderr: &errb, tty: true, vt: true, cols: func() int { return 120 }}
	log := filepath.Join(t.TempDir(), "report.json.progress.jsonl")
	ev := newEvalProgress(a, log)
	st := a.newSteps(3, false)
	st.n = 1
	st.begin("step_eval")
	st.show(ev.render)
	if got := strings.Join(ev.render(time.Second), "\n"); !strings.Contains(got, "입력 읽는 중") {
		t.Errorf("before run_started: %q", got)
	}
	for _, l := range []string{
		`{"phase":"run_started","completed_paths":0,"total_paths":40}`,
		`{"phase":"path_started","definition_ref":"builtin:KubeSeek-016","path_id":"p038","completed_paths":0,"total_paths":40}`,
		`{"phase":"path_started","definition_ref":"user:KubeSeek-900:user","path_id":"p001","completed_paths":0,"total_paths":40}`,
		`{"phase":"path_completed","definition_ref":"user:KubeSeek-900:user","path_id":"p001","completed_paths":20,"total_paths":40}`,
	} {
		if !ev.event(l) {
			t.Fatalf("not an event: %s", l)
		}
	}
	if ev.event("not json") {
		t.Error("a plain line taken as an event")
	}
	// the log grows in pieces; a line cut in the middle waits for its end
	body := `{"phase":"path_completed","path":{"result":{"value":true}}}` + "\n" +
		`{"phase":"path_completed","path":{"result":{"value":"UNKNOWN"}}}` + "\n" + `{"phase":"path_comp`
	if err := os.WriteFile(log, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	ev.readLog()
	f, _ := os.OpenFile(log, os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString(`leted","path":{"result":{"value":true}}}` + "\n")
	f.Close()
	ev.readLog()
	rows := ev.render(10 * time.Second)
	got := strings.Join(rows, "\n")
	for _, want := range []string{"░  완료 경로 20 · 남은 경로 20 · 10s", "지금까지 성립 2 · 판단 불가 1", "가장 오래 도는 경로 KubeSeek-016 p038"} {
		if !strings.Contains(got, want) {
			t.Errorf("render lacks %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "남음") || strings.Contains(got, "%") {
		t.Errorf("no time estimate and no percentage:\n%s", got)
	}
	st.mu.Lock()
	st.drawLocked() // two lines
	st.drawLocked() // redrawn over them
	st.mu.Unlock()
	st.done("경로 40개 (12s)")
	out := errb.String()
	final := out[strings.LastIndex(out, "\r\x1b[1A"):]
	if !strings.Contains(final, "판정    경로 40개 (12s)\n\x1b[2K") || !strings.HasSuffix(out, "\n") {
		t.Errorf("drawing:\n%q", out)
	}

	cp := &collectProgress{a: a}
	if !cp.event(`{"phase":"collecting","done":3,"total":52,"kind":"Pod","objects":120}`) || cp.event("kubeseek-collector: x") {
		t.Error("collector events")
	}
	if got := strings.Join(cp.render(4*time.Second), "\n"); !strings.Contains(got, "수집 항목 3/52 · 4s") || !strings.Contains(got, "Pod 읽는 중 · 지금까지 오브젝트 120개") {
		t.Errorf("collect render: %q", got)
	}
}

func TestCut(t *testing.T) {
	s := paint(true, cRed, "가나다라마바사")
	if got := cut(s, 7); cellWidth(got) > 7 || !strings.HasSuffix(got, "…\x1b[0m") {
		t.Errorf("cut: %q (%d)", got, cellWidth(got))
	}
	if cut("abc", 10) != "abc" {
		t.Error("cut a short line")
	}
}
