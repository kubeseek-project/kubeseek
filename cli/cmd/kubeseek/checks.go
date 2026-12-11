package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/kubeseek-project/kubeseek/contracts/checks"
)

// The posture checks (cli-design 3-12): scenario-engine check judges and
// writes checks.json; kubeseek reads, counts, filters and shows it.

const checksFile = "checks.json"

// checkFrameworks are the frameworks whose control results scan keeps.
var checkFrameworks = []string{"isms-p", "nist-800-53"}

// severities in gate order, highest first.
var severities = []string{"high", "medium", "low"}

func sevRank(s string) int {
	for i, v := range severities {
		if strings.EqualFold(s, v) {
			return len(severities) - i
		}
	}
	return 0
}

// runChecks runs `scenario-engine check` on the inputs of a scan and writes
// checks.json into out. A failure is a warning (warn): the paths and the
// summary stay. err is an interruption only.
func (a *app) runChecks(snapshot, supplement, report, out string) (res *checks.Results, warn string, err error) {
	if p, err := a.toolPath(engineTool); err != nil || !exists(p) {
		exe := engineTool
		if runtime.GOOS == "windows" {
			exe += ".exe"
		}
		return nil, a.tf("w_chk_missing", exe, toolEnv[engineTool]), nil
	}
	path := filepath.Join(out, checksFile)
	err = a.runTool(&toolRun{tool: engineTool, args: checkArgs(snapshot, supplement, report, path)})
	if err != nil {
		if a.ctx.Err() != nil {
			return nil, "", err
		}
		var te *toolError
		switch {
		case !errors.As(err, &te):
			return nil, a.tf("w_chk_failed", err), nil
		case te.code == 2:
			return nil, a.tf("w_chk_input", te.msg), nil
		}
		return nil, a.tf("w_chk_defect", te.code, te.msg), nil
	}
	res, err = readChecks(path)
	if err != nil {
		os.Remove(path) // a file kubeseek cannot read is no result
		return nil, a.tf("w_chk_failed", err), nil
	}
	return res, "", nil
}

func checkArgs(snapshot, supplement, report, out string) []string {
	args := []string{"check", "--snapshot", snapshot}
	if supplement != "" {
		args = append(args, "--supplement", supplement)
	}
	if report != "" {
		args = append(args, "--report", report)
	}
	return append(args, "--frameworks", strings.Join(checkFrameworks, ","), "--out", out)
}

func readChecks(path string) (*checks.Results, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return checks.Parse(b)
}

// chkView is a checks.json read next to its report and bound to it.
type chkView struct {
	res *checks.Results
	raw []byte
	// paths: the path links are from this folder's report.json
	paths bool
}

// errNoChecks: the results directory has no checks.json.
var errNoChecks = errors.New("no checks.json")

// loadChecks reads dir's checks.json and checks it against report.json
// (cli-design 3-12, 6): another format or another snapshot is an error,
// another report hides the path links only.
func (a *app) loadChecks(dir string) (*chkView, error) {
	path := filepath.Join(dir, checksFile)
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, errNoChecks
	}
	if err != nil {
		return nil, err
	}
	var head struct {
		Schema any `json:"schema"`
	}
	if json.Unmarshal(raw, &head) == nil && head.Schema != checks.Format {
		return nil, errors.New(a.tf("e_checks_schema", path, fmt.Sprint(head.Schema)))
	}
	res, err := checks.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("%s: %v", path, err)
	}
	b, err := readBinding(filepath.Join(dir, reportFile))
	if err != nil {
		return nil, err
	}
	if b.Snapshot != res.SnapshotSHA256 || !sameRef(b.Supplement, res.SupplementSHA256) {
		return nil, errors.New(a.tf("e_checks_mismatch", dir))
	}
	return &chkView{res: res, raw: raw, paths: res.ReportSHA256 != nil && *res.ReportSHA256 == b.file}, nil
}

func sameRef(a, b *string) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

// binding is what a report says it was made from, and the SHA-256 of its
// file.
type binding struct {
	Snapshot   string  `json:"snapshot_sha256"`
	Supplement *string `json:"supplement_sha256"`
	file       string
}

func readBinding(report string) (binding, error) {
	var b binding
	f, err := os.Open(report)
	if err != nil {
		return b, err
	}
	defer f.Close()
	h := sha256.New()
	if err := json.NewDecoder(io.TeeReader(f, h)).Decode(&b); err != nil {
		return b, fmt.Errorf("%s: %v", report, err)
	}
	if _, err := io.Copy(h, f); err != nil { // anything after the document
		return b, err
	}
	b.file = hex.EncodeToString(h.Sum(nil))
	return b, nil
}

// ---- counting ----

// chkRow is one check as the screen counts it: its objects after the
// filters, the result they give, and the failing objects shown first.
type chkRow struct {
	c       *checks.Check
	objects []checks.Object
	result  string
	counts  checks.ObjectTally
	// shown failing objects (node infrastructure ones apart unless
	// --include-infra), and of them the ones whose paths hold
	failShown, infraFail int
	hasPath              bool
}

// rowOf counts check c with objects objs (the check's own, or those a
// filter left).
func rowOf(c *checks.Check, objs []checks.Object, result string, includeInfra, paths bool) *chkRow {
	r := &chkRow{c: c, objects: objs, result: result}
	for _, o := range objs {
		switch o.Result {
		case checks.Pass:
			r.counts.Pass++
		case checks.Fail:
			r.counts.Fail++
			if o.Infrastructure != nil && !includeInfra {
				r.infraFail++
				continue
			}
			r.failShown++
			if paths && len(o.Paths) > 0 {
				r.hasPath = true
			}
		case checks.Unknown:
			r.counts.Unknown++
		}
	}
	return r
}

// sortRows: failing first, then unknown, pass, not applicable; among
// failing ones those with a path that holds, then by severity, by failing
// objects and by id (cli-design 3-12, 2).
func sortRows(rows []*chkRow) {
	order := map[string]int{checks.Fail: 0, checks.Unknown: 1, checks.Pass: 2, checks.NotApplicable: 3}
	sort.SliceStable(rows, func(i, j int) bool {
		p, q := rows[i], rows[j]
		if order[p.result] != order[q.result] {
			return order[p.result] < order[q.result]
		}
		if p.hasPath != q.hasPath {
			return p.hasPath
		}
		if sevRank(p.c.Severity) != sevRank(q.c.Severity) {
			return sevRank(p.c.Severity) > sevRank(q.c.Severity)
		}
		if p.failShown != q.failShown {
			return p.failShown > q.failShown
		}
		return p.c.ID < q.c.ID
	})
}

// chkTally counts checks and objects by result.
type chkTally struct {
	checks  checks.CheckTally
	objects checks.ObjectTally
}

func tally(rows []*chkRow) chkTally {
	var t chkTally
	for _, r := range rows {
		switch r.result {
		case checks.Pass:
			t.checks.Pass++
		case checks.Fail:
			t.checks.Fail++
		case checks.Unknown:
			t.checks.Unknown++
		case checks.NotApplicable:
			t.checks.NotApplicable++
		}
		t.objects.Pass += r.counts.Pass
		t.objects.Fail += r.counts.Fail
		t.objects.Unknown += r.counts.Unknown
	}
	return t
}

// pct is n of d in whole percent, rounded down so one failure never shows
// 100%; — when d is 0.
func pct(n, d int) string {
	if d == 0 {
		return "—"
	}
	return fmt.Sprintf("%d%%", n*100/d)
}

// passRate is pass ÷ (pass + fail); coverage is (pass + fail) ÷ (pass +
// fail + unknown). Not applicable counts in neither.
func passRate(pass, fail int) (string, int, int) { return pct(pass, pass+fail), pass, pass + fail }
func coverage(pass, fail, unknown int) (string, int, int) {
	return pct(pass+fail, pass+fail+unknown), pass + fail, pass + fail + unknown
}

// rows are the checks of a result as they are.
func (v *chkView) rows(includeInfra bool) []*chkRow {
	var out []*chkRow
	for i := range v.res.Checks {
		c := &v.res.Checks[i]
		out = append(out, rowOf(c, c.Objects, c.Result, includeInfra, v.paths))
	}
	return out
}

// ---- text ----

func (a *app) resultLabel(r string) string {
	switch r {
	case checks.Pass:
		return a.t("chk_res_pass")
	case checks.Fail:
		return a.t("chk_res_fail")
	case checks.Unknown:
		return a.t("chk_res_unknown")
	case checks.NotApplicable:
		return a.t("chk_res_na")
	case checks.NotAssessed:
		return a.t("chk_res_not_assessed")
	}
	return r
}

func resultColor(r string) string {
	switch r {
	case checks.Fail:
		return cRed
	case checks.Unknown:
		return cYellow
	case checks.Pass:
		return cGreen
	}
	return cDim
}

func (a *app) reasonLabel(v *chkView, code *string) string {
	if code == nil {
		return ""
	}
	if t, ok := v.res.Labels.Reasons[*code]; ok {
		if s := t.Pick(a.lang); s != "" {
			return s
		}
	}
	return a.tf("chk_why_code", *code)
}

func (a *app) title(c *checks.Check) string {
	if s := c.Title.Pick(a.lang); s != "" {
		return s
	}
	return c.ID
}

// chkIn is the posture check block of a summary.
type chkIn struct {
	view  *chkView
	note  string // a line for the notes instead of the block (no checks.json, another snapshot)
	infra bool   // --include-infra
}

// summaryChecks loads the checks of a summary: a missing or unreadable
// checks.json is a note, not an error.
func (a *app) summaryChecks(dir string, includeInfra bool) chkIn {
	v, err := a.loadChecks(dir)
	switch {
	case errors.Is(err, errNoChecks):
		return chkIn{note: a.t("chk_missing"), infra: includeInfra}
	case err != nil:
		return chkIn{note: err.Error(), infra: includeInfra}
	}
	return chkIn{view: v, infra: includeInfra}
}

// writeChecksBlock is the posture check block of the summary:
//
//	설정 점검
//	  실패 12개 · 판단 불가 3개 · 통과율 78% (판정 범위 95%)
//	  HIGH    pod.privileged   특권 컨테이너   객체 3개   경로 있음
//	  ... 외 실패 점검 7개
func (a *app) writeChecksBlock(w io.Writer, in chkIn, c func(string, string) string) {
	v := in.view
	rows := v.rows(in.infra)
	t := tally(rows)
	sortRows(rows)
	rate, _, _ := passRate(t.checks.Pass, t.checks.Fail)
	cov, _, _ := coverage(t.checks.Pass, t.checks.Fail, t.checks.Unknown)
	fmt.Fprintln(w)
	fmt.Fprintln(w, c(cBold, a.t("chk_title")))
	fmt.Fprintln(w, "  "+a.tf("chk_line", t.checks.Fail, t.checks.Unknown, rate, cov))
	var failing []*chkRow
	infraObjs, infraChecks := 0, 0
	for _, r := range rows {
		if r.infraFail > 0 {
			infraObjs += r.infraFail
			infraChecks++
		}
		if r.result == checks.Fail && r.failShown > 0 {
			failing = append(failing, r)
		}
	}
	if len(failing) == 0 {
		fmt.Fprintln(w, "  "+c(cGreen, a.t("chk_none_fail")))
	}
	const shown = 5
	tb := &table{}
	for i, r := range failing {
		if i == shown {
			break
		}
		path := ""
		if r.hasPath {
			path = c(cRed, a.t("chk_path_tag"))
		}
		tb.add(c(cRed, strings.ToUpper(r.c.Severity)), r.c.ID, a.title(r.c), c(cDim, a.tf("chk_objects_n", r.failShown)), path)
	}
	tb.print(w, "  ")
	if len(failing) > shown {
		fmt.Fprintln(w, "  "+c(cDim, a.tf("chk_more", len(failing)-shown)))
	}
	if infraObjs > 0 && !in.infra {
		fmt.Fprintln(w, "  "+c(cDim, a.tf("chk_infra_left", infraObjs, infraChecks)))
	}
}

// ---- gate ----

// checkGate counts the failing objects of checks of severity level or
// higher (every object: what the screen sets apart still counts) and the
// unknown checks the gate leaves out (C4).
func checkGate(res *checks.Results, level string) (failing, unknown int) {
	min := sevRank(level)
	for _, c := range res.Checks {
		if sevRank(c.Severity) < min {
			continue
		}
		failing += c.Counts.Fail
		if c.Result == checks.Unknown {
			unknown++
		}
	}
	return failing, unknown
}

func validSeverity(s string) bool {
	for _, v := range severities {
		if strings.EqualFold(s, v) {
			return true
		}
	}
	return false
}
