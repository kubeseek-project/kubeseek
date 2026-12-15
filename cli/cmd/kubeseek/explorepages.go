package main

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/charmbracelet/x/ansi"
	"github.com/kubeseek-project/kubeseek/contracts/checks"
	"github.com/kubeseek-project/kubeseek/contracts/exceptions"
)

// The pages of the result screen (explore.go), made from a results
// directory with the writers of the text output: the root (counts, fixes
// first, where to go), the fix, path, check and asset lists and details,
// the HTML report and the export questions.

func init() {
	for k, v := range explorePageMessages {
		messages[k] = v
	}
}

var explorePageMessages = map[string][2]string{
	"x_title":         {"KubeSeek results", "KubeSeek 결과"},
	"x_head_hold":     {"attack paths hold: %d", "성립한 공격 경로 %d개"},
	"x_chk_fail":      {"failing %d", "취약 %d"},
	"x_chk_unknown":   {"undetermined %d", "판단 불가 %d"},
	"x_chk_pass":      {"passing %d", "양호 %d"},
	"x_chk_na":        {"not applicable %d", "해당 없음 %d"},
	"x_sev_first":     {"highest severity first · failing/all objects", "등급 높은 순 · 취약 객체/전체"},
	"x_by_reason":     {"by reason", "이유별"},
	"x_chk_no_reason": {"reason not given", "이유 없음"},
	"x_d_check":       {"Enter: the failing objects and how to fix them", "Enter: 취약한 객체와 조치"},
	"x_d_why_checks":  {"Enter: the checks it left undetermined", "Enter: 이 이유로 판단 불가인 점검"},
	"sev_critical":    {"CRITICAL", "심각"},
	"sev_high":        {"HIGH", "높음"},
	"sev_medium":      {"MEDIUM", "중간"},
	"sev_low":         {"LOW", "낮음"},
	"x_head_none":     {"no attack path holds", "성립한 공격 경로 없음"},
	"x_g_look":        {"Explore", "살펴보기"},
	"x_g_out":         {"Export · compare", "내보내기·비교"},
	"x_l_paths":       {"Paths that hold", "성립 경로"},
	"x_l_infra":       {"From node infrastructure only", "노드 인프라에서만 시작"},
	"x_l_unknown":     {"Undetermined", "판단 불가"},
	"x_l_checks":      {"Failing posture checks", "설정 점검 취약"},
	"x_n":             {"%d", "%d개"},
	"x_risk_first":    {"riskiest first", "위험도 높은 순"},
	"x_reasons":       {"%d reasons", "이유 %d가지"},
	"x_d_fix":         {"Enter: what to change, the kubectl commands and the paths it cuts", "Enter: 바꿀 것, kubectl 명령, 끊는 경로"},
	"x_d_paths":       {"Each path: from where to what, its evidence and fixes", "경로별 시작점과 도달 대상, 근거, 조치"},
	"x_d_unknown":     {"Grouped by what was missing to decide", "판정하지 못한 이유별로 묶어 봅니다"},
	"x_d_checks":      {"Pod Security Standards and NSA/CISA checks, failing ones first", "Pod Security Standards·NSA/CISA 기준 점검, 취약한 것부터"},
	"x_d_assets":      {"The objects collected, by kind", "수집한 객체를 종류별로 봅니다"},
	"x_d_html":        {"report.html in the results folder, opened in the browser", "결과 폴더의 report.html을 브라우저로 엽니다"},
	"x_d_export":      {"Paths or checks to a file for a spreadsheet, a SIEM or Security Hub", "경로나 점검 결과를 CSV·SIEM·Security Hub용 파일로 저장합니다"},
	"x_paths":         {"Paths that hold: %d", "성립 경로 %d개 보기"},
	"x_infra_paths":   {"Paths that hold from node infrastructure only: %d", "노드 인프라에서만 시작하는 성립 경로 %d개"},
	"x_unknown":       {"Undetermined: %d, and why", "판단 불가 %d개 · 이유 보기"},
	"x_checks":        {"Failing posture checks: %d", "설정 점검 취약 %d개"},
	"x_checks_none":   {"Posture checks", "설정 점검"},
	"x_assets":        {"Assets", "자산 목록"},
	"x_html":          {"Open the HTML report", "HTML 보고서 열기"},
	"x_export":        {"Export (CSV · OCSF · ASFF)", "내보내기 (CSV · OCSF · ASFF)"},
	"x_compare":       {"Compare with an earlier result (%s)", "지난 결과와 비교 (%s)"},
	"x_fix_cuts":      {"cuts %d paths that hold on its own · estimated from the observed cases", "이것만 고쳐도 끊기는 성립 경로 %d개 · 관측 사례 기준 추정"},
	"x_fix_how":       {"What to change: kubectl commands and the official basis", "바꿀 것: kubectl 명령과 공식 근거"},
	"x_fix_paths":     {"Paths it cuts", "끊는 경로"},
	"x_fix_check":     {"Whether they are cut shows only after a new scan.", "실제로 끊겼는지는 다시 스캔해야 알 수 있습니다."},
	"x_risk":          {"risk %d", "위험 %d"},
	"x_accepted":      {"accepted", "위험 수용"},
	"x_part_acc":      {"partly accepted", "일부 수용"},
	"x_why_title":     {"Undetermined paths by what was missing", "판단 불가 경로: 판정하지 못한 이유"},
	"x_why_head":      {"A path can miss more than one thing.", "경로 하나에 이유가 여럿일 수 있습니다."},
	"x_assets_head":   {"%d kinds · %d objects", "종류 %d개 · 객체 %d개"},
	"x_html_opened":   {"Opened %s", "열었습니다: %s"},
	"x_html_noopen":   {"Written, but it could not be opened here: %s", "만들었지만 이 컴퓨터에서 열지 못했습니다: %s"},
	"x_exp_what":      {"Export what?", "무엇을 내보낼까요?"},
	"x_exp_paths":     {"Attack paths", "공격 경로"},
	"x_exp_checks":    {"Posture checks", "설정 점검"},
	"x_exp_format":    {"Format", "형식"},
	"x_fmt_csv":       {"CSV: a spreadsheet", "CSV: 표 계산 프로그램용"},
	"x_fmt_ocsf":      {"OCSF: JSON for a SIEM", "OCSF: SIEM용 JSON"},
	"x_fmt_asff":      {"ASFF: AWS Security Hub findings", "ASFF: AWS Security Hub용"},
	"x_exp_account":   {"AWS account id (12 digits)", "AWS 계정 ID(12자리)"},
	"x_exp_region":    {"AWS region (e.g. ap-northeast-2)", "AWS 리전(예: ap-northeast-2)"},
	"x_exp_file":      {"File to write", "저장할 파일"},
	"x_exp_done":      {"Written: %s", "저장했습니다: %s"},
	"x_exp_failed":    {"Not exported.", "내보내지 못했습니다."},
	"x_exp_script":    {"The same as a command:", "같은 명령:"},
	"x_bad_account":   {"An account id is 12 digits.", "계정 ID는 숫자 12자리입니다."},
	"x_bad_region":    {"Not a region (e.g. ap-northeast-2).", "리전 형식이 아닙니다(예: ap-northeast-2)."},
	"x_bad_file":      {"Give a file name.", "파일 이름을 입력하세요."},
	"x_no_check_file": {"This result has no posture checks.", "이 결과에는 설정 점검이 없습니다."},
}

// xData is what the pages of one results directory are made from.
type xData struct {
	dir                       string // as the user named it
	dirs                      []string
	report, snapshot, recFile string
	d                         *digestDoc
	rd                        *recDoc
	exc                       *excIn
	er                        *exceptions.Result
	chk                       *chkView // nil: no checks
	infra                     bool     // --include-infra
	color                     bool
}

func (x *xData) c(code, s string) string { return paint(x.color, code, s) }

// loadExplore reads a results directory for the result screen: its
// exceptions are exc, else the copy scan kept in it. What it warns about
// the summary has said already.
func (a *app) loadExplore(dir string, dirs []string, infra bool, exc *excIn) (*xData, error) {
	stderr := a.stderr
	a.stderr = io.Discard
	defer func() { a.stderr = stderr }()
	x := &xData{dir: dir, dirs: dirs, infra: infra, color: a.color, exc: exc,
		report: filepath.Join(dir, reportFile), snapshot: filepath.Join(dir, snapshotFile), recFile: filepath.Join(dir, recommendFile)}
	d := a.lastDigest
	if d == nil || a.lastDigestOf != x.report {
		var err error
		if d, err = a.digest(x.report, x.snapshot, dirs); err != nil {
			return nil, err
		}
	}
	x.d = d
	x.rd = recQuiet(x.recFile)
	if x.exc == nil {
		if f := filepath.Join(dir, exceptionsFile); exists(f) {
			var err error
			if x.exc, err = a.readExceptions(f, dirs); err != nil {
				return nil, err
			}
		}
	}
	x.er = a.applyExceptions(x.exc, d)
	if v, err := a.loadChecks(dir); err == nil {
		if x.exc != nil && a.resolveCheckExc(x.exc, exceptions.NamesOf(v.res)) == nil {
			a.accept(v, x.exc, d.ClusterID)
		}
		x.chk = v
	}
	return x, nil
}

// exploreDir is the result screen of a results directory, for offerExplore.
func (a *app) exploreDir(dir string, dirs []string, infra bool, exc *excIn) func() (*xPage, error) {
	return func() (*xPage, error) {
		x, err := a.loadExplore(dir, dirs, infra, exc)
		if err != nil {
			return nil, err
		}
		return a.rootPage(x), nil
	}
}

// ---- the root ----

// KubeSeek 결과  클러스터 … · 수집 …
//
//	성립 경로 19개 · 판단 불가 12개 · 불성립 351개 · 설정 점검 실패 20개
//	먼저 고칠 것  고치면 혼자 끊는 성립 경로 수 · 관측 사례 기준 추정
//
// > 1.  RBAC 바인딩 제거  RoleBinding lab-batch/x   경로 8개
//
//	...
//	성립 경로 15개 보기
//	판단 불가 12개: 왜 판정하지 못했나
func (a *app) rootPage(x *xData) *xPage {
	d, c := x.d, x.c
	infra := x.rd.infraPaths()
	var hold, infraHold, unknown []digestPath
	nTrue, nUnknown, nFalse := 0, 0, 0
	var rels relTally // as the summary counts them
	for _, p := range d.Paths {
		switch p.Value {
		case "TRUE":
			nTrue++
			rels.add(p)
			if infra[p.Scenario+"/"+p.Path] && !x.infra {
				infraHold = append(infraHold, p)
			} else {
				hold = append(hold, p)
			}
		case "FALSE":
			nFalse++
		default:
			nUnknown++
			unknown = append(unknown, p)
		}
	}
	p := &xPage{title: a.t("x_title")}
	if d.ClusterID != "" {
		p.title += "  " + c(cDim, a.tf("sum_cluster", d.ClusterID, localTime(d.CollectedAt)))
	}
	if d.Mismatch {
		p.head = append(p.head, c(cYellow, a.t("sum_mismatch")))
	}
	p.head = append(p.head, a.headLine(nTrue, nUnknown, nFalse, x.chk, c))
	if x.er != nil {
		nAcc, nPart := 0, 0
		for _, h := range d.Paths {
			if h.Value != "TRUE" {
				continue
			}
			if pr := x.er.Path(h.Scenario, h.Path); pr != nil {
				switch pr.State {
				case exceptions.Accepted:
					nAcc++
				case exceptions.PartiallyAccepted:
					nPart++
				}
			}
		}
		p.head = append(p.head, "  "+a.tf("sum_exc", nAcc, nPart, nTrue-nAcc-nPart, filepath.Base(x.exc.file)))
	}
	if l := a.relLine(rels); l != "" {
		p.head = append(p.head, "  "+c(cDim, l))
	}

	fixes, uncut := a.fixGroups(d, x.rd, x.er, x.infra)
	if x.rd != nil && len(hold) > 0 {
		p.items = append(p.items, groupItem(c(cBold, a.t("short_fix_title"))+"  "+a.t("short_fix_note")))
		t := &table{right: map[int]bool{3: true}}
		for i, f := range fixes {
			t.add(a.fixRow(i, f, c)...)
		}
		for i, l := range t.lines() {
			f := fixes[i]
			p.items = append(p.items, xItem{label: l, desc: a.t("x_d_fix"), open: func() (*xPage, error) { return a.fixPage(x, f), nil }})
		}
		switch {
		case len(fixes) == 0:
			p.items = append(p.items, noteItem(c(cDim, a.t("short_no_cut"))))
		case uncut > 0:
			p.items = append(p.items, noteItem(c(cDim, a.tf("short_uncut", uncut))))
		}
		p.items = append(p.items, noteItem(""))
	}

	// where to go: a mark, a name, a count and what it is
	p.items = append(p.items, groupItem(c(cBold, a.t("x_g_look"))))
	type goTo struct {
		mark, name, n, note, desc string
		open                      func() (*xPage, error)
	}
	var gos []goTo
	if len(hold) > 0 {
		gos = append(gos, goTo{c(cRed, "!"), c(cRed, a.t("x_l_paths")), a.tf("x_n", len(hold)), c(cDim, a.t("x_risk_first")), a.t("x_d_paths"), func() (*xPage, error) {
			return a.pathsPage(x, a.tf("x_paths", len(hold)), nil, hold), nil
		}})
	}
	if len(infraHold) > 0 {
		gos = append(gos, goTo{c(cYellow, "▲"), a.t("x_l_infra"), a.tf("x_n", len(infraHold)), "", a.t("infra_why"), func() (*xPage, error) {
			return a.pathsPage(x, a.tf("x_infra_paths", len(infraHold)), []string{c(cDim, a.t("infra_why"))}, infraHold), nil
		}})
	}
	if len(unknown) > 0 {
		gos = append(gos, goTo{c(cYellow, "?"), a.t("x_l_unknown"), a.tf("x_n", len(unknown)), c(cDim, a.tf("x_reasons", a.whyCount(unknown))), a.t("x_d_unknown"), func() (*xPage, error) {
			return a.whyPage(x, unknown), nil
		}})
	}
	if x.chk != nil {
		t, _ := exceptions.Tallies(x.chk.res, x.chk.exc)
		mark, name := c(cGreen, "✓"), a.t("x_l_checks")
		if t.Fail > 0 {
			mark, name = c(cRed, "!"), c(cRed, name)
		}
		gos = append(gos, goTo{mark, name, a.tf("x_n", t.Fail), a.sevCounts(x), a.t("x_d_checks"), func() (*xPage, error) { return a.checksPage(x), nil }})
	}
	if exists(x.snapshot) {
		gos = append(gos, goTo{" ", a.t("x_assets"), "", "", a.t("x_d_assets"), func() (*xPage, error) { return a.assetsPage(x) }})
	}
	t := &table{right: map[int]bool{1: true}}
	for _, g := range gos {
		t.add(g.name, g.n, g.note)
	}
	for i, l := range t.lines() {
		g := gos[i]
		p.items = append(p.items, xItem{label: g.mark + " " + l, find: ansi.Strip(g.name), desc: g.desc, open: g.open})
	}

	p.items = append(p.items, noteItem(""), groupItem(c(cBold, a.t("x_g_out"))),
		xItem{label: "  " + a.t("x_html"), desc: a.t("x_d_html"), act: func() (string, error) { return a.openHTML(x) }},
		xItem{label: "  " + a.t("x_export"), desc: a.t("x_d_export"), open: func() (*xPage, error) { return a.exportPage(x), nil }})
	if prev := previousResult(x.dir); prev != "" {
		p.items = append(p.items, xItem{label: "  " + a.tf("x_compare", filepath.Base(prev)), cmd: commandLine([]string{"kubeseek", "diff", prev, x.dir}),
			open: func() (*xPage, error) { return a.diffPage(prev, x.dir) }})
	}
	return p
}

// headLine is the result screen's first line: whether attack paths hold,
// then the other counts.
func (a *app) headLine(nTrue, nUnknown, nFalse int, v *chkView, c func(string, string) string) string {
	head := c(cRed, c(cBold, "! "+a.tf("x_head_hold", nTrue)))
	if nTrue == 0 {
		head = c(cGreen, "✓ "+a.t("x_head_none"))
	}
	parts := []string{c(cYellow, "? "+a.tf("short_unknown", nUnknown)), a.tf("short_false", nFalse)}
	if v != nil {
		t, _ := exceptions.Tallies(v.res, v.exc)
		chk := c(cGreen, "✓ "+a.tf("short_chk_fail", t.Fail))
		if t.Fail > 0 {
			chk = c(cRed, "! "+a.tf("short_chk_fail", t.Fail))
		}
		if t.Accepted > 0 {
			chk += " " + a.tf("chk_accepted", t.Accepted)
		}
		parts = append(parts, chk)
	}
	return "  " + head + "   " + strings.Join(parts, " · ")
}

// whyCount is how many reasons the undetermined paths have, as whyPage
// groups them.
func (a *app) whyCount(paths []digestPath) int {
	seen := map[string]bool{}
	for _, p := range paths {
		if len(p.Reasons) == 0 {
			seen[a.whyLabel("incomplete_any")] = true
		}
		for _, r := range p.Reasons {
			seen[a.whyLabel(r)] = true
		}
	}
	return len(seen)
}

// sevCounts are the failing checks by severity: 높음 1 · 중간 4 · 낮음 3.
func (a *app) sevCounts(x *xData) string {
	rows, _ := a.filterRows(x.chk, &chkFlags{includeInfra: x.infra})
	n := map[string]int{}
	for _, r := range rows {
		if r.shown() == checks.Fail {
			n[strings.ToLower(r.c.Severity)]++
		}
	}
	var parts []string
	for _, s := range []string{"high", "medium", "low"} {
		if n[s] > 0 {
			parts = append(parts, paint(x.color, sevColor(s), a.sevLabel(s)+" "+fmt.Sprint(n[s])))
		}
	}
	return strings.Join(parts, " · ")
}

// sevLabel is a check's severity in words; sevColor its color.
func (a *app) sevLabel(s string) string {
	if k := "sev_" + strings.ToLower(s); messages[k][0] != "" {
		return a.t(k)
	}
	return strings.ToUpper(s)
}

func sevColor(s string) string {
	switch strings.ToLower(s) {
	case "high", "critical":
		return cRed
	case "medium":
		return cYellow
	case "low":
		return cBlue
	}
	return cDim
}

// ---- a fix ----

func (a *app) fixPage(x *xData, f *shortFix) *xPage {
	c := x.c
	p := &xPage{title: strings.Join(f.families, a.t("short_or")) + "  " + f.target}
	p.head = append(p.head, c(cDim, a.tf("x_fix_cuts", len(f.cut))))
	for _, i := range f.cands {
		p.head = append(p.head, "  · "+a.candName(x.rd, i, c))
	}
	p.items = append(p.items, xItem{label: a.t("x_fix_how"), open: func() (*xPage, error) {
		var b bytes.Buffer
		for _, i := range f.cands {
			fmt.Fprintln(&b, a.candName(x.rd, i, c))
			a.writeRiskBases(&b, x.rd, i, c)
			a.writeCandCommands(&b, x.rd.Candidates[i].Targets, c)
			fmt.Fprintln(&b)
		}
		fmt.Fprintln(&b, c(cDim, a.t("x_fix_check")))
		return textPage(a.t("x_fix_how"), b.String()), nil
	}}, noteItem(""), noteItem(c(cBold, a.t("x_fix_paths"))))
	byID := map[string]digestPath{}
	for _, q := range x.d.Paths {
		byID[q.Scenario+"/"+q.Path] = q
	}
	var paths []digestPath
	for _, id := range f.cutIDs() {
		if q, ok := byID[id]; ok {
			paths = append(paths, q)
		}
	}
	p.items = append(p.items, a.pathItems(x, paths)...)
	return p
}

// ---- paths ----

func (a *app) pathsPage(x *xData, title string, head []string, paths []digestPath) *xPage {
	return &xPage{title: title, head: head, items: a.pathItems(x, paths)}
}

// pathItems are paths as list lines, riskiest first: id, name, from where
// to what, risk, acceptance. Enter opens the path's detail.
func (a *app) pathItems(x *xData, paths []digestPath) []xItem {
	c := x.c
	risks := x.rd.pathRisks()
	riskOf := func(p digestPath) int {
		if r, ok := risks[p.Scenario+"/"+p.Path]; ok {
			return r
		}
		return -1
	}
	paths = append([]digestPath(nil), paths...)
	sort.SliceStable(paths, func(i, j int) bool {
		if ri, rj := riskOf(paths[i]), riskOf(paths[j]); ri != rj {
			return ri > rj
		}
		return paths[i].Scenario+"/"+paths[i].Path < paths[j].Scenario+"/"+paths[j].Path
	})
	t := &table{}
	for _, p := range paths {
		id := p.Scenario + "/" + p.Path
		// the mark in color, the rest as it is: a page of one color is hard to read
		mark := map[string]string{"TRUE": c(cRed, "!"), "FALSE": c(cGreen, "✓")}[p.Value]
		if mark == "" {
			mark = c(cYellow, "?")
		}
		route := ""
		if len(p.Connections) > 0 {
			cn := p.Connections[0]
			route = a.objText(x.d, cn.Source)
			if dst := a.objText(x.d, cn.Target); dst != "" {
				route += " → " + dst
			}
		}
		tail := ""
		if r := riskOf(p); r >= 0 {
			tail = c(cDim, a.tf("x_risk", r))
		}
		if x.er != nil && p.Value == "TRUE" {
			if pr := x.er.Path(p.Scenario, p.Path); pr != nil {
				switch pr.State {
				case exceptions.Accepted:
					tail += " " + c(cGreen, a.t("x_accepted"))
				case exceptions.PartiallyAccepted:
					tail += " " + c(cYellow, a.t("x_part_acc"))
				}
			}
		}
		// the route last: on a narrow screen it is what is cut
		t.add(mark+" "+id, p.Name, strings.TrimSpace(tail), c(cDim, route))
	}
	var items []xItem
	for i, l := range t.lines() {
		p := paths[i]
		items = append(items, xItem{label: l, open: func() (*xPage, error) { return a.pathPage(x, p), nil }})
	}
	return items
}

func (a *app) pathPage(x *xData, p digestPath) *xPage {
	var b bytes.Buffer
	in := pathDetailIn{report: x.report, snapshot: x.snapshot, dirs: x.dirs, id: p.Scenario + "/" + p.Path, shown: x.dir, format: "text",
		rec: recIn{file: x.recFile, shown: x.dir, infra: x.infra}, exc: x.exc, color: x.color}
	a.writePathDetail(&b, x.d, &p, x.rd, in, x.c)
	return textPage(p.Scenario+"/"+p.Path+"  "+p.Name, b.String())
}

// whyPage groups the undetermined paths by what was missing, the most
// paths first.
func (a *app) whyPage(x *xData, paths []digestPath) *xPage {
	c := x.c
	type why struct {
		label string
		paths []digestPath
	}
	by := map[string]*why{}
	var list []*why
	for _, p := range paths {
		reasons := p.Reasons
		if len(reasons) == 0 {
			reasons = []string{"incomplete_any"}
		}
		seen := map[string]bool{}
		for _, r := range reasons {
			label := a.whyLabel(r)
			if seen[label] {
				continue
			}
			seen[label] = true
			w := by[label]
			if w == nil {
				w = &why{label: label}
				by[label] = w
				list = append(list, w)
			}
			w.paths = append(w.paths, p)
		}
	}
	sort.SliceStable(list, func(i, j int) bool {
		if len(list[i].paths) != len(list[j].paths) {
			return len(list[i].paths) > len(list[j].paths)
		}
		return list[i].label < list[j].label
	})
	t := &table{right: map[int]bool{1: true}}
	for _, w := range list {
		t.add(c(cYellow, "?")+" "+w.label, c(cDim, a.tf("sum_paths", len(w.paths))))
	}
	p := &xPage{title: a.t("x_why_title"), head: []string{c(cDim, a.t("x_why_head"))}}
	for i, l := range t.lines() {
		w := list[i]
		p.items = append(p.items, xItem{label: l, open: func() (*xPage, error) {
			return a.pathsPage(x, w.label, nil, w.paths), nil
		}})
	}
	return p
}

// ---- checks ----

// checksPage lists the checks that fail, riskiest first with their failing
// objects, then the undetermined ones by reason, as `kubeseek checks` keeps
// them; Enter opens a check's detail.
func (a *app) checksPage(x *xData) *xPage {
	c, v := x.c, x.chk
	rows, _ := a.filterRows(v, &chkFlags{includeInfra: x.infra})
	shown, hidPass, hidNA, hidAcc := wanted(rows, nil)
	byCheck, _ := exceptions.Tallies(v.res, v.exc)
	_, _, na := tally(rows)
	p := &xPage{title: a.t("x_checks_none")}
	head := []string{c(cRed, "! "+a.tf("x_chk_fail", byCheck.Fail)), c(cYellow, "? "+a.tf("x_chk_unknown", byCheck.Unknown)),
		c(cGreen, "✓ "+a.tf("x_chk_pass", byCheck.Pass)), a.tf("x_chk_na", na)}
	if byCheck.Fail == 0 {
		head[0] = c(cGreen, "✓ "+a.tf("x_chk_fail", 0))
	}
	counts := "  " + strings.Join(head, " · ")
	if byCheck.Accepted > 0 {
		counts += " " + a.tf("chk_accepted", byCheck.Accepted)
	}
	p.head = append(p.head, counts, "  "+a.rateLine(byCheck))
	if hidAcc > 0 {
		p.head = append(p.head, "  "+c(cDim, a.tf("chk_hidden_acc", hidAcc)))
	}
	detail := func(id string) func() (*xPage, error) {
		return func() (*xPage, error) {
			var b bytes.Buffer
			if err := a.checkDetail(&b, v, x.dir, id, x.infra, x.color); err != nil {
				return nil, err
			}
			return textPage(id, b.String()), nil
		}
	}
	var fails, unknowns []*chkRow
	for _, r := range shown {
		if r.shown() == checks.Unknown {
			unknowns = append(unknowns, r)
		} else {
			fails = append(fails, r)
		}
	}
	sort.SliceStable(fails, func(i, j int) bool { return sevRank(fails[i].c.Severity) > sevRank(fails[j].c.Severity) })
	if len(fails) > 0 {
		p.items = append(p.items, groupItem(c(cRed, c(cBold, "! "+a.tf("x_chk_fail", len(fails))))+"  "+c(cDim, a.t("x_sev_first"))))
		t := &table{right: map[int]bool{2: true}}
		for _, r := range fails {
			total := len(r.objects)
			if !x.infra {
				for _, ob := range r.objects {
					if ob.Infrastructure != nil {
						total--
					}
				}
			}
			name := a.title(r.c)
			if r.hasPath {
				name += "  " + c(cRed, a.t("chk_path_tag"))
			}
			if r.infraFail > 0 && !x.infra {
				name += "  " + c(cDim, a.tf("chk_infra_n", r.infraFail))
			}
			if r.accepted > 0 && r.shown() != resAccepted {
				name += "  " + c(cDim, a.tf("chk_accepted_n", r.accepted))
			}
			res := ""
			if r.shown() != checks.Fail {
				res = c(resultColor(r.shown()), a.resultLabel(r.shown())) + " "
			}
			t.add(paint(x.color, sevColor(r.c.Severity), a.sevLabel(r.c.Severity)), r.c.ID, fmt.Sprintf("%d/%d", r.failShown, total), res+name)
		}
		for i, l := range t.lines() {
			r := fails[i]
			p.items = append(p.items, xItem{label: "  " + l, find: r.c.ID + " " + a.title(r.c), desc: a.t("x_d_check"), open: detail(r.c.ID)})
		}
	} else {
		p.items = append(p.items, noteItem(c(cGreen, a.t("chk_none_fail"))))
	}

	// the undetermined: one line for each reason, the checks under it
	if len(unknowns) > 0 {
		type why struct {
			label string
			rows  []*chkRow
		}
		by := map[string]*why{}
		var list []*why
		for _, r := range unknowns {
			label := a.reasonLabel(v, r.c.Reason)
			if label == "" {
				label = a.t("x_chk_no_reason")
			}
			w := by[label]
			if w == nil {
				w = &why{label: label}
				by[label] = w
				list = append(list, w)
			}
			w.rows = append(w.rows, r)
		}
		sort.SliceStable(list, func(i, j int) bool { return len(list[i].rows) > len(list[j].rows) })
		p.items = append(p.items, noteItem(""), groupItem(c(cYellow, c(cBold, "? "+a.tf("x_chk_unknown", len(unknowns))))+"  "+c(cDim, a.t("x_by_reason"))))
		t := &table{right: map[int]bool{1: true}}
		for _, w := range list {
			t.add(w.label, a.tf("x_n", len(w.rows)))
		}
		for i, l := range t.lines() {
			w := list[i]
			p.items = append(p.items, xItem{label: "  " + l, desc: a.t("x_d_why_checks"), open: func() (*xPage, error) {
				q := &xPage{title: a.t("x_l_unknown") + "  " + w.label}
				tt := &table{}
				for _, r := range w.rows {
					tt.add(paint(x.color, sevColor(r.c.Severity), a.sevLabel(r.c.Severity)), r.c.ID, a.title(r.c))
				}
				for k, l := range tt.lines() {
					q.items = append(q.items, xItem{label: l, find: w.rows[k].c.ID, open: detail(w.rows[k].c.ID)})
				}
				return q, nil
			}})
		}
	}
	if hidPass+hidNA > 0 {
		p.items = append(p.items, noteItem(""), noteItem(c(cDim, a.tf("chk_hidden", hidPass, hidNA))))
	}
	return p
}

// ---- assets ----

// assetsPage lists the collected kinds; Enter lists the objects of one.
func (a *app) assetsPage(x *xData) (*xPage, error) {
	doc, err := a.readSnapshotAssets(x.snapshot)
	if err != nil {
		return nil, err
	}
	c := x.c
	byKind := map[string][]assetItem{}
	var kinds []string
	for _, it := range doc.Assets {
		if byKind[it.Kind] == nil {
			kinds = append(kinds, it.Kind)
		}
		byKind[it.Kind] = append(byKind[it.Kind], it)
	}
	sort.Strings(kinds)
	p := &xPage{title: a.t("x_assets"), head: []string{a.tf("x_assets_head", len(kinds), len(doc.Assets))}}
	var incomplete []string
	for _, k := range doc.Kinds {
		if k.Status != "COMPLETE" && k.Reason != "api_not_served" && k.Reason != "kind_not_served" {
			incomplete = append(incomplete, k.Kind)
		}
	}
	if len(incomplete) > 0 {
		p.head = append(p.head, c(cYellow, a.tf("assets_incomplete", strings.Join(incomplete, ", "))))
	}
	t := &table{right: map[int]bool{1: true}}
	for _, k := range kinds {
		t.add(k, fmt.Sprint(len(byKind[k])))
	}
	for i, l := range t.lines() {
		kind := kinds[i]
		p.items = append(p.items, xItem{label: l, open: func() (*xPage, error) {
			return a.assetKindPage(x, kind, byKind[kind]), nil
		}})
	}
	return p, nil
}

func (a *app) assetKindPage(x *xData, kind string, items []assetItem) *xPage {
	c := x.c
	sort.SliceStable(items, func(i, j int) bool {
		return items[i].Namespace+"/"+items[i].Name < items[j].Namespace+"/"+items[j].Name
	})
	t := &table{}
	for _, it := range items {
		name := it.Name
		if it.Namespace != "" {
			name = it.Namespace + "/" + it.Name
		}
		st := ""
		if it.Status != "COMPLETE" {
			st = c(cYellow, it.Status)
		}
		t.add(name, c(cDim, formatAssetOwners(it.Owners)), st)
	}
	p := &xPage{title: a.t("x_assets") + "  " + kind, head: []string{a.tf("assets_head", kind, len(items))}}
	for i, l := range t.lines() {
		it := items[i]
		p.items = append(p.items, xItem{label: l, find: it.Namespace + "/" + it.Name + " " + formatAssetLabels(it.Labels)})
	}
	return p
}

// ---- HTML ----

// openHTML writes report.html when it is missing or older than the
// report, and opens it.
func (a *app) openHTML(x *xData) (string, error) {
	out := filepath.Join(filepath.Dir(x.report), htmlFile)
	rep, _ := os.Stat(x.report)
	if h, err := os.Stat(out); err != nil || (rep != nil && h.ModTime().Before(rep.ModTime())) {
		chk := ""
		if x.chk != nil {
			chk = filepath.Join(filepath.Dir(x.report), checksFile)
		}
		if _, err := a.writeHTML(x.report, x.snapshot, x.dirs, out, nil, chk); err != nil {
			return "", err
		}
	}
	if err := openFile(out); err != nil {
		return a.tf("x_html_noopen", out), nil
	}
	return a.tf("x_html_opened", out), nil
}

// ---- export ----

func (a *app) exportPage(x *xData) *xPage {
	p := &xPage{title: a.t("x_exp_what")}
	p.items = append(p.items, xItem{label: a.t("x_exp_paths"), open: func() (*xPage, error) { return a.exportFormat(x, "report"), nil }})
	if x.chk != nil {
		p.items = append(p.items, xItem{label: a.t("x_exp_checks"), open: func() (*xPage, error) { return a.exportFormat(x, "checks"), nil }})
	}
	return p
}

func (a *app) exportFormat(x *xData, cmd string) *xPage {
	p := &xPage{title: a.t("x_exp_format")}
	for _, f := range []string{"csv", "ocsf", "asff"} {
		p.items = append(p.items, xItem{label: a.t("x_fmt_" + f), open: func() (*xPage, error) {
			if f == "asff" {
				return a.exportAccount(x, cmd), nil
			}
			return a.exportFile(x, cmd, f, nil), nil
		}})
	}
	return p
}

// exportAccount asks the ASFF target: account and region, as saved or in
// the environment by default.
func (a *app) exportAccount(x *xData, cmd string) *xPage {
	t := a.asffEnvOnly(asffTarget{}).or(a.loadASFF())
	return &xPage{title: a.t("x_fmt_asff"), input: &xInput{prompt: a.t("x_exp_account"), value: t.account,
		check: func(v string) string {
			if !awsAccountRE.MatchString(v) {
				return a.t("x_bad_account")
			}
			return ""
		},
		done: func(account string) (*xPage, error) {
			return &xPage{title: a.t("x_fmt_asff"), input: &xInput{prompt: a.t("x_exp_region"), value: t.region,
				check: func(v string) string {
					if !awsRegionRE.MatchString(v) {
						return a.t("x_bad_region")
					}
					return ""
				},
				done: func(region string) (*xPage, error) {
					return a.exportFile(x, cmd, "asff", []string{"--aws-account-id", account, "--aws-region", region}), nil
				}}}, nil
		}}}
}

// exportFile asks the file and exports, as the command would: the result
// page shows that command.
func (a *app) exportFile(x *xData, cmd, format string, extra []string) *xPage {
	name := map[string]string{"report": "paths", "checks": "checks"}[cmd] + "." + map[string]string{"csv": "csv", "ocsf": "ocsf.json", "asff": "asff.json"}[format]
	return &xPage{title: a.t("x_export"), input: &xInput{prompt: a.t("x_exp_file"), value: filepath.Join(x.dir, name),
		check: func(v string) string {
			if v == "" {
				return a.t("x_bad_file")
			}
			return ""
		},
		done: func(file string) (*xPage, error) {
			args := append([]string{cmd, x.dir, "--format", format, "-o", file}, extra...)
			out, code := a.capture(args)
			var b strings.Builder
			if code == exitOK {
				fmt.Fprintln(&b, x.c(cGreen, a.tf("x_exp_done", file)))
			} else {
				fmt.Fprintln(&b, x.c(cRed, a.t("x_exp_failed")))
			}
			if s := strings.TrimSpace(out); s != "" {
				fmt.Fprintln(&b, s)
			}
			fmt.Fprintln(&b)
			fmt.Fprintln(&b, a.t("x_exp_script"))
			fmt.Fprintln(&b, "  "+x.c(cCyan, commandLine(append([]string{"kubeseek"}, args...))))
			return textPage(a.t("x_export"), b.String()), nil
		}}}
}

// capture runs a kubeseek command line and returns what it wrote, without
// colors and without asking anything.
func (a *app) capture(args []string) (string, int) {
	var buf bytes.Buffer
	stdout, stderr, color, colorErr, in := a.stdout, a.stderr, a.color, a.colorErr, a.in
	a.stdout, a.stderr, a.color, a.colorErr, a.in = &buf, &buf, false, false, false
	defer func() { a.stdout, a.stderr, a.color, a.colorErr, a.in = stdout, stderr, color, colorErr, in }()
	code := a.run(args)
	return buf.String(), code
}

var plainArg = regexp.MustCompile(`^[A-Za-z0-9_./:=@%+,-]+$`)

// commandLine is a command as one can type it: words with spaces or other
// characters in quotes.
func commandLine(args []string) string {
	out := make([]string, len(args))
	for i, s := range args {
		if plainArg.MatchString(s) {
			out[i] = s
		} else {
			out[i] = `"` + strings.ReplaceAll(s, `"`, `\"`) + `"`
		}
	}
	return strings.Join(out, " ")
}
