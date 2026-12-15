package main

import (
	"bytes"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
)

// exploreFixture is the result screen of shortFixture, in Korean, no
// colors.
func exploreFixture(t *testing.T) (*app, *xData) {
	t.Helper()
	d, file := shortFixture(t)
	rd, err := readRecommend(file)
	if err != nil {
		t.Fatal(err)
	}
	a := &app{lang: "ko", getenv: func(string) string { return "" }}
	return a, &xData{dir: "r", report: "r/report.json", snapshot: "r/snapshot.json", recFile: file, d: d, rd: rd}
}

func keyOf(s string) tea.KeyPressMsg {
	switch s {
	case "enter":
		return tea.KeyPressMsg{Code: tea.KeyEnter}
	case "esc":
		return tea.KeyPressMsg{Code: tea.KeyEscape}
	case "down":
		return tea.KeyPressMsg{Code: tea.KeyDown}
	case "up":
		return tea.KeyPressMsg{Code: tea.KeyUp}
	case "backspace":
		return tea.KeyPressMsg{Code: tea.KeyBackspace}
	case "end":
		return tea.KeyPressMsg{Code: tea.KeyEnd}
	case "tab":
		return tea.KeyPressMsg{Code: tea.KeyTab}
	case "shift+tab":
		return tea.KeyPressMsg{Code: tea.KeyTab, Mod: tea.ModShift}
	}
	r := []rune(s)[0]
	return tea.KeyPressMsg{Code: r, Text: s}
}

// press feeds keys to the screen and runs what they start; it reports
// whether the screen quit.
func press(m *explorer, keys ...string) (quit bool) {
	for _, k := range keys {
		_, cmd := m.Update(keyOf(k))
		for cmd != nil {
			msg := cmd()
			if _, ok := msg.(tea.QuitMsg); ok {
				return true
			}
			_, cmd = m.Update(msg)
		}
	}
	return false
}

// TestExploreScreen: the root (counts, fixes by target, where to go), a
// fix with the paths it cuts, a path's detail, back, finding with /, the
// undetermined paths by reason, and q.
func TestExploreScreen(t *testing.T) {
	a, x := exploreFixture(t)
	m := newExplorer(a, a.rootPage(x), false)
	m.w, m.h = 110, 30
	want := func(what string, wants ...string) {
		t.Helper()
		v := m.render()
		for _, w := range wants {
			if !strings.Contains(v, w) {
				t.Errorf("%s: lacks %q:\n%s", what, w, v)
			}
		}
	}
	want("root", "KubeSeek 결과", "! 성립한 공격 경로 5개   ? 판단 불가 1개 · 불성립 2개", "먼저 고칠 것",
		"> 1.  RBAC 바인딩 제거 또는 RBAC 규칙 축소  RoleBinding ns/rb  경로 3개",
		"조치 하나로 끊기지 않는 성립 경로 1개", "살펴보기", "! 성립 경로", "4개  위험도 높은 순", "▲ 노드 인프라에서만 시작",
		"? 판단 불가", "1개  이유 1가지", "내보내기·비교", "HTML 보고서 열기", "내보내기 (CSV · OCSF · ASFF)",
		"Enter: 바꿀 것, kubectl 명령, 끊는 경로", "↑↓ 이동")
	if v := m.render(); strings.Contains(v, "자산 목록") || strings.Contains(v, "설정 점검 취약") {
		t.Errorf("root: assets or checks without their files:\n%s", v)
	}
	// the starts and targets, as the summary counts them; none in a
	// report without the lists
	want("root", "성립 관계(시작 → 목표) 5쌍 (성립 경로 2개) · 그중 1개 경로는 목록이 빠졌을 수 있음")
	for i := range x.d.Paths {
		x.d.Paths[i].Relations = nil
	}
	if v := newExplorer(a, a.rootPage(x), false).render(); strings.Contains(v, "성립 관계") {
		t.Errorf("root: the relations line without lists:\n%s", v)
	}
	_, x = exploreFixture(t)

	// the fix: what it changes, the paths it cuts
	press(m, "enter")
	want("fix", "RBAC 바인딩 제거 또는 RBAC 규칙 축소  RoleBinding ns/rb", "이것만 고쳐도 끊기는 성립 경로 3개",
		"> 바꿀 것: kubectl 명령과 공식 근거", "끊는 경로", "KubeSeek-001/p001", "KubeSeek-001/p002", "KubeSeek-002/p001", "위험 56")
	if v := m.render(); strings.Contains(v, "KubeSeek-003") {
		t.Errorf("fix: a path it does not cut:\n%s", v)
	}
	press(m, "enter")
	want("how", "kubectl get rolebinding rb -n ns -o yaml", "다시 스캔해야")
	press(m, "esc", "down")
	want("fix, down", "> ! KubeSeek-001/p001")
	press(m, "enter")
	want("path", "KubeSeek-001/p001  n", "↑↓ PgUp PgDn 스크롤")
	press(m, "esc", "esc")
	want("back to root", "> 1.  RBAC")

	// / finds among the items; Enter keeps the query, Esc clears it
	press(m, "/", "판", "단", "enter")
	want("found", "> ? 판단 불가", "1개 찾음 · /판단")
	if v := m.render(); strings.Contains(v, "HTML") {
		t.Errorf("found: items the query drops:\n%s", v)
	}
	press(m, "enter")
	want("why", "판단 불가 경로: 판정하지 못한 이유", "경로 1개")
	press(m, "enter")
	want("why paths", "> ? KubeSeek-004/p001")
	press(m, "esc", "esc", "esc")
	want("query cleared", "HTML 보고서 열기")

	if !press(m, "q") {
		t.Error("q did not quit")
	}
	// Esc on the root quits too
	m = newExplorer(a, a.rootPage(x), false)
	if !press(m, "esc") {
		t.Error("Esc on the root did not quit")
	}
}

// TestExploreFitsScreen: every page is exactly the screen's height, the
// key line last, so nothing scrolls off.
func TestExploreFitsScreen(t *testing.T) {
	a, x := exploreFixture(t)
	long := strings.Repeat("긴 줄 ", 40)
	text := strings.TrimSuffix(strings.Repeat(long+"\n", 60), "\n")
	for _, h := range []int{12, 24, 40} {
		for name, p := range map[string]*xPage{
			"root":  a.rootPage(x),
			"fix":   a.fixPage(x, func() *shortFix { f, _ := a.fixGroups(x.d, x.rd, nil, false); return f[0] }()),
			"text":  textPage("t", text),
			"input": a.exportAccount(x, "report"),
		} {
			m := newExplorer(a, p, false)
			m.w, m.h = 60, h
			lines := strings.Split(m.render(), "\n")
			if len(lines) != h {
				t.Errorf("%s at height %d: %d lines", name, h, len(lines))
			}
			if last := lines[len(lines)-1]; !strings.Contains(last, "Esc") {
				t.Errorf("%s at height %d: last line %q, not the keys", name, h, last)
			}
		}
	}
}

// TestExploreMoveSkipsNotes: the cursor never rests on a note line, at
// either end.
func TestExploreMoveSkipsNotes(t *testing.T) {
	p := &xPage{items: []xItem{noteItem("head"), {label: "a"}, noteItem(""), {label: "b"}, noteItem("tail")}}
	m := newExplorer(&app{lang: "en"}, p, false)
	if c := p.chosen(); c == nil || c.label != "a" {
		t.Fatalf("first pick = %v", c)
	}
	press(m, "down")
	if c := p.chosen(); c == nil || c.label != "b" {
		t.Errorf("down = %v", c)
	}
	press(m, "down", "down")
	if c := p.chosen(); c == nil || c.label != "b" {
		t.Errorf("down at the end = %v", c)
	}
	press(m, "up", "up", "up")
	if c := p.chosen(); c == nil || c.label != "a" {
		t.Errorf("up at the start = %v", c)
	}
}

// TestExploreInput: a question keeps its default, checks the answer and
// goes on with it.
func TestExploreInput(t *testing.T) {
	a, x := exploreFixture(t)
	m := newExplorer(a, a.exportAccount(x, "report"), false)
	press(m, "1", "2", "3", "enter")
	if !strings.Contains(m.render(), "계정 ID는 숫자 12자리입니다.") {
		t.Errorf("a bad account was taken:\n%s", m.render())
	}
	press(m, "backspace", "backspace", "backspace")
	press(m, strings.Split("123456789012", "")...)
	press(m, "enter")
	if v := m.render(); !strings.Contains(v, "AWS 리전") {
		t.Fatalf("no region question:\n%s", v)
	}
	press(m, strings.Split("ap-northeast-2", "")...)
	press(m, "enter")
	if v := m.render(); !strings.Contains(v, "저장할 파일") || !strings.Contains(v, "paths.asff.json") {
		t.Errorf("no file question with its default:\n%s", v)
	}
}

// TestExploreLines: without cursor movement the pages are numbered lines:
// a number opens, an empty line goes back, /text finds, q quits.
func TestExploreLines(t *testing.T) {
	a, x := exploreFixture(t)
	var out, errs bytes.Buffer
	a.stdout, a.stderr = &out, &errs
	a.stdin = strings.NewReader("1\n\n/판단\n1\n1\n\n\n\n9\nq\n")
	if err := a.exploreLines(a.rootPage(x)); err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{
		"   1 1.  RBAC 바인딩 제거", "     조치 하나로 끊기지 않는", // root, a note unnumbered
		"이것만 고쳐도 끊기는 성립 경로 3개",     // the fix
		"   1 ? 판단 불가",             // found
		"판단 불가 경로: 판정하지 못한 이유",     // why
		"   1 ? KubeSeek-004/p001", // its paths
	} {
		if !strings.Contains(out.String(), w) {
			t.Errorf("lacks %q:\n%s", w, out.String())
		}
	}
	if !strings.Contains(errs.String(), "9번 항목이 없습니다.") {
		t.Errorf("a wrong number: %s", errs.String())
	}
}

// TestOfferExplore: after a summary at a terminal Enter opens the screen
// and q does not; not in CI, not inside the screen.
func TestOfferExplore(t *testing.T) {
	a, x := exploreFixture(t)
	opened := 0
	load := func() (*xPage, error) { opened++; return a.rootPage(x), nil }
	var out bytes.Buffer
	run := func(stdin string, env map[string]string) string {
		var errs bytes.Buffer
		out.Reset()
		a.stdout, a.stderr, a.stdin = &out, &errs, strings.NewReader(stdin)
		a.in, a.outTTY, a.tty = true, true, true
		a.getenv = func(k string) string { return env[k] }
		if err := a.offerExplore(load); err != nil {
			t.Fatal(err)
		}
		return errs.String()
	}
	if s := run("q\n", nil); !strings.Contains(s, "Enter: 결과 살펴보기") || opened != 0 {
		t.Errorf("q: opened %d, asked %q", opened, s)
	}
	// the lines typed ahead reach the screen: one reader for both
	run("\n1\nq\n", nil)
	if opened != 1 || !strings.Contains(out.String(), "이것만 고쳐도 끊기는 성립 경로 3개") {
		t.Errorf("Enter: opened %d:\n%s", opened, out.String())
	}
	if s := run("\n", map[string]string{"CI": "true"}); s != "" || opened != 1 {
		t.Errorf("CI: asked %q, opened %d", s, opened)
	}
	// the shell without cursor movement: the answer would be its next line
	a.inShell = true
	if s := run("\n", nil); s != "" {
		t.Errorf("in the shell: asked %q", s)
	}
	a.inShell = false
	a.exploring = true
	if s := run("\n", nil); s != "" {
		t.Errorf("inside the screen: asked %q", s)
	}
}

func TestCommandLine(t *testing.T) {
	got := commandLine([]string{"kubeseek", "report", `C:\내 결과\r1`, "--format", "csv", "-o", "out/paths.csv"})
	if want := `kubeseek report "C:\내 결과\r1" --format csv -o out/paths.csv`; got != want {
		t.Errorf("got %s, want %s", got, want)
	}
}

// TestExploreTextParts: a text with parts names them over it, Tab and
// Shift+Tab move between them, and a folded line keeps its indent.
func TestExploreTextParts(t *testing.T) {
	long := strings.TrimSpace(strings.Repeat("긴 ", 40))
	text := "제목  설명\n  요약 줄\n\n첫째\n  a\n\n둘째\n  " + long + "\n\n셋째\n  c"
	p := textPage("t", text)
	m := newExplorer(&app{lang: "ko"}, p, false)
	m.w, m.h = 40, 30
	if v := m.render(); !strings.Contains(v, "요약 · 첫째 · 둘째 · 셋째") || !strings.Contains(v, "Tab 다음 묶음") {
		t.Errorf("no part names:\n%s", v)
	}
	press(m, "tab")
	if p.top != 3 {
		t.Errorf("tab: top %d, want 3", p.top)
	}
	press(m, "tab", "shift+tab")
	if p.top != 3 {
		t.Errorf("tab, shift+tab: top %d, want 3", p.top)
	}
	for i, l := range m.wrapped(p) {
		if i > 7 && i < 10 && !strings.HasPrefix(l, "  긴") {
			t.Errorf("folded line %d %q lost its indent", i, l)
		}
	}
	// a text without parts enough: no names, Tab does nothing
	q := textPage("t", "a\n  b")
	m = newExplorer(&app{lang: "ko"}, q, false)
	press(m, "tab")
	if v := m.render(); q.top != 0 || strings.Contains(v, "Tab") {
		t.Errorf("a short text: top %d\n%s", q.top, v)
	}
}
