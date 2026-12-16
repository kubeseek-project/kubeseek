package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
)

// homeApp is an app for the first screen in Korean, without colors, with
// the fake kubectl in mode (its calls logged to the returned file). As in
// home, the commands it runs keep the language of the screen, whatever the
// language of the computer.
func homeApp(t *testing.T, mode string) (*app, string) {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	log := filepath.Join(t.TempDir(), "kubectl.log")
	env := map[string]string{toolEnv[kubectlTool]: self, toolEnv[serverTool]: self, toolEnv[engineTool]: enginePath,
		toolEnv[recommendTool]: filepath.Join(t.TempDir(), "missing", recommendTool), "KUBESEEK_CONFIG_DIR": t.TempDir()}
	var out, errb bytes.Buffer
	a := &app{ctx: context.Background(), lang: "ko", stdout: &out, stderr: &errb,
		toolEnv: []string{fakeKubectlEnv + "=" + mode, fakeKubectlLogEnv + "=" + log},
		now:     func() time.Time { return time.Date(2026, 12, 8, 10, 0, 0, 0, time.Local) }}
	a.getenv = func(k string) string {
		if k == "KUBESEEK_LANG" {
			return a.lang
		}
		return env[k]
	}
	return a, log
}

// settle runs what a screen started (a load, a page) until it is done.
func settle(m *explorer, cmd tea.Cmd) {
	for cmd != nil {
		msg := cmd()
		if _, ok := msg.(tea.QuitMsg); ok {
			return
		}
		_, cmd = m.Update(msg)
	}
}

// homeResults puts two results of one cluster in kubeseek-results, the
// newer made by a scan here (target.json of the fake kubectl's server).
func homeResults(t *testing.T) (older, newer string) {
	t.Helper()
	in, src := collected(t), filepath.Join(t.TempDir(), "src")
	if r := runApp(t, "", "scan", in, "-o", src, "--scenario", recScenario); r.code != exitOK {
		t.Fatalf("scan: exit %d\n%s", r.code, r.stderr)
	}
	older, newer = filepath.Join(resultsBase, "k8s-ns-ks-20261206-101500"), filepath.Join(resultsBase, "k8s-ns-ks-20261207-090000")
	for _, dst := range []string{older, newer} {
		if err := os.MkdirAll(dst, 0o700); err != nil {
			t.Fatal(err)
		}
		for f, from := range map[string]string{reportFile: src, snapshotFile: in} {
			b, err := os.ReadFile(filepath.Join(from, f))
			if err != nil {
				t.Fatal(err)
			}
			os.WriteFile(filepath.Join(dst, f), b, 0o600)
		}
	}
	writeTarget(newer, "test-ctx", "https://127.0.0.1:6443")
	return older, newer
}

// TestHomeScreen: the cluster, its last scan and install; the saved
// results, one opened with its comparison; another context for the run.
func TestHomeScreen(t *testing.T) {
	t.Chdir(t.TempDir())
	older, newer := homeResults(t)
	a, log := homeApp(t, "existing")
	st := &homeState{}
	m := newExplorer(a, a.homePage(st), false)
	m.w, m.h = 110, 30
	want := func(what string, wants ...string) {
		t.Helper()
		v := m.render()
		for _, w := range wants {
			if !strings.Contains(oneSpace(v), oneSpace(w)) {
				t.Errorf("%s: lacks %q:\n%s", what, w, v)
			}
		}
	}
	want("before the check", "설치  확인 중...")
	settle(m, m.Init())
	want("home", "KubeSeek", "클러스터  test-ctx  (https://127.0.0.1:6443)",
		"마지막 스캔  어제 09:00 · k8s-ns-ks-20261207-090000", "인클러스터  정기 스캔 · 대시보드",
		"> 지금 스캔", "옵션 골라 스캔", "결과 보기", "지난 결과와 비교", "클러스터 바꾸기", "대시보드 열기", "클러스터에 설치·설정",
		"AI 클라이언트 연결", "명령 직접 입력", "끝내기")

	// the saved results, newest first, one of this cluster; one opens
	settle(m, press2(m, "down", "down", "enter"))
	want("results", "결과 보기", "결과 2개", "클러스터에서 새 결과 가져오기", "k8s-ns-ks-20261207-090000", "이 클러스터", "k8s-ns-ks-20261206-101500", "다른 폴더 열기")
	settle(m, press2(m, "down", "enter"))
	want("a result", "KubeSeek 결과", "지난 결과와 비교 (k8s-ns-ks-20261206-101500)")
	settle(m, press2(m, "end", "enter"))
	want("its comparison", "같은 명령: kubeseek diff", "이전  "+older, "최신  "+newer, "경로 판정 변화")
	settle(m, press2(m, "esc", "esc", "esc"))
	want("back home", "> 결과 보기")

	// another context: used by this run, the install asked again
	settle(m, press2(m, "down", "down", "enter"))
	want("contexts", "고른 context는 이번에만", "test-ctx", "지금", "other-ctx", "https://10.9.9.9:6443")
	settle(m, press2(m, "down", "enter"))
	want("other context", "클러스터  other-ctx  (https://10.9.9.9:6443)  이번만 사용",
		"가장 최근 결과", "이번에는 other-ctx를 씁니다.")
	b, _ := os.ReadFile(log)
	if !strings.Contains(string(b), `"--context","other-ctx","-n","kubeseek","get","cronjob/kubeseek-scan"`) {
		t.Errorf("the install of the other context was not asked:\n%s", b)
	}
	if !press(m, "q") {
		t.Error("q did not quit")
	}
}

// TestHomeKubeconfigFile: a kubeconfig file of kubeseek access is chosen
// in Another cluster; the run's commands and the install check use it.
func TestHomeKubeconfigFile(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	f := filepath.Join(dir, "kubeseek-reader-prod.kubeconfig")
	if err := os.WriteFile(f, []byte("apiVersion: v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	a, log := homeApp(t, "ok")
	st := &homeState{}
	m := newExplorer(a, a.homePage(st), false)
	m.w, m.h = 110, 30
	settle(m, m.Init())
	settle(m, press2(m, "down", "down", "down", "enter"))
	if v := m.render(); !strings.Contains(v, "kubeconfig 파일 kubeseek-reader-prod.kubeconfig 쓰기") || !strings.Contains(v, "다른 kubeconfig 파일 열기") || strings.Contains(v, "원래 kubeconfig로") {
		t.Fatalf("contexts:\n%s", v)
	}
	settle(m, press2(m, "down", "down", "enter"))
	v := m.render()
	for _, w := range []string{"이제 kubeseek-reader-prod.kubeconfig 파일(context kubeseek-reader@prod)을 씁니다.",
		"kubeseek-reader-prod.kubeconfig 파일의 context", "kubeseek-reader@prod", "https://10.0.0.1:6443", "원래 kubeconfig로 돌아가기"} {
		if !strings.Contains(v, w) {
			t.Errorf("file chosen: lacks %q:\n%s", w, v)
		}
	}
	if strings.Contains(v, "kubeconfig 파일 kubeseek-reader-prod.kubeconfig 쓰기") || strings.Contains(v, "other-ctx") {
		t.Errorf("file chosen: the usual contexts or the file again:\n%s", v)
	}
	settle(m, press2(m, "esc"))
	if v := m.render(); !strings.Contains(oneSpace(v), "클러스터 kubeseek-reader@prod (https://10.0.0.1:6443) 파일 kubeseek-reader-prod.kubeconfig") {
		t.Errorf("home with the file:\n%s", v)
	}
	if got := st.ctxArgs(); !slices.Equal(got, []string{"--kubeconfig", f}) {
		t.Errorf("ctxArgs %q", got)
	}
	b, _ := os.ReadFile(log)
	asked := false
	for _, l := range strings.Split(string(b), "\n") {
		asked = asked || (strings.Contains(l, "kubeseek-reader-prod.kubeconfig") && strings.Contains(l, "cronjob/kubeseek-scan"))
	}
	if !asked {
		t.Errorf("the install was not asked with the file:\n%s", b)
	}

	// a file not there; back to the usual kubeconfig
	if _, err := a.useKubeconfig(st, filepath.Join(dir, "missing.kubeconfig")); err == nil || st.file != f {
		t.Errorf("missing file: %v, file %q", err, st.file)
	}
	if msg, err := a.useKubeconfig(st, ""); err != nil || st.file != "" || st.current() != "test-ctx" || msg != "원래 kubeconfig로 돌아왔습니다." {
		t.Errorf("usual: %q %v, file %q, ctx %q", msg, err, st.file, st.current())
	}

	// a path typed: back on the contexts, those of the file
	m2 := newExplorer(a, a.contextsPage(st), false)
	m2.w, m2.h = 110, 30
	p := m2.page()
	i := slices.IndexFunc(p.items, func(it xItem) bool { return it.label == "다른 kubeconfig 파일 열기" })
	settle(m2, m2.open(&p.items[i]))
	m2.page().input.value = f
	settle(m2, press2(m2, "enter"))
	if v := m2.render(); st.file != f || len(m2.stack) != 1 || !strings.Contains(v, "kubeseek-reader@prod") {
		t.Errorf("typed path: file %q, %d pages:\n%s", st.file, len(m2.stack), v)
	}

	// the same with numbered lines
	a.useKubeconfig(st, "")
	var out bytes.Buffer
	a.stdin, a.stdout = strings.NewReader("4\n"+f+"\nq\n"), &out
	if err := a.exploreLines(a.contextsPage(st)); err != nil || st.file != f || !strings.Contains(out.String(), "kubeseek-reader@prod") {
		t.Errorf("lines: %v, file %q:\n%s", err, st.file, out.String())
	}

	// no kubectl: the file is used as it is, the scan reads it
	a3, _ := homeApp(t, "ok")
	get := a3.getenv
	a3.getenv = func(k string) string {
		if k == toolEnv[kubectlTool] {
			return filepath.Join(t.TempDir(), "missing", kubectlTool)
		}
		return get(k)
	}
	st3 := &homeState{}
	m3 := newExplorer(a3, a3.homePage(st3), false)
	m3.w, m3.h = 110, 30
	if v := m3.render(); !strings.Contains(v, "클러스터 바꾸기") {
		t.Errorf("no kubectl: no Another cluster:\n%s", v)
	}
	if msg, err := a3.useKubeconfig(st3, f); err != nil || st3.file != f || !strings.Contains(msg, "kubectl이 없어") {
		t.Errorf("no kubectl: %q %v", msg, err)
	}
	if v := newExplorer(a3, a3.homePage(st3), false).render(); !strings.Contains(oneSpace(v), "kubeconfig 파일 kubeseek-reader-prod.kubeconfig ('클러스터 바꾸기'에서 고름)") || !strings.Contains(v, "> 지금 스캔") {
		t.Errorf("no kubectl, file:\n%s", v)
	}
}

// TestHomeKubeconfigKept: the kubeconfig file picked is the one of the
// next runs too, next to the language in prefs.json; back to the usual
// one, or the file gone, it is forgotten.
func TestHomeKubeconfigKept(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	f := filepath.Join(dir, "kubeseek-reader-prod.kubeconfig")
	if err := os.WriteFile(f, []byte("apiVersion: v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	a, _ := homeApp(t, "ok")
	if st := a.newHomeState(); st.file != "" || st.fileGone != "" {
		t.Fatalf("nothing kept yet: %+v", st)
	}

	// picked by a relative path: kept as the absolute one
	if _, err := a.useKubeconfig(&homeState{}, filepath.Base(f)); err != nil {
		t.Fatal(err)
	}
	if got := loadPrefs(a.getenv).Kubeconfig; got != f {
		t.Fatalf("kept %q, want %q", got, f)
	}
	st := a.newHomeState()
	if st.file != f || !slices.Equal(st.ctxArgs(), []string{"--kubeconfig", f}) {
		t.Fatalf("next run: file %q", st.file)
	}
	screen := func(st *homeState) string {
		m := newExplorer(a, a.homePage(st), false)
		m.w, m.h = 400, 40
		return oneSpace(m.render())
	}
	if v := screen(st); !strings.Contains(v, "kubeseek-reader@prod (https://10.0.0.1:6443) 파일 kubeseek-reader-prod.kubeconfig") {
		t.Errorf("next run's first screen:\n%s", v)
	}

	// the language is saved apart from it, and keeps it
	if err := saveLang(a.getenv, "en"); err != nil {
		t.Fatal(err)
	}
	if p := loadPrefs(a.getenv); p.Lang != "en" || p.Kubeconfig != f {
		t.Errorf("after the language: %+v", p)
	}

	// back to the usual one: forgotten, the language stays
	if _, err := a.useKubeconfig(st, ""); err != nil {
		t.Fatal(err)
	}
	if p := loadPrefs(a.getenv); p.Kubeconfig != "" || p.Lang != "en" || a.newHomeState().file != "" {
		t.Errorf("usual: %+v", p)
	}

	// the file gone: the usual one, said once, forgotten
	if _, err := a.useKubeconfig(st, f); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(f); err != nil {
		t.Fatal(err)
	}
	st = a.newHomeState()
	if st.file != "" || st.fileGone != f || loadPrefs(a.getenv).Kubeconfig != "" {
		t.Fatalf("gone: %+v", st)
	}
	if v := screen(st); !strings.Contains(v, "kubeconfig 파일 전에 고른 kubeconfig 파일이 없어 원래 kubeconfig를 씁니다: "+f) || !strings.Contains(v, "클러스터 test-ctx") {
		t.Errorf("gone, first screen:\n%s", v)
	}
	if st := a.newHomeState(); st.fileGone != "" {
		t.Errorf("said again: %+v", st)
	}
}

// press2 is press for a screen whose work is settled after it: it returns
// the command the last key started.
func press2(m *explorer, keys ...string) tea.Cmd {
	var cmd tea.Cmd
	for _, k := range keys {
		settle(m, cmd)
		_, cmd = m.Update(keyOf(k))
	}
	return cmd
}

// TestHomeStates: no install, an install that cannot be asked, no
// kubectl, no saved results.
func TestHomeStates(t *testing.T) {
	t.Chdir(t.TempDir())
	for _, c := range []struct {
		mode        string
		wants, nots []string
	}{
		{"ok", []string{"설치  없음", "마지막 스캔  아직 없음", "> 지금 스캔", "대시보드 열기"}, []string{"지난 결과와 비교"}},
		{"down", []string{"설치  확인하지 못함: Unable to connect"}, nil},
		{"nocontext", []string{"kubeconfig를 읽지 못했습니다", "클러스터에 설치·설정"}, []string{"클러스터 설치  "}},
	} {
		a, _ := homeApp(t, c.mode)
		m := newExplorer(a, a.homePage(&homeState{}), false)
		m.w, m.h = 110, 30
		settle(m, m.Init())
		v := m.render()
		for _, w := range c.wants {
			if !strings.Contains(oneSpace(v), oneSpace(w)) {
				t.Errorf("%s: lacks %q:\n%s", c.mode, w, v)
			}
		}
		for _, w := range c.nots {
			if strings.Contains(oneSpace(v), oneSpace(w)) {
				t.Errorf("%s: has %q:\n%s", c.mode, w, v)
			}
		}
	}

	// no kubectl: the scan still runs on the kubeconfig's context
	a, _ := homeApp(t, "ok")
	get := a.getenv
	conf := filepath.Join(t.TempDir(), "config")
	if err := os.WriteFile(conf, []byte("apiVersion: v1\nkind: Config\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	a.getenv = func(k string) string {
		switch k {
		case toolEnv[kubectlTool]:
			return filepath.Join(t.TempDir(), "missing", kubectlTool)
		case "KUBECONFIG":
			return conf
		}
		return get(k)
	}
	st := &homeState{}
	v := newExplorer(a, a.homePage(st), false).render()
	for _, w := range []string{"kubectl이 없어 context 목록을", "> 지금 스캔", "클러스터에 설치·설정"} {
		if !strings.Contains(v, w) {
			t.Errorf("no kubectl: lacks %q:\n%s", w, v)
		}
	}
	// what is installed is not known: the settings are there to try
	m := newExplorer(a, a.installPage(st), false)
	v = m.render()
	for _, w := range []string{"kubectl이 없어 context 목록을", "설치하기", "인클러스터 설정", "지우기"} {
		if !strings.Contains(v, w) {
			t.Errorf("no kubectl, install page: lacks %q:\n%s", w, v)
		}
	}
	// only the read access for other computers: shown, and its kubeconfig renewed from the install page
	a3, _ := homeApp(t, "home-agentless")
	st3 := &homeState{}
	m3 := newExplorer(a3, a3.homePage(st3), false)
	m3.w, m3.h = 110, 30
	settle(m3, m3.Init())
	if v := m3.render(); !strings.Contains(oneSpace(v), "✓ 에이전트리스 외부 스캔용 읽기 권한") || strings.Contains(v, "인클러스터") || strings.Contains(v, "읽기 전용") {
		t.Errorf("read access not shown by its kind:\n%s", v)
	}
	if v := newExplorer(a3, a3.installPage(st3), false).render(); !strings.Contains(v, "에이전트리스 설정") || strings.Contains(v, "인클러스터 설정") || !strings.Contains(v, "스캔용 kubeconfig 새로 받기") || !strings.Contains(v, "지우기") {
		t.Errorf("read access, install page:\n%s", v)
	}
	// the in-cluster install only: no access item
	a4, _ := homeApp(t, "existing")
	st4 := &homeState{}
	m4 := newExplorer(a4, a4.homePage(st4), false)
	settle(m4, m4.Init())
	if v := m4.render(); !strings.Contains(oneSpace(v), "✓ 인클러스터 정기 스캔 · 대시보드") || strings.Contains(v, "에이전트리스") {
		t.Errorf("in-cluster only, by its kind:\n%s", v)
	}
	if v := newExplorer(a4, a4.installPage(st4), false).render(); strings.Contains(v, "kubeseek access") || !strings.Contains(v, "지우기") {
		t.Errorf("in-cluster only, install page:\n%s", v)
	}
	// a kubeconfig for scans (read only): its permissions in place of install
	a5, _ := homeApp(t, "reader")
	st5 := &homeState{}
	st5.credOf, st5.cred = "\x00test-ctx", targetCred{Kind: "token", Identity: "kubeseek/kubeseek-reader", Expires: "2026-12-11T09:00:00+09:00"}
	m5 := newExplorer(a5, a5.homePage(st5), false)
	m5.w, m5.h = 110, 34
	settle(m5, m5.Init())
	v5 := m5.render()
	for _, w := range []string{"✓ 에이전트리스 외부 스캔용 읽기 권한", "▲ 권한 읽기 전용이라 스캔만 할 수 있음 (설치·설정은 관리자 kubeconfig로)", "스캔 권한 보기"} {
		if !strings.Contains(oneSpace(v5), w) {
			t.Errorf("reader: lacks %q:\n%s", w, v5)
		}
	}
	if strings.Contains(v5, "클러스터에 설치·설정") {
		t.Errorf("reader: install offered:\n%s", v5)
	}
	v5 = newExplorer(a5, a5.permPage(st5), false).render()
	for _, w := range []string{"이 kubeconfig는 읽기 전용이라 설치나 설정을 바꿀 수 없습니다.", "관리자 kubeconfig가 있는 컴퓨터", "kubeseek/kubeseek-reader (서비스 계정 토큰)", "▲ 2026-12-11 만료 (3일 남음)", "Secret 목록", "새 kubeconfig 받는 방법", "권한 점검 (kubeseek doctor)"} {
		if !strings.Contains(oneSpace(v5), w) {
			t.Errorf("reader page: lacks %q:\n%s", w, v5)
		}
	}
	// known not installed: nothing of either kind
	a6, _ := homeApp(t, "ok")
	m6 := newExplorer(a6, a6.homePage(&homeState{}), false)
	settle(m6, m6.Init())
	if v := m6.render(); !strings.Contains(oneSpace(v), "설치 없음") || strings.Contains(v, "에이전트리스") {
		t.Errorf("not installed:\n%s", v)
	}
	// known not installed: install only
	a2, _ := homeApp(t, "ok")
	st2 := &homeState{}
	m2 := newExplorer(a2, a2.homePage(st2), false)
	settle(m2, m2.Init())
	if v := newExplorer(a2, a2.installPage(st2), false).render(); strings.Contains(v, "설정 보기") || !strings.Contains(v, "설치하기") {
		t.Errorf("not installed, install page:\n%s", v)
	}
}

// TestHomeLogo: the first screen has the banner where colors are on and
// the screen has room, the title else; the page fits either way.
func TestHomeLogo(t *testing.T) {
	t.Chdir(t.TempDir())
	a, _ := homeApp(t, "ok")
	a.color = true
	m := newExplorer(a, a.homePage(&homeState{}), true)
	settle(m, m.Init())
	for _, c := range []struct {
		w, h int
		logo bool
	}{{100, 40, true}, {100, 18, false}, {40, 40, false}} {
		m.w, m.h = c.w, c.h
		lines := strings.Split(m.render(), "\n")
		if got := strings.Contains(m.render(), `|_|\_\\__,_|`); got != c.logo {
			t.Errorf("%dx%d: logo %v, want %v", c.w, c.h, got, c.logo)
		}
		if len(lines) != c.h {
			t.Errorf("%dx%d: %d lines", c.w, c.h, len(lines))
		}
	}
	a.color = false
	if a.logo() != nil {
		t.Error("a logo without colors")
	}
}

// TestExploreRun: an item's work runs with the screen gone and the screen
// comes back; quit items and work that asks to quit end it.
func TestExploreRun(t *testing.T) {
	a := &app{lang: "ko", ctx: context.Background(), getenv: func(string) string { return "" }, stderr: &bytes.Buffer{}}
	ran, got := 0, ""
	root := &xPage{title: "t", items: []xItem{
		{label: "run", direct: true, run: func() bool { ran++; return false }},
		{label: "ask", open: func() (*xPage, error) {
			return &xPage{title: "q", input: &xInput{prompt: "v", value: "x", run: func(v string) bool { got = v; return true }}}, nil
		}},
		{label: "end", quit: true},
	}}
	m := newExplorer(a, root, false)
	if !press(m, "enter") || m.run == nil {
		t.Fatal("a run item: the screen did not give way")
	}
	if a.runHere(m.run, m.direct) || ran != 1 {
		t.Errorf("run: ran %d times, or quit", ran)
	}
	m.run = nil
	press(m, "down", "enter")
	if !press(m, "y", "enter") || m.run == nil {
		t.Fatal("an input that runs: the screen did not give way")
	}
	if !a.runHere(m.run, true) || got != "xy" {
		t.Errorf("input run: got %q, want a quit with xy", got)
	}
	m.run = nil
	press(m, "esc", "down", "down")
	if !press(m, "enter") || m.run != nil {
		t.Error("the quit item did not quit")
	}

	// a work stopped with Ctrl+C says so, and the screen comes back
	var errb bytes.Buffer
	a.stderr = &errb
	if a.runHere(func() { a.interrupt(); <-a.ctx.Done() }, true) || !strings.Contains(errb.String(), "멈췄습니다") {
		t.Errorf("stopped work: %q", errb.String())
	}
	if a.ctx.Err() != nil {
		t.Error("the stop reached the screen's context")
	}
}

// TestScanTarget: a scan that collects keeps the context and API server it
// collected from, for the first screen.
func TestScanTarget(t *testing.T) {
	t.Chdir(t.TempDir())
	r := runAppWith(t, "", "", func(a *app) { a.tty = true }, "scan", "--scenario", recScenario)
	if r.code != exitOK {
		t.Fatalf("scan: exit %d\n%s", r.code, r.stderr)
	}
	res := savedResults()
	if len(res) != 1 {
		t.Fatalf("%d results", len(res))
	}
	if got := readTarget(res[0].dir); got != (targetDoc{"test", "https://127.0.0.1:6443"}) {
		t.Errorf("target.json: %+v", got)
	}
}

// TestPreviousResult: the result before one, of its cluster.
func TestPreviousResult(t *testing.T) {
	t.Chdir(t.TempDir())
	for _, n := range []string{"a-20261206-101500", "a-20261207-090000", "a-20261207-090000-2", "b-20261207-000000"} {
		os.MkdirAll(filepath.Join(resultsBase, n), 0o700)
		os.WriteFile(filepath.Join(resultsBase, n, reportFile), []byte("{}"), 0o600)
	}
	for dir, want := range map[string]string{
		"a-20261207-090000-2": "a-20261207-090000",
		"a-20261207-090000":   "a-20261206-101500",
		"a-20261206-101500":   "",
		"b-20261207-000000":   "",
		"elsewhere":           "",
	} {
		got := previousResult(filepath.Join(resultsBase, dir))
		if want != "" {
			want = filepath.Join(resultsBase, want)
		}
		if got != want {
			t.Errorf("%s: %q, want %q", dir, got, want)
		}
	}
}
