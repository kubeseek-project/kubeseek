package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// TestScanOptions: the options screen builds kubeseek scan's flags in the
// screen, shows the command, asks before the options that need care, and
// runs the scan with them in the run screen.
func TestScanOptions(t *testing.T) {
	a, _ := homeApp(t, "ok")
	st := &homeState{}
	a.homePage(st) // the cluster, as from the first screen
	m := newExplorer(a, a.scanOptsPage(st), false)
	m.w, m.h = 120, 60
	settle(m, m.Init())
	v := m.render()
	for _, w := range []string{"스캔 옵션", "고른 옵션은 이 클러스터용으로 저장되어 '지금 스캔'에도 쓰입니다.", "옵션 없음 · 기본값으로 스캔합니다.", "> 이대로 스캔",
		"이 두 옵션은 저장되지 않습니다. 켜도 KubeSeek을 끝내면 꺼집니다.", "결과물", "HTML 보고서도 만들기", "EKS", "주의할 옵션", "고급", "같은 명령: kubeseek scan"} {
		if !strings.Contains(oneSpace(v), w) {
			t.Errorf("lacks %q:\n%s", w, v)
		}
	}
	for _, it := range m.page().items {
		if strings.Contains(it.label, "결과 폴더") && !strings.Contains(it.desc, "같은 폴더에 다시 스캔할 수 없어 저장하지 않음") {
			t.Errorf("result folder: %q", it.desc)
		}
	}
	pick := func(label string) {
		t.Helper()
		p := m.page()
		for i, j := range p.shown() {
			if strings.Contains(p.items[j].label, label) {
				p.cur = i
				settle(m, press2(m, "enter"))
				return
			}
		}
		t.Fatalf("no %q:\n%s", label, m.render())
	}

	// a toggle: on in place, the command follows
	pick("HTML 보고서도 만들기")
	if v := m.render(); !strings.Contains(v, "HTML 보고서도 만들기: 켬") || !strings.Contains(oneSpace(v), "같은 명령: kubeseek scan --html") || len(m.stack) != 1 {
		t.Errorf("html on:\n%s", v)
	}
	// an input: checked, then back with the value
	pick("일부 시나리오만")
	m.page().input.value = "bad id"
	settle(m, press2(m, "enter"))
	if v := m.render(); !strings.Contains(v, "시나리오 ID 형식이 아닙니다: bad id") {
		t.Errorf("bad scenario:\n%s", v)
	}
	m.page().input.value = "KubeSeek-014, KubeSeek-041"
	settle(m, press2(m, "enter"))
	if v := oneSpace(m.render()); !strings.Contains(v, "kubeseek scan --scenario KubeSeek-014 --scenario KubeSeek-041 --html") || len(m.stack) != 1 {
		t.Errorf("scenarios:\n%s", v)
	}
	// a file that is not there
	pick("위험 수용 파일")
	m.page().input.value = filepath.Join(t.TempDir(), "none.yaml")
	settle(m, press2(m, "enter"))
	if v := m.render(); !strings.Contains(v, "none.yaml") || !strings.Contains(v, "없는 경로입니다") {
		t.Errorf("missing file:\n%s", v)
	}
	settle(m, press2(m, "esc"))
	// the AWS overrides turn the collection on; the cluster name has --aws in it
	pick("EKS 클러스터 이름")
	m.page().input.value = "prod-eks"
	settle(m, press2(m, "enter"))
	if f := st.opts.flags(); !slices.Contains(f, "--aws-cluster") || slices.Contains(f, "--aws") {
		t.Errorf("aws cluster: %q", f)
	}
	// cloud paths go round: auto → on → off → auto
	pick("클라우드 신원 경로")
	pick("클라우드 신원 경로")
	if f := st.opts.flags(); !strings.Contains(strings.Join(f, " "), "--cloud-paths off") {
		t.Errorf("cloud paths: %q", f)
	}
	pick("클라우드 신원 경로")

	// asked first: cancel leaves it off, turn on sets it
	pick("Pod Security 면제 확인")
	if v := m.render(); !strings.Contains(v, "요청마다 감사 로그에 남고") || !strings.Contains(v, "> 취소") {
		t.Errorf("probe asks first:\n%s", v)
	}
	settle(m, press2(m, "enter"))
	if slices.Contains(st.opts.flags(), "--probe-admission") || len(m.stack) != 1 {
		t.Errorf("probe on after cancel: %q", st.opts.flags())
	}
	pick("Pod Security 면제 확인")
	settle(m, press2(m, "down", "enter"))
	if !slices.Contains(st.opts.flags(), "--probe-admission") {
		t.Errorf("probe not on: %q", st.opts.flags())
	}
	// off again at once, no question
	pick("Pod Security 면제 확인")
	if slices.Contains(st.opts.flags(), "--probe-admission") || len(m.stack) != 1 {
		t.Errorf("probe off: %q", st.opts.flags())
	}

	// the options stay for the run: the page made again has them
	if v := oneSpace(newExplorer(a, a.scanOptsPage(st), false).render()); !strings.Contains(v, "HTML 보고서도 만들기 ✓ 켬") {
		t.Errorf("options not kept:\n%s", v)
	}
	// clear them
	pick("옵션 모두 끄기")
	if f := st.opts.flags(); len(f) != 0 {
		t.Errorf("not cleared: %q", f)
	}
	if v := m.render(); !strings.Contains(v, "옵션을 모두 껐습니다.") || !strings.Contains(v, "옵션 없음") {
		t.Errorf("cleared:\n%s", v)
	}

	// run: the scan with the flags, in the run screen
	pick("HTML 보고서도 만들기")
	dir := filepath.Join(t.TempDir(), "out")
	pick("결과 폴더")
	m.page().input.value = dir
	settle(m, press2(m, "enter"))
	if f := st.opts.flags(); !slices.Equal(f, []string{"-o", dir, "--html"}) {
		t.Fatalf("flags %q", f)
	}
	// the run screen gets the scan with them (opened, not run here)
	run := m.page().items[0]
	if !strings.Contains(run.label, "이대로 스캔") || run.cmd != commandLine([]string{"kubeseek", "scan", "-o", dir, "--html"}) {
		t.Errorf("scan item: %q %q", run.label, run.cmd)
	}
	cp, err := run.open()
	if err != nil || cp.con == nil || cp.con.cmd != run.cmd {
		t.Errorf("run screen: %v %+v", err, cp)
	}

	// Scan now on the first screen scans with them; the careful ones and
	// the folder stay for this run only
	pick("인증서 검증 없는 연결 허용")
	settle(m, press2(m, "down", "enter"))
	scanNow := func(st *homeState) xItem {
		t.Helper()
		for _, it := range a.homePage(st).items {
			if it.label == "지금 스캔" {
				return it
			}
		}
		t.Fatal("no Scan now")
		return xItem{}
	}
	if it := scanNow(st); it.cmd != commandLine([]string{"kubeseek", "scan", "-o", dir, "--html", "--allow-insecure-tls"}) || !strings.Contains(it.desc, "저장된 옵션 3개 적용") {
		t.Errorf("scan now, this run: %q %q", it.cmd, it.desc)
	}
	// the next run of kubeseek: only the saved one
	st2 := &homeState{}
	if it := scanNow(st2); it.cmd != "kubeseek scan --html" || !strings.Contains(it.desc, "저장된 옵션 1개 적용") {
		t.Errorf("scan now, next run: %q %q", it.cmd, it.desc)
	}
	path, _ := a.scanOptsPath()
	if b, err := os.ReadFile(path); err != nil || !strings.Contains(string(b), `"html": true`) || strings.Contains(string(b), "insecure") || strings.Contains(string(b), "probe") || strings.Contains(string(b), "out") {
		t.Errorf("saved file: %v\n%s", err, b)
	}
	// cleared: the cluster's entry goes, Scan now has no options
	m2 := newExplorer(a, a.scanOptsPage(st2), false)
	m2.w, m2.h = 120, 60
	m = m2
	pick("옵션 모두 끄기")
	if it := scanNow(&homeState{}); it.cmd != "kubeseek scan" || strings.Contains(it.desc, "저장된 옵션") {
		t.Errorf("cleared, next run: %q %q", it.cmd, it.desc)
	}
}
