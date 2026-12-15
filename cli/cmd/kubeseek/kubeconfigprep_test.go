package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestKubeconfigPrep: right after unpacking or building, no kubeconfig and
// no kubectl. The first screen says so in place of the scan, its page
// takes a file or looks again, and doctor says the same with where a
// kubeconfig comes from.
func TestKubeconfigPrep(t *testing.T) {
	t.Chdir(t.TempDir())
	dir := t.TempDir()
	missing := filepath.Join(dir, "kube", "config")
	a, _ := homeApp(t, "ok")
	get := a.getenv
	a.getenv = func(k string) string {
		switch k {
		case toolEnv[kubectlTool]:
			return filepath.Join(dir, "missing", kubectlTool)
		case "KUBECONFIG":
			return missing
		}
		return get(k)
	}
	if got := a.missingKubeconfig(""); len(got) != 1 || got[0] != missing {
		t.Fatalf("missing: %q", got)
	}
	st := &homeState{}
	m := newExplorer(a, a.homePage(st), false)
	m.w, m.h = 220, 40
	v := oneSpace(m.render())
	for _, w := range []string{"▲ 클러스터 kubeconfig가 없습니다 · 찾아본 곳: " + missing, "시작하기", "> kubeconfig 준비하기", "결과 보기", "클러스터 바꾸기"} {
		if !strings.Contains(v, oneSpace(w)) {
			t.Errorf("first screen lacks %q:\n%s", w, v)
		}
	}
	for _, w := range []string{"지금 스캔", "옵션 골라 스캔", "클러스터에 설치·설정", "kubectl이 없어"} {
		if strings.Contains(v, w) {
			t.Errorf("first screen has %q:\n%s", w, v)
		}
	}

	// its page
	press(m, "enter")
	v = oneSpace(m.render())
	for _, w := range []string{"kubeconfig 준비하기", "스캔하려면 클러스터 API 서버에 접속할 kubeconfig 파일이 있어야 합니다.", "> kubeconfig 파일 경로 입력", "다시 찾기",
		"관리자에게 스캔용 kubeconfig 받기", "EKS · GKE · AKS에서 받기", "직접 운영하는 클러스터"} {
		if !strings.Contains(v, oneSpace(w)) {
			t.Errorf("page lacks %q:\n%s", w, v)
		}
	}
	// looking again with still none stays and says so
	press(m, "down", "enter")
	if len(m.stack) != 2 || !strings.Contains(m.status, "아직 kubeconfig가 없습니다") {
		t.Errorf("look again, none: depth %d, %q", len(m.stack), m.status)
	}
	// a file: back on the first screen, which scans with it
	f := filepath.Join(dir, "scanner.kubeconfig")
	if err := os.WriteFile(f, []byte("apiVersion: v1\nkind: Config\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	press(m, "up", "enter", f, "enter")
	if v := m.render(); len(m.stack) != 1 || st.file != f || !strings.Contains(v, "지금 스캔") || strings.Contains(v, "kubeconfig가 없습니다") {
		t.Errorf("a file: depth %d, file %q:\n%s", len(m.stack), st.file, v)
	}

	// written where a scan looks (here KUBECONFIG): looking again finds it
	st2 := &homeState{}
	m2 := newExplorer(a, a.homePage(st2), false)
	m2.w, m2.h = 220, 40
	press(m2, "enter")
	if err := os.MkdirAll(filepath.Dir(missing), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(missing, []byte("apiVersion: v1\nkind: Config\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	press(m2, "down", "enter")
	if v := m2.render(); len(m2.stack) != 1 || !strings.Contains(m2.status, "kubeconfig를 찾았습니다") || !strings.Contains(v, "지금 스캔") {
		t.Errorf("look again, found: depth %d, %q:\n%s", len(m2.stack), m2.status, v)
	}

	// doctor: the same, with where one comes from (no collector needed)
	ls := a.doctorCluster(filepath.Join(dir, "nothing.kubeconfig"), "", false)
	if len(ls) != 1 || !strings.Contains(ls[0].text, "kubeconfig가 없습니다. 찾아본 곳: "+filepath.Join(dir, "nothing.kubeconfig")) {
		t.Fatalf("doctor: %+v", ls)
	}
	var hints []string
	for _, h := range ls[0].hints {
		hints = append(hints, h[0]+" "+h[1])
	}
	if s := strings.Join(hints, "\n"); !strings.Contains(s, "kubeseek scan --kubeconfig <파일>") || !strings.Contains(s, "kubeseek install --agentless") || !strings.Contains(s, "aws eks update-kubeconfig") {
		t.Errorf("doctor hints:\n%s", s)
	}
}
