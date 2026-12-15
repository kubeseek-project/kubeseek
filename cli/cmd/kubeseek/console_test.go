package main

import (
	"strings"
	"testing"
	"time"
)

// runConsole starts a run screen's command on its own, as the explorer's
// load would; it returns once the command ends.
func runConsole(m *explorer) chan struct{} {
	p := m.page()
	load := p.load
	p.load = nil
	done := make(chan struct{})
	go func() { load(); close(done) }()
	return done
}

// waitOut waits until the run screen shows sub.
func waitOut(t *testing.T, m *explorer, sub string) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); !strings.Contains(m.render(), sub); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("no %q:\n%s", sub, m.render())
		}
	}
}

// TestConsoleScreen: a command that asks (uninstall) runs inside the
// screen: its questions show at the bottom, the answers typed there go to
// it, and its output is left to read when it ends; Ctrl+C stops one
// without ending the screen.
func TestConsoleScreen(t *testing.T) {
	a, log := homeApp(t, "inv-both")
	m := newExplorer(a, &xPage{title: "home", items: []xItem{{label: "x"}}}, false)
	m.w, m.h = 120, 30
	m.stack = append(m.stack, a.consolePage("지우기", []string{"uninstall"}, nil))
	done := runConsole(m)
	waitOut(t, m, "모두 지워 설치 전 상태로 돌릴까요?")
	if v := m.render(); !strings.Contains(v, "Enter 입력 보내기") || !strings.Contains(v, "실행 중: kubeseek uninstall") {
		t.Errorf("not a run screen:\n%s", v)
	}
	press(m, "y", "enter")
	waitOut(t, m, "계속할까요?")
	press(m, "y", "enter")
	<-done
	m.Update(xLoaded{})
	v := m.render()
	if p := m.page(); p.text == nil || !strings.Contains(p.title, "끝났습니다") || !strings.Contains(v, "cronjob/kubeseek-scan") {
		t.Errorf("the output is not left to read:\n%s", v)
	}
	if len(callsOf(kubectlLog(t, log), "delete")) == 0 {
		t.Error("the answers did not reach the command")
	}
	press(m, "enter")
	if m.page().title != "home" {
		t.Errorf("Enter does not go back: %s", m.page().title)
	}

	// Ctrl+C stops the command, not the screen
	b, log := homeApp(t, "inv-both")
	n := newExplorer(b, &xPage{title: "home", items: []xItem{{label: "x"}}}, false)
	n.w, n.h = 120, 30
	n.stack = append(n.stack, b.consolePage("지우기", []string{"uninstall"}, nil))
	done = runConsole(n)
	waitOut(t, n, "모두 지워")
	if press(n, "esc"); !strings.Contains(n.render(), "멈추려면 Ctrl+C를 누르세요") {
		t.Errorf("Esc while it runs:\n%s", n.render())
	}
	if press(n, "ctrl+c") {
		t.Fatal("Ctrl+C ended the screen")
	}
	<-done
	n.Update(xLoaded{})
	if p := n.page(); !strings.Contains(p.title, "멈췄습니다") || len(callsOf(kubectlLog(t, log), "delete")) != 0 {
		t.Errorf("not stopped: %s", p.title)
	}
}
