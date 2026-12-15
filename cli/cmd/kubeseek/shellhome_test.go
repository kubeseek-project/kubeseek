package main

import (
	"bytes"
	"strings"
	"testing"
)

// TestShellFromHome: in the shell opened from the first screen, tui goes
// back to it and exit ends kubeseek; the start lists both.
func TestShellFromHome(t *testing.T) {
	for _, c := range []struct {
		line string
		quit bool
	}{{"tui\n", false}, {"exit\n", true}, {"quit\n", true}} {
		a, _ := homeApp(t, "existing")
		a.stdin, a.inHome = strings.NewReader(c.line), true
		if got := a.shell(); got != c.quit {
			t.Errorf("%q: quit %v, want %v", c.line, got, c.quit)
		}
		intro := oneSpace(a.stderr.(*bytes.Buffer).String())
		if !strings.Contains(intro, "tui 첫 화면(TUI)으로 돌아가기") || !strings.Contains(intro, "exit 끝내기") {
			t.Errorf("the start:\n%s", intro)
		}
	}
	// without the first screen there is none to go back to
	a, _ := homeApp(t, "existing")
	a.stdin = strings.NewReader("tui\nexit\n")
	if !a.shell() || !strings.Contains(a.stderr.(*bytes.Buffer).String(), `"tui"`) || strings.Contains(a.stderr.(*bytes.Buffer).String(), "첫 화면(TUI)") {
		t.Errorf("tui outside the first screen:\n%s", a.stderr)
	}
}

// TestHomeBackKeys: on the first screen a key for going back (an arrow
// pressed once too often) does not end it; q does. A results screen opened
// alone still ends with Esc.
func TestHomeBackKeys(t *testing.T) {
	a, _ := homeApp(t, "ok")
	a.inHome = true
	m := newExplorer(a, a.homePage(&homeState{}), false)
	m.w, m.h = 110, 30
	settle(m, m.Init())
	for _, k := range []string{"left", "esc", "backspace", "h"} {
		if press(m, k) {
			t.Fatalf("%s ended the first screen", k)
		}
		if v := m.render(); !strings.Contains(v, "첫 화면입니다. 끝내려면 q를 누르세요.") || !strings.Contains(v, "> 지금 스캔") {
			t.Errorf("%s:\n%s", k, v)
		}
	}
	// one page in, left goes back to the first screen
	settle(m, press2(m, "down", "enter"))
	if len(m.stack) != 2 {
		t.Fatalf("not opened: %d pages", len(m.stack))
	}
	settle(m, press2(m, "left"))
	if len(m.stack) != 1 {
		t.Errorf("left did not go back: %d pages", len(m.stack))
	}
	if !press(m, "q") {
		t.Error("q did not end it")
	}
	// alone (not the first screen): Esc ends, left does not
	a.inHome = false
	m2 := newExplorer(a, &xPage{title: "r", items: []xItem{{label: "x"}}}, false)
	if press(m2, "left") {
		t.Error("left ended a results screen")
	}
	if !press(m2, "esc") {
		t.Error("esc did not end a results screen opened alone")
	}
}

// TestAgo: when a result was made reads as people say it: minutes or
// hours today, yesterday with its time, days within a week, then the date.
func TestAgo(t *testing.T) {
	a, _ := homeApp(t, "ok") // now: 2026-12-08 10:00
	for at, want := range map[string]string{
		"20261208-095930": "방금",
		"20261208-093000": "30분 전",
		"20261208-010000": "9시간 전",
		"20261207-230000": "어제 23:00",
		"20261207-090000": "어제 09:00",
		"20261205-090000": "3일 전",
		"20261120-090000": "11월 20일",
		"20251201-090000": "2025-12-01",
	} {
		if got := a.ago(savedResult{at: at}); got != want {
			t.Errorf("%s: %q, want %q", at, got, want)
		}
	}
}
