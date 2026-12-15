package main

import (
	"strings"
	"testing"
)

// TestLangSwitch: the first screen switches the language, with or without
// an install, and kubeseek starts in it next time.
func TestLangSwitch(t *testing.T) {
	a, _ := homeApp(t, "nocontext") // nothing installed, no context
	m := newExplorer(a, a.homePage(&homeState{}), false)
	m.w, m.h = 120, 50
	settle(m, m.Init())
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
	if v := oneSpace(m.render()); !strings.Contains(v, "언어 · Language 한국어") {
		t.Fatalf("no language item:\n%s", v)
	}
	pick("언어 · Language")
	v := m.render()
	if a.lang != "en" || !strings.Contains(v, "Language: English. KubeSeek starts in it next time too.") || !strings.Contains(oneSpace(v), "Language · 언어 English") || !strings.Contains(v, "Quit") {
		t.Errorf("switched to English: %s\n%s", a.lang, v)
	}
	if got := detectLang(nil, a.getenv); got != "en" {
		t.Errorf("next start: %s", got)
	}
	pick("Language · 언어")
	if a.lang != "ko" || detectLang(nil, a.getenv) != "ko" || !strings.Contains(m.render(), "끝내기") {
		t.Errorf("back to Korean: %s\n%s", a.lang, m.render())
	}
}
