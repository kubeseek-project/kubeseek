package main

import (
	"strings"
	"testing"
)

func TestScrollWindow(t *testing.T) {
	type w struct {
		from, to     int
		above, below bool
	}
	for _, c := range []struct {
		n, room, top int
		free         bool
		want         w
	}{
		{5, 10, 3, false, w{0, 5, false, false}},    // all fit
		{20, 10, 0, false, w{0, 9, false, true}},    // more below only
		{20, 10, 5, false, w{5, 13, true, true}},    // both
		{20, 10, 15, false, w{11, 20, true, false}}, // the end: above only
		{20, 10, 18, true, w{18, 20, true, false}},  // a text's last part at the top
	} {
		from, to, above, below := scrollWindow(c.n, c.room, c.top, c.free)
		if got := (w{from, to, above, below}); got != c.want {
			t.Errorf("%+v: %+v, want %+v", c, got, c.want)
		}
	}
}

// TestScrollMarks: a list taller than the screen says what is above and
// below it, and the cursor stays in sight.
func TestScrollMarks(t *testing.T) {
	a, _ := homeApp(t, "ok")
	m := newExplorer(a, a.homePage(&homeState{}), false)
	m.w, m.h = 100, 16
	settle(m, m.Init())
	v := m.render()
	if !strings.Contains(v, "▼ 아래에") || strings.Contains(v, "▲ 위에") {
		t.Fatalf("top of the list:\n%s", v)
	}
	if n := strings.Count(v, "\n") + 1; n > m.h {
		t.Errorf("%d lines on a screen of %d:\n%s", n, m.h, v)
	}
	settle(m, press2(m, "end"))
	v = m.render()
	if !strings.Contains(v, "▲ 위에") || strings.Contains(v, "▼ 아래에") || !strings.Contains(v, "> 끝내기") {
		t.Errorf("end of the list:\n%s", v)
	}
	if n := strings.Count(v, "\n") + 1; n > m.h {
		t.Errorf("%d lines on a screen of %d:\n%s", n, m.h, v)
	}
	// every item can be reached with the cursor on screen
	settle(m, press2(m, "home"))
	for i := 0; i < 30; i++ {
		settle(m, press2(m, "down"))
		if !strings.Contains(m.render(), "> ") {
			t.Fatalf("cursor off screen after %d downs:\n%s", i+1, m.render())
		}
	}
}
