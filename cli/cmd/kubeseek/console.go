package main

import (
	"context"
	"io"
	"strings"
	"sync"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"
)

// The run screen: a command of kubeseek run inside the explorer instead of
// the screen giving way to the terminal (2026-12-15: "the TUI keeps
// leaving"). Its output shows as it comes; what it asks (install,
// uninstall, access ask by lines) is answered on the line at the bottom;
// Ctrl+C stops it. When it ends the page becomes its output to read, or
// the page that follows (a scan: its results).

func init() {
	for k, v := range consoleMessages {
		messages[k] = v
	}
}

var consoleMessages = map[string][2]string{
	"con_keys":    {"Enter send the answer · Ctrl+C stop · PgUp PgDn scroll", "Enter 입력 보내기 · Ctrl+C 멈추기 · PgUp PgDn 스크롤"},
	"con_running": {"running: %s", "실행 중: %s"},
	"con_ok":      {"done", "끝났습니다"},
	"con_failed":  {"ended with exit code %d", "실패했습니다 (종료 코드 %d)"},
	"con_stopped": {"stopped", "멈췄습니다"},
	"con_esc":     {"Still running: Ctrl+C stops it.", "아직 실행 중입니다. 멈추려면 Ctrl+C를 누르세요."},
}

// xTick redraws a run screen while its command runs.
type xTick struct{}

func conTick() tea.Cmd {
	return tea.Tick(150*time.Millisecond, func(time.Time) tea.Msg { return xTick{} })
}

// xConsole is the command of a run screen.
type xConsole struct {
	out     lockedBuffer
	answers *io.PipeWriter
	cancel  context.CancelFunc
	cmd     string // as shown

	mu      sync.Mutex
	input   string
	done    bool
	stopped bool
	code    int
	back    int // lines scrolled up from the end
	cols    int
}

func (c *xConsole) running() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return !c.done
}

// lines is the output as a terminal shows it: what a \r overwrote is gone.
func (c *xConsole) lines() []string {
	text := strings.ReplaceAll(c.out.String(), "\r\n", "\n")
	ls := strings.Split(text, "\n")
	for i, l := range ls {
		if j := strings.LastIndex(l, "\r"); j >= 0 {
			ls[i] = l[j+1:]
		}
	}
	return ls
}

// consolePage runs kubeseek args on a run screen; after makes the page that
// follows its end (nil, or a nil page: its output to read).
func (a *app) consolePage(title string, args []string, after func(q *app, code int) *xPage) *xPage {
	con := &xConsole{cmd: commandLine(append([]string{"kubeseek"}, args...)), cols: 80}
	answers, w := io.Pipe()
	con.answers = w
	ctx, cancel := context.WithCancel(a.ctx)
	con.cancel = cancel
	q := &app{lang: a.lang, ctx: ctx, stdout: &con.out, stderr: &con.out, stdin: answers, in: true, tty: true,
		getenv: a.getenv, now: a.now, color: a.color, colorErr: a.color, toolEnv: a.toolEnv, dir: a.dir, exploring: true,
		cols: func() int {
			con.mu.Lock()
			defer con.mu.Unlock()
			return con.cols
		}}
	p := &xPage{title: title, con: con}
	var next *xPage
	p.load = func() {
		code := q.run(args)
		cancel()
		answers.Close()
		con.mu.Lock()
		con.done, con.code = true, code
		con.mu.Unlock()
		con.mu.Lock()
		stopped := con.stopped
		con.mu.Unlock()
		if after != nil && !stopped {
			next = after(q, code)
		}
	}
	p.refresh = func() *xPage {
		if con.running() {
			return p
		}
		if next != nil {
			return next
		}
		mark := a.c(cGreen, "✓") + " " + a.t("con_ok")
		switch {
		case con.stopped:
			mark = a.c(cYellow, "▲") + " " + a.t("con_stopped")
		case con.code != exitOK:
			mark = a.c(cRed, "!") + " " + a.tf("con_failed", con.code)
		}
		text := con.lines()
		for len(text) > 0 && strings.TrimSpace(ansi.Strip(text[len(text)-1])) == "" {
			text = text[:len(text)-1]
		}
		return &xPage{title: title + "  " + mark, text: text}
	}
	return p
}

// conKey is a key on a run screen whose command runs.
func (m *explorer) conKey(p *xPage, k tea.KeyPressMsg) tea.Cmd {
	con := p.con
	con.mu.Lock()
	defer con.mu.Unlock()
	switch s := k.String(); s {
	case "ctrl+c":
		con.stopped = true
		con.cancel()
		con.answers.Close()
	case "esc":
		m.status = m.c(cYellow, m.a.t("con_esc"))
	case "enter":
		line := con.input
		con.input, con.back = "", 0
		con.out.Write([]byte(line + "\n")) // as a terminal echoes it
		go con.answers.Write([]byte(line + "\n"))
	case "backspace":
		if r := []rune(con.input); len(r) > 0 {
			con.input = string(r[:len(r)-1])
		}
	case "ctrl+u":
		con.input = ""
	case "pgup", "up":
		con.back += map[bool]int{true: 10, false: 1}[s == "pgup"]
	case "pgdown", "down":
		con.back = max(0, con.back-map[bool]int{true: 10, false: 1}[s == "pgdown"])
	case "end":
		con.back = 0
	default:
		if t := k.Text; t != "" {
			con.input += t
		}
	}
	return nil
}

// conLines are the last lines of a run screen's output that fit in room,
// and its line to answer on.
func (m *explorer) conLines(p *xPage, room int) []string {
	con := p.con
	con.mu.Lock()
	con.cols = max(20, m.w-1)
	back, input := con.back, con.input
	con.mu.Unlock()
	ls := con.lines()
	// the last line is what is being written: a question waits there
	last := ls[len(ls)-1]
	ls = ls[:len(ls)-1]
	room-- // the answer line
	back = clamp(back, 0, max(0, len(ls)-room))
	end := len(ls) - back
	start := max(0, end-room)
	out := append([]string{}, ls[start:end]...)
	for len(out) < room {
		out = append(out, "")
	}
	return append(out, last+m.c(cCyan, input+"▏"))
}
