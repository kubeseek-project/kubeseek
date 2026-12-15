package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
)

// The kubeseek shell: kubeseek alone, with stdin, stdout and stderr at a
// terminal, keeps running and reads commands (scan, report DIR, ...) one
// line at a time until exit, the end of input or Ctrl+C at the prompt.
// Ctrl+C while a command runs stops that command only. Each line runs as
// kubeseek with those arguments would (a leading "kubeseek" is dropped, so
// the commands kubeseek prints as next steps can be pasted). report without
// DIR shows the last scan of the session. Lines are read by the terminal
// (cooked mode): no history or completion of our own.

func init() {
	for k, v := range shellMessages {
		messages[k] = v
	}
}

var shellMessages = map[string][2]string{
	"shell_intro": {"Type a command without kubeseek. help lists them all; exit or Ctrl+C quits. Ctrl+C while a command runs stops only that command.",
		"kubeseek 없이 명령을 입력하세요. help는 전체 명령, exit 또는 Ctrl+C는 끝내기입니다. 명령이 도는 중에 Ctrl+C를 누르면 그 명령만 멈춥니다."},
	"shell_report":   {"The last scan's results again", "마지막 scan 결과 다시 보기"},
	"shell_help":     {"All commands and flags (help scan: one command)", "전체 명령과 플래그(help scan: 명령 하나)"},
	"shell_exit":     {"Quit (or Ctrl+C at the prompt)", "끝내기(입력을 기다릴 때 Ctrl+C도 같음)"},
	"shell_tui":      {"Back to the first screen (TUI)", "첫 화면(TUI)으로 돌아가기"},
	"shell_lang":     {"Switch the language (lang ko · lang en); kept for the next start", "언어 바꾸기(lang ko · lang en), 다음에 켤 때도 이 언어"},
	"shell_stopped":  {"Stopped.", "멈췄습니다."},
	"e_shell_no_cmd": {"the line has no command. Start it with one of these, without kubeseek:", "줄에 명령이 없습니다. kubeseek 없이 아래 명령 중 하나로 시작하세요."},
	"e_shell_quote":  {"a quote is not closed", "따옴표가 닫히지 않았습니다"},
	"e_report_none":  {"no results to show: no scan in this session and none in %s", "보일 결과가 없습니다: 이 세션에서 한 scan도, %s에 저장된 결과도 없습니다"},
	"report_using":   {"Results: %s", "결과: %s"},
}

// interrupts routes Ctrl+C to what it does now: stop the command, or the
// shell's choice.
type interrupts struct {
	mu sync.Mutex
	fn func()
}

// onInterrupt makes fn what Ctrl+C does; restore puts the previous back.
func (a *app) onInterrupt(fn func()) (restore func()) {
	a.intr.mu.Lock()
	old := a.intr.fn
	a.intr.fn = fn
	a.intr.mu.Unlock()
	return func() {
		a.intr.mu.Lock()
		a.intr.fn = old
		a.intr.mu.Unlock()
	}
}

// interrupt is one Ctrl+C.
func (a *app) interrupt() {
	a.intr.mu.Lock()
	fn := a.intr.fn
	a.intr.mu.Unlock()
	if fn != nil {
		fn()
	}
}

// shell reads and runs commands until exit, the end of input or Ctrl+C at
// the prompt, or tui from the first screen. quit: not by tui (kubeseek
// ends; tui goes back to the first screen).
func (a *app) shell() (quit bool) {
	base, stdin, getenv, lang := a.ctx, a.stdin, a.getenv, a.lang
	feed := newLineFeed(stdin)
	defer feed.close()
	a.inShell = true
	a.stdin = feedReader{feed, a} // install's questions: Ctrl+C stops them too
	// the language of the shell stays, unless a line gives --lang; lang X
	// (or --lang X alone) switches it
	cur := lang
	a.getenv = func(k string) string {
		if k == "KUBESEEK_LANG" {
			return cur
		}
		return getenv(k)
	}
	var mu sync.Mutex
	var stop context.CancelFunc
	restore := a.onInterrupt(func() {
		mu.Lock()
		s := stop
		mu.Unlock()
		if s != nil {
			s()
		}
	})
	defer func() {
		restore()
		// back on the first screen, it keeps the language picked here
		a.ctx, a.stdin, a.getenv, a.lang, a.inShell = base, stdin, getenv, cur, false
	}()
	running := func(ctx context.Context) context.CancelFunc {
		ctx, cancel := context.WithCancel(ctx)
		mu.Lock()
		stop = cancel
		mu.Unlock()
		a.ctx = ctx
		return cancel
	}

	a.shellIntro()
	for {
		a.lang = cur
		cancel := running(base)
		fmt.Fprint(a.stderr, a.e(cCyan, "kubeseek")+"> ")
		feed.rest = nil
		line, err := feed.line(a.ctx)
		stopped := a.ctx.Err() != nil
		cancel()
		if stopped || (err != nil && line == "") { // Ctrl+C or Ctrl+D at the prompt
			fmt.Fprintln(a.stderr)
			return true
		}
		args, err := splitLine(line)
		if err != nil {
			fmt.Fprintf(a.stderr, "%s %s\n", a.e(cRed, a.t("error")+":"), a.t("e_shell_quote"))
			continue
		}
		if len(args) > 0 && args[0] == "kubeseek" {
			args = args[1:]
		}
		if len(args) == 0 {
			continue
		}
		switch {
		case args[0] == "exit" || args[0] == "quit":
			return true
		case args[0] == "tui" && a.inHome:
			return false
		}
		if to, ok := langSwitch(args); ok {
			cur, a.lang = to, to
			if err := saveLang(getenv, to); err != nil {
				fmt.Fprintln(a.stderr, a.e(cYellow, a.t("warning")+":")+" "+a.tf("e_lang_save", err))
			} else {
				fmt.Fprintln(a.stderr, a.t("home_lang_set"))
			}
			fmt.Fprintln(a.stderr)
			a.shellIntro()
			continue
		}
		cancel = running(base)
		a.run(args)
		stopped = a.ctx.Err() != nil
		cancel()
		if stopped {
			fmt.Fprintln(a.stderr, a.e(cYellow, a.t("shell_stopped")))
		}
	}
}

// shellIntro is the start screen of the shell: the commands to begin with,
// as they are typed here.
func (a *app) shellIntro() {
	w := a.stderr
	if a.showBanner() {
		a.banner(w, a.e)
	} else {
		fmt.Fprintln(w, a.t("root_short"))
		fmt.Fprintln(w)
	}
	fmt.Fprintln(w, a.t("shell_intro"))
	fmt.Fprintln(w)
	a.shellCommands(w)
}

// shellNoCommand: a line of flags only (kubeseek's own start screen is
// for outside the shell, with kubeseek before each command).
func (a *app) shellNoCommand() {
	w := a.stderr
	fmt.Fprintf(w, "%s %s\n\n", a.e(cRed, a.t("error")+":"), a.t("e_shell_no_cmd"))
	a.shellCommands(w)
}

// shellCommands lists the commands to begin with, as typed in the shell.
func (a *app) shellCommands(w io.Writer) {
	t := &table{}
	t.add(a.e(cCyan, "scan"), a.t("start_scan"))
	t.add(a.e(cCyan, "report"), a.t("shell_report"))
	t.add(a.e(cCyan, "checks"), a.t("shell_checks"))
	t.add(a.e(cCyan, "scenarios"), a.t("start_scenarios"))
	t.add(a.e(cCyan, "install"), a.t("start_install"))
	t.add(a.e(cCyan, "help"), a.t("shell_help"))
	t.add(a.e(cCyan, "lang"), a.t("shell_lang"))
	if a.inHome {
		t.add(a.e(cCyan, "tui"), a.t("shell_tui"))
	}
	t.add(a.e(cCyan, "exit"), a.t("shell_exit"))
	t.print(w, "  ")
	fmt.Fprintln(w)
}

// langSwitch: the line only names a language (lang ko, --lang en,
// --lang=ko), to switch the shell to it.
func langSwitch(args []string) (string, bool) {
	var v string
	switch {
	case len(args) == 2 && (args[0] == "lang" || args[0] == "--lang"):
		v = args[1]
	case len(args) == 1 && strings.HasPrefix(args[0], "--lang="):
		v = strings.TrimPrefix(args[0], "--lang=")
	default:
		return "", false
	}
	v = strings.ToLower(v)
	if !strings.HasPrefix(v, "ko") && !strings.HasPrefix(v, "en") {
		return "", false
	}
	return normLang(v), true
}

// splitLine splits a command line into words at spaces. "..." and '...'
// keep spaces in a word. A backslash is an ordinary character (Windows
// paths).
func splitLine(line string) ([]string, error) {
	var words []string
	var b strings.Builder
	in, quote := false, rune(0)
	for _, r := range line {
		switch {
		case quote != 0:
			if r == quote {
				quote = 0
			} else {
				b.WriteRune(r)
			}
		case r == '"' || r == '\'':
			quote, in = r, true
		case r == ' ' || r == '\t' || r == '\r' || r == '\n':
			if in {
				words = append(words, b.String())
				b.Reset()
				in = false
			}
		default:
			b.WriteRune(r)
			in = true
		}
	}
	if quote != 0 {
		return nil, errors.New("unclosed quote")
	}
	if in {
		words = append(words, b.String())
	}
	return words, nil
}

// lineFeed reads stdin one line at a time, only when asked: between
// commands nothing reads ahead, and a wait for a line ends at Ctrl+C
// (the read itself goes on, and its line goes to the next wait).
type lineFeed struct {
	req     chan struct{}
	res     chan fedLine
	pending bool   // a line was asked for and has not come yet
	rest    []byte // of the last line, not yet read by feedReader
}

type fedLine struct {
	s   string
	err error
}

func newLineFeed(r io.Reader) *lineFeed {
	f := &lineFeed{req: make(chan struct{}), res: make(chan fedLine, 1)}
	br := bufio.NewReader(r)
	go func() {
		for range f.req {
			s, err := br.ReadString('\n')
			f.res <- fedLine{s, err}
		}
	}()
	return f
}

// line is the next line, or ctx's error when it ends first.
func (f *lineFeed) line(ctx context.Context) (string, error) {
	if !f.pending {
		f.req <- struct{}{}
		f.pending = true
	}
	select {
	case l := <-f.res:
		f.pending = false
		return l.s, l.err
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

// close ends the reading goroutine once its read, if any, is done.
func (f *lineFeed) close() { close(f.req) }

// feedReader is stdin for a command run in the shell: it reads through the
// feed, and a read ends when the command is stopped.
type feedReader struct {
	f *lineFeed
	a *app
}

func (r feedReader) Read(p []byte) (int, error) {
	if len(r.f.rest) == 0 {
		s, err := r.f.line(r.a.ctx)
		if s == "" {
			if err == nil {
				err = io.EOF
			}
			return 0, err
		}
		r.f.rest = []byte(s)
	}
	n := copy(p, r.f.rest)
	r.f.rest = r.f.rest[n:]
	return n, nil
}
