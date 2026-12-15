package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestSplitLine(t *testing.T) {
	for _, c := range []struct {
		line string
		want []string
	}{
		{"", nil},
		{"  scan  --html \n", []string{"scan", "--html"}},
		{`report "my results/a b" --path 043/p001`, []string{"report", "my results/a b", "--path", "043/p001"}},
		{`report C:\res\x 'it''s'`, []string{"report", `C:\res\x`, "its"}},
		{`scan --context=""`, []string{"scan", "--context="}},
		{`""`, []string{""}},
	} {
		got, err := splitLine(c.line)
		if err != nil || !reflect.DeepEqual(got, c.want) {
			t.Errorf("%q: %q %v, want %q", c.line, got, err, c.want)
		}
	}
	if _, err := splitLine(`report "a b`); err == nil {
		t.Error("an unclosed quote: no error")
	}
}

// shellApp makes runAppWith start the shell: kubeseek alone at a terminal.
func shellApp(stdin io.Reader) func(*app) {
	return func(a *app) {
		a.stdin = stdin
		a.in, a.tty, a.outTTY = true, true, true
	}
}

// TestShell: kubeseek alone at a terminal reads commands until exit or
// the end of input; a leading kubeseek is dropped, a bad line is an error
// and the shell goes on, report without DIR shows the last scan.
func TestShell(t *testing.T) {
	t.Chdir(t.TempDir())
	out := filepath.Join(t.TempDir(), "out")
	lines := strings.Join([]string{
		"",
		"kubeseek version",
		`scenarios "` + recScenario,
		"bogus",
		"scan " + collected(t) + " -o " + out + " --scenario " + recScenario,
		"report",
		"kubeseek",
		"exit",
		"version", // after exit: not run
	}, "\n") + "\n"
	r := runAppWith(t, "", "", shellApp(strings.NewReader(lines)))
	if r.code != exitOK {
		t.Fatalf("shell: exit %d\n%s", r.code, r.stderr)
	}
	for _, want := range []string{"Type a command without kubeseek", "kubeseek> ", "a quote is not closed", `unknown command "bogus"`, "Results: " + out} {
		if !strings.Contains(r.stderr, want) {
			t.Errorf("stderr: no %q\n%s", want, r.stderr)
		}
	}
	if n := strings.Count(r.stdout, "kubeseek dev"); n != 1 {
		t.Errorf("version ran %d times, want 1 (before exit only)\n%s", n, r.stdout)
	}
	// the scan's summary, then report's of the same results
	if n := strings.Count(r.stdout, recScenario); n < 2 {
		t.Errorf("report without DIR did not show the scan's results\n%s", r.stdout)
	}
	if n := strings.Count(r.stderr, "kubeseek> "); n != 8 {
		t.Errorf("%d prompts, want 8 (one per line up to exit)\n%s", n, r.stderr)
	}

	// the end of input ends the shell too
	r = runAppWith(t, "", "", shellApp(strings.NewReader("version")))
	if r.code != exitOK || !strings.Contains(r.stdout, "kubeseek dev") {
		t.Errorf("a last line without newline, then EOF: exit %d\n%s%s", r.code, r.stdout, r.stderr)
	}

	// lang ko or --lang en alone switches the shell, with its list again;
	// --lang with a command is for that command only
	r = runAppWith(t, "", "", shellApp(strings.NewReader("lang ko\nversion --help\n--lang en\nversion --help --lang ko\nversion --help\nlang fr\nexit\n")))
	parts := strings.Split(r.stderr+r.stdout, "kubeseek> ")
	if len(parts) < 7 {
		t.Fatalf("prompts: %d\n%s%s", len(parts), r.stderr, r.stdout)
	}
	if !strings.Contains(r.stderr, "언어: 한국어. 다음에 켤 때도 한국어로 뜹니다.") || !strings.Contains(r.stderr, "kubeseek 없이 명령을 입력하세요.") || !strings.Contains(r.stderr, "Language: English. KubeSeek starts in it next time too.") {
		t.Errorf("lang switch:\n%s", r.stderr)
	}
	if strings.Contains(r.stderr, "Get started:") || strings.Contains(r.stdout, "Get started:") {
		t.Errorf("--lang en alone ran kubeseek's start screen:\n%s%s", r.stderr, r.stdout)
	}
	if !strings.Contains(r.stdout, "사용법:") || strings.Count(r.stdout, "Usage:") != 1 {
		t.Errorf("help languages:\n%s", r.stdout)
	}
	if !strings.Contains(r.stderr, `unknown command "lang"`) {
		t.Errorf("lang fr: not an error\n%s", r.stderr)
	}

	// flags with no command (only --lang is kubeseek's own, and fr is no language to switch to): the shell's list, not kubeseek's start screen
	r = runAppWith(t, "", "", shellApp(strings.NewReader("--lang fr\n--help\nexit\n")))
	if !strings.Contains(r.stderr, "the line has no command") || strings.Count(r.stderr, "Back to the first screen") != 0 || strings.Count(r.stderr, "Switch the language") != 2 ||
		strings.Contains(r.stdout+r.stderr, "Get started:") || !strings.Contains(r.stdout, "Usage:") {
		t.Errorf("no command:\n%s%s", r.stderr, r.stdout)
	}

	// not at a terminal: the start screen, as before
	r = runAppWith(t, "", "", func(a *app) { a.stdin = strings.NewReader("version\n"); a.in, a.tty = true, true })
	if strings.Contains(r.stderr, "kubeseek> ") || !strings.Contains(r.stdout, "Get started:") {
		t.Errorf("stdout not a terminal: the shell started\n%s%s", r.stdout, r.stderr)
	}
}

// TestReportLatest: report without DIR outside the shell shows the newest
// result in kubeseek-results, of any cluster.
func TestReportLatest(t *testing.T) {
	t.Chdir(t.TempDir())
	if r := runApp(t, "", "report"); r.code != exitUsage || !strings.Contains(r.stderr, "no results to show") {
		t.Errorf("report with no results: exit %d\n%s", r.code, r.stderr)
	}
	in, src := collected(t), filepath.Join(t.TempDir(), "src")
	if r := runApp(t, "", "scan", in, "-o", src, "--scenario", recScenario); r.code != exitOK {
		t.Fatalf("scan: exit %d\n%s", r.code, r.stderr)
	}
	for _, name := range []string{"a-20261206-101500", "b-20261207-090000", "a-20261207-090000-2"} {
		dst := filepath.Join(resultsBase, name)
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
	os.MkdirAll(filepath.Join(resultsBase, "c-20261209-000000"), 0o700) // no report: skipped
	r := runApp(t, "", "report")
	if want := "Results: " + filepath.Join(resultsBase, "a-20261207-090000-2"); r.code != exitOK || !strings.Contains(r.stderr, want) {
		t.Errorf("report without DIR: exit %d, want %q\n%s", r.code, want, r.stderr)
	}
}

// syncBuffer is a bytes.Buffer two goroutines can use.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// waitFor waits until s has n copies of sub.
func waitFor(t *testing.T, s *syncBuffer, sub string, n int) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); strings.Count(s.String(), sub) < n; {
		if time.Now().After(end) {
			t.Fatalf("no %d× %q:\n%s", n, sub, s.String())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestShellInterrupt: Ctrl+C while a command waits stops that command and
// the shell asks again; Ctrl+C at the prompt ends the shell.
func TestShellInterrupt(t *testing.T) {
	t.Chdir(t.TempDir())
	pr, pw := io.Pipe()
	defer pw.Close()
	var out, errb syncBuffer
	var a *app
	ready := make(chan struct{})
	done := make(chan result, 1)
	go func() {
		done <- runAppWith(t, collectorHang, "", func(x *app) {
			shellApp(pr)(x)
			x.stdout, x.stderr, a = &out, &errb, x
			close(ready)
		})
	}()
	<-ready
	waitFor(t, &errb, "kubeseek> ", 1)

	// a command that runs a minute, stopped
	start := time.Now()
	io.WriteString(pw, "collect\n")
	waitFor(t, &errb, "127.0.0.1:6443", 1) // the collector's target: collect has begun
	time.Sleep(200 * time.Millisecond)
	a.interrupt()
	waitFor(t, &errb, "kubeseek> ", 2)
	if !strings.Contains(errb.String(), "Stopped.") || time.Since(start) > 30*time.Second {
		t.Errorf("Ctrl+C during collect: not stopped (%v)\n%s", time.Since(start), errb.String())
	}

	// the shell goes on
	io.WriteString(pw, "version\n")
	waitFor(t, &errb, "kubeseek> ", 3)
	if !strings.Contains(out.String(), "kubeseek dev") {
		t.Errorf("after a stopped command: version did not run\n%s", out.String())
	}

	// Ctrl+C at the prompt ends it
	a.interrupt()
	select {
	case r := <-done:
		if r.code != exitOK {
			t.Errorf("shell ended with exit %d", r.code)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Ctrl+C at the prompt did not end the shell")
	}
	if a.inShell || a.ctx.Err() != nil {
		t.Errorf("after the shell: inShell %v, ctx %v", a.inShell, a.ctx.Err())
	}
}

// TestLineFeed: a wait for a line ends at Ctrl+C, and the line typed after
// it goes to the next wait.
func TestLineFeed(t *testing.T) {
	pr, pw := io.Pipe()
	f := newLineFeed(pr)
	defer f.close()
	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(20 * time.Millisecond); cancel() }()
	if _, err := f.line(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("stopped wait: %v", err)
	}
	go io.WriteString(pw, "yes\nno\n")
	for _, want := range []string{"yes\n", "no\n"} {
		if l, err := f.line(context.Background()); l != want || err != nil {
			t.Errorf("line %q %v, want %q", l, err, want)
		}
	}
	pw.Close()
	if l, err := f.line(context.Background()); l != "" || err != io.EOF {
		t.Errorf("after the end: %q %v", l, err)
	}

	// feedReader: what a command reads, stopped with its context
	a := &app{ctx: context.Background()}
	pr2, pw2 := io.Pipe()
	f2 := newLineFeed(pr2)
	defer f2.close()
	rd := feedReader{f2, a}
	go io.WriteString(pw2, "abc\n")
	b := make([]byte, 2)
	var got []byte
	for len(got) < 4 {
		n, err := rd.Read(b)
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, b[:n]...)
	}
	if string(got) != "abc\n" {
		t.Errorf("read %q", got)
	}
	ctx2, cancel2 := context.WithCancel(context.Background())
	a.ctx = ctx2
	cancel2()
	if _, err := rd.Read(b); !errors.Is(err, context.Canceled) {
		t.Errorf("read after stop: %v", err)
	}
}
