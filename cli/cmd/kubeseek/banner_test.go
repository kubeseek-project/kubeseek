package main

import (
	"bytes"
	"context"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var sgr = regexp.MustCompile("\x1b\\[[0-9;]*m")

func TestBanner(t *testing.T) {
	run := func(color bool, cols int, args ...string) string {
		var out, errb bytes.Buffer
		a := &app{ctx: context.Background(), stdout: &out, stderr: &errb, color: color,
			getenv: func(string) string { return "" }, cols: func() int { return cols }}
		a.run(append([]string{"--lang=ko"}, args...))
		return out.String()
	}
	const mark = `|_|\_\\__,_|_.__/ \___` // "Kube" of the last line, no color in it
	for _, args := range [][]string{nil, {"-h"}, {"help"}, {"version"}} {
		out := run(true, 0, args...)
		if !strings.Contains(out, mark) || !strings.Contains(out, "Kubernetes 공격 경로 분석 도구") {
			t.Errorf("%q on a color terminal: no banner:\n%s", args, out)
		}
	}
	for _, c := range []struct {
		color bool
		cols  int
		args  []string
	}{
		{false, 0, nil},                   // pipe, file, NO_COLOR
		{true, bannerCols - 1, nil},       // too narrow
		{true, 0, []string{"scan", "-h"}}, // a command's own help
		{true, 0, []string{"scenarios"}},  // a command that does work
	} {
		if out := run(c.color, c.cols, c.args...); strings.Contains(out, mark) {
			t.Errorf("%+v: banner shown:\n%s", c, out)
		}
	}

	// without the colors the letters are the wordmark as written; every
	// line fits bannerCols-1 columns and closes its color
	var b bytes.Buffer
	ba := &app{lang: "en", color: true}
	ba.banner(&b, ba.c)
	lines := strings.Split(strings.Trim(b.String(), "\n"), "\n")
	for i, line := range lines {
		plain := sgr.ReplaceAllString(line, "")
		if i < len(wordmark) && plain != strings.TrimRight(wordmark[i], " ") {
			t.Errorf("line %d is %q, want %q", i, plain, wordmark[i])
		}
		if len([]rune(plain)) > bannerCols-1 {
			t.Errorf("line %d is %d columns: %q", i, len([]rune(plain)), plain)
		}
		if all := sgr.FindAllString(line, -1); len(all) > 0 && all[len(all)-1] != "\x1b[0m" {
			t.Errorf("line %d leaves a color on: %q", i, line)
		}
	}
	if !strings.HasPrefix(lines[1], "| |/ /_   _| |__   ___\x1b[38;5;33m/ ___|") {
		t.Errorf("Seek is not blue from column %d: %q", wordSplit, lines[1])
	}
}

// TestScanBanner: scan opens with the banner on stderr where stderr is a
// color terminal, before the step lines; never on stdout, never with
// --progress-json, and not after a usage error.
func TestScanBanner(t *testing.T) {
	const mark = `|_|\_\\__,_|_.__/ \___`
	term := func(a *app) { a.tty, a.colorErr, a.cols = true, true, func() int { return 0 } }
	for _, args := range [][]string{{"scan"}, {"scan", "--no-recommend"}} {
		dir := t.TempDir()
		r := runAppWith(t, "", "", term, append(args, "-o", filepath.Join(dir, "out"))...)
		b, step := strings.Index(r.stderr, mark), strings.Index(r.stderr, "[1/3]")
		if r.code != exitOK || b < 0 || step < b || strings.Contains(r.stdout, mark) {
			t.Errorf("%q on a terminal: exit %d, banner at %d, first step at %d\nstderr:\n%s", args, r.code, b, step, r.stderr)
		}
	}
	dir := t.TempDir()
	if r := runApp(t, "", "scan", "-o", filepath.Join(dir, "a")); strings.Contains(r.stderr, mark) {
		t.Errorf("scan off a terminal shows the banner:\n%s", r.stderr)
	}
	// scan DIR: the collection saved by the scan above
	if r := runAppWith(t, "", "", term, "scan", filepath.Join(dir, "a"), "-o", filepath.Join(dir, "a2")); r.code != exitOK || !strings.Contains(r.stderr, mark) {
		t.Errorf("scan DIR on a terminal: exit %d, no banner:\n%s", r.code, r.stderr)
	}
	if r := runAppWith(t, "", "", term, "scan", "--progress-json", "-o", filepath.Join(dir, "b")); strings.Contains(r.stderr, mark) {
		t.Errorf("scan --progress-json shows the banner:\n%s", r.stderr)
	}
	if r := runAppWith(t, "", "", term, "scan", "--scenario", "nope", "-o", filepath.Join(dir, "c")); r.code != exitUsage || strings.Contains(r.stderr, mark) {
		t.Errorf("usage error: exit %d, banner shown:\n%s", r.code, r.stderr)
	}
	if r := runAppWith(t, "", "", func(a *app) { term(a); a.cols = func() int { return bannerCols - 1 } }, "scan", "-o", filepath.Join(dir, "d")); strings.Contains(r.stderr, mark) {
		t.Errorf("scan in a narrow terminal shows the banner:\n%s", r.stderr)
	}
}
