package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

// steps prints one line per step of a command on stderr:
//
//	[1/3] 수집    수집 항목 52개, 미완료 0개 (12s)
//	[2/3] 평가    경로 382개 (1m31s)
//	[3/3] 보고서  report.json, report.html
//
// On a terminal the running step is drawn in place and redrawn every
// second: its progress (render) under the step name, on two lines where
// the terminal takes cursor movement (vt), on one line elsewhere. Off a
// terminal only the finished lines are printed, with a progress line now
// and then for a long step. quiet prints nothing (--progress-json: stderr
// carries the raw events).
type steps struct {
	a       *app
	n       int
	total   int
	label   string
	started time.Time
	quiet   bool

	mu       sync.Mutex
	render   func(elapsed time.Duration) []string // progress lines of the running step
	drawn    int                                  // lines on screen (vt)
	lastLen  int                                  // width of the line on screen (no vt)
	live     bool
	lastDraw time.Time
	stopTick func()
}

// quietEvery is how often a long step reports its progress off a terminal.
const quietEvery = 30 * time.Second

func (a *app) newSteps(total int, quiet bool) *steps {
	return &steps{a: a, total: total, quiet: quiet}
}

// begin starts the next step; label is a message key.
func (s *steps) begin(label string) {
	s.mu.Lock()
	s.n++
	s.label, s.started, s.render = label, time.Now(), nil
	s.drawLocked()
	s.mu.Unlock()
	if s.quiet {
		return
	}
	every := time.Second
	if !s.a.tty {
		every = quietEvery
	}
	stop, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		t := time.NewTicker(every)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				s.mu.Lock()
				if s.a.tty {
					s.drawLocked()
				} else if s.render != nil {
					fmt.Fprintln(s.a.stderr, s.head()+"  "+s.render(time.Since(s.started))[0])
				}
				s.mu.Unlock()
			}
		}
	}()
	s.stopTick = func() { close(stop); <-stopped }
}

// show sets what the running step shows.
func (s *steps) show(render func(time.Duration) []string) {
	s.mu.Lock()
	s.render = render
	s.mu.Unlock()
	s.refresh()
}

// watching reports whether the running step's progress is shown at all.
func (s *steps) watching() bool { return !s.quiet }

// refresh redraws the running step now, at most ten times a second.
func (s *steps) refresh() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if time.Since(s.lastDraw) >= 100*time.Millisecond {
		s.drawLocked()
	}
}

func (s *steps) halt() {
	if s.stopTick != nil {
		s.stopTick()
		s.stopTick = nil
	}
}

// done finishes the step with its result.
func (s *steps) done(detail string) {
	s.halt()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.quiet {
		return
	}
	line := s.head() + "  " + detail
	if s.live {
		s.draw([]string{line})
		fmt.Fprintln(s.a.stderr)
		s.live, s.drawn, s.lastLen = false, 0, 0
		return
	}
	fmt.Fprintln(s.a.stderr, line)
}

// stop ends a drawn step, before an error message.
func (s *steps) stop() {
	s.halt()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.live {
		fmt.Fprintln(s.a.stderr)
		s.live, s.drawn, s.lastLen = false, 0, 0
	}
}

func (s *steps) elapsed() string {
	return fmtDur(time.Since(s.started))
}

// head is "[n/N] label" padded to the longest step name.
func (s *steps) head() string {
	prefix := ""
	if s.total > 1 {
		prefix = fmt.Sprintf("[%d/%d] ", s.n, s.total)
	}
	width := 0
	for _, k := range []string{"step_collect", "step_probe", "step_eval", "step_check", "step_report"} {
		width = max(width, cellWidth(s.a.t(k)))
	}
	return s.a.e(cDim, prefix) + s.a.e(cBold, padRight(s.a.t(s.label), width))
}

func (s *steps) drawLocked() {
	if s.quiet || !s.a.tty {
		return
	}
	s.lastDraw = time.Now()
	el := time.Since(s.started)
	rows := []string{s.a.tf("step_running_for", fmtDur(el))}
	if s.render != nil {
		rows = s.render(el)
	}
	head := s.head()
	lines := []string{head + "  " + rows[0]}
	if s.a.vt {
		indent := strings.Repeat(" ", cellWidth(head)+2)
		for _, r := range rows[1:] {
			lines = append(lines, indent+r)
		}
	}
	s.draw(lines)
	s.live = true
}

// draw replaces the lines on screen. With vt it moves the cursor back over
// the lines drawn before and clears them; without, it rewrites one line
// and pads over what was longer. Lines are cut to the terminal width, so
// they never wrap.
func (s *steps) draw(lines []string) {
	w := s.a.columns() - 1
	for i := range lines {
		lines[i] = cut(lines[i], w)
	}
	var b strings.Builder
	if !s.a.vt {
		line := lines[0]
		pad := ""
		if n := cellWidth(line); n < s.lastLen {
			pad = strings.Repeat(" ", s.lastLen-n)
		}
		s.lastLen = cellWidth(line)
		b.WriteString("\r" + line + pad)
		fmt.Fprint(s.a.stderr, b.String())
		return
	}
	b.WriteString("\r")
	if s.drawn > 1 {
		fmt.Fprintf(&b, "\x1b[%dA", s.drawn-1)
	}
	n := max(len(lines), s.drawn)
	for i := 0; i < n; i++ {
		if i > 0 {
			b.WriteString("\n")
		}
		b.WriteString("\x1b[2K")
		if i < len(lines) {
			b.WriteString(lines[i])
		}
	}
	if extra := n - len(lines); extra > 0 {
		fmt.Fprintf(&b, "\x1b[%dA", extra)
	}
	s.drawn = len(lines)
	fmt.Fprint(s.a.stderr, b.String())
}

// columns is the width of the terminal on stderr.
func (a *app) columns() int {
	if a.cols != nil {
		if n := a.cols(); n > 20 {
			return n
		}
	}
	return 100
}

// cut shortens s to w columns, keeping its color sequences.
func cut(s string, w int) string {
	if cellWidth(s) <= w {
		return s
	}
	var b strings.Builder
	n, esc, colored := 0, false, false
	for _, r := range s {
		switch {
		case esc:
			b.WriteRune(r)
			esc = !(r >= 0x40 && r <= 0x7E && r != '[')
			continue
		case r == 0x1b:
			b.WriteRune(r)
			esc, colored = true, true
			continue
		}
		rw := cellWidth(string(r))
		if n+rw > w-1 {
			break
		}
		b.WriteRune(r)
		n += rw
	}
	b.WriteString("…")
	if colored {
		b.WriteString("\x1b[0m")
	}
	return b.String()
}

// fmtDur is a duration in whole seconds: 8s, 1m31s, 1h2m0s.
func fmtDur(d time.Duration) string {
	return d.Round(time.Second).String()
}

// ---- the collection step ----

// collectProgress follows kubeseek-collector --progress-json.
type collectProgress struct {
	a                    *app
	mu                   sync.Mutex
	done, total, objects int
	kind                 string
}

// event takes one stderr line of the collector; false: not an event.
func (p *collectProgress) event(line string) bool {
	var ev struct {
		Phase   string `json:"phase"`
		Done    int    `json:"done"`
		Total   int    `json:"total"`
		Kind    string `json:"kind"`
		Objects int    `json:"objects"`
	}
	if !strings.HasPrefix(line, "{") || json.Unmarshal([]byte(line), &ev) != nil || ev.Phase == "" {
		return false
	}
	p.mu.Lock()
	p.done, p.total, p.kind, p.objects = ev.Done, ev.Total, ev.Kind, ev.Objects
	p.mu.Unlock()
	return true
}

func (p *collectProgress) render(el time.Duration) []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	a := p.a
	if p.total == 0 {
		return []string{a.tf("step_running_for", fmtDur(el))}
	}
	filled, rest := bar(p.done, p.total, 24)
	line := a.e(cCyan, filled) + a.e(cDim, rest) + "  " + a.tf("prog_collect", p.done, p.total, fmtDur(el))
	now := a.tf("prog_objects", p.objects)
	if p.kind != "" {
		now = a.tf("prog_reading", p.kind) + " · " + now
	}
	return []string{line, a.e(cDim, now)}
}

// ---- the evaluation step ----

// evalProgress follows the evaluation: the engine's progress events on
// stderr (paths started and completed) and, for the results so far, the
// progress log it writes next to the report.
type evalProgress struct {
	a           *app
	mu          sync.Mutex
	started     bool
	total, done int
	running     map[string]time.Time // definition/path → started
	hold, undet int
	logPath     string
	logOff      int64
	partial     []byte
}

func newEvalProgress(a *app, logPath string) *evalProgress {
	return &evalProgress{a: a, running: map[string]time.Time{}, logPath: logPath}
}

// event takes one engine stderr line; false: not a progress event.
func (p *evalProgress) event(line string) bool {
	var ev struct {
		Phase string `json:"phase"`
		Done  int    `json:"completed_paths"`
		Total int    `json:"total_paths"`
		Ref   string `json:"definition_ref"`
		Path  string `json:"path_id"`
	}
	if json.Unmarshal([]byte(line), &ev) != nil || ev.Phase == "" {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.total = max(p.total, ev.Total)
	p.done = max(p.done, ev.Done)
	id := ev.Ref // builtin:KubeSeek-016 → KubeSeek-016
	if _, after, ok := strings.Cut(ev.Ref, ":"); ok {
		id = strings.TrimSuffix(after, ":user")
	}
	key := id + " " + ev.Path
	switch ev.Phase {
	case "run_started", "finalizing":
		p.started = true
	case "path_started":
		p.started = true
		p.running[key] = time.Now()
	case "path_completed":
		delete(p.running, key)
	}
	return true
}

// readLog reads what the progress log gained since the last call and
// counts the results of the completed paths.
func (p *evalProgress) readLog() {
	f, err := os.Open(p.logPath)
	if err != nil {
		return
	}
	defer f.Close()
	if _, err := f.Seek(p.logOff, io.SeekStart); err != nil {
		return
	}
	data, err := io.ReadAll(f)
	if err != nil || len(data) == 0 {
		return
	}
	p.logOff += int64(len(data))
	data = append(p.partial, data...)
	end := bytes.LastIndexByte(data, '\n')
	if end < 0 {
		p.partial = data
		return
	}
	p.partial = append([]byte(nil), data[end+1:]...)
	hold, undet := 0, 0
	for _, l := range bytes.Split(data[:end], []byte("\n")) {
		if !bytes.Contains(l, []byte(`"path_completed"`)) {
			continue
		}
		var ev struct {
			Path struct {
				Result struct {
					Value any `json:"value"`
				} `json:"result"`
			} `json:"path"`
		}
		if json.Unmarshal(l, &ev) != nil {
			continue
		}
		switch bucket(ev.Path.Result.Value) {
		case "TRUE":
			hold++
		case "UNKNOWN":
			undet++
		}
	}
	p.mu.Lock()
	p.hold += hold
	p.undet += undet
	p.mu.Unlock()
}

// follow reads the progress log every half second until stop is called.
func (p *evalProgress) follow() (stop func()) {
	quit, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		t := time.NewTicker(500 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-quit:
				return
			case <-t.C:
				p.readLog()
			}
		}
	}()
	return func() { close(quit); <-stopped }
}

func (p *evalProgress) render(el time.Duration) []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	a := p.a
	if !p.started || p.total == 0 {
		return []string{a.tf("prog_loading", fmtDur(el))}
	}
	filled, rest := bar(p.done, p.total, 24)
	// done and left in paths, no percentage and no time estimate: paths
	// differ too much in cost for one to hold
	line := a.e(cCyan, filled) + a.e(cDim, rest) + "  " +
		a.tf("prog_paths", p.done, max(p.total-p.done, 0), fmtDur(el))
	second := a.tf("prog_found", a.e(cRed, fmt.Sprint(p.hold)), a.e(cYellow, fmt.Sprint(p.undet)))
	if key, since, ok := p.longest(); ok {
		second += " · " + a.tf("prog_now", key, fmtDur(time.Since(since)))
	}
	return []string{line, second}
}

// longest is the path running longest.
func (p *evalProgress) longest() (string, time.Time, bool) {
	keys := make([]string, 0, len(p.running))
	for k := range p.running {
		keys = append(keys, k)
	}
	if len(keys) == 0 {
		return "", time.Time{}, false
	}
	sort.Slice(keys, func(i, j int) bool { return p.running[keys[i]].Before(p.running[keys[j]]) })
	return keys[0], p.running[keys[0]], true
}
