package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os/exec"
	"runtime"
	"strconv"
	"strings"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"
)

// The result screen (ux-design 4.3-4.5): after the short summary of scan or
// report at a terminal, Enter opens the results as pages to move through
// with the arrow keys. A page is a list (fixes, paths, checks, ...) or a
// text (a path's detail, a check's detail) or a question (export). The
// pages are made from the same data and writers as the text output
// (explorepages.go); this file only shows them and reads the keys. Without
// cursor movement (TERM=dumb) the same pages are numbered lines to answer
// with a number.

func init() {
	for k, v := range exploreMessages {
		messages[k] = v
	}
}

var exploreMessages = map[string][2]string{
	"x_offer":       {"Enter: explore the results · q: quit", "Enter: 결과 살펴보기 · q: 끝내기"},
	"x_offer_lines": {"Enter: explore the results · q Enter: quit > ", "Enter: 결과 살펴보기 · q Enter: 끝내기 > "},
	"x_keys_list":   {"↑↓ move · Enter open · / find · Esc back · q quit", "↑↓ 이동 · Enter 열기 · / 찾기 · Esc 뒤로 · q 끝내기"},
	"x_keys_text":   {"↑↓ PgUp PgDn scroll · Esc back · q quit", "↑↓ PgUp PgDn 스크롤 · Esc 뒤로 · q 끝내기"},
	"x_keys_parts":  {"↑↓ PgUp PgDn scroll · Tab next part · Esc back · q quit", "↑↓ PgUp PgDn 스크롤 · Tab 다음 묶음 · Esc 뒤로 · q 끝내기"},
	"x_keys_input":  {"Enter OK · Esc cancel", "Enter 확인 · Esc 취소"},
	"x_part_first":  {"summary", "요약"},
	"x_keys_find":   {"Enter keep · Esc clear", "Enter 유지 · Esc 지우기"},
	"x_quit_hint":   {"This is the first page: q quits.", "첫 화면입니다. 끝내려면 q를 누르세요."},
	"x_busy":        {"Working...", "처리 중..."},
	"x_same_cmd":    {"same as:", "같은 명령:"},
	"x_none_found":  {"Nothing matches.", "찾은 항목이 없습니다."},
	"x_more_above":  {"▲ %d more above", "▲ 위에 %d개 더"},
	"x_more_below":  {"▼ %d more below", "▼ 아래에 %d개 더"},
	"x_lines_above": {"▲ %d more lines above", "▲ 위에 %d줄 더"},
	"x_lines_below": {"▼ %d more lines below", "▼ 아래에 %d줄 더"},
	"x_more_up":     {"▲ more above", "▲ 위에 더 있음"},
	"x_more_down":   {"▼ more below", "▼ 아래에 더 있음"},
	"x_find":        {"find: ", "찾기: "},
	"x_found":       {"found %d · /%s", "%d개 찾음 · /%s"},
	"x_lines_list":  {"number · /text find · Enter back · q quit > ", "번호 · /글자 찾기 · Enter 뒤로 · q 끝내기 > "},
	"x_lines_text":  {"Enter back · q quit > ", "Enter 뒤로 · q 끝내기 > "},
	"x_lines_input": {"(Enter: %s) > ", "(Enter: %s) > "},
	"x_lines_bad":   {"No item %s.", "%s번 항목이 없습니다."},
	"x_back_ask":    {"Enter: back · q: quit", "Enter: 돌아가기 · q: 끝내기"},
	"x_back_lines":  {"Enter: back · q Enter: quit > ", "Enter: 돌아가기 · q Enter: 끝내기 > "},
}

// xItem is a line of a list page. A note is a line that is not chosen
// (a heading, a remark, a gap).
type xItem struct {
	label string                 // as shown: colored, aligned
	find  string                 // what / matches ("" : the label)
	open  func() (*xPage, error) // a page
	act   func() (string, error) // or an action: its result line
	back  bool                   // after act: back to the page before
	upTo  string                 // or further back, to the page of this anchor
	// or work in the terminal itself (a scan, a server): the screen gives
	// way while it runs and comes back after it; true: quit instead
	run    func() bool
	direct bool // after run: back at once (else Enter first)
	quit   bool // the item ends the screen
	note   bool
	// group: a note that heads the items under it (drawn at the left edge)
	group bool
	// desc says what the item does, cmd the command that does the same; the
	// chosen item's are drawn under the list
	desc, cmd string
}

// xPage is one screen: a list (items), a text (text) or a question
// (input).
type xPage struct {
	title string
	logo  []string // drawn in place of the title, where the screen has room
	head  []string
	items []xItem
	text  []string
	input *xInput
	cur   int // the chosen item, of those shown
	top   int // the first item or text line shown
	query string
	// refresh makes the page again when it is back on top after a run or
	// an action; load is slow work to do apart once it is shown
	refresh func() *xPage
	load    func()
	// anchor names the page for an action that goes back to it (upTo)
	anchor string
	// con: the page is a run screen (console.go)
	con *xConsole
}

// xInput is a question: a value with a default, its check and what comes
// after it: a page, or work in the terminal (run).
type xInput struct {
	prompt, value string
	check         func(string) string // "": fine; else what is wrong
	done          func(string) (*xPage, error)
	run           func(string) bool
	// or an action: its result line, then back to the page before (or
	// further, to the page of the anchor upTo)
	act  func(string) (string, error)
	upTo string
}

func textPage(title string, text string) *xPage {
	return &xPage{title: title, text: strings.Split(strings.TrimRight(text, "\n"), "\n")}
}

func noteItem(label string) xItem { return xItem{label: label, note: true} }

// groupItem heads a group of items; label is drawn as it is (the caller
// makes its title bold).
func groupItem(label string) xItem { return xItem{label: label, note: true, group: true} }

// described: some item of the page has a description line.
func (p *xPage) described() bool {
	for _, it := range p.items {
		if it.desc != "" || it.cmd != "" {
			return true
		}
	}
	return false
}

// shown are the items of the page the query keeps, by index.
func (p *xPage) shown() []int {
	q := strings.ToLower(p.query)
	var out []int
	for i, it := range p.items {
		if q != "" {
			s := it.find
			if s == "" {
				s = ansi.Strip(it.label)
			}
			if it.note || !strings.Contains(strings.ToLower(s), q) {
				continue
			}
		}
		out = append(out, i)
	}
	return out
}

// chosen is the item under the cursor, nil: none.
func (p *xPage) chosen() *xItem {
	vis := p.shown()
	if p.cur < 0 || p.cur >= len(vis) {
		return nil
	}
	it := &p.items[vis[p.cur]]
	if it.note {
		return nil
	}
	return it
}

// firstPick puts the cursor on the first item that can be chosen.
func (p *xPage) firstPick() {
	vis := p.shown()
	p.cur, p.top = 0, 0
	for i, k := range vis {
		if !p.items[k].note {
			p.cur = i
			return
		}
	}
}

// ---- the screen ----

type explorer struct {
	a      *app
	stack  []*xPage
	w, h   int
	color  bool
	status string
	busy   bool
	find   bool   // typing a query
	run    func() // work for the terminal: the screen quits for it
	direct bool   // of run: back at once
}

// xDone is the end of an item's open or act, which run apart from the
// keys.
type xDone struct {
	page *xPage
	msg  string
	back bool
	upTo string
	err  error
}

// xLoaded is the end of a page's load.
type xLoaded struct{}

func newExplorer(a *app, root *xPage, color bool) *explorer {
	root.firstPick()
	return &explorer{a: a, stack: []*xPage{root}, color: color, w: 80, h: 24}
}

func (m *explorer) c(code, s string) string { return paint(m.color, code, s) }

func (m *explorer) page() *xPage { return m.stack[len(m.stack)-1] }

func (m *explorer) Init() tea.Cmd { return m.loadTop() }

// loadTop starts the load of the page on top, once.
func (m *explorer) loadTop() tea.Cmd {
	p := m.page()
	load := p.load
	if load == nil {
		return nil
	}
	p.load = nil
	run := func() tea.Msg {
		load()
		return xLoaded{}
	}
	if p.con != nil {
		return tea.Batch(run, conTick())
	}
	return run
}

// refreshTop makes the page on top again, where it was.
func (m *explorer) refreshTop() tea.Cmd {
	p := m.page()
	if p.refresh == nil {
		return nil
	}
	np := p.refresh()
	np.cur, np.top, np.query = p.cur, p.top, p.query
	if vis := np.shown(); np.cur >= len(vis) || (np.cur < len(vis) && np.items[vis[np.cur]].note) {
		np.firstPick()
	}
	m.stack[len(m.stack)-1] = np
	return m.loadTop()
}

func (m *explorer) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.w, m.h = msg.Width, msg.Height
	case xLoaded:
		return m, m.refreshTop()
	case xTick:
		if p := m.page(); p.con != nil && p.con.running() {
			return m, conTick()
		}
	case xDone:
		m.busy = false
		switch {
		case msg.err != nil:
			m.status = m.c(cRed, m.a.t("error")+":") + " " + firstLine(msg.err.Error())
		case msg.page != nil:
			msg.page.firstPick()
			m.stack = append(m.stack, msg.page)
			return m, m.loadTop()
		case msg.back && msg.upTo != "":
			m.status = msg.msg
			for len(m.stack) > 1 && m.page().anchor != msg.upTo {
				m.stack = m.stack[:len(m.stack)-1]
			}
			return m, m.refreshTop()
		case msg.back:
			m.status = msg.msg
			return m, m.back()
		default:
			m.status = msg.msg
			return m, m.refreshTop()
		}
	case tea.KeyPressMsg:
		return m, m.key(msg)
	}
	return m, nil
}

func firstLine(s string) string {
	s, _, _ = strings.Cut(strings.TrimSpace(s), "\n")
	return s
}

func (m *explorer) key(k tea.KeyPressMsg) tea.Cmd {
	s := k.String()
	if p := m.page(); p.con != nil && p.con.running() {
		return m.conKey(p, k)
	}
	if s == "ctrl+c" {
		return tea.Quit
	}
	if m.busy {
		return nil
	}
	m.status = ""
	p := m.page()
	switch {
	case p.input != nil:
		return m.inputKey(p, k)
	case m.find:
		m.findKey(p, k)
		return nil
	}
	switch s {
	case "q":
		return tea.Quit
	case "esc", "left", "h", "backspace":
		if p.query != "" {
			p.query = ""
			p.firstPick()
			return nil
		}
		// the first page: a key for going back does not end the screen
		// (an arrow pressed once too often); Esc ends a results screen
		// opened alone, not the first screen
		if len(m.stack) == 1 && (s != "esc" || m.a.inHome) {
			m.status = m.c(cDim, m.a.t("x_quit_hint"))
			return nil
		}
		return m.back()
	case "up", "k":
		m.move(p, -1)
	case "down", "j":
		m.move(p, 1)
	case "pgup":
		m.move(p, -m.room(p))
	case "pgdown", "space":
		m.move(p, m.room(p))
	case "home", "g":
		m.move(p, -1<<30)
	case "end", "G":
		m.move(p, 1<<30)
	case "/":
		if p.text == nil {
			m.find = true
		}
	case "tab":
		if p.text != nil {
			m.jump(p, 1)
		}
	case "shift+tab":
		if p.text != nil {
			m.jump(p, -1)
		}
	case "enter", "right", "l":
		if p.text != nil {
			if s == "enter" {
				return m.back()
			}
			return nil
		}
		return m.open(p.chosen())
	}
	return nil
}

func (m *explorer) back() tea.Cmd {
	if len(m.stack) == 1 {
		return tea.Quit
	}
	m.stack = m.stack[:len(m.stack)-1]
	return m.refreshTop()
}

// open runs an item's page or action apart from the keys; work for the
// terminal quits the screen first (explore runs it and comes back).
func (m *explorer) open(it *xItem) tea.Cmd {
	switch {
	case it == nil:
		return nil
	case it.quit:
		return tea.Quit
	case it.run != nil:
		run := it.run
		m.run, m.direct = func() { m.a.runQuit = run() }, it.direct
		return tea.Quit
	case it.open == nil && it.act == nil:
		return nil
	}
	m.busy = true
	open, act, back, upTo := it.open, it.act, it.back, it.upTo
	return func() tea.Msg {
		if open != nil {
			p, err := open()
			return xDone{page: p, err: err}
		}
		s, err := act()
		return xDone{msg: s, back: (back || upTo != "") && err == nil, upTo: upTo, err: err}
	}
}

func (m *explorer) inputKey(p *xPage, k tea.KeyPressMsg) tea.Cmd {
	in := p.input
	switch k.String() {
	case "esc":
		return m.back()
	case "enter":
		v := strings.TrimSpace(in.value)
		if in.check != nil {
			if bad := in.check(v); bad != "" {
				m.status = m.c(cYellow, bad)
				return nil
			}
		}
		if in.run != nil {
			run := in.run
			return m.open(&xItem{run: func() bool { return run(v) }})
		}
		if in.act != nil {
			act := in.act
			return m.open(&xItem{act: func() (string, error) { return act(v) }, back: true, upTo: in.upTo})
		}
		done := in.done
		return m.open(&xItem{open: func() (*xPage, error) { return done(v) }})
	case "backspace":
		if r := []rune(in.value); len(r) > 0 {
			in.value = string(r[:len(r)-1])
		}
	case "ctrl+u":
		in.value = ""
	default:
		if k.Text != "" {
			in.value += k.Text
		}
	}
	return nil
}

func (m *explorer) findKey(p *xPage, k tea.KeyPressMsg) {
	switch k.String() {
	case "esc":
		p.query, m.find = "", false
		p.firstPick()
	case "enter":
		m.find = false
	case "up":
		m.move(p, -1)
	case "down":
		m.move(p, 1)
	case "backspace":
		if r := []rune(p.query); len(r) > 0 {
			p.query = string(r[:len(r)-1])
			p.firstPick()
		}
	default:
		if k.Text != "" {
			p.query += k.Text
			p.firstPick()
		}
	}
}

// move moves the cursor of a list (over the notes) or scrolls a text by n.
func (m *explorer) move(p *xPage, n int) {
	if p.text != nil {
		// at the end the row above says there is more (scrollWindow)
		hi, lines, room := 0, len(m.wrapped(p)), m.room(p)
		if lines > room {
			hi = lines - (room - 1)
		}
		p.top = clamp(p.top+n, 0, hi)
		return
	}
	vis := p.shown()
	if len(vis) == 0 {
		return
	}
	step := 1
	if n < 0 {
		step = -1
	}
	cur := clamp(p.cur+n, 0, len(vis)-1)
	// off a note, in the direction moved, else back
	for i := cur; i >= 0 && i < len(vis); i += step {
		if !p.items[vis[i]].note {
			p.cur = i
			return
		}
	}
	for i := cur; i >= 0 && i < len(vis); i -= step {
		if !p.items[vis[i]].note {
			p.cur = i
			return
		}
	}
}

func clamp(v, lo, hi int) int { return max(lo, min(v, hi)) }

// scrollWindow is the part of n lines shown in room rows from top: when
// they do not all fit, a row above says there is more above, one below
// more below (each only when there is). free: top stays as it is, short of
// the end (a text moved to its last part).
func scrollWindow(n, room, top int, free bool) (from, to int, above, below bool) {
	if n <= room {
		return 0, n, false, false
	}
	top = clamp(top, 0, n-1)
	if top == 0 {
		return 0, room - 1, false, true
	}
	if rows := room - 1; top+rows >= n {
		if free {
			return top, n, true, false
		}
		return n - rows, n, true, false
	}
	return top, top + max(1, room-2), true, true
}

// room is how many item or text lines the page has on the screen.
func (m *explorer) room(p *xPage) int {
	head := m.head(p)
	used := len(m.top(p)) + len(head) + 1 + 3 // title, head, gap; gap, status and keys
	if len(head) > 0 {
		used++
	}
	if p.text == nil && p.input == nil && p.described() {
		used++ // the chosen item's description
	}
	if p.text != nil {
		if starts, _ := sections(m.wrapped(p)); tabbed(starts) {
			used++ // the names of the parts
		}
	}
	return max(3, m.h-used)
}

// head is the page's head lines that fit over a list of three: on a low
// screen its last lines are left out.
func (m *explorer) head(p *xPage) []string {
	n := max(0, m.h-len(m.top(p))-1-1-3-3) // the gaps, the status and keys, three rows
	if len(p.head) > n {
		return p.head[:n]
	}
	return p.head
}

// top is the page's first lines: its logo, when the screen is wide and
// tall enough for it and a list under it, else its title.
func (m *explorer) top(p *xPage) []string {
	if len(p.logo) > 0 && m.w > bannerCols && m.h >= len(p.logo)+len(p.head)+14 {
		return p.logo
	}
	return []string{m.c(cBold, p.title)}
}

// wrapped is the text of a text page folded to the width; a folded line
// goes on at its first line's indent.
func (m *explorer) wrapped(p *xPage) []string {
	w := max(20, m.w-1)
	var out []string
	for _, l := range p.text {
		if ansi.StringWidth(l) <= w {
			out = append(out, l)
			continue
		}
		plain := ansi.Strip(l)
		indent := len(plain) - len(strings.TrimLeft(plain, " "))
		if indent > w/2 {
			indent = 0
		}
		for i, part := range strings.Split(ansi.Wrap(l, w-indent, ""), "\n") {
			if i > 0 {
				part = strings.Repeat(" ", indent) + strings.TrimLeft(part, " ")
			}
			out = append(out, part)
		}
	}
	return out
}

// sections are where the parts of a text start: a line at the left edge
// after an empty one (the first line too); names are those lines.
func sections(text []string) (starts []int, names []string) {
	for i, l := range text {
		plain := ansi.Strip(l)
		if plain == "" || plain[0] == ' ' || (i > 0 && strings.TrimSpace(ansi.Strip(text[i-1])) != "") {
			continue
		}
		name, _, _ := strings.Cut(strings.TrimSpace(plain), "  ")
		starts, names = append(starts, i), append(names, name)
	}
	return starts, names
}

// tabbed: the text has parts enough to move between with Tab.
func tabbed(starts []int) bool { return len(starts) >= 3 }

// sectionBar names the parts of a text, the one at the top in color.
func (m *explorer) sectionBar(starts []int, names []string, top int) string {
	cur := 0
	for i, s := range starts {
		if s <= top {
			cur = i
		}
	}
	parts := make([]string, len(names))
	for i, n := range names {
		if i == 0 && starts[0] == 0 {
			n = m.a.t("x_part_first") // the title and what it says
		}
		parts[i] = m.c(cDim, n)
		if i == cur {
			parts[i] = m.c(cCyan, m.c(cBold, n))
		}
	}
	return strings.Join(parts, m.c(cDim, " · "))
}

// jump moves a text to its next (dir 1) or previous (-1) part.
func (m *explorer) jump(p *xPage, dir int) {
	starts, _ := sections(m.wrapped(p))
	if !tabbed(starts) {
		return
	}
	next := p.top
	if dir > 0 {
		for _, s := range starts {
			if s > p.top {
				next = s
				break
			}
		}
	} else {
		for i := len(starts) - 1; i >= 0; i-- {
			if starts[i] < p.top {
				next = starts[i]
				break
			}
		}
	}
	// the part at the top, even the last one (the rest of the screen empty)
	p.top = next
}

func (m *explorer) View() tea.View {
	v := tea.NewView(m.render())
	v.AltScreen = true
	return v
}

// render draws the page on top.
func (m *explorer) render() string {
	p := m.page()
	w := max(20, m.w-1)
	var lines []string
	add := func(s string) { lines = append(lines, ansi.Truncate(s, w, "…")) }
	for _, l := range m.top(p) {
		add(l)
	}
	var starts []int
	if p.text != nil {
		var names []string
		if starts, names = sections(m.wrapped(p)); tabbed(starts) {
			add(m.sectionBar(starts, names, p.top))
		}
	}
	if head := m.head(p); len(head) > 0 {
		lines = append(lines, "")
		for _, h := range head {
			add(h)
		}
	}
	lines = append(lines, "")
	room := m.room(p)
	keys := m.a.t("x_keys_list")
	switch {
	case p.con != nil:
		for _, l := range m.conLines(p, room) {
			add(l)
		}
		room = 0
		keys = m.a.t("con_keys")
	case p.input != nil:
		add(p.input.prompt)
		add("  " + p.input.value + m.c(cCyan, "▏"))
		keys = m.a.t("x_keys_input")
		room -= 2
	case p.text != nil:
		text := m.wrapped(p)
		from, end, above, below := scrollWindow(len(text), room, p.top, tabbed(starts) && p.top < len(text))
		p.top = from
		if above {
			add(m.c(cDim, m.a.tf("x_lines_above", from)))
			room--
		}
		for _, l := range text[from:end] {
			add(l)
		}
		room -= end - from
		if below {
			add(m.c(cDim, m.a.tf("x_lines_below", len(text)-end)))
			room--
		}
		keys = m.a.t("x_keys_text")
		if tabbed(starts) {
			keys = m.a.t("x_keys_parts")
		}
		if len(text) > end || p.top > 0 {
			keys += "  " + fmt.Sprintf("%d-%d/%d", p.top+1, end, len(text))
		}
	default:
		vis := p.shown()
		// the cursor in the window: at its top when above it, at its
		// bottom when below
		if p.cur < p.top {
			p.top = p.cur
		}
		from, end, above, below := scrollWindow(len(vis), room, p.top, false)
		if p.cur >= end {
			from, end, above, below = scrollWindow(len(vis), room, p.cur-max(1, room-2)+1, false)
		}
		p.top = from
		// how many items to move to: the notes and group titles not counted
		more := func(key, plain string, idx []int) {
			n := 0
			for _, j := range idx {
				if !p.items[j].note {
					n++
				}
			}
			if n == 0 {
				add("  " + m.c(cDim, m.a.t(plain)))
			} else {
				add("  " + m.c(cDim, m.a.tf(key, n)))
			}
			room--
		}
		if above {
			more("x_more_above", "x_more_up", vis[:from])
		}
		for i := from; i < end; i++ {
			it := p.items[vis[i]]
			switch {
			case it.group:
				add(it.label)
			case it.note:
				add("  " + it.label)
			case i == p.cur:
				add(m.c(cCyan, m.c(cBold, "> ")) + it.label)
			default:
				add("  " + it.label)
			}
		}
		room -= end - from
		if below {
			more("x_more_below", "x_more_down", vis[end:])
		}
		if len(vis) == 0 && p.query != "" {
			add("  " + m.c(cDim, m.a.t("x_none_found")))
			room--
		}
		if len(vis) > end || p.top > 0 {
			keys += "  " + fmt.Sprintf("%d-%d/%d", p.top+1, end, len(vis))
		}
		if m.find {
			keys = m.a.t("x_keys_find")
		}
	}
	for ; room > 0; room-- {
		lines = append(lines, "")
	}
	status := m.status
	switch {
	case status == "" && p.con != nil && p.con.running():
		status = m.c(cDim, m.a.tf("con_running", p.con.cmd))
	case m.busy:
		status = m.c(cDim, m.a.t("x_busy"))
	case m.find:
		status = m.a.t("x_find") + p.query + m.c(cCyan, "▏")
	case status == "" && p.query != "":
		status = m.c(cDim, m.a.tf("x_found", len(p.shown()), p.query))
	}
	lines = append(lines, "")
	if p.text == nil && p.input == nil && p.described() {
		add(m.descLine(p))
	}
	add(status)
	add(m.c(cDim, keys))
	return strings.Join(lines, "\n")
}

// descLine is what the chosen item does and the command that does the
// same.
func (m *explorer) descLine(p *xPage) string {
	it := p.chosen()
	if it == nil || m.find {
		return ""
	}
	l := it.desc
	if it.cmd != "" {
		if l != "" {
			l += "  "
		}
		l += m.c(cDim, m.a.t("x_same_cmd")) + " " + m.c(cCyan, it.cmd)
	}
	return l
}

// ---- running it ----

// canExplore: the result screen may be offered: a person at a terminal,
// not inside it already, not in CI. In the kubeseek shell only with cursor
// movement: there a line answer would take the next command's line.
func (a *app) canExplore() bool {
	return a.in && a.outTTY && a.tty && !a.exploring && a.getenv("CI") == "" && (!a.inShell || a.cursorScreen())
}

// cursorScreen: the terminal takes cursor movement (else numbered lines).
func (a *app) cursorScreen() bool { return a.vt && a.getenv("TERM") != "dumb" }

// offerExplore asks after a summary whether to open the result screen of
// results directory dir, and opens it.
func (a *app) offerExplore(load func() (*xPage, error)) error {
	if !a.canExplore() {
		return nil
	}
	fmt.Fprintln(a.stderr)
	if !a.askLine("x_offer", "x_offer_lines") {
		return nil
	}
	root, err := load()
	if err != nil {
		return err
	}
	return a.explore(root)
}

// askLine shows one line (message key; lines: without cursor movement)
// and waits for Enter (yes) or q, Esc, Ctrl+C (no).
func (a *app) askLine(key, lines string) bool {
	if !a.cursorScreen() {
		fmt.Fprint(a.stderr, a.t(lines))
		line, err := a.lineReader().ReadString('\n')
		if err != nil && line == "" {
			fmt.Fprintln(a.stderr)
			return false
		}
		return strings.TrimSpace(line) == ""
	}
	m := &xAsk{text: a.e(cDim, a.t(key))}
	if _, err := tea.NewProgram(m, tea.WithOutput(a.stderr)).Run(); err != nil {
		return false
	}
	return m.yes
}

// xAsk is the one line that waits for Enter.
type xAsk struct {
	text      string
	yes, done bool
}

func (m *xAsk) Init() tea.Cmd { return nil }

func (m *xAsk) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	if k, ok := msg.(tea.KeyPressMsg); ok {
		switch k.String() {
		case "enter", "space", "right":
			m.yes, m.done = true, true
			return m, tea.Quit
		case "q", "esc", "ctrl+c", "n":
			m.done = true
			return m, tea.Quit
		}
	}
	return m, nil
}

func (m *xAsk) View() tea.View {
	if m.done {
		return tea.NewView("")
	}
	return tea.NewView(m.text)
}

// explore shows the pages from root until q, Esc on root or Ctrl+C. What
// the pages' work writes meanwhile is dropped: it would break the screen.
func (a *app) explore(root *xPage) error {
	a.explores++
	if !a.cursorScreen() {
		return a.exploreLines(root)
	}
	m := newExplorer(a, root, a.color)
	for {
		if err := a.showScreen(m); err != nil || m.run == nil {
			return err
		}
		run, direct := m.run, m.direct
		m.run, m.status = nil, ""
		if a.runHere(run, direct) {
			return nil
		}
		m.refreshTop()
	}
}

// showScreen runs the screen until it quits. What the pages' work writes
// meanwhile is dropped.
func (a *app) showScreen(m *explorer) error {
	a.exploring = true
	stdout, stderr := a.stdout, a.stderr
	a.stdout, a.stderr = io.Discard, io.Discard
	restore := a.onInterrupt(func() {}) // Ctrl+C is a key here
	defer func() {
		restore()
		a.stdout, a.stderr, a.exploring = stdout, stderr, false
	}()
	_, err := tea.NewProgram(m).Run()
	return err
}

// runHere runs an item's work in the terminal: Ctrl+C stops that work
// only. Then, unless it showed a result screen of its own or is direct,
// it waits for Enter so what it wrote can be read. true: quit.
func (a *app) runHere(run func(), direct bool) (quit bool) {
	explores := a.explores
	base := a.ctx
	ctx, cancel := context.WithCancel(base)
	a.ctx, a.runQuit = ctx, false
	restore := a.onInterrupt(cancel)
	run()
	stopped := ctx.Err() != nil
	restore()
	cancel()
	a.ctx = base
	if a.runQuit {
		return true
	}
	if stopped {
		fmt.Fprintln(a.stderr, a.e(cYellow, a.t("shell_stopped")))
	}
	if direct || a.explores != explores {
		return false
	}
	fmt.Fprintln(a.stderr)
	return !a.askLine("x_back_ask", "x_back_lines")
}

// exploreLines is the result screen as numbered lines, for a terminal
// without cursor movement: a number opens, an empty line goes back.
func (a *app) exploreLines(root *xPage) error {
	a.exploring = true
	defer func() { a.exploring = false }()
	r := a.lineReader()
	w := a.stdout
	c := a.c
	stack := []*xPage{root}
	// back after an action: one page, or to the page of the anchor upTo
	backTo := func(upTo string) {
		if upTo == "" {
			stack = stack[:len(stack)-1]
			return
		}
		for len(stack) > 1 && stack[len(stack)-1].anchor != upTo {
			stack = stack[:len(stack)-1]
		}
	}
	for len(stack) > 0 {
		p := stack[len(stack)-1]
		// its slow work here and now, then the page made again
		for range 3 {
			if p.load != nil {
				load := p.load
				p.load = nil
				load()
			}
			if p.refresh == nil {
				break
			}
			np := p.refresh()
			np.query = p.query
			stack[len(stack)-1], p = np, np
			if np.load == nil {
				break
			}
		}
		fmt.Fprintln(w)
		fmt.Fprintln(w, c(cBold, p.title))
		for _, h := range p.head {
			fmt.Fprintln(w, h)
		}
		prompt := a.t("x_lines_list")
		var picks []int
		switch {
		case p.input != nil:
			fmt.Fprintln(w, p.input.prompt)
			prompt = a.tf("x_lines_input", p.input.value)
		case p.text != nil:
			for _, l := range p.text {
				fmt.Fprintln(w, l)
			}
			prompt = a.t("x_lines_text")
		default:
			fmt.Fprintln(w)
			for _, i := range p.shown() {
				it := p.items[i]
				if it.note {
					fmt.Fprintln(w, "     "+it.label)
					continue
				}
				picks = append(picks, i)
				fmt.Fprintf(w, "%4d %s\n", len(picks), it.label)
			}
		}
		fmt.Fprint(a.stderr, prompt)
		line, err := r.ReadString('\n')
		if err != nil && line == "" {
			fmt.Fprintln(a.stderr)
			return nil
		}
		line = strings.TrimSpace(line)
		switch {
		case line == "q":
			return nil
		case p.input != nil:
			v := line
			if v == "" {
				v = p.input.value
			}
			if p.input.check != nil {
				if bad := p.input.check(v); bad != "" {
					fmt.Fprintln(a.stderr, a.e(cYellow, bad))
					continue
				}
			}
			if p.input.run != nil {
				run := p.input.run
				if a.runLines(func() bool { return run(v) }) {
					return nil
				}
				continue
			}
			if p.input.act != nil {
				msg, err := p.input.act(v)
				a.linesResult(&stack, nil, msg, err)
				if err == nil {
					backTo(p.input.upTo)
				}
				continue
			}
			next, err := p.input.done(v)
			a.linesResult(&stack, next, "", err)
		case line == "":
			if p.query != "" {
				p.query = ""
				continue
			}
			stack = stack[:len(stack)-1]
		case strings.HasPrefix(line, "/") && p.text == nil:
			p.query = strings.TrimPrefix(line, "/")
		case p.text != nil:
			stack = stack[:len(stack)-1]
		default:
			n, err := strconv.Atoi(line)
			if err != nil || n < 1 || n > len(picks) {
				fmt.Fprintln(a.stderr, a.tf("x_lines_bad", line))
				continue
			}
			it := p.items[picks[n-1]]
			switch {
			case it.quit:
				return nil
			case it.run != nil:
				if a.runLines(it.run) {
					return nil
				}
			case it.open != nil:
				next, err := it.open()
				a.linesResult(&stack, next, "", err)
			case it.act != nil:
				msg, err := it.act()
				a.linesResult(&stack, nil, msg, err)
				if err == nil && (it.back || it.upTo != "") {
					backTo(it.upTo)
				}
			}
		}
	}
	return nil
}

// runLines is runHere for the numbered lines: what the work writes stays
// on the screen, so nothing is waited for.
func (a *app) runLines(run func() bool) (quit bool) {
	return a.runHere(func() { a.runQuit = run() }, true)
}

func (a *app) linesResult(stack *[]*xPage, next *xPage, msg string, err error) {
	switch {
	case err != nil:
		fmt.Fprintln(a.stderr, a.e(cRed, a.t("error")+":")+" "+firstLine(err.Error()))
	case next != nil:
		*stack = append(*stack, next)
	case msg != "":
		fmt.Fprintln(a.stderr, msg)
	}
}

// lineReader reads stdin by lines: one buffer for every question, so a
// line typed ahead is not lost between them.
func (a *app) lineReader() *bufio.Reader {
	if a.lines == nil || a.linesOf != a.stdin {
		a.lines, a.linesOf = bufio.NewReader(a.stdin), a.stdin
	}
	return a.lines
}

// openFile opens a file with the program the system gives its kind.
func openFile(path string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", path)
	case "darwin":
		cmd = exec.Command("open", path)
	default:
		cmd = exec.Command("xdg-open", path)
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	go cmd.Wait()
	return nil
}
