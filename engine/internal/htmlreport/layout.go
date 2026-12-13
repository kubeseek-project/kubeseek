// Graph layout of the HTML report: columns by step, rows by node group.
package htmlreport

import (
	"fmt"
	"html"
	"math"
	"sort"
	"strings"
)

const (
	nodeW   = 228.0
	nodeH   = 42.0
	rowH    = 52.0
	colStep = 290.0
	marginX = 24.0
	topY    = 46.0
)

var groupOrder = map[string]int{"identity": 0, "workload": 1, "scope": 2, "network": 3, "data": 4, "external": 5}

// lnode is the per-graph placement of a node; the same node can sit in a
// different column in the overview and in a scenario graph.
type lnode struct {
	n            *node
	layer, order int
	x, y         float64
	conns        int
	preds, succs []*lnode
}

type ledge struct {
	from, to *lnode
	conns    int
	back     bool
}

// layoutGraph draws the connections given as one SVG: every node in a column
// (longest path from a start, every end point pushed to the last column),
// columns ordered by barycenter sweeps, each node placed near the height of
// its predecessors. Nodes carry data-n (node index), edges data-e ("a-b").
func layoutGraph(id, label string, conns []*conn) string {
	ln := map[*node]*lnode{}
	var nodes []*lnode
	at := func(n *node) *lnode {
		x := ln[n]
		if x == nil {
			x = &lnode{n: n}
			ln[n] = x
			nodes = append(nodes, x)
		}
		return x
	}
	edgeByKey := map[[2]int]*ledge{}
	var edges []*ledge
	out := map[*lnode][]*ledge{}
	for _, c := range conns {
		seen := map[*lnode]bool{}
		for i, n := range c.Nodes {
			a := at(n)
			if !seen[a] {
				a.conns++
				seen[a] = true
			}
			if i+1 == len(c.Nodes) {
				continue
			}
			b := at(c.Nodes[i+1])
			k := [2]int{n.Idx, c.Nodes[i+1].Idx}
			e := edgeByKey[k]
			if e == nil {
				e = &ledge{from: a, to: b}
				edgeByKey[k] = e
				edges = append(edges, e)
				out[a] = append(out[a], e)
			}
			e.conns++
		}
	}
	sort.SliceStable(nodes, func(i, j int) bool { return nodes[i].n.Idx < nodes[j].n.Idx })

	// break cycles: DFS back edges are ignored for layering
	state := map[*lnode]int{}
	var dfs func(n *lnode)
	dfs = func(n *lnode) {
		state[n] = 1
		for _, e := range out[n] {
			switch state[e.to] {
			case 1:
				e.back = true
			case 0:
				dfs(e.to)
			}
		}
		state[n] = 2
	}
	for _, n := range nodes {
		if state[n] == 0 {
			dfs(n)
		}
	}
	for _, e := range edges {
		if !e.back {
			e.to.preds = append(e.to.preds, e.from)
			e.from.succs = append(e.from.succs, e.to)
		}
	}
	memo := map[*lnode]int{}
	var layerOf func(n *lnode) int
	layerOf = func(n *lnode) int {
		if v, ok := memo[n]; ok {
			return v
		}
		l := 0
		for _, p := range n.preds {
			if v := layerOf(p) + 1; v > l {
				l = v
			}
		}
		memo[n] = l
		return l
	}
	maxL := 0
	for _, n := range nodes {
		n.layer = layerOf(n)
		maxL = max(maxL, n.layer)
	}
	for _, n := range nodes {
		if len(n.succs) == 0 && len(n.preds) > 0 {
			n.layer = maxL
		}
	}

	cols := make([][]*lnode, maxL+1)
	for _, n := range nodes {
		cols[n.layer] = append(cols[n.layer], n)
	}
	for _, col := range cols {
		sort.SliceStable(col, func(i, j int) bool {
			gi, gj := groupOrder[col[i].n.Group], groupOrder[col[j].n.Group]
			if gi != gj {
				return gi < gj
			}
			return col[i].n.Label < col[j].n.Label
		})
		for i, n := range col {
			n.order = i
		}
	}
	reorder := func(col []*lnode, nb func(*lnode) []*lnode) {
		type kv struct {
			n *lnode
			v float64
		}
		ks := make([]kv, len(col))
		for i, n := range col {
			v := float64(n.order)
			if xs := nb(n); len(xs) > 0 {
				s := 0.0
				for _, m := range xs {
					s += float64(m.order)
				}
				v = s / float64(len(xs))
			}
			ks[i] = kv{n, v}
		}
		sort.SliceStable(ks, func(i, j int) bool { return ks[i].v < ks[j].v })
		for i := range ks {
			col[i] = ks[i].n
			col[i].order = i
		}
	}
	for it := 0; it < 8; it++ {
		for l := 1; l <= maxL; l++ {
			reorder(cols[l], func(n *lnode) []*lnode { return n.preds })
		}
		for l := maxL - 1; l >= 0; l-- {
			reorder(cols[l], func(n *lnode) []*lnode { return n.succs })
		}
	}

	// Column 0 is stacked from the top; every later node goes to the mean
	// height of its predecessors, never above the previous node of its column.
	for l, col := range cols {
		for i, n := range col {
			n.x = marginX + float64(l)*colStep
			n.y = topY + float64(i)*rowH
		}
	}
	for l := 1; l <= maxL; l++ {
		col := cols[l]
		for i, n := range col {
			want := n.y
			if len(n.preds) > 0 {
				s := 0.0
				for _, m := range n.preds {
					s += m.y
				}
				want = s / float64(len(n.preds))
			}
			y := math.Max(want, topY)
			if i > 0 {
				y = math.Max(y, col[i-1].y+rowH)
			}
			n.y = y
		}
	}
	minY, maxY := topY, topY // no node (no connection): an empty, finite canvas
	if len(nodes) > 0 {
		minY, maxY = math.Inf(1), math.Inf(-1)
	}
	for _, n := range nodes {
		minY, maxY = math.Min(minY, n.y), math.Max(maxY, n.y)
	}
	for _, n := range nodes {
		n.y -= minY - topY
	}
	width := marginX*2 + float64(maxL)*colStep + nodeW
	height := topY + (maxY - minY) + nodeH + 40

	var b strings.Builder
	fmt.Fprintf(&b, `<svg class="graph" data-g="%s" xmlns="http://www.w3.org/2000/svg" width="%.0f" height="%.0f" viewBox="0 0 %.0f %.0f" role="img" aria-label="%s">`,
		html.EscapeString(id), width, height, width, height, html.EscapeString(label))
	for l := 0; l <= maxL; l++ {
		title := fmt.Sprintf("경유 %d", l)
		switch {
		case l == 0:
			title = "출발점"
		case l == maxL:
			title = "도달 대상"
		}
		fmt.Fprintf(&b, `<text class="colhead" x="%.1f" y="24">%s</text>`, marginX+float64(l)*colStep, html.EscapeString(title))
	}
	b.WriteString(`<g class="edges">`) // arrow markers live in the page's shared <defs>
	for _, e := range edges {
		x1, y1 := e.from.x+nodeW, e.from.y+nodeH/2
		x2, y2 := e.to.x, e.to.y+nodeH/2
		var d string
		if x2 > x1 {
			dx := math.Max(40, (x2-x1)/2)
			d = fmt.Sprintf("M%.1f,%.1f C%.1f,%.1f %.1f,%.1f %.1f,%.1f", x1, y1, x1+dx, y1, x2-dx, y2, x2-2, y2)
		} else { // cycle: loop around below both nodes
			by := math.Max(e.from.y, e.to.y) + nodeH + 18
			d = fmt.Sprintf("M%.1f,%.1f C%.1f,%.1f %.1f,%.1f %.1f,%.1f", x1, y1, x1+60, by, x2-60, by, x2-2, y2)
		}
		w := 1.2 + math.Min(2.4, math.Log2(float64(e.conns)))
		fmt.Fprintf(&b, `<path class="e" data-e="%d-%d" d="%s" style="stroke-width:%.2f"><title>%s</title></path>`,
			e.from.n.Idx, e.to.n.Idx, d, w,
			html.EscapeString(fmt.Sprintf("%s → %s\n연결 %d개", e.from.n.Label, e.to.n.Label, e.conns)))
	}
	b.WriteString(`</g><g class="nodes">`)
	for _, ln := range nodes {
		n := ln.n
		label, meta := displayLines(n)
		fmt.Fprintf(&b, `<g class="n g-%s" data-n="%d" transform="translate(%.1f,%.1f)" tabindex="0">`, n.Group, n.Idx, ln.x, ln.y)
		fmt.Fprintf(&b, `<title>%s</title>`, html.EscapeString(n.KindLabel+"\n"+n.Label+"\n"+n.Sub+fmt.Sprintf("\n이 그래프에서 지나는 연결 %d개", ln.conns)))
		fmt.Fprintf(&b, `<rect width="%.0f" height="%.0f" rx="7"/><rect class="bar" width="4" height="%.0f" rx="2"/>`, nodeW, nodeH, nodeH)
		fmt.Fprintf(&b, `<text class="nl" x="13" y="17">%s</text>`, html.EscapeString(label))
		fmt.Fprintf(&b, `<text class="nm" x="13" y="32">%s</text>`, html.EscapeString(meta))
		fmt.Fprintf(&b, `<text class="nc" x="%.0f" y="17" text-anchor="end">%d</text>`, nodeW-9, ln.conns)
		b.WriteString(`</g>`)
	}
	b.WriteString(`</g></svg>`)
	return b.String()
}

// displayLines fits a node into its box: the object name on the first line
// (a host file path keeps its tail), namespace and kind on the second. The
// full text stays in the node's <title>.
func displayLines(n *node) (string, string) {
	const labelPx, metaPx = nodeW - 13 - 30, nodeW - 13 - 8 // room left of the count / right padding
	label, meta := n.Label, n.KindLabel
	if n.Kind == "PodContainer" && n.Sub != "" {
		meta = "" // "컨테이너 x" already says what it is
	}
	if n.Kind != "HostFile" && n.Kind != "CloudIdentity" && !strings.HasPrefix(label, "uid:") {
		if ns, name, ok := strings.Cut(label, "/"); ok {
			label = name
			meta = strings.TrimSuffix(ns+" · "+meta, " · ")
		}
	}
	if n.Sub != "" {
		meta = strings.TrimPrefix(meta+" · "+n.Sub, " · ")
	}
	if n.Kind == "HostFile" || n.Kind == "CloudIdentity" {
		label = fitLeft(label, labelPx, 12.5*1.05)
	} else {
		label = fitRight(label, labelPx, 12.5*1.05)
	}
	return label, fitRight(meta, metaPx, 11)
}

// textWidth estimates the rendered width: wide (Hangul, CJK) runes take a
// full em, others about 0.6 em.
func textWidth(rs []rune, fontPx float64) float64 {
	w := 0.0
	for _, r := range rs {
		if r >= 0x1100 {
			w += fontPx
		} else {
			w += 0.6 * fontPx
		}
	}
	return w
}

func fitRight(s string, px, fontPx float64) string {
	r := []rune(s)
	if textWidth(r, fontPx) <= px {
		return s
	}
	for len(r) > 0 && textWidth(r, fontPx)+fontPx > px {
		r = r[:len(r)-1]
	}
	return string(r) + "…"
}

func fitLeft(s string, px, fontPx float64) string {
	r := []rune(s)
	if textWidth(r, fontPx) <= px {
		return s
	}
	for len(r) > 0 && textWidth(r, fontPx)+fontPx > px {
		r = r[1:]
	}
	return "…" + string(r)
}
