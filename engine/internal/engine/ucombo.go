package engine

import (
	"strconv"
	"strings"

	"github.com/kubeseek-project/kubeseek/contracts/wire"
	"github.com/kubeseek-project/kubeseek/engine/internal/connection"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
)

// Start and goal of U lineages.
//
// The graph search keeps one representative per state: U lineages merged
// into another state's representative, and U-prefix states not expanded
// once the path value is U (U saturation; the stop of the T-impossible
// search), leave no trace of their own. A reader then cannot tell
// which start reaches which goal undecided (a start and goal pair can
// disappear behind another U lineage).
//
// So each such lineage is recorded by the source and target of its
// semantic connection projection (internal/connection; nil when the
// lineage has not bound them yet), with the result it got and how far it
// got. A merged lineage is valued on the representative's continuation (the
// states are equal under the merge key, so the continuation is the same).
// At most maxUCombos distinct combinations are kept per model run; the
// lineages past the cap are counted. These records are diagnostics: they
// never change a value.

const maxUCombos = 64

// maxComboInputs bounds the projected inputs a search remembers.
const maxComboInputs = 4096

// noteCombo records the U lineage with the given choices after `steps`
// steps of the plan.
func (g *graphRun) noteCombo(choices map[string]any, steps int, res *evaluate.Result, basis string, lineages uint64) {
	if res == nil || res.Value != evaluate.Unknown {
		return
	}
	leaf := deepestLeaf(res)
	status, reason := leaf.Status, leaf.Reason
	if leaf.Value != evaluate.Unknown {
		// a merged result whose leaves are not U (Combine's own status)
		status, reason = res.Status, res.Reason
	}
	g.noteComboAs(choices, nil, steps, status, reason, basis, lineages)
}

// noteComboAs records a U lineage given its choices; entry, when not nil,
// is its own start in place of choices["entry"] (a merged lineage).
func (g *graphRun) noteComboAs(choices map[string]any, entry any, steps int, status, reason, basis string, lineages uint64) {
	if choices == nil || g.tOnly || g.noSettle {
		// the T-only search keeps no U lineage; a shared prefix finishes none
		return
	}
	if lineages == 0 {
		lineages = 1
	}
	mr := g.mr
	if len(mr.UCombos) >= maxUCombos {
		mr.UCombosOmitted = sat(mr.UCombosOmitted, lineages)
		return
	}
	if steps > len(g.p.steps) {
		steps = len(g.p.steps)
	}
	// the projection reads the entry and each step's target and proposal
	// only (connection.Project); many lineages recorded repeat those
	// values (U saturation drops many states of one start), so they only
	// add their lineages. The values are rows whose digests the search
	// caches by identity.
	if entry == nil {
		entry = choices["entry"]
	}
	read := map[string]any{"entry": entry}
	var in strings.Builder
	in.WriteString(strconv.Itoa(steps) + ";entry=" + g.e.digestOf(entry))
	// a lineage that did not evaluate every step has not reached the goal:
	// only its start is projected (the target the projection would take
	// from its last step is an intermediate asset, not the goal)
	finished := steps == len(g.p.steps)
	projected := 0
	if finished {
		projected = steps
		for _, s := range g.p.steps[:steps] {
			id := str(s["id"])
			for _, k := range []string{id + ".target", id + ".proposal"} {
				if v, ok := choices[k]; ok {
					read[k] = v
					in.WriteString(";" + k + "=" + g.e.digestOf(v))
				}
			}
		}
	}
	inKey := in.String()
	if idxs, ok := g.comboInputs[inKey]; ok {
		for _, i := range idxs {
			mr.UCombos[i].Lineages = sat(mr.UCombos[i].Lineages, lineages)
		}
		if len(idxs) == 0 {
			mr.UCombosOmitted = sat(mr.UCombosOmitted, lineages)
		}
		return
	}
	var touched []int
	if g.comboInputs == nil {
		g.comboInputs = map[string][]int{}
	}
	defer func() {
		if len(g.comboInputs) < maxComboInputs {
			g.comboInputs[inKey] = touched
		}
	}()
	w := connection.Witness{EffectKey: g.e.effectKey()}
	w.Choices, _ = toWire(read).(map[string]any)
	for _, s := range g.p.steps[:projected] {
		w.Steps = append(w.Steps, [2]string{str(s["id"]), str(s["use"])})
	}
	ps := connection.Project(w)
	if len(ps) == 0 {
		ps = []connection.Projected{{Object: map[string]any{}}}
	}
	for _, p := range ps {
		src, tgt := p.Object["source"], p.Object["target"]
		key := wire.MustDigest(map[string]any{"source": toWire(src), "target": toWire(tgt)})
		if i, ok := mr.uComboIdx[key]; ok {
			c := mr.UCombos[i]
			c.Lineages = sat(c.Lineages, lineages)
			if steps > c.Steps {
				// the lineage that got furthest names the combination's state
				c.Steps, c.Status, c.Reason, c.Basis = steps, status, reason, basis
			}
			touched = append(touched, i)
			continue
		}
		if len(mr.UCombos) >= maxUCombos {
			mr.UCombosOmitted = sat(mr.UCombosOmitted, lineages)
			continue
		}
		if mr.uComboIdx == nil {
			mr.uComboIdx = map[string]int{}
		}
		mr.uComboIdx[key] = len(mr.UCombos)
		touched = append(touched, len(mr.UCombos))
		mr.UCombos = append(mr.UCombos, &UCombo{Source: toWire(src), Target: toWire(tgt), Status: status, Reason: reason,
			Basis: basis, Steps: steps, Lineages: lineages})
	}
}

// noteMembers records the U lineages merged into n: their start with the
// goal of n's continuation, which is theirs (equal keys); they end F with
// it when it is F.
func (g *graphRun) noteMembers(n *gnode, steps int, basis string) {
	if len(n.uMembers) == 0 || n.val == evaluate.False || g.tOnly || g.noSettle {
		return
	}
	for _, m := range n.uMembers {
		if len(g.mr.UCombos) >= maxUCombos {
			g.mr.UCombosOmitted = sat(g.mr.UCombosOmitted, m.lineages)
			continue
		}
		if m.entry == nil {
			continue
		}
		g.noteComboAs(n.c.choices, m.entry, steps, m.status, m.reason, basis, m.lineages)
	}
}

// noteUnexpanded records U-prefix states the search leaves before step i
// (boundary i: i-1 steps evaluated) once the path value is U.
func (g *graphRun) noteUnexpanded(i int, n *gnode) {
	if n.val != evaluate.Unknown {
		return
	}
	// the U leaf of the prefix: the last result that is not T, to its leaf
	// (as of n.prefix(), without combining)
	var leaf *evaluate.Result
	for j := len(n.results) - 1; j >= 0; j-- {
		if n.results[j].Value != evaluate.True {
			leaf = deepestLeaf(n.results[j])
			break
		}
	}
	if leaf != nil && leaf.Value == evaluate.Unknown {
		g.noteComboAs(n.c.choices, nil, i-1, leaf.Status, leaf.Reason, "NOT_EXPANDED", sat(n.nU, n.nT))
	} else {
		g.noteCombo(n.c.choices, i-1, n.prefix(), "NOT_EXPANDED", sat(n.nU, n.nT))
	}
	g.noteMembers(n, i-1, "NOT_EXPANDED")
}
