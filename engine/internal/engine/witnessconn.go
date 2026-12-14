package engine

import (
	"sort"

	"github.com/kubeseek-project/kubeseek/engine/internal/connection"
)

// Witness connections.
//
// Every positive witness of a path and model is projected onto its
// semantic connections (internal/connection) while the run has
// its full evidence. The report's retention budget goes first to witnesses
// of a connection no retained witness shows yet; a witness whose
// connections are all shown already is a duplicate variant, not a gap.
// The connection counts of every witness are also kept for the separate
// verification record (the progress log), so that what the public report
// leaves out is known.

// witnessConn is the projection of one witness.
type witnessConn struct {
	ids          []string // verifiable connection IDs, sorted
	unverifiable int      // projections that cannot be rebuilt
	targets      []any    // the targets of the verifiable projections (relations)
}

func (e *pathEval) effectKey() string {
	goal, _ := e.def.Doc["goal"].(map[string]any)
	k, _ := goal["effect_key"].(string)
	return k
}

// connectionsOf projects a witness given its choices (wire form) and step
// trace.
func (e *pathEval) connectionsOf(wchoices map[string]any, steps []StepTrace) witnessConn {
	w := connection.Witness{EffectKey: e.effectKey(), Choices: wchoices}
	for _, s := range steps {
		w.Steps = append(w.Steps, [2]string{s.Step, s.Action})
	}
	var out witnessConn
	seen := map[string]bool{}
	for _, p := range connection.Project(w) {
		if p.Status != connection.Verifiable {
			out.unverifiable++
			continue
		}
		if !seen[p.ID] {
			seen[p.ID] = true
			out.ids = append(out.ids, p.ID)
			out.targets = append(out.targets, p.Object["target"])
		}
	}
	sort.Strings(out.ids)
	return out
}

// noteWitness counts the witness's connections and reports whether one of
// them is not shown by a retained witness yet (a witness without a
// verifiable connection is always new: it cannot be shown to duplicate).
func (mr *ModelRun) noteWitness(wc witnessConn) bool {
	if mr.Connections == nil {
		mr.Connections = map[string]int{}
	}
	for _, id := range wc.ids {
		mr.Connections[id]++
	}
	mr.UnverifiableWitnesses += wc.unverifiable
	if len(wc.ids) == 0 || wc.unverifiable > 0 {
		return true
	}
	for _, id := range wc.ids {
		if mr.shown[id] == 0 {
			return true
		}
	}
	return false
}

// retainedWitness records the connections a retained witness shows.
func (mr *ModelRun) retainedWitness(wc witnessConn) {
	if mr.shown == nil {
		mr.shown = map[string]int{}
	}
	for _, id := range wc.ids {
		mr.shown[id]++
	}
}

// unshowWitness forgets the connections of a retained witness that gave
// way; it reports whether one of them is no longer shown.
func (mr *ModelRun) unshowWitness(ids []string) bool {
	gone := false
	for _, id := range ids {
		if mr.shown[id]--; mr.shown[id] <= 0 {
			delete(mr.shown, id)
			gone = true
		}
	}
	return gone
}

// ConnectionIDs lists the connections of every witness, sorted.
func (mr *ModelRun) ConnectionIDs() []string {
	out := make([]string, 0, len(mr.Connections))
	for id := range mr.Connections {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// ShownConnections counts the connections the retained witnesses show.
func (mr *ModelRun) ShownConnections() int { return len(mr.shown) }
