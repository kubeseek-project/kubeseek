package report

import (
	"encoding/json"

	"github.com/kubeseek-project/kubeseek/engine/internal/engine"
)

// maxRelationItems bounds the relations a path lists; the rest are counted
// in total.
const maxRelationItems = 2048

// maxRelationBytes bounds the listed relations of a report (their JSON).
const maxRelationBytes = 8 << 20

// relBudget shares the report's listed relations among its paths: every path
// lists at most the same number of relations (limit), the largest number
// whose lists fit in the byte bound together. A path with fewer relations
// lists them all, so only the paths with the most relations are cut.
type relBudget struct {
	limit int
	wires map[*engine.RelationPlan][]map[string]any
}

// newRelBudget renders the relations of every path of the run and picks the
// shared limit.
func newRelBudget(run *engine.Run, maxBytes int) *relBudget {
	b := &relBudget{wires: map[*engine.RelationPlan][]map[string]any{}}
	var sizes [][]int
	for _, dr := range run.Definitions {
		for _, pr := range dr.Paths {
			p := pr.Relations
			if p == nil {
				continue
			}
			n := min(len(p.Items), maxRelationItems)
			ws, sz := make([]map[string]any, n), make([]int, n)
			for i := 0; i < n; i++ {
				ws[i] = relationWire(p.Items[i], pr)
				sz[i] = wireSize(ws[i])
			}
			b.wires[p] = ws
			sizes = append(sizes, sz)
		}
	}
	fits := func(limit int) bool {
		total := 0
		for _, sz := range sizes {
			for i := 0; i < len(sz) && i < limit; i++ {
				total += sz[i]
			}
		}
		return total <= maxBytes
	}
	lo, hi := 0, maxRelationItems // the largest limit that fits
	for lo < hi {
		mid := (lo + hi + 1) / 2
		if fits(mid) {
			lo = mid
		} else {
			hi = mid - 1
		}
	}
	b.limit = lo
	return b
}

// relationsWire renders a path's relations for witness_coverage.relations:
// every distinct (start, target) pair with a true witness or an untraced
// true lineage, and whether the list is all of them.
func relationsWire(p *engine.RelationPlan, pr *engine.PathRun, b *relBudget) map[string]any {
	reasons := []any{}
	if p.Unseeded > 0 {
		reasons = append(reasons, "untraced_lineages")
	}
	if p.TargetUnresolved > 0 {
		reasons = append(reasons, "target_unresolved")
	}
	if p.Bound > 0 {
		reasons = append(reasons, "relation_bound")
	}
	if p.SearchLimited {
		reasons = append(reasons, "search_limited")
	}
	items := []any{}
	if b != nil {
		ws, ok := b.wires[p]
		for i := 0; i < len(p.Items) && i < b.limit; i++ {
			if ok {
				items = append(items, ws[i])
			} else {
				items = append(items, relationWire(p.Items[i], pr))
			}
		}
	}
	return map[string]any{
		"complete": p.Complete(), "incomplete_reasons": reasons, "total": len(p.Items), "listed": len(items),
		"untraced_lineages": i64(p.Untraced), "unseeded_lineages": i64(p.Unseeded),
		"target_unresolved": i64(p.TargetUnresolved), "relation_bound": i64(p.Bound), "items": items,
	}
}

func relationWire(r *engine.Relation, pr *engine.PathRun) map[string]any {
	pts := []any{}
	omitted := r.PointsOmitted
	for _, p := range r.Points {
		if p < maxFixPoints {
			pts = append(pts, p)
		} else {
			omitted++
		}
	}
	models := []any{}
	for _, m := range r.Models {
		models = append(models, m)
	}
	var source, target any // null: the path chooses no start / no target
	if r.Source.Label != "" {
		source = relEndWire(r.Source)
	}
	if r.Target != nil {
		target = relEndWire(*r.Target)
	}
	return map[string]any{
		"source": source, "target": target, "target_basis": r.Basis, "models": models,
		"witnesses": i64(r.Witnesses), "untraced_lineages": i64(r.Untraced),
		"points": pts, "points_omitted": omitted, "example_lineage": exampleLineage(r.Example, pr),
	}
}

func relEndWire(e engine.RelEnd) map[string]any {
	var uid any
	if e.UID != "" {
		uid = e.UID
	}
	out := map[string]any{"label": e.Label, "kind": e.Kind, "uid": uid}
	if e.Infra != "" {
		out["infrastructure"] = e.Infra // only on node infrastructure
	}
	return out
}

// wireSize is the JSON size of a rendered relation.
func wireSize(v any) int {
	b, err := json.Marshal(v)
	if err != nil {
		return 0
	}
	return len(b)
}
