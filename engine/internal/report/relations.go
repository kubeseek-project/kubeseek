package report

import (
	"encoding/json"

	"github.com/kubeseek-project/kubeseek/engine/internal/engine"
)

// maxRelationItems bounds the relations a path lists; the rest are counted
// in total.
const maxRelationItems = 1024

// maxRelationBytes bounds the listed relations of a report (their JSON);
// past it, later paths list none and keep only their counts.
const maxRelationBytes = 8 << 20

// relBudget is what a report has left for listed relations (paths in report
// order, so the cut is deterministic).
type relBudget struct {
	left int
}

func newRelBudget() *relBudget { return &relBudget{left: maxRelationBytes} }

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
	for i, r := range p.Items {
		if i >= maxRelationItems || b == nil {
			break
		}
		w := relationWire(r, pr)
		n := wireSize(w)
		if n > b.left {
			b.left = 0 // later paths list none either
			break
		}
		b.left -= n
		items = append(items, w)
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
	return map[string]any{"label": e.Label, "kind": e.Kind, "uid": uid}
}

// wireSize is the JSON size of a rendered relation.
func wireSize(v any) int {
	b, err := json.Marshal(v)
	if err != nil {
		return 0
	}
	return len(b)
}
