package report

import (
	"math"

	"github.com/kubeseek-project/kubeseek/engine/internal/engine"
)

// maxFixPoints bounds the fix points a path reports; the rest are counted.
const maxFixPoints = engine.MaxFixPoints

// fixPlanWire renders a path's fix plan for
// witness_coverage.fix_points: no new top-level report field. cut_points
// counts the points of the greedy cut (those with a cut_order), shown or
// not; omitted_points every point not shown.
func fixPlanWire(p *engine.FixPlan, pr *engine.PathRun) map[string]any {
	pts := []any{}
	cut := 0
	for i, fp := range p.Points {
		if fp.CutOrder > 0 {
			cut++
		}
		if i < maxFixPoints {
			pts = append(pts, fixPointWire(fp, pr))
		}
	}
	out := map[string]any{
		"basis": "OBSERVED_WITNESSES", "witnesses": i64(p.Witnesses), "untraced_witnesses": i64(p.Untraced),
		"points": pts, "cut_points": cut, "omitted_points": len(p.Points) - len(pts) + p.Omitted, "without_enabler": nil,
	}
	if u := p.Unexplained; u != nil {
		out["without_enabler"] = map[string]any{
			"witnesses": i64(u.Covers), "starts": dimWire(&u.Starts), "attacker_choices": dimsWire(u.Choices),
			"example_lineage": exampleLineage(u.Example, pr),
		}
	}
	return out
}

func fixPointWire(fp *engine.FixPoint, pr *engine.PathRun) map[string]any {
	alts := []any{}
	for _, en := range fp.Alternatives {
		objs := []any{}
		for _, o := range en.Objects {
			objs = append(objs, o)
		}
		reqs := []any{}
		for _, r := range fp.Requests[en.Key] {
			reqs = append(reqs, r)
		}
		detail := map[string]any{}
		for k, v := range en.Detail {
			detail[k] = v
		}
		// key: the enabler's identity, the same in every path that rests
		// on the same setting (the recommendation merges by it)
		alts = append(alts, map[string]any{"kind": en.Kind, "key": en.Key, "objects": objs, "detail": detail, "requests": reqs, "fix": en.Fix})
	}
	var order any // null: the greedy cut did not pick the point
	if fp.CutOrder > 0 {
		order = fp.CutOrder
	}
	return map[string]any{
		"covers": i64(fp.Covers), "covers_total": i64(fp.CoversTotal), "cut_order": order,
		"alternatives": alts, "starts": dimWire(&fp.Starts),
		"attacker_choices": dimsWire(fp.Choices), "example_lineage": exampleLineage(fp.Example, pr),
	}
}

// dimWire: the count of distinct values, up to three examples and whether
// values past the bound were not counted.
func dimWire(d *engine.DimSet) map[string]any {
	ex := []any{}
	for _, v := range d.Examples(3) {
		ex = append(ex, v)
	}
	return map[string]any{"count": d.Count(), "examples": ex, "more": d.More}
}

func dimsWire(ds map[string]*engine.DimSet) map[string]any {
	out := map[string]any{}
	for k, d := range ds {
		out[k] = dimWire(d)
	}
	return out
}

func exampleLineage(ex engine.FixExample, pr *engine.PathRun) any {
	if ex.Model < 0 || ex.Model >= len(pr.Models) {
		return nil
	}
	for _, c := range pr.Models[ex.Model].Candidates {
		if c.Index == ex.Index && c.Witness() {
			return c.LineageID
		}
	}
	return nil
}

func i64(n uint64) int64 {
	if n > math.MaxInt64 {
		return math.MaxInt64
	}
	return int64(n)
}
