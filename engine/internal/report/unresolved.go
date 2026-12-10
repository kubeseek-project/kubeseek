package report

import (
	"sort"
	"strings"

	"github.com/kubeseek-project/kubeseek/contracts/wire"
	"github.com/kubeseek-project/kubeseek/engine/internal/engine"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
)

// Unresolved lineages in the report.
// Both go into existing report structures (no new fields on report
// objects): the start and goal of U lineages into the path's
// unresolved_candidates, and why a model is U into its diagnostic_sample.

const (
	maxReportedCauses = 10
	maxReportedLimits = 5
)

// unresolvedCandidates lists, for the models whose value is U, the start
// and goal of the U lineages the search merged or left unexpanded
// (engine.UCombo). Equal entries of several models are listed once with
// their model ids.
func unresolvedCandidates(pr *engine.PathRun) []any {
	type entry struct {
		row    map[string]any
		models []any
	}
	var order []string
	byKey := map[string]*entry{}
	for _, mr := range pr.Models {
		if mr.Result == nil || mr.Result.Value != evaluate.Unknown {
			continue
		}
		for _, c := range mr.UCombos {
			row := map[string]any{
				"kind": "UNRESOLVED_START_GOAL", "basis": c.Basis, "source": c.Source, "target": c.Target,
				"value": evaluate.Unknown.Wire(), "status": publicStatus(c.Status), "reason": c.Reason,
				"steps_evaluated": c.Steps, "lineages": c.Lineages,
			}
			k := wire.MustDigest(row)
			if e, ok := byKey[k]; ok {
				e.models = append(e.models, mr.Profile.ID)
				continue
			}
			byKey[k] = &entry{row: row, models: []any{mr.Profile.ID}}
			order = append(order, k)
		}
		if mr.UCombosOmitted > 0 {
			row := map[string]any{"kind": "UNRESOLVED_LINEAGES_NOT_LISTED", "lineages": mr.UCombosOmitted}
			k := wire.MustDigest(row)
			if e, ok := byKey[k]; ok {
				e.models = append(e.models, mr.Profile.ID)
				continue
			}
			byKey[k] = &entry{row: row, models: []any{mr.Profile.ID}}
			order = append(order, k)
		}
	}
	out := []any{}
	for _, k := range order {
		e := byKey[k]
		e.row["model_ids"] = e.models
		out = append(out, e.row)
	}
	return out
}

// unresolvedCauses summarizes why a U model is U: the step, check and leaf
// reason of its U lineages, most frequent first. A U the input decided
// lists the search limits the run also met apart: they are not its cause.
func unresolvedCauses(mr *engine.ModelRun) map[string]any {
	if mr.Result == nil || mr.Result.Value != evaluate.Unknown || len(mr.UCauses)+len(mr.ULimits) == 0 {
		return nil
	}
	decided := "INPUT"
	if mr.Result.Status == evaluate.StatusResourceLimit {
		decided = "SEARCH_LIMIT"
	}
	causes, rest := causeRows(mr.UCauses, maxReportedCauses)
	out := map[string]any{"decided_by": decided, "causes": causes, "lineages_of_other_causes": rest}
	if len(mr.ULimits) > 0 {
		limits, _ := causeRows(mr.ULimits, maxReportedLimits)
		out["search_limits_not_causes"] = limits
	}
	return out
}

// causeRows renders the n most frequent causes ("<step>|<check>|<status>:
// <reason>") and the lineage count of the others.
func causeRows(causes map[string]uint64, n int) ([]any, uint64) {
	keys := make([]string, 0, len(causes))
	for k := range causes {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if causes[keys[i]] != causes[keys[j]] {
			return causes[keys[i]] > causes[keys[j]]
		}
		return keys[i] < keys[j]
	})
	rows := []any{}
	var rest uint64
	for i, k := range keys {
		if i >= n {
			rest += causes[k]
			continue
		}
		parts := strings.SplitN(k, "|", 3)
		for len(parts) < 3 {
			parts = append([]string{"-"}, parts...)
		}
		status, reason, _ := strings.Cut(parts[2], ":")
		rows = append(rows, map[string]any{"step": parts[0], "check": parts[1], "status": publicStatus(status),
			"reason": reason, "lineages": causes[k]})
	}
	return rows, rest
}
