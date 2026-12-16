package engine

import (
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
)

// Model bound.
//
// The vulnerable model approves every core assumption of the general model
// and more (ModelPlan.CoreDefaults); an approved core assumption only turns
// an undecided operation true (operators.assumed). An operation that asks
// for the model kind itself (Pod Security exemptions) is recorded (noteKind)
// and keeps the general model's own search. Without such a read every answer
// under the general model is at most the answer under the vulnerable model
// (F < U < T), and so is every requirement built without negation. So when
// the vulnerable model's evaluation read no model kind, the path declares no
// negation (a negated check would turn a lower answer into a higher one),
// and the vulnerable model's T-first search proved that no lineage can be
// true (T_IMPOSSIBLE or T_IMPOSSIBLE_STATIC, not stopped), no lineage can be
// true under the general model either: the general model skips its own
// T-only search and only decides U against F (T_IMPOSSIBLE_BY_MODEL). The
// path value and the
// retained candidates are those of that U-against-F search, as after its own
// T-only search; only the counts of the skipped search are missing.

// boundModels returns the evaluation order of the run's models: the
// vulnerable model before the general one when both are selected, so that
// its result can bound the general model's search; otherwise as given.
func boundModels(models []ModelProfile, opt Options) []int {
	order := make([]int, len(models))
	for i := range order {
		order[i] = i
	}
	if opt.NoTFirst || opt.Search == SearchEnumerate || len(models) != 2 {
		return order
	}
	if models[0].Kind == "GENERAL" && models[1].Kind == "VULNERABLE" {
		order[0], order[1] = 1, 0
	}
	return order
}

// generalBound returns why no lineage of the path can be T under the
// general model g, given the finished run vr of the vulnerable model's
// evaluation v of the same path; "" when that does not follow. negated:
// the definition declares a negation (hasNegation).
func generalBound(v *pathEval, vr *ModelRun, g ModelProfile, negated bool) string {
	if negated || v == nil || vr == nil || g.Kind != "GENERAL" || v.model.Kind != "VULNERABLE" {
		return ""
	}
	if vr.Canceled || vr.MemoryLimited || vr.Result == nil || vr.Result.Value == evaluate.True {
		return ""
	}
	if vr.Phase != "T_IMPOSSIBLE" && vr.Phase != "T_IMPOSSIBLE_STATIC" {
		return ""
	}
	if v.reads != nil && v.reads.kind {
		return ""
	}
	if plan := v.opt.ModelPlan.For(v.def.Namespace); plan != nil {
		vul := plan.CoreDefaults(v.def.ID, v.path.ID, "VULNERABLE")
		for k := range plan.CoreDefaults(v.def.ID, v.path.ID, "GENERAL") {
			if !vul[k] {
				return ""
			}
		}
	}
	return "no_true_lineage_under:" + vr.Profile.ID
}

// hasNegation reports whether a definition document declares a `not`
// expression anywhere (requirements, conditions, goals).
func hasNegation(v any) bool {
	switch x := v.(type) {
	case map[string]any:
		if _, ok := x["not"]; ok {
			return true
		}
		for _, e := range x {
			if hasNegation(e) {
				return true
			}
		}
	case []any:
		for _, e := range x {
			if hasNegation(e) {
				return true
			}
		}
	}
	return false
}
