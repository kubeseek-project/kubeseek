package engine

import (
	"fmt"
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
)

// manyAccountsCluster: privilegedCluster with more service accounts in lab,
// so creating a workload has more distinct proposals than a small budget.
func manyAccountsCluster(t *testing.T, n int) *observation.Context {
	oc := privilegedCluster(t, nil)
	rows := append([]any{}, oc.Snapshot.Doc["inventory"].(map[string]any)["resources"].([]any)...)
	for k := 0; k < n; k++ {
		rows = append(rows, synObj("v1", "ServiceAccount", "lab", fmt.Sprintf("sa%02d", k), map[string]any{}, nil))
	}
	return observePSAConfig(synSnapshot(t, synKinds, rows...))
}

// Budget as exploration order: the per-state budget orders the search instead of ending
// it. With a budget of 1, KubeSeek-019/p001 creates more distinct workloads in
// its first step than the budget: the general model (no witness: host root
// stays undecided on a node whose OS is not observed) expands the deferred
// assignments and ends as with a budget of 256, not U (RESOURCE_LIMIT); the
// vulnerable model finds its witness first and leaves the deferred
// assignments, with the witness enumeration marked partial.
func TestBudgetIsExplorationOrder(t *testing.T) {
	model := func(pr *PathRun, id string) *ModelRun {
		for _, m := range pr.Models {
			if m.Profile.ID == id {
				return m
			}
		}
		t.Fatalf("no model %s", id)
		return nil
	}
	wide := runBuiltinOpt(t, manyAccountsCluster(t, 6), "KubeSeek-019", "p001", Options{MaxCandidates: 256})
	narrow := runBuiltinOpt(t, manyAccountsCluster(t, 6), "KubeSeek-019", "p001", Options{MaxCandidates: 1})
	g, w := model(narrow, "general-v1"), model(wide, "general-v1")
	if g.Result.Value != w.Result.Value || g.Result.Status != w.Result.Status || g.Result.Reason != w.Result.Reason ||
		g.Result.Status == evaluate.StatusResourceLimit {
		t.Fatalf("general: budget 1 %s %s %s, budget 256 %s %s %s", g.Result.Value.Letter(), g.Result.Status, g.Result.Reason,
			w.Result.Value.Letter(), w.Result.Status, w.Result.Reason)
	}
	if g.DeferredRounds == 0 || g.DeferredExpanded == 0 {
		t.Fatalf("general: the budget of 1 must defer and then expand assignments: rounds %d expanded %d", g.DeferredRounds, g.DeferredExpanded)
	}
	v := model(narrow, "vulnerable-v1")
	if v.Result.Value != evaluate.True || v.DeferredLeft == 0 || v.EnumerationComplete || !v.BudgetExhausted {
		t.Fatalf("vulnerable: %s left %d complete %v budget %v", v.Result.Value.Letter(), v.DeferredLeft, v.EnumerationComplete, v.BudgetExhausted)
	}
	if wv := model(wide, "vulnerable-v1"); wv.DeferredLeft != 0 || !wv.EnumerationComplete {
		t.Fatalf("vulnerable within the budget: left %d complete %v", wv.DeferredLeft, wv.EnumerationComplete)
	}
}
