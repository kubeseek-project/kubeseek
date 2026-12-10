package engine

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/kubeseek-project/kubeseek/engine/internal/catalog"
)

// A shared prefix whose last step passes its work bound is abandoned by the
// group; the expansion of that step stops once the bound is passed (the
// attempts and states only grow while it runs), so the same prefixes are
// abandoned and every path keeps its values, statuses, reasons and counts.
func TestSharedPrefixStopsAtBound(t *testing.T) {
	cat, err := catalog.Load(nil)
	if err != nil {
		t.Fatal(err)
	}
	def := cat.ByRef["builtin:KubeSeek-020"]
	keys := ""
	for i, p := range def.Paths {
		if i > 0 {
			keys += ","
		}
		keys += `{"definition_ref":"` + def.Ref + `","path_id":"` + p.ID + `"}`
	}
	sp := filepath.Join(t.TempDir(), "sel.json")
	_ = os.WriteFile(sp, []byte(`{"mode":"KEYS","keys":[`+keys+`]}`), 0o600)
	sel, err := cat.ResolveSelection(sp)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := LoadModelPlan()
	if err != nil {
		t.Fatal(err)
	}
	models, _ := ResolveModels("AUTO", plan)
	// more running Pods than the bound lets one step reach
	var pods []any
	for i := 0; i < 6; i++ {
		pods = append(pods, synPod("app", "extra"+itoa(i), "n1", "worker", "10.244.1."+itoa(20+i)))
	}
	oc := roleEditClusterWith(t, synKinds, pods, rbacRule("rbac.authorization.k8s.io", "rolebindings", "list"),
		rbacRule("rbac.authorization.k8s.io", "roles", "patch", "update", "escalate"), rbacRule("", "secrets", "get"),
		rbacRule("", "pods", "create", "get", "list"), rbacRule("", "pods/exec", "create"))
	type abandon struct{ k, attempts, left, states int }
	run := func(noEarly bool) ([]abandon, map[string]pathOutcome) {
		var ab []abandon
		shareAbandonHook = func(_ string, k, attempts, left, states int) { ab = append(ab, abandon{k, attempts, left, states}) }
		defer func() { shareAbandonHook = nil }()
		r, err := Execute(context.Background(), oc, cat, sel, Options{Models: models, Started: time.Now(), ModelPlan: plan,
			MaxCandidates: 1, RetainAll: true, NoEarlyAbandon: noEarly})
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]pathOutcome{}
		for _, pr := range r.Definitions[0].Paths {
			o := outcomeOf(pr)
			for _, mr := range pr.Models {
				o.values[mr.Profile.ID+"/counts"] = itoa(mr.Attempts) + "/" + itoa(mr.Covered) + "/" + itoa(len(mr.Candidates)) + "/" + itoa(mr.SharedSteps)
			}
			out[pr.Decl.ID] = o
		}
		return ab, out
	}
	offAb, off := run(true)
	onAb, on := run(false)
	if len(offAb) == 0 {
		t.Fatal("no shared prefix is abandoned at its bound: the case does not reach the bound")
	}
	if len(onAb) != len(offAb) {
		t.Fatalf("abandoned prefixes: %d stopping early, %d computed to the end", len(onAb), len(offAb))
	}
	past := 0
	for i, a := range onAb {
		if a.k != offAb[i].k {
			t.Fatalf("abandonment %d: step %d stopping early, %d computed to the end", i, a.k, offAb[i].k)
		}
		if a.attempts > a.left+1 || a.states > 2 {
			t.Errorf("abandonment %d (step %d): %d attempts with %d left, %d states: the step ran past its bound", i, a.k, a.attempts, a.left, a.states)
		}
		if offAb[i].attempts > a.attempts {
			past++
		}
	}
	if past == 0 {
		t.Fatal("no prefix computed to the end took more attempts: the case shows no saving")
	}
	for id, o := range off {
		for k, v := range o.values {
			if on[id].values[k] != v {
				t.Errorf("%s %s: %s computed to the end, %s stopping early", id, k, v, on[id].values[k])
			}
		}
		if o.attempts != on[id].attempts {
			t.Errorf("%s attempts: %d computed to the end, %d stopping early", id, o.attempts, on[id].attempts)
		}
	}
}
