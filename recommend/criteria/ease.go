package criteria

import (
	"github.com/kubeseek-project/kubeseek/recommend/candidate"
	"github.com/kubeseek-project/kubeseek/recommend/policy"
	"github.com/kubeseek-project/kubeseek/recommend/rank"
)

// Ease grades, easiest first.
var grades = map[string]float64{"SIMPLE": 0, "MODERATE": 1, "COMPLEX": 2}

// EaseSpec is the ease order (smaller first).
var EaseSpec = []rank.Metric{
	{Name: "grade", Dir: rank.Lower},
	{Name: "resources", Dir: rank.Lower},
	{Name: "steps", Dir: rank.Lower},
}

// workItems counts the separate tasks a person does for one change: editing
// the object is one task however many lines it touches (subjects, verbs,
// settings); work that is a task of its own adds one each:
//   - a rule that must be split, or whose wildcard verb is spelled out
//   - the autoupdate=false annotation on a default RBAC object
//   - deleting the Pods a ReplicaSet or ReplicationController keeps
//   - making again the Pods that run as a ServiceAccount whose token
//     automount was turned off (they keep the token until then)
//
// Deleting and recreating, editing a node file and restarting the kubelet
// are steps of the procedure mode and counted in steps, not here.
func workItems(ch candidate.Change) int {
	n := 1
	for _, rc := range ch.Rules {
		if rc.Wildcard || rc.WholeRule {
			n++
		}
	}
	for _, l := range ch.Limitations {
		switch l {
		case candidate.LimitBootstrapObject, candidate.LimitPodsNotReplaced, candidate.LimitExistingPodsKeepToken:
			n++
		}
	}
	return n
}

// EaseFirst grades each candidate's procedure (rules of the earlier
// metrics.go): an operation other than UPDATE is COMPLEX; more than one
// resource or work item (workItems), or a rollout, is MODERATE; the rest is
// SIMPLE.
func EaseFirst(set *candidate.Set, proc *policy.Procedures) *Result {
	r := newResult(Ease, "STATIC_PROCEDURE", EaseSpec, candidate.LimitFieldNotVerified)
	for _, c := range set.Candidates {
		if c.NotObserved {
			r.unknown(c.Key, candidate.LimitObjectNotObserved, nil)
			continue
		}
		nonUpdate, rollout := false, false
		changes, steps, apply, verify, recover := 0, 0, 0, 0, 0
		reason := ""
		for _, ch := range c.Changes {
			if ch.Unsupported != "" {
				reason = ch.Unsupported
				break
			}
			m, ok := proc.Mode(c.Family, ch.Mode)
			if !ok {
				reason = "procedure_not_defined"
				break
			}
			nonUpdate = nonUpdate || m.Operation != "UPDATE"
			rollout = rollout || m.Rollout
			steps += m.Steps()
			apply += len(m.Apply)
			verify += len(m.Verify)
			recover += len(m.Recover)
			changes += workItems(ch)
		}
		if reason != "" {
			r.unknown(c.Key, reason, nil)
			continue
		}
		grade := "SIMPLE"
		switch {
		case nonUpdate:
			grade = "COMPLEX"
		case len(c.Changes) > 1 || changes > 1 || rollout:
			grade = "MODERATE"
		}
		r.set(c.Key, rank.Vector{grades[grade], float64(len(c.Changes)), float64(steps)}, map[string]any{
			"grade": grade, "resources": len(c.Changes), "changes": changes, "steps": steps,
			"phase_instances_apply_verify_recover": []int{apply, verify, recover}, "rollout": rollout,
		})
	}
	return r
}
