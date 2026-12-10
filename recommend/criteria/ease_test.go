package criteria

import (
	"testing"

	"github.com/kubeseek-project/kubeseek/recommend/candidate"
	"github.com/kubeseek-project/kubeseek/recommend/cluster"
)

func TestWorkItemsCountTasksNotLines(t *testing.T) {
	subjects := make([]cluster.Subject, 3)
	cases := map[string]struct {
		ch   candidate.Change
		want int
	}{
		"three subjects, one edit": {candidate.Change{Mode: "remove_subject", RemovedSubjects: subjects}, 1},
		"two rules, one edit":      {candidate.Change{Rules: []candidate.RuleChange{{}, {}}}, 1},
		"rule split":               {candidate.Change{Rules: []candidate.RuleChange{{WholeRule: true}, {}}}, 2},
		"split and wildcard rule":  {candidate.Change{Rules: []candidate.RuleChange{{WholeRule: true, Wildcard: true}, {Wildcard: true}}}, 3},
		"default RBAC object":      {candidate.Change{Limitations: []string{candidate.LimitBootstrapObject}}, 2},
		"four settings":            {candidate.Change{Settings: []string{"a", "b", "c", "d"}}, 1},
		"ReplicaSet Pods":          {candidate.Change{Settings: []string{"a"}, Limitations: []string{candidate.LimitPodsNotReplaced}}, 2},
		"node file":                {candidate.Change{Mode: "kubelet_config", Limitations: []string{candidate.LimitNodeFile}}, 1},
	}
	for name, c := range cases {
		if got := workItems(c.ch); got != c.want {
			t.Errorf("%s: %d, want %d", name, got, c.want)
		}
	}
}
