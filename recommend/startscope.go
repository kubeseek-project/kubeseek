package recommend

import (
	"sort"

	"github.com/kubeseek-project/kubeseek/recommend/adapter"
	"github.com/kubeseek-project/kubeseek/recommend/cluster"
	"github.com/kubeseek-project/kubeseek/recommend/likelihood"
	"github.com/kubeseek-project/kubeseek/recommend/policy"
)

// Start scopes of a path.
const (
	// StartScopeNodeInfra: every observed witness starts in a node
	// infrastructure Pod (cluster.NodeInfrastructure). Shown apart from the
	// default views; the scores are not changed.
	StartScopeNodeInfra = "node_infrastructure"
	// StartScopeWorkload: any other path.
	StartScopeWorkload = "workload"
	// StartBasisObserved: decided from the witnesses the report carries (an
	// unfinished path enumeration may not carry every start).
	StartBasisObserved = "OBSERVED_WITNESSES"

	// reasons a path is a workload path
	StartReasonNoDetail         = "no_witness_detail"
	StartReasonDetailPartial    = "witness_detail_incomplete"
	StartReasonNotInfra         = "start_not_node_infrastructure"
	LimitStartObservedWitnesses = "start_scope_from_observed_witnesses"
)

// StartScope says where a path's witnesses start and whether the path is
// shown as a node infrastructure path.
type StartScope struct {
	Scope       string          `json:"scope"`
	Basis       string          `json:"basis"`
	Reason      string          `json:"reason,omitempty"`
	Starts      []StartPosition `json:"starts"`
	Limitations []string        `json:"limitations,omitempty"`
}

// StartPosition is one distinct start of the path's observed witnesses.
type StartPosition struct {
	Start          string       `json:"start,omitempty"` // namespace/Pod
	Class          string       `json:"class"`           // likelihood entry class, "" when none
	Infrastructure string       `json:"infrastructure,omitempty"`
	Owner          *adapter.Ref `json:"owner,omitempty"` // the DaemonSet
	Settings       []string     `json:"settings,omitempty"`
	Witnesses      int          `json:"witnesses"`
}

// startScope groups the path's witnesses by start. The path is a node
// infrastructure path only when every witness is observed and starts in a
// Pod (the entry class is a Pod class) that is a node infrastructure Pod. A
// node or unresolved credential, an external position or an unknown Pod
// keeps it a workload path: the scope only moves paths out of the default
// views, so when in doubt they stay in.
func startScope(p *adapter.Path, ix *cluster.Index) StartScope {
	s := StartScope{Scope: StartScopeWorkload, Basis: StartBasisObserved, Starts: []StartPosition{}}
	if len(p.Routes) == 0 {
		s.Reason = StartReasonNoDetail
		return s
	}
	byKey := map[string]int{}
	allInfra := true
	for _, r := range p.Routes {
		class, start, _ := likelihood.Classify(r.Entry, ix)
		pos := StartPosition{Start: start, Class: class}
		if (class == policy.EntryClusterPod || class == policy.EntryExposedPod || class == policy.EntryControlPlane) && r.Entry.Pod != nil {
			if pod, ok := ix.Lookup(*r.Entry.Pod); ok {
				pos.Infrastructure, pos.Owner, pos.Settings = ix.NodeInfrastructure(pod)
			}
		}
		if pos.Infrastructure == "" {
			allInfra = false
		}
		k := pos.Class + "|" + pos.Start
		if i, ok := byKey[k]; ok {
			s.Starts[i].Witnesses++
			continue
		}
		pos.Witnesses = 1
		byKey[k] = len(s.Starts)
		s.Starts = append(s.Starts, pos)
	}
	sort.SliceStable(s.Starts, func(i, j int) bool {
		if s.Starts[i].Witnesses != s.Starts[j].Witnesses {
			return s.Starts[i].Witnesses > s.Starts[j].Witnesses
		}
		return s.Starts[i].Start < s.Starts[j].Start
	})
	switch {
	case !allInfra:
		s.Reason = StartReasonNotInfra
	case int64(len(p.Routes)) < p.Witnesses:
		s.Reason = StartReasonDetailPartial
	default:
		s.Scope = StartScopeNodeInfra
		if !p.EnumerationComplete {
			s.Limitations = []string{LimitStartObservedWitnesses}
		}
	}
	return s
}
