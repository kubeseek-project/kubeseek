// Package likelihood scores how readily a T path can happen: each witness scores its entry position, step count and unverified
// model assumptions with the approved likelihood table, and the path takes
// its easiest witness. Path risk is the scenario impact times this score.
package likelihood

import (
	"github.com/kubeseek-project/kubeseek/recommend/adapter"
	"github.com/kubeseek-project/kubeseek/recommend/cluster"
	"github.com/kubeseek-project/kubeseek/recommend/policy"
)

// Reasons a path has no likelihood.
const (
	NoRouteDetail   = "witness_detail_missing"
	EntryUnresolved = "entry_not_classified"
)

// Factor is one factor of the basis witness.
type Factor struct {
	Level int `json:"level"`
	// Class (entry), Count (steps, assumptions)
	Class string   `json:"class,omitempty"`
	Count *int     `json:"count,omitempty"`
	Names []string `json:"names,omitempty"`
	// Start names the entry Pod, and Exposure how it is reachable from
	// outside, when the entry has them.
	Start    string `json:"start,omitempty"`
	Exposure string `json:"exposure,omitempty"`
}

// Factors are the three factors of the basis witness.
type Factors struct {
	Entry       Factor `json:"entry"`
	Steps       Factor `json:"steps"`
	Assumptions Factor `json:"assumptions"`
}

// Assessment is the likelihood of one path, or why it has none.
type Assessment struct {
	Score        int
	Level        string
	Factors      Factors
	BasisLineage string
	Reason       string // "" when scored
}

// Scored reports whether the path has a likelihood.
func (a Assessment) Scored() bool { return a.Reason == "" }

// Assess scores a path. The table must be approved (Assess returns its
// reason otherwise).
func Assess(p *adapter.Path, ix *cluster.Index, t *policy.Likelihood) Assessment {
	if !t.Usable() {
		return Assessment{Reason: policy.LikelihoodNotApprv}
	}
	if len(p.Routes) == 0 {
		return Assessment{Reason: NoRouteDetail}
	}
	var best *Assessment
	var bestKey [4]int
	for _, rt := range p.Routes {
		class, start, exposure := Classify(rt.Entry, ix)
		if class == "" {
			continue
		}
		e := t.EntryOf(class).Level
		s := t.StepsLevel(rt.Steps)
		a := t.AssumptionsLevel(len(rt.Assumptions))
		key := [4]int{e + s + a, e, s, a}
		if best != nil && !less(bestKey, key) {
			continue
		}
		steps, nAssume := rt.Steps, len(rt.Assumptions)
		names := append([]string{}, rt.Assumptions...)
		best = &Assessment{Score: key[0], Level: t.LevelName(key[0]), BasisLineage: rt.LineageID,
			Factors: Factors{
				Entry:       Factor{Level: e, Class: class, Start: start, Exposure: exposure},
				Steps:       Factor{Level: s, Count: &steps},
				Assumptions: Factor{Level: a, Count: &nAssume, Names: names},
			}}
		bestKey = key
	}
	if best == nil {
		return Assessment{Reason: EntryUnresolved}
	}
	return *best
}

// less orders witness keys: total, then entry, steps, assumptions levels.
// Equal keys keep the earlier witness (report order).
func less(a, b [4]int) bool {
	for i := range a {
		if a[i] != b[i] {
			return a[i] < b[i]
		}
	}
	return false
}

// Classify puts a witness entry in an entry class of the likelihood table.
// It returns "" when the entry fits none. start names the entry Pod.
//
//   - a node client credential, or a credential the collection did not see
//     (state UNRESOLVED), needs a foothold the cluster objects do not show;
//   - an entry in or from a Pod is that Pod: a control plane component, a Pod
//     reachable from outside through a Service or Ingress, or another Pod;
//   - an external network position with no identity or the anonymous user
//     needs nothing inside the cluster.
func Classify(e adapter.Entry, ix *cluster.Index) (class, start, exposure string) {
	switch {
	case e.AuthKind == "NODE_CLIENT_CREDENTIAL":
		return policy.EntryNodeCred, podLabel(e.Pod), ""
	case e.AuthState == "UNRESOLVED":
		return policy.EntryUnresolved, podLabel(e.Pod), ""
	case e.Pod != nil:
		start = podLabel(e.Pod)
		pod, ok := ix.Lookup(*e.Pod)
		if !ok {
			return policy.EntryClusterPod, start, ""
		}
		if cluster.ControlPlane(pod) {
			return policy.EntryControlPlane, start, ""
		}
		if x := ix.ExternalExposure(pod); x != "" {
			return policy.EntryExposedPod, start, x
		}
		return policy.EntryClusterPod, start, ""
	case e.SourceKind == "EXTERNAL" && (!e.Operator || e.AuthKind == "ANONYMOUS"):
		return policy.EntryExternal, "", ""
	}
	return "", "", ""
}

func podLabel(r *adapter.Ref) string {
	if r == nil {
		return ""
	}
	return r.Namespace + "/" + r.Name
}
