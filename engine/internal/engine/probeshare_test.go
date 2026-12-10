package engine

import (
	"sort"
	"strings"
	"testing"

	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
)

// Multi-probe U search, probe sharing (graph.go, on by default): a lineage
// reaching a state whose key was remembered at the boundary is not searched
// again. That is sound only if every result the skipped lineage would add
// to the path is already added by the remembered state, for every future
// the equal key may have. These tests check that property over prefixes
// and futures built from T, F and U with the statuses the engine uses, and
// that the first version of the rule (skip when the new prefix is not T or
// the remembered state is T, as g.seen does) breaks it.

func probeTestResult(letter, status string, assumptions ...string) *evaluate.Result {
	var r *evaluate.Result
	switch letter {
	case "T":
		r = evaluate.Decided(true, "t", nil)
	case "F":
		r = evaluate.Decided(false, "f", nil)
	default:
		r = evaluate.Unresolved(status, "u_"+strings.ToLower(status), nil)
	}
	r.Assumptions = assumptions
	return r
}

// probeTestNode is a state whose representative has the given prefix
// results and which holds the given merged U prefixes (uExtra).
func probeTestNode(prefix []*evaluate.Result, extra ...*evaluate.Result) *gnode {
	n := &gnode{results: prefix, val: evaluate.True}
	for _, r := range prefix {
		n.val = and(n.val, r.Value)
	}
	n.uExtra = extra
	return n
}

// probeTestContribs: the result signatures (as addResult keys them) a
// state adds to the path when its future evaluates to fut: the leaf of the
// representative and of each merged U lineage.
func probeTestContribs(n *gnode, fut []*evaluate.Result) map[string]bool {
	sig := func(r *evaluate.Result) string {
		as := append([]string(nil), r.Assumptions...)
		sort.Strings(as)
		return r.Value.Letter() + "|" + r.Status + "|" + r.Reason + "|" + strings.Join(as, ",")
	}
	out := map[string]bool{}
	all := append(append([]*evaluate.Result(nil), n.results...), fut...)
	out[sig(evaluate.Combine(all, true, nil))] = true
	for _, u := range n.uExtra {
		x := u
		for _, r := range fut {
			if r.Value != evaluate.True {
				x = evaluate.Combine([]*evaluate.Result{x, r}, true, nil)
			}
		}
		out[sig(x)] = true
	}
	return out
}

func probeTestPrefixes() [][]*evaluate.Result {
	t := probeTestResult("T", "")
	ta := probeTestResult("T", "", "a1")
	im := probeTestResult("U", evaluate.StatusInputMissing)
	ima := probeTestResult("U", evaluate.StatusInputMissing, "a2")
	rl := probeTestResult("U", evaluate.StatusResourceLimit)
	eu := probeTestResult("U", evaluate.StatusEngineUnsupported)
	return [][]*evaluate.Result{{t}, {ta}, {t, im}, {ima}, {rl}, {eu}, {im, eu}, {rl, im}}
}

func probeTestFutures() [][]*evaluate.Result {
	return [][]*evaluate.Result{
		{probeTestResult("F", "")},
		{probeTestResult("T", ""), probeTestResult("F", "", "f1")},
		{probeTestResult("U", evaluate.StatusResourceLimit)},
		{probeTestResult("U", evaluate.StatusInputMissing, "a3")},
		{probeTestResult("U", evaluate.StatusEngineUnsupported)},
	}
}

// probeTestNodes: every prefix as a representative, alone or holding one
// merged U prefix.
func probeTestNodes() []*gnode {
	var out []*gnode
	ps := probeTestPrefixes()
	for _, p := range ps {
		out = append(out, probeTestNode(p))
		for _, q := range ps {
			x := probeTestNode(q)
			if x.val == evaluate.Unknown {
				out = append(out, probeTestNode(p, x.prefix()))
			}
		}
	}
	return out
}

// probeTestViolation returns a remembered state, a skipped lineage and a
// future for which the rule skips the lineage although it would add a
// result the remembered state does not add; nil when there is none.
func probeTestViolation(covered func(rem, n *gnode) bool) (rem, n *gnode, fut []*evaluate.Result) {
	nodes := probeTestNodes()
	for _, a := range nodes {
		for _, b := range nodes {
			if !covered(a, b) {
				continue
			}
			for _, f := range probeTestFutures() {
				ca, cb := probeTestContribs(a, f), probeTestContribs(b, f)
				for s := range cb {
					if !ca[s] {
						return a, b, f
					}
				}
			}
		}
	}
	return nil, nil, nil
}

func probeTestDescribe(n *gnode) string {
	var parts []string
	for _, r := range n.results {
		parts = append(parts, r.Value.Letter()+"/"+r.Status+"/"+strings.Join(r.Assumptions, ","))
	}
	for _, u := range n.uExtra {
		parts = append(parts, "extra:"+u.Value.Letter()+"/"+u.Status)
	}
	return strings.Join(parts, " ")
}

// The rule in use: remember the frontier (probeRemember) and skip only what
// probeCovered accepts.
func TestProbeShareSkipAddsNoResult(t *testing.T) {
	rule := func(rem, n *gnode) bool {
		seen := map[string]map[string]bool{}
		probeRemember(seen, &frontier{nodes: []*gnode{rem}, index: map[string]int{"k": 0}})
		return probeCovered(seen, "k", n)
	}
	if a, b, f := probeTestViolation(rule); a != nil {
		t.Fatalf("skipped lineage adds a result: remembered [%s], skipped [%s], future %d results",
			probeTestDescribe(a), probeTestDescribe(b), len(f))
	}
	// the rule still skips what it should: an equal prefix
	n := probeTestNode([]*evaluate.Result{probeTestResult("U", evaluate.StatusInputMissing)})
	if !rule(n, probeTestNode([]*evaluate.Result{probeTestResult("U", evaluate.StatusInputMissing)})) {
		t.Fatal("an equal U prefix is not skipped")
	}
	if !rule(probeTestNode([]*evaluate.Result{probeTestResult("T", "")}), probeTestNode([]*evaluate.Result{probeTestResult("T", "")})) {
		t.Fatal("an equal T prefix is not skipped")
	}
}

// The first version of the rule compared values only (as g.seen does for
// deferred rounds): a U prefix whose status the remembered state does not
// carry was skipped. With a future that ends U RESOURCE_LIMIT the skipped
// lineage would have finished U INPUT_MISSING, which decides the U-against-F
// search, while the remembered T prefix finishes U RESOURCE_LIMIT only.
func TestProbeShareValueOnlyRuleLosesAResult(t *testing.T) {
	valueOnly := func(rem, n *gnode) bool { return n.val != evaluate.True || rem.val == evaluate.True }
	a, b, f := probeTestViolation(valueOnly)
	if a == nil {
		t.Fatal("expected the value-only rule to lose a result")
	}
	t.Logf("value-only rule: remembered [%s], skipped [%s], future %d results", probeTestDescribe(a), probeTestDescribe(b), len(f))
}

// Probing and its sharing are on without any setting in the U-against-F
// search, and off where a T is still possible (the probe order matters only
// to find a U lineage early).
func TestProbeShareOnByDefault(t *testing.T) {
	if !(&graphRun{stopOnU: true}).multiProbe() {
		t.Fatal("multi-probe is off in the U-against-F search")
	}
	if (&graphRun{}).multiProbe() {
		t.Fatal("multi-probe is on where a T is still possible")
	}
}
