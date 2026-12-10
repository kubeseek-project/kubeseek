package criteria

import (
	"github.com/kubeseek-project/kubeseek/recommend/candidate"
	"github.com/kubeseek-project/kubeseek/recommend/rank"
)

// BlockingSpec is the cluster-wide blocking order.
var BlockingSpec = []rank.Metric{
	{Name: "cut_paths", Dir: rank.Higher},
	{Name: "path_share", Dir: rank.Higher},
	{Name: "touched_paths", Dir: rank.Higher},
}

// PathBlockingSpec leads the blocking order inside one path: cutting that
// path first, then its share.
var PathBlockingSpec = []rank.Metric{
	{Name: "cuts_this_path", Dir: rank.Higher},
	{Name: "share_of_this_path", Dir: rank.Higher},
}

// BlockingEffect: how many paths a candidate alone cuts, then the summed
// share of witnesses it covers, then how many paths it touches.
func BlockingEffect(set *candidate.Set) *Result {
	r := newResult(Blocking, "OBSERVED_WITNESSES", BlockingSpec, "observed_witnesses_estimate", "verify_fixes_not_run")
	for _, c := range set.Candidates {
		cut, share := 0, 0.0
		lower := false
		for _, h := range c.Paths {
			if h.Cut {
				cut++
			}
			share += h.Share()
			if len(h.LowerBound) > 0 || h.Marginal {
				lower = true
			}
		}
		share = round6(share)
		r.set(c.Key, rank.Vector{float64(cut), share, float64(len(c.Paths))}, map[string]any{
			"cut_paths": cut, "path_share": share, "touched_paths": len(c.Paths), "lower_bound": lower,
		})
	}
	return r
}

// PathBlockingPrefix is the path-local leading vector of each candidate on
// the path.
func PathBlockingPrefix(set *candidate.Set, pathID string) map[string]rank.Vector {
	out := map[string]rank.Vector{}
	for _, k := range set.PathCandidates[pathID] {
		c := set.ByKey[k]
		for _, h := range c.Paths {
			if h.PathID != pathID {
				continue
			}
			cut := 0.0
			if h.Cut {
				cut = 1
			}
			out[k] = rank.Vector{cut, round6(h.Share())}
		}
	}
	return out
}

func round6(f float64) float64 {
	return float64(int64(f*1e6+0.5)) / 1e6
}
