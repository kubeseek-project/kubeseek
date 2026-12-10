// Package rank orders candidates by a lexicographic metric vector. Equal
// vectors share a rank: ties are never broken by key order (the key order
// is only the display order inside a tier).
package rank

import (
	"sort"
)

// Direction says which end of a metric ranks first.
type Direction int

const (
	Higher Direction = iota // larger values first
	Lower                   // smaller values first
)

// Metric is one named component of a vector.
type Metric struct {
	Name string
	Dir  Direction
}

// Vector is the metric values of one candidate, in Metric order.
type Vector []float64

// Tiers ranks keys by their vectors. Tier 0 is the best.
func Tiers(spec []Metric, vectors map[string]Vector) [][]string {
	keys := make([]string, 0, len(vectors))
	for k := range vectors {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	sort.SliceStable(keys, func(i, j int) bool { return compare(spec, vectors[keys[i]], vectors[keys[j]]) < 0 })
	var tiers [][]string
	for i, k := range keys {
		if i == 0 || compare(spec, vectors[keys[i-1]], vectors[k]) != 0 {
			tiers = append(tiers, nil)
		}
		tiers[len(tiers)-1] = append(tiers[len(tiers)-1], k)
	}
	return tiers
}

// compare is negative when a ranks before b.
func compare(spec []Metric, a, b Vector) int {
	for i, m := range spec {
		if a[i] == b[i] {
			continue
		}
		better := a[i] > b[i]
		if m.Dir == Lower {
			better = a[i] < b[i]
		}
		if better {
			return -1
		}
		return 1
	}
	return 0
}

// Selection reason statuses (as in the earlier selection_reason.go).
const (
	UniqueTop  = "UNIQUE_TOP"
	TiedTop    = "TIED_TOP"
	OnlyRanked = "ONLY_RANKED"
	Unknown    = "UNKNOWN"
)

// Reason explains the first tier.
type Reason struct {
	Status string `json:"status"`
	// DecidingMetric is the first metric that separates tier 0 from tier 1.
	DecidingMetric string   `json:"deciding_metric,omitempty"`
	Limitations    []string `json:"limitations,omitempty"`
}

// SelectionReason explains why tier 0 was chosen.
func SelectionReason(spec []Metric, vectors map[string]Vector, tiers [][]string) Reason {
	switch {
	case len(tiers) == 0:
		return Reason{Status: Unknown}
	case len(tiers) == 1 && len(tiers[0]) == 1:
		return Reason{Status: OnlyRanked}
	}
	r := Reason{Status: UniqueTop}
	if len(tiers[0]) > 1 {
		r.Status = TiedTop
	}
	if len(tiers) > 1 {
		a, b := vectors[tiers[0][0]], vectors[tiers[1][0]]
		for i, m := range spec {
			if a[i] != b[i] {
				r.DecidingMetric = m.Name
				break
			}
		}
	}
	return r
}

// Score maps tiers to scores: tier 0 is 1, the last tier is 0, and the
// tiers in between are evenly spaced. A single tier scores 1.
func Score(tiers [][]string) map[string]float64 {
	out := map[string]float64{}
	n := len(tiers)
	for i, t := range tiers {
		s := 1.0
		if n > 1 {
			s = 1 - float64(i)/float64(n-1)
		}
		for _, k := range t {
			out[k] = s
		}
	}
	return out
}
