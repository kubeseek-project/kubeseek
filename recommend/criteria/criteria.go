// Package criteria computes the built-in ranking criteria.
// Each criterion gives every candidate a metric vector (compared
// lexicographically, equal vectors share a rank) or an UNKNOWN reason.
// The built-in criteria are registered in registry.go; user-declared
// criteria (custom package) produce the same Result.
package criteria

import (
	"sort"

	"github.com/kubeseek-project/kubeseek/recommend/rank"
)

// Built-in criterion ids, in the dashboard's order.
const (
	Risk          = "RISK"
	ServiceImpact = "SERVICE_IMPACT"
	Blocking      = "BLOCKING_EFFECT"
	Ease          = "EASE"
)

// Sources and kinds of a criterion.
const (
	SourceBuiltin = "builtin"
	SourceUser    = "user"

	KindBuiltin       = "builtin"
	KindLexicographic = "lexicographic"
	KindWeighted      = "weighted"
)

// Result is one criterion over a set of candidates.
type Result struct {
	Criterion   string
	Label       string
	Description string
	Source      string
	Kind        string
	Basis       string
	Spec        []rank.Metric
	Vectors     map[string]rank.Vector
	Metrics     map[string]map[string]any
	Unknown     map[string]string
	// Excluded keys are left out of the ranking (user criteria only).
	Excluded    map[string]bool
	Limitations []string
	// PathPrefix, when set, gives extra leading metrics in a path ranking.
	PathPrefix func(pathID string) ([]rank.Metric, map[string]rank.Vector)
}

func newResult(id, basis string, spec []rank.Metric, limits ...string) *Result {
	return &Result{Criterion: id, Source: SourceBuiltin, Kind: KindBuiltin, Basis: basis, Spec: spec,
		Vectors: map[string]rank.Vector{}, Metrics: map[string]map[string]any{}, Unknown: map[string]string{},
		Excluded: map[string]bool{}, Limitations: limits}
}

// NewUserResult starts the result of a user-declared criterion.
func NewUserResult(id, label, description, kind, basis string, spec []rank.Metric, limits ...string) *Result {
	r := newResult(id, basis, spec, limits...)
	r.Label, r.Description, r.Source, r.Kind = label, description, SourceUser, kind
	return r
}

func (r *Result) set(key string, v rank.Vector, m map[string]any) {
	r.Vectors[key] = v
	r.Metrics[key] = m
}

func (r *Result) unknown(key, reason string, m map[string]any) {
	r.Unknown[key] = reason
	if m != nil {
		r.Metrics[key] = m
	}
}

// Set records a ranked candidate.
func (r *Result) Set(key string, v rank.Vector) { r.Vectors[key] = v }

// SetUnknown records a candidate the criterion cannot rank.
func (r *Result) SetUnknown(key, reason string) { r.Unknown[key] = reason }

// Ranked is a criterion ranked over a subset of candidates.
type Ranked struct {
	Criterion   string           `json:"criterion"`
	Label       string           `json:"label"`
	Description string           `json:"description,omitempty"`
	Source      string           `json:"source"`
	Kind        string           `json:"kind"`
	Basis       string           `json:"basis"`
	Metrics     []string         `json:"metric_order"`
	Directions  []string         `json:"metric_directions"`
	Tiers       [][]string       `json:"ranked"`
	Top         []string         `json:"top_candidates"`
	Unknown     []UnknownEntry   `json:"unknown"`
	Excluded    []string         `json:"excluded_candidates"`
	Selection   rank.Reason      `json:"selection_reason"`
	Limitations []string         `json:"limitations,omitempty"`
	Values      map[string][]any `json:"metric_values,omitempty"`
}

// UnknownEntry is a candidate the criterion could not rank.
type UnknownEntry struct {
	Key    string `json:"key"`
	Reason string `json:"reason"`
}

// Partition returns the keys a ranking names: its tiers, its first tier
// and every other key of its scope (unknown and excluded).
func (r Ranked) Partition() (string, [][]string, []string, []string) {
	return r.Criterion, r.Tiers, r.Top, append(UnknownKeys(r.Unknown), r.Excluded...)
}

// UnknownKeys lists the keys of unknown entries.
func UnknownKeys(us []UnknownEntry) []string {
	out := make([]string, len(us))
	for i, u := range us {
		out[i] = u.Key
	}
	return out
}

// Rank orders the given keys (all keys of the result when keys is nil).
// In a path scope (pathID != "") the result's PathPrefix metrics lead.
func (r *Result) Rank(keys []string, pathID string) Ranked {
	var prefixSpec []rank.Metric
	var prefix map[string]rank.Vector
	if pathID != "" && r.PathPrefix != nil {
		prefixSpec, prefix = r.PathPrefix(pathID)
	}
	spec := append(append([]rank.Metric{}, prefixSpec...), r.Spec...)
	vecs := map[string]rank.Vector{}
	var unknown []UnknownEntry
	excluded := []string{}
	if keys == nil {
		for k := range r.Vectors {
			keys = append(keys, k)
		}
		for k := range r.Unknown {
			keys = append(keys, k)
		}
		for k := range r.Excluded {
			keys = append(keys, k)
		}
	}
	keys = append([]string{}, keys...)
	sort.Strings(keys)
	for _, k := range keys {
		if r.Excluded[k] {
			excluded = append(excluded, k)
			continue
		}
		if reason, ok := r.Unknown[k]; ok {
			unknown = append(unknown, UnknownEntry{Key: k, Reason: reason})
			continue
		}
		v, ok := r.Vectors[k]
		if !ok {
			continue
		}
		vecs[k] = append(append(rank.Vector{}, prefix[k]...), v...)
	}
	tiers := rank.Tiers(spec, vecs)
	label := r.Label
	if label == "" {
		label = Labels[r.Criterion]
	}
	out := Ranked{Criterion: r.Criterion, Label: label, Description: r.Description, Source: r.Source, Kind: r.Kind,
		Basis: r.Basis, Tiers: tiers, Unknown: unknown, Excluded: excluded,
		Selection: rank.SelectionReason(spec, vecs, tiers), Limitations: r.Limitations, Values: map[string][]any{}}
	if out.Tiers == nil {
		out.Tiers = [][]string{}
	}
	if out.Unknown == nil {
		out.Unknown = []UnknownEntry{}
	}
	for _, m := range spec {
		out.Metrics = append(out.Metrics, m.Name)
		out.Directions = append(out.Directions, DirName(m.Dir))
	}
	out.Top = []string{}
	if len(tiers) > 0 {
		out.Top = tiers[0]
	}
	for k, v := range vecs {
		vals := make([]any, len(v))
		for i, x := range v {
			if x == float64(int64(x)) {
				vals[i] = int64(x)
			} else {
				vals[i] = x
			}
		}
		out.Values[k] = vals
	}
	out.Selection.Limitations = r.Limitations
	return out
}
