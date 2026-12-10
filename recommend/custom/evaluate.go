package custom

import (
	"math"
	"sort"
	"strings"

	"github.com/kubeseek-project/kubeseek/recommend/criteria"
	"github.com/kubeseek-project/kubeseek/recommend/rank"
)

// Bases of user criteria.
const (
	BasisLexicographic = "USER_DECLARED_METRICS"
	BasisWeighted      = "WEIGHTED_RANK_OF_CRITERIA"
)

// Unknown and exclusion reasons.
const (
	ReasonAllWeightedUnknown  = "all_weighted_criteria_unknown"
	ReasonAllExcluded         = "all_candidates_excluded"
	ReasonNoCandidates        = "no_candidates"
	ReasonExcludedByCriterion = "excluded_by_referenced_criterion"
)

// Component statuses.
const (
	StatusRanked     = "RANKED"
	StatusUnknown    = "UNKNOWN"
	StatusPreference = "PREFERENCE"
)

// LexicographicLimitations are carried by every lexicographic criterion,
// besides the limitations of the criteria its metrics come from.
var LexicographicLimitations = []string{"user_declared_criterion"}

// WeightedLimitations are carried by every weighted criterion.
var WeightedLimitations = []string{"user_declared_criterion", "unknown_criteria_score_zero", "tier_scores_are_ordinal"}

// Lexicographic builds a lexicographic criterion over every candidate.
// A candidate missing any of its metrics is UNKNOWN with the reason of the
// criterion the metric comes from.
func Lexicographic(c Criterion, keys []string, family map[string]string, vals *criteria.Values, builtin map[string]*criteria.Result) *criteria.Result {
	spec := make([]rank.Metric, len(c.Metrics))
	limits := map[string]bool{}
	for _, l := range LexicographicLimitations {
		limits[l] = true
	}
	owner := map[string]string{}
	for _, e := range criteria.Catalog() {
		owner[e.Name] = e.Criterion
	}
	for i, m := range c.Metrics {
		spec[i] = rank.Metric{Name: m.Metric, Dir: m.Dir}
		if r := builtin[owner[m.Metric]]; r != nil {
			for _, l := range r.Limitations {
				limits[l] = true
			}
		}
	}
	r := criteria.NewUserResult(c.ID, c.Name, c.Description, criteria.KindLexicographic, BasisLexicographic, spec, sortedSet(limits)...)
	excluded := familySet(c.Excluded)
	for _, key := range keys {
		if excluded[family[key]] {
			r.Excluded[key] = true
			continue
		}
		vec := make(rank.Vector, len(c.Metrics))
		missing := ""
		for i, m := range c.Metrics {
			x, reason := vals.Get(key, m.Metric)
			if reason != "" {
				missing = reason
				break
			}
			vec[i] = x
		}
		if missing != "" {
			r.SetUnknown(key, missing)
			continue
		}
		r.Set(key, vec)
	}
	return r
}

// Component is one weighted part of a candidate's score.
type Component struct {
	Key    string  `json:"criterion"`
	Weight int     `json:"weight"`
	Share  float64 `json:"weight_share"`
	Status string  `json:"status"`
	// Value is the 0..1 score of this part before weighting.
	Value float64 `json:"value"`
	// Rank and Of give the tier of a ranked criterion (1-based).
	Rank int `json:"rank,omitempty"`
	Of   int `json:"of,omitempty"`
	// Reason is why the criterion did not rank the candidate.
	Reason string `json:"reason,omitempty"`
	// ActionScore is the family preference score (0..100) of PREFERENCE.
	ActionScore *int `json:"action_score,omitempty"`
}

// Score is one candidate under a weighted criterion.
type Score struct {
	Score           float64     `json:"score"`
	Family          string      `json:"family"`
	Excluded        bool        `json:"excluded,omitempty"`
	MissingCriteria []string    `json:"missing_criteria"`
	Components      []Component `json:"components"`
}

// Result is a weighted criterion ranked over one scope: the ranking fields
// of criteria.Ranked plus how every score was made.
type Result struct {
	criteria.Ranked
	Reason      string             `json:"reason,omitempty"`
	Scores      map[string]Score   `json:"candidate_scores"`
	Weights     map[string]int     `json:"weights"`
	Shares      map[string]float64 `json:"weight_shares"`
	ActionScore map[string]int     `json:"action_scores"`
	ExcludedFam []string           `json:"excluded_families"`
}

// Weighted ranks keys under a weighted criterion. ranked holds the
// criteria it refers to, ranked over the same keys in the same scope.
func Weighted(c Criterion, keys []string, family map[string]string, ranked []criteria.Ranked) Result {
	keys = append([]string{}, keys...)
	sort.Strings(keys)
	byID := map[string]criteria.Ranked{}
	for _, b := range ranked {
		byID[b.Criterion] = b
	}
	total := 0
	for _, k := range c.WeightOrder {
		total += c.Weights[k]
	}
	out := Result{
		Ranked: criteria.Ranked{Criterion: c.ID, Label: c.Name, Description: c.Description, Source: criteria.SourceUser,
			Kind: criteria.KindWeighted, Basis: BasisWeighted, Metrics: []string{"score"}, Directions: []string{"higher"},
			Tiers: [][]string{}, Top: []string{}, Unknown: []criteria.UnknownEntry{}, Excluded: []string{},
			Limitations: WeightedLimitations, Values: map[string][]any{}},
		Scores: map[string]Score{}, Weights: c.Weights, Shares: map[string]float64{},
		ActionScore: c.ActionScores, ExcludedFam: c.Excluded,
	}
	for _, k := range c.WeightOrder {
		if c.Weights[k] > 0 {
			out.Shares[k] = round6(float64(c.Weights[k]) / float64(total))
		}
	}
	excluded := familySet(c.Excluded)
	type standing struct{ rank, of int }
	stand := map[string]map[string]standing{}
	reasons := map[string]map[string]string{}
	for id, b := range byID {
		st := map[string]standing{}
		for i, tier := range b.Tiers {
			for _, k := range tier {
				st[k] = standing{i + 1, len(b.Tiers)}
			}
		}
		stand[id] = st
		rs := map[string]string{}
		for _, u := range b.Unknown {
			rs[u.Key] = u.Reason
		}
		for _, k := range b.Excluded {
			rs[k] = ReasonExcludedByCriterion
		}
		reasons[id] = rs
	}

	vecs := map[string]rank.Vector{}
	for _, key := range keys {
		fam := family[key]
		s := Score{Family: fam, MissingCriteria: []string{}, Components: []Component{}}
		sum := 0.0
		covered := 0
		for _, k := range c.WeightOrder {
			w := c.Weights[k]
			if w == 0 {
				continue
			}
			comp := Component{Key: k, Weight: w, Share: out.Shares[k]}
			if k == Preference {
				a, ok := c.ActionScores[fam]
				if !ok {
					a = NeutralScore
				}
				comp.Status, comp.Value, comp.ActionScore = StatusPreference, float64(a)/100, &a
				sum += float64(w) * comp.Value
				covered += w
				s.Components = append(s.Components, comp)
				continue
			}
			if r, ok := stand[k][key]; ok {
				comp.Status, comp.Rank, comp.Of = StatusRanked, r.rank, r.of
				comp.Value = tierScore(r.rank, r.of)
				sum += float64(w) * comp.Value
				covered += w
			} else {
				comp.Status = StatusUnknown
				comp.Reason = reasons[k][key]
				if comp.Reason == "" {
					comp.Reason = "not_evaluated"
				}
				s.MissingCriteria = append(s.MissingCriteria, k)
			}
			s.Components = append(s.Components, comp)
		}
		s.Score = round6(sum / float64(total))
		switch {
		case excluded[fam]:
			s.Excluded = true
			out.Excluded = append(out.Excluded, key)
		case covered == 0:
			out.Unknown = append(out.Unknown, criteria.UnknownEntry{Key: key, Reason: ReasonAllWeightedUnknown})
		default:
			// compare on a rounded score so that equal weighted sums
			// computed in a different order still tie
			vecs[key] = rank.Vector{math.Round(sum/float64(total)*1e9) / 1e9}
			out.Values[key] = []any{s.Score}
		}
		out.Scores[key] = s
	}
	spec := []rank.Metric{{Name: "score", Dir: rank.Higher}}
	if tiers := rank.Tiers(spec, vecs); tiers != nil {
		out.Tiers = tiers
		out.Top = tiers[0]
	}
	out.Selection = rank.SelectionReason(spec, vecs, out.Tiers)
	out.Selection.Limitations = WeightedLimitations
	switch {
	case len(keys) == 0:
		out.Reason = ReasonNoCandidates
	case len(vecs) == 0 && len(out.Excluded) == len(keys):
		out.Reason = ReasonAllExcluded
	}
	return out
}

// tierScore is the score of tier r (1-based) of n tiers: the first tier is
// 1, the last 0 (rank.Score).
func tierScore(r, n int) float64 {
	if n <= 1 {
		return 1
	}
	return 1 - float64(r-1)/float64(n-1)
}

func round6(x float64) float64 { return math.Round(x*1e6) / 1e6 }

func familySet(fs []string) map[string]bool {
	m := map[string]bool{}
	for _, f := range fs {
		m[f] = true
	}
	return m
}

func sortedSet(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// LimitationNotes explains the user-criteria limitations in Korean.
var LimitationNotes = map[string]string{
	"user_declared_criterion":     "사용자가 기준 파일로 선언한 기준이다",
	"unknown_criteria_score_zero": "순위를 내지 못한 기준은 0점으로 계산했다. missing_criteria에 표시한다",
	"tier_scores_are_ordinal":     "기준 점수는 순위 층의 위치(1층 1점, 마지막 층 0점)이지 지표의 크기가 아니다",
	ReasonAllWeightedUnknown:      "가중치를 준 기준이 모두 순위를 내지 못해 점수를 매기지 않았다",
	ReasonAllExcluded:             "이 범위의 후보가 모두 제외한 조치 유형이다",
	ReasonNoCandidates:            "이 범위에 후보가 없다",
	ReasonExcludedByCriterion:     "가중치로 참조한 기준이 이 후보의 조치 유형을 제외했다",
}

// Describe is a one-line Korean summary of a criterion, for logs.
func Describe(c Criterion) string {
	if c.Kind == criteria.KindLexicographic {
		parts := make([]string, len(c.Metrics))
		for i, m := range c.Metrics {
			parts[i] = m.Metric + " " + m.Direction
		}
		return c.Name + ": " + strings.Join(parts, " > ")
	}
	parts := []string{}
	for _, k := range c.WeightOrder {
		if c.Weights[k] > 0 {
			parts = append(parts, k)
		}
	}
	return c.Name + ": 가중 " + strings.Join(parts, "+")
}
