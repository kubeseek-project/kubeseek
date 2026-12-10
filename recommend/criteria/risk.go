package criteria

import (
	"sort"

	"github.com/kubeseek-project/kubeseek/recommend/candidate"
	"github.com/kubeseek-project/kubeseek/recommend/cluster"
	"github.com/kubeseek-project/kubeseek/recommend/policy"
	"github.com/kubeseek-project/kubeseek/recommend/rank"
	"github.com/kubeseek-project/kubeseek/recommend/setting"
)

// RiskSpec is the risk order (setting-impact.yaml): the grade
// of the settings the candidate removes, how widely they apply, then the
// highest approved impact grade of the scenarios whose paths it cuts
// (the impact grade, not the path risk). Path counts are
// not used.
var RiskSpec = []rank.Metric{
	{Name: "setting_score", Dir: rank.Higher},
	{Name: "scope", Dir: rank.Higher},
	{Name: "max_impact", Dir: rank.Higher},
}

// Risk bases: the criterion ranks by the setting table; the path score is
// the approved impact times the path likelihood, or the approved impact
// alone while the likelihood table is not approved.
const (
	RiskBasisSetting               = "SETTING_IMPACT_TABLE"
	RiskBasisImpactTimesLikelihood = "IMPACT_X_LIKELIHOOD"
	RiskBasisImpact                = "APPROVED_IMPACT_TABLE"
)

// Risk UNKNOWN reasons besides setting.ReasonUnclassified.
const RiskSettingTableNotApproved = "setting_impact_table_not_approved"

// PathScore is the score the risk criterion gives one path, or why it has
// none (Reason).
type PathScore struct {
	Score int
	// Impact is the approved impact score of the path's scenario, 0 when it
	// has none; it is known even when the likelihood (Reason) is not.
	Impact int
	Class  string // the scenario impact class
	Reason string
}

// PathScores are the risk scores of the paths and their basis.
type PathScores struct {
	Basis string
	Of    map[string]PathScore
}

// RiskPriority ranks by the setting grade (policy/setting-impact.yaml),
// its scope, then the highest impact grade among the paths the candidate
// cuts. A candidate whose settings the table does not classify is UNKNOWN
// (setting_unclassified): it is shown apart, not ranked as low risk.
func RiskPriority(set *candidate.Set, ps PathScores, ix *cluster.Index, table *policy.SettingImpact) *Result {
	limits := []string{"setting_impact_is_policy_judgement", "impact_is_policy_judgement"}
	if ps.Basis == RiskBasisImpactTimesLikelihood {
		limits = append(limits, "likelihood_is_policy_judgement")
	}
	r := newResult(Risk, RiskBasisSetting, RiskSpec, limits...)
	for _, c := range set.Candidates {
		maxCut, atMax, maxTouched, maxImpact := 0, 0, 0, 0
		graded := 0
		missing := map[string]bool{}
		var classes []string
		for _, h := range c.Paths {
			g, ok := ps.Of[h.PathID]
			if !ok {
				g.Reason = "path_not_scored"
			}
			if h.Cut && g.Impact > maxImpact {
				maxImpact = g.Impact
			}
			if g.Reason != "" {
				missing[g.Reason] = true
				continue
			}
			graded++
			classes = append(classes, g.Class)
			if g.Score > maxTouched {
				maxTouched = g.Score
			}
			if !h.Cut {
				continue
			}
			switch {
			case g.Score > maxCut:
				maxCut, atMax = g.Score, 1
			case g.Score == maxCut:
				atMax++
			}
		}
		// max_score, paths_at_max and max_score_touched are shown, not ranked by
		m := map[string]any{"max_impact": maxImpact, "max_score": maxCut, "paths_at_max": atMax, "max_score_touched": maxTouched,
			"graded_paths": graded, "classes": uniq(classes), "score_basis": ps.Basis}
		if len(missing) > 0 {
			m["ungraded"] = keys(missing)
		}
		if !table.Usable() {
			r.unknown(c.Key, RiskSettingTableNotApproved, m)
			continue
		}
		sg := setting.Of(c, ix, table)
		m["setting_score"], m["scope"] = sg.Score, sg.Scope
		m["setting_class"], m["setting_rows"] = sg.Class, nonNil(sg.Rows)
		m["settings"] = sg.Matches
		if sg.Matches == nil {
			m["settings"] = []setting.Match{}
		}
		m["unclassified_settings"] = nonNil(sg.Unclassified)
		if sg.Reason != "" {
			r.unknown(c.Key, sg.Reason, m)
			continue
		}
		r.set(c.Key, rank.Vector{float64(sg.Score), float64(sg.Scope), float64(maxImpact)}, m)
	}
	return r
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func keys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func uniq(in []string) []string {
	m := map[string]bool{}
	for _, s := range in {
		m[s] = true
	}
	return keys(m)
}
