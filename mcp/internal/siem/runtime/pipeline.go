package runtime

import (
	"sort"
)

// Options configure a runtime build.
type Options struct {
	BuildOptions
	NoTuning  bool
	MaxFilter int // per rule, default 3
}

// Summary totals a runtime build.
type Summary struct {
	Steps              int            `json:"steps"`
	AuditSteps         int            `json:"steps_audit"`
	RuntimeSteps       int            `json:"steps_runtime"`
	BlindSteps         int            `json:"steps_blind"`
	BlindByAction      map[string]int `json:"blind_by_action,omitempty"`
	Rules              int            `json:"rules"`
	ValidRules         int            `json:"valid_rules"`
	AttackEvents       int            `json:"attack_events"`
	Detected           int            `json:"attack_events_detected"`
	Recall             float64        `json:"recall"`
	NoisePerDay        float64        `json:"fp_noise_per_day"`
	NoisePerDayTuned   float64        `json:"fp_noise_per_day_after_tuning"`
	LookalikesPerDay   float64        `json:"lookalikes_per_day"`
	Grades             map[string]int `json:"grades"`
	GradesTuned        map[string]int `json:"grades_after_tuning"`
	TracingPolicies    int            `json:"tetragon_policies"`
	BenignEventsPerDay int            `json:"benign_events_per_day"`
}

// Result is a runtime build.
type Result struct {
	Rules    []*Rule        `json:"rules"`
	Policies []Policy       `json:"tetragon_policies"`
	Coverage []StepCoverage `json:"-"`
	Summary  Summary        `json:"summary"`
	Attack   []Event        `json:"-"`
	Benign   []Event        `json:"-"` // the measured day (day 1)
}

// Run builds, replays, tunes (out of sample: tuned on day 0, measured on
// day 1) and scores the runtime rules for the given step coverage.
func Run(c *Catalog, cov []StepCoverage, o Options) (*Result, error) {
	if o.MaxFilter == 0 {
		o.MaxFilter = 3
	}
	res := &Result{Coverage: cov, Summary: Summary{BlindByAction: map[string]int{}, Grades: map[string]int{}, GradesTuned: map[string]int{}}}
	for _, s := range cov {
		res.Summary.Steps++
		switch s.Telemetry {
		case CoveredAudit:
			res.Summary.AuditSteps++
		case CoveredRuntime:
			res.Summary.RuntimeSteps++
		default:
			res.Summary.BlindSteps++
			res.Summary.BlindByAction[s.Action]++
		}
	}
	rules, err := Build(c, cov, o.BuildOptions)
	if err != nil {
		return nil, err
	}
	res.Rules = rules
	var keys []string
	for _, r := range rules {
		keys = append(keys, r.Key)
	}
	sort.Strings(keys)
	res.Attack = AttackEvents(c, keys)
	day0, day1 := BenignEvents(c, 0), BenignEvents(c, 1)
	res.Benign = day1
	res.Summary.BenignEventsPerDay = len(day1)
	var looks []Event
	for _, d := range [][]Event{day0, day1} {
		for _, e := range d {
			if e.Kind == KindLookalike {
				looks = append(looks, e)
			}
		}
	}
	for _, r := range rules {
		res.Summary.Rules++
		if !r.Valid {
			continue
		}
		res.Summary.ValidRules++
		s, err := Score(r, res.Attack, day1)
		if err != nil {
			return nil, err
		}
		r.Score = s
		res.Summary.Grades[s.Grade]++
		res.Summary.AttackEvents += s.AttackEvents
		res.Summary.Detected += s.Detected
		res.Summary.NoisePerDay += s.NoisePerDay
		res.Summary.LookalikesPerDay += s.LookalikesPerDay
		final := s
		if !o.NoTuning {
			sg, err := Suggest(r, res.Attack, day0, looks, o.MaxFilter)
			if err != nil {
				return nil, err
			}
			if len(sg) > 0 {
				Apply(r, sg)
				if err := r.Finish(o.BuildOptions); err != nil {
					return nil, err
				}
				if r.Valid {
					if final, err = Score(r, res.Attack, day1); err != nil {
						return nil, err
					}
					r.TunedScore = final
				}
			}
		}
		res.Summary.NoisePerDayTuned += final.NoisePerDay
		res.Summary.GradesTuned[final.Grade]++
	}
	if res.Summary.AttackEvents > 0 {
		res.Summary.Recall = float64(res.Summary.Detected) / float64(res.Summary.AttackEvents)
	}
	res.Policies = TracingPolicies(rules)
	res.Summary.TracingPolicies = len(res.Policies)
	return res, nil
}
