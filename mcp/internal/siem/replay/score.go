package replay

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/eval"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/generate"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/sigma"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/tune"
)

// VariantResult says whether one attack event was caught.
type VariantResult struct {
	Variant    string   `json:"variant"`
	Kind       string   `json:"kind"`
	AuditID    string   `json:"audit_id"`
	Chain      string   `json:"chain,omitempty"`
	Detected   bool     `json:"detected"`
	ByOwnRule  bool     `json:"by_own_rule"`
	DetectedBy []string `json:"detected_by"`
}

// StepScore is the result for one path step.
type StepScore struct {
	StepID     string          `json:"step_id"`
	Action     string          `json:"action"`
	Observable bool            `json:"observable"`
	Reason     string          `json:"reason,omitempty"`
	Rules      []string        `json:"rules"`
	Variants   []VariantResult `json:"variants"`
	Detected   int             `json:"detected"`
	Total      int             `json:"total"`
}

// ActorCount is a noisy identity.
type ActorCount struct {
	Actor  string   `json:"actor"`
	Count  int      `json:"count"`
	Source []string `json:"sources"`
}

// ChainResult is a sequence rule evaluated on one replayed chain.
type ChainResult struct {
	Chain    string `json:"chain"`
	RuleID   string `json:"rule_id"`
	Actor    string `json:"actor"`
	Detected bool   `json:"detected"`
}

// RuleScore is the result for one rule.
type RuleScore struct {
	RuleID        string        `json:"rule_id"`
	Kind          string        `json:"kind"`
	Title         string        `json:"title"`
	Steps         []string      `json:"steps"`
	AttackEvents  int           `json:"attack_events"`
	Detected      int           `json:"detected"`
	Missed        []string      `json:"missed_variants"`
	CrossHits     int           `json:"cross_step_hits"`
	ProbeHits     int           `json:"denied_probe_hits"`
	FPNoise       int           `json:"fp_noise"`
	FPLookalike   int           `json:"fp_lookalike"`
	FPBaseline    int           `json:"fp_baseline"`
	FPNoisePerDay float64       `json:"fp_noise_per_day"`
	NoisyActors   []ActorCount  `json:"noisy_actors,omitempty"`
	Chains        []ChainResult `json:"chains,omitempty"`
}

// PathScore summarises the whole path.
type PathScore struct {
	PrimaryDetected     bool   `json:"primary_chain_detected"`
	FirstDetectionStep  string `json:"first_detection_step,omitempty"`
	TimeToDetectSeconds *int64 `json:"time_to_detect_seconds,omitempty"`
	HasSequenceRule     bool   `json:"has_sequence_rule"`
	SequenceDetected    bool   `json:"sequence_detected_primary"`
	ChainsDetected      int    `json:"chains_detected"`
	Chains              int    `json:"chains"`
}

// Summary is the headline numbers.
type Summary struct {
	AttackEvents      int     `json:"attack_events"`
	Detected          int     `json:"attack_events_detected"`
	Recall            float64 `json:"recall"`
	PrimarySteps      int     `json:"primary_steps"`
	PrimaryDetected   int     `json:"primary_steps_detected"`
	BlindSteps        int     `json:"blind_steps"`
	FPNoisePerDay     float64 `json:"fp_noise_per_day"`
	FPLookalikePerDay float64 `json:"fp_lookalike_per_day"`
	FPBaseline        int     `json:"fp_baseline"`
	Grade             string  `json:"grade"`
	// After applying every tuning suggestion of this score.
	TunedGrade         string  `json:"grade_after_suggestions,omitempty"`
	TunedFPNoisePerDay float64 `json:"fp_noise_per_day_after_suggestions,omitempty"`
}

// Finding is an actionable observation.
type Finding struct {
	Severity   string `json:"severity"` // high | medium | low | info
	Code       string `json:"code"`
	RuleID     string `json:"rule_id,omitempty"`
	StepID     string `json:"step_id,omitempty"`
	Message    string `json:"message"`
	Suggestion string `json:"suggestion,omitempty"`
}

// TuningSuggestion is a ready-to-apply patch derived from the replay.
type TuningSuggestion struct {
	RuleID        string     `json:"rule_id"`
	Patch         tune.Patch `json:"patch"`
	RemovesFP     int        `json:"removes_false_positives"`
	FPAfter       int        `json:"false_positives_after"`
	AttackKept    bool       `json:"attack_detection_unchanged"`
	BundleSHA     string     `json:"patched_rule_sha256"`
	ProtectedUser []string   `json:"protected_actors"`
}

// CorpusInfo describes what was replayed.
type CorpusInfo struct {
	AttackEvents   int    `json:"attack_events"`
	ProbeEvents    int    `json:"probe_events"`
	BenignEvents   int    `json:"benign_events"`
	BaselineEvents int    `json:"baseline_events"`
	BenignDays     int    `json:"benign_days"`
	Note           string `json:"note"`
}

// Score is the replay result for one path and rule bundle.
type Score struct {
	Format      string             `json:"format"`
	ScenarioID  string             `json:"scenario_id"`
	PathID      string             `json:"path_id"`
	BundleID    string             `json:"bundle_id"`
	Corpus      CorpusInfo         `json:"corpus"`
	Summary     Summary            `json:"summary"`
	Path        PathScore          `json:"path"`
	Steps       []StepScore        `json:"steps"`
	Rules       []RuleScore        `json:"rules"`
	Findings    []Finding          `json:"findings"`
	Suggestions []TuningSuggestion `json:"tuning_suggestions"`
}

type compiledRule struct {
	br    generate.BundleRule
	rule  *sigma.Rule
	c     *eval.Compiled
	steps []string
}

// ScoreOptions control scoring.
type ScoreOptions struct {
	BenignDays int  // days the benign corpus represents (default 1)
	NoTuning   bool // skip tuning suggestions
	// TuneOn is the corpus tuning suggestions are derived from. Scores are
	// always measured on the corpus passed to Evaluate, so with a separate
	// TuneOn day the after-tuning numbers are out of sample.
	TuneOn []*Labelled
}

// Evaluate replays attack and benign events against every rule of the bundle.
func Evaluate(b *generate.Bundle, at *Attack, benign []*Labelled, opt ScoreOptions) (*Score, error) {
	if opt.BenignDays <= 0 {
		opt.BenignDays = 1
	}
	rules, err := compileBundle(b, at)
	if err != nil {
		return nil, err
	}
	s := &Score{Format: ScoreFormat, ScenarioID: at.ScenarioID, PathID: at.PathID, BundleID: b.BundleID,
		Steps: []StepScore{}, Rules: []RuleScore{}, Findings: []Finding{}, Suggestions: []TuningSuggestion{}}
	nBaseline := 0
	for _, e := range benign {
		if e.Kind == KindBaseline {
			nBaseline++
		}
	}
	s.Corpus = CorpusInfo{BenignEvents: len(benign) - nBaseline, BaselineEvents: nBaseline, BenignDays: opt.BenignDays,
		Note: "Attack events come from the definition's requests and an independent client model; the benign corpus is a synthetic cluster day unless baseline events are supplied. Numbers compare rule versions; they are not a forecast for a real cluster."}
	for _, e := range at.Events {
		if IsAttack(e.Kind) {
			s.Corpus.AttackEvents++
		} else if e.Kind == KindProbe {
			s.Corpus.ProbeEvents++
		}
	}

	// Detection rules on single events.
	hits := map[string][]string{} // audit id -> detection rule ids
	for _, cr := range rules {
		if cr.c == nil {
			continue
		}
		for _, e := range at.Events {
			if cr.c.Match(e.Event).Matched {
				hits[e.ID] = append(hits[e.ID], cr.br.RuleID)
			}
		}
	}
	ownRules := map[string][]string{} // step -> detection rules
	for _, cr := range rules {
		if cr.c == nil {
			continue
		}
		for _, st := range cr.steps {
			ownRules[st] = append(ownRules[st], cr.br.RuleID)
		}
	}
	for _, sp := range at.Steps {
		ss := StepScore{StepID: sp.StepID, Action: sp.Action, Observable: sp.Observable, Reason: sp.Reason, Rules: nonNil(ownRules[sp.StepID]), Variants: []VariantResult{}}
		for _, e := range at.Events {
			if e.Step != sp.StepID || e.Kind == KindProbe {
				continue
			}
			vr := VariantResult{Variant: e.Variant, Kind: e.Kind, AuditID: e.ID, Chain: e.Chain, DetectedBy: nonNil(hits[e.ID])}
			vr.Detected = len(vr.DetectedBy) > 0
			for _, r := range vr.DetectedBy {
				for _, o := range ownRules[sp.StepID] {
					if r == o {
						vr.ByOwnRule = true
					}
				}
			}
			ss.Total++
			if vr.Detected {
				ss.Detected++
			}
			ss.Variants = append(ss.Variants, vr)
		}
		s.Steps = append(s.Steps, ss)
	}

	// Per rule numbers.
	for _, cr := range rules {
		rs := RuleScore{RuleID: cr.br.RuleID, Kind: cr.br.Kind, Title: cr.rule.Title, Steps: nonNil(cr.steps), Missed: []string{}}
		if cr.c != nil {
			own := map[string]bool{}
			for _, st := range cr.steps {
				own[st] = true
			}
			noisy := map[string]*ActorCount{}
			for _, e := range at.Events {
				m := contains(hits[e.ID], cr.br.RuleID)
				switch {
				case e.Kind == KindProbe:
					if m && own[e.Step] {
						rs.ProbeHits++
					}
				case own[e.Step]:
					rs.AttackEvents++
					if m {
						rs.Detected++
					} else {
						rs.Missed = append(rs.Missed, e.Variant+" ["+e.Chain+"]")
					}
				case m:
					rs.CrossHits++
				}
			}
			for _, e := range benign {
				if !cr.c.Match(e.Event).Matched {
					continue
				}
				switch e.Kind {
				case KindLookalike:
					rs.FPLookalike++
				case KindBaseline:
					rs.FPBaseline++
				default:
					rs.FPNoise++
				}
				if e.Kind != KindLookalike {
					a := noisy[e.Actor]
					if a == nil {
						a = &ActorCount{Actor: e.Actor}
						noisy[e.Actor] = a
					}
					a.Count++
					if !contains(a.Source, e.Variant) && len(a.Source) < 3 {
						a.Source = append(a.Source, e.Variant)
					}
				}
			}
			rs.FPNoisePerDay = round1(float64(rs.FPNoise) / float64(opt.BenignDays))
			rs.NoisyActors = topActors(noisy, 5)
			rs.Missed = dedupeStrings(rs.Missed)
		} else if cr.rule.IsCorrelation() {
			rs.Chains, rs.FPNoise = evalSequence(cr, rules, at, benign)
			rs.FPNoisePerDay = round1(float64(rs.FPNoise) / float64(opt.BenignDays))
		}
		s.Rules = append(s.Rules, rs)
	}

	s.Path = pathScore(s, at)
	s.Summary = summarize(s, opt)
	s.Findings = findings(s, at)
	if !opt.NoTuning {
		src := benign
		if opt.TuneOn != nil {
			src = opt.TuneOn
			s.Corpus.Note += " Tuning suggestions were derived from a separate benign day; after-tuning numbers are measured on this held-out corpus."
		}
		s.Suggestions = suggest(b, rules, at, src, s)
		if tb, err := ApplySuggestions(b, s.Suggestions); err == nil && len(s.Suggestions) > 0 {
			if after, err := Evaluate(tb, at, benign, ScoreOptions{BenignDays: opt.BenignDays, NoTuning: true}); err == nil {
				s.Summary.TunedGrade = after.Summary.Grade
				s.Summary.TunedFPNoisePerDay = after.Summary.FPNoisePerDay
			}
		}
		tuned := map[string]bool{}
		for _, sg := range s.Suggestions {
			tuned[sg.RuleID] = true
		}
		for _, r := range s.Rules {
			if r.Kind != "correlation" && r.FPNoise+r.FPBaseline > 0 && !tuned[r.RuleID] {
				s.Findings = append(s.Findings, Finding{Severity: "medium", Code: "R-UNTUNABLE", RuleID: r.RuleID,
					Message:    fmt.Sprintf("%s: the benign hits come from the attacker's own identity class (%s), so no identity filter is safe", r.Title, actorList(r.NoisyActors)),
					Suggestion: "scope by object (apply_scope with the report's objectRef.name), raise it only inside the whole-path sequence rule, or alert at low severity"})
			}
		}
	}
	return s, nil
}

// ApplySuggestions applies every suggested patch to a copy of the bundle.
func ApplySuggestions(b *generate.Bundle, sg []TuningSuggestion) (*generate.Bundle, error) {
	out := b
	for _, s := range sg {
		p := s.Patch
		for _, r := range out.Rules {
			if r.RuleID == p.BaseRuleID {
				p.BaseRuleSHA256 = r.SHA256
			}
		}
		nb, err := tune.Apply(out, p)
		if err != nil {
			return nil, err
		}
		out = nb
	}
	return out, nil
}

func compileBundle(b *generate.Bundle, at *Attack) ([]*compiledRule, error) {
	var out []*compiledRule
	stepOf := map[string]string{}
	for _, sp := range at.Steps {
		stepOf["sig-"+sp.StepID+"-"+sp.Action] = sp.StepID
	}
	for _, br := range b.Rules {
		r, issues := sigma.Parse([]byte(br.SigmaYAML))
		if r == nil {
			return nil, fmt.Errorf("rule %s does not parse", br.RuleID)
		}
		for _, is := range issues {
			if is.IsError() {
				return nil, fmt.Errorf("rule %s: %s", br.RuleID, is.Message)
			}
		}
		cr := &compiledRule{br: br, rule: r}
		for _, sid := range br.SignalIDs {
			if st, ok := stepOf[sid]; ok {
				cr.steps = append(cr.steps, st)
			}
		}
		if !r.IsCorrelation() {
			c, err := eval.Compile(r)
			if err != nil {
				return nil, fmt.Errorf("rule %s: %w", br.RuleID, err)
			}
			cr.c = c
		}
		out = append(out, cr)
	}
	return out, nil
}

func evalSequence(cr *compiledRule, rules []*compiledRule, at *Attack, benign []*Labelled) ([]ChainResult, int) {
	byID := map[string]*compiledRule{}
	for _, r := range rules {
		byID[r.br.RuleID] = r
	}
	var steps []*eval.Compiled
	var stepIDs []string
	for _, id := range cr.rule.Correlation.Rules {
		b := byID[id]
		if b == nil || b.c == nil {
			return nil, 0
		}
		steps = append(steps, b.c)
		stepIDs = append(stepIDs, b.steps...)
	}
	span, _ := generate.SpanSeconds(cr.rule.Correlation.Timespan)
	var benignEv []map[string]any
	for _, e := range benign {
		benignEv = append(benignEv, e.Event)
	}
	var out []ChainResult
	for _, ch := range at.Chains {
		ids := map[string]bool{}
		for _, id := range ch.Events {
			ids[id] = true
		}
		actor := ""
		var evs []*Labelled
		for _, e := range at.Events {
			if ids[e.ID] {
				evs = append(evs, e)
				if actor == "" && len(stepIDs) > 0 && e.Step == stepIDs[0] {
					actor = e.Actor
				}
			}
		}
		all := append([]*Labelled{}, evs...)
		all = append(all, benign...)
		SortEvents(all)
		var raw []map[string]any
		for _, e := range all {
			raw = append(raw, e.Event)
		}
		res := ChainResult{Chain: ch.Name, RuleID: cr.br.RuleID, Actor: actor}
		for _, m := range eval.Sequence(cr.rule.Correlation, steps, span, raw) {
			if strings.EqualFold(m.Key, actor) || strings.HasPrefix(strings.ToLower(m.Key), strings.ToLower(actor)+"|") {
				res.Detected = true
			}
		}
		out = append(out, res)
	}
	fp := len(eval.Sequence(cr.rule.Correlation, steps, span, benignEv))
	return out, fp
}

func pathScore(s *Score, at *Attack) PathScore {
	ps := PathScore{Chains: len(at.Chains)}
	var start time.Time
	for _, ch := range at.Chains {
		if ch.Name == "primary" {
			start, _ = time.Parse(time.RFC3339, ch.Start)
		}
	}
	for _, st := range s.Steps {
		for _, v := range st.Variants {
			if v.Chain == "primary" && v.Detected && ps.FirstDetectionStep == "" {
				ps.FirstDetectionStep = st.StepID
				ps.PrimaryDetected = true
				for _, e := range at.Events {
					if e.ID == v.AuditID {
						if t, ok := eval.EventTime(e.Event); ok && !start.IsZero() {
							d := int64(t.Sub(start).Seconds())
							ps.TimeToDetectSeconds = &d
						}
					}
				}
			}
		}
	}
	chainHit := map[string]bool{}
	for _, r := range s.Rules {
		if r.Kind != "correlation" {
			continue
		}
		ps.HasSequenceRule = true
		for _, c := range r.Chains {
			if c.Detected {
				chainHit[c.Chain] = true
				if c.Chain == "primary" {
					ps.SequenceDetected = true
				}
			}
		}
	}
	ps.ChainsDetected = len(chainHit)
	return ps
}

func summarize(s *Score, opt ScoreOptions) Summary {
	var sm Summary
	for _, st := range s.Steps {
		if !st.Observable {
			sm.BlindSteps++
			continue
		}
		sm.PrimarySteps++
		primaryHit := false
		for _, v := range st.Variants {
			sm.AttackEvents++
			if v.Detected {
				sm.Detected++
				if v.Kind == KindPrimary && v.Chain == "primary" {
					primaryHit = true
				}
			}
		}
		if primaryHit {
			sm.PrimaryDetected++
		}
	}
	if sm.AttackEvents > 0 {
		sm.Recall = round3(float64(sm.Detected) / float64(sm.AttackEvents))
	}
	fpN, fpL := 0, 0
	for _, r := range s.Rules {
		fpN += r.FPNoise
		fpL += r.FPLookalike
		sm.FPBaseline += r.FPBaseline
	}
	sm.FPNoisePerDay = round1(float64(fpN) / float64(opt.BenignDays))
	sm.FPLookalikePerDay = round1(float64(fpL) / float64(opt.BenignDays))
	sm.Grade = grade(sm, s.Path)
	return sm
}

// grade: A recall >= 0.9, <= 5 noise alerts/day and (when a sequence rule
// exists) the primary chain is caught as a sequence; B recall >= 0.75 and
// <= 25/day; C recall >= 0.5; D anything detected; F nothing.
func grade(sm Summary, ps PathScore) string {
	switch {
	case sm.AttackEvents == 0:
		return "N/A"
	case sm.Recall >= 0.9 && sm.FPNoisePerDay <= 5 && (!ps.HasSequenceRule || ps.SequenceDetected):
		return "A"
	case sm.Recall >= 0.75 && sm.FPNoisePerDay <= 25:
		return "B"
	case sm.Recall >= 0.5:
		return "C"
	case sm.Detected > 0:
		return "D"
	}
	return "F"
}

func findings(s *Score, at *Attack) []Finding {
	var out []Finding
	for _, st := range s.Steps {
		if !st.Observable {
			out = append(out, Finding{Severity: "info", Code: "R-BLIND", StepID: st.StepID, Message: fmt.Sprintf("step %s (%s) leaves no Kubernetes audit event: %s", st.StepID, st.Action, st.Reason), Suggestion: "cover it with runtime or network telemetry; see the IR coverage_gaps"})
			continue
		}
		if len(st.Rules) == 0 {
			out = append(out, Finding{Severity: "high", Code: "R-NO-RULE", StepID: st.StepID, Message: fmt.Sprintf("step %s (%s) is observable but no rule in the bundle covers it", st.StepID, st.Action)})
			continue
		}
		var missed []string
		for _, v := range st.Variants {
			switch {
			case v.Detected:
			case v.Chain == "primary" && v.Kind == KindPrimary:
				out = append(out, Finding{Severity: "high", Code: "R-MISS-PRIMARY", StepID: st.StepID, Message: fmt.Sprintf("the primary replay of step %s (%s) is not detected: %s", st.StepID, st.Action, v.Variant), Suggestion: "the rule does not match the request the definition declares; check the catalog entry and the report bindings"})
			default:
				missed = append(missed, v.Kind+": "+v.Variant)
			}
		}
		if missed = dedupeStrings(missed); len(missed) > 0 {
			sev := "low"
			for _, m := range missed {
				if !strings.HasPrefix(m, KindAlternate) {
					sev = "medium"
				}
			}
			out = append(out, Finding{Severity: sev, Code: "R-MISS-VARIANT", StepID: st.StepID, Message: fmt.Sprintf("step %s (%s) misses %d client variant(s): %s", st.StepID, st.Action, len(missed), strings.Join(missed, "; ")),
				Suggestion: "extend the catalog entry (extra_verbs, defaults or any_of) if the variant achieves the same effect; alternate techniques may deserve their own rule"})
		}
	}
	for _, r := range s.Rules {
		if r.Kind == "correlation" {
			for _, c := range r.Chains {
				if !c.Detected {
					out = append(out, Finding{Severity: map[bool]string{true: "high", false: "medium"}[c.Chain == "primary"], Code: "R-SEQ-MISS", RuleID: r.RuleID, Message: fmt.Sprintf("sequence rule does not fire on replay chain %s (actor %s)", c.Chain, c.Actor)})
				}
			}
			if r.FPNoise > 0 {
				out = append(out, Finding{Severity: "medium", Code: "R-SEQ-FP", RuleID: r.RuleID, Message: fmt.Sprintf("sequence rule fires %d time(s) on the benign corpus", r.FPNoise)})
			}
			continue
		}
		if r.FPNoisePerDay > 25 || r.FPBaseline > 25 {
			out = append(out, Finding{Severity: "medium", Code: "R-NOISY", RuleID: r.RuleID, Message: fmt.Sprintf("%s fires %.1f/day on benign noise (%d on the supplied baseline); top: %s", r.Title, r.FPNoisePerDay, r.FPBaseline, actorList(r.NoisyActors)), Suggestion: "apply the tuning suggestion, which keeps every replayed attack event detected"})
		} else if r.FPNoise > 0 || r.FPBaseline > 0 {
			out = append(out, Finding{Severity: "low", Code: "R-FP", RuleID: r.RuleID, Message: fmt.Sprintf("%s fires %.1f/day on benign noise (%d on the supplied baseline); top: %s", r.Title, r.FPNoisePerDay, r.FPBaseline, actorList(r.NoisyActors))})
		}
		if r.FPLookalike > 0 {
			out = append(out, Finding{Severity: "info", Code: "R-LOOKALIKE", RuleID: r.RuleID, Message: fmt.Sprintf("%s also fires on %d legitimate use(s) of the same technique; this is inherent to behaviour rules and should be triaged, not filtered", r.Title, r.FPLookalike)})
		}
		if r.ProbeHits > 0 {
			out = append(out, Finding{Severity: "info", Code: "R-PROBE", RuleID: r.RuleID, Message: fmt.Sprintf("%s matches %d denied attempt(s)", r.Title, r.ProbeHits)})
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return sevRank(out[i].Severity) > sevRank(out[j].Severity) })
	if out == nil {
		out = []Finding{}
	}
	return out
}

func sevRank(s string) int {
	return map[string]int{"high": 4, "medium": 3, "low": 2, "info": 1}[s]
}

// suggest proposes add_filter patches on user.username that remove benign
// noise without dropping any attack, probe or lookalike event the rule matched.
func suggest(b *generate.Bundle, rules []*compiledRule, at *Attack, benign []*Labelled, s *Score) []TuningSuggestion {
	out := []TuningSuggestion{}
	for _, cr := range rules {
		if cr.c == nil {
			continue
		}
		var fps []*Labelled
		protected := map[string]bool{}
		// Never filter the attacker's identity class: an attack run as a
		// node, or as a service account of a namespace, would hide behind a
		// filter on any other node or service account of that namespace.
		protectedPrefix := map[string]bool{}
		for _, e := range at.Events {
			if cr.c.Match(e.Event).Matched || IsAttack(e.Kind) {
				u := strings.ToLower(usernameOf(e.Event))
				protected[u] = true
				if p := prefixOf(u); p != "" {
					protectedPrefix[p] = true
				}
			}
		}
		for _, e := range benign {
			if !cr.c.Match(e.Event).Matched {
				continue
			}
			if e.Kind == KindLookalike {
				protected[strings.ToLower(usernameOf(e.Event))] = true
				continue
			}
			fps = append(fps, e)
		}
		if len(fps) == 0 {
			continue
		}
		type cand struct {
			mod, val string
			n        int
		}
		counts := map[[2]string]int{}
		for _, e := range fps {
			u := usernameOf(e.Event)
			if u == "" {
				continue
			}
			counts[[2]string{"", u}]++
			if p := prefixOf(u); p != "" {
				counts[[2]string{"startswith", p}]++
			}
		}
		var cands []cand
		for k, n := range counts {
			lv0 := strings.ToLower(k[1])
			safe := !protectedPrefix[lv0] && !protectedPrefix[prefixOf(lv0)]
			for p := range protected {
				lv := strings.ToLower(k[1])
				if (k[0] == "" && p == lv) || (k[0] == "startswith" && strings.HasPrefix(p, lv)) {
					safe = false
				}
			}
			if safe {
				cands = append(cands, cand{k[0], k[1], n})
			}
		}
		sort.Slice(cands, func(i, j int) bool {
			if cands[i].n != cands[j].n {
				return cands[i].n > cands[j].n
			}
			if cands[i].mod != cands[j].mod {
				return cands[i].mod > cands[j].mod // prefer prefixes on ties
			}
			return cands[i].val < cands[j].val
		})
		removed := map[string]bool{}
		var ops []tune.Op
		for _, c := range cands {
			if len(ops) >= 5 {
				break
			}
			gain := 0
			for _, e := range fps {
				if !removed[e.ID] && matchesFilter(c.mod, c.val, usernameOf(e.Event)) {
					gain++
				}
			}
			if gain == 0 {
				continue
			}
			for _, e := range fps {
				if matchesFilter(c.mod, c.val, usernameOf(e.Event)) {
					removed[e.ID] = true
				}
			}
			ops = append(ops, tune.Op{Op: "add_filter", Name: fmt.Sprintf("filter_replay_%d", len(ops)+1), Field: "user.username", Modifier: c.mod, Values: []string{c.val},
				Reason: fmt.Sprintf("replay: removes %d benign event(s) and no attack, probe or lookalike event", gain)})
		}
		if len(ops) == 0 {
			continue
		}
		p := tune.Patch{Format: tune.PatchFormat, BaseRuleID: cr.br.RuleID, BaseRuleSHA256: cr.br.SHA256, Ops: ops}
		nb, err := tune.Apply(b, p)
		if err != nil {
			continue
		}
		after, err := Evaluate(nb, at, benign, ScoreOptions{NoTuning: true})
		if err != nil {
			continue
		}
		ts := TuningSuggestion{RuleID: cr.br.RuleID, Patch: p, RemovesFP: len(removed), AttackKept: true}
		for _, r := range after.Rules {
			if r.RuleID == cr.br.RuleID {
				ts.FPAfter = r.FPNoise + r.FPBaseline
				for _, rb := range s.Rules {
					if rb.RuleID == r.RuleID && rb.Detected != r.Detected {
						ts.AttackKept = false
					}
				}
			}
		}
		for _, r := range nb.Rules {
			if r.RuleID == cr.br.RuleID {
				ts.BundleSHA = r.SHA256
			}
		}
		for u := range protected {
			ts.ProtectedUser = append(ts.ProtectedUser, u)
		}
		sort.Strings(ts.ProtectedUser)
		if ts.AttackKept {
			out = append(out, ts)
		}
	}
	return out
}

func matchesFilter(mod, val, u string) bool {
	u, val = strings.ToLower(u), strings.ToLower(val)
	if mod == "startswith" {
		return strings.HasPrefix(u, val)
	}
	return u == val
}

func prefixOf(u string) string {
	switch {
	case strings.HasPrefix(u, "system:serviceaccount:"):
		parts := strings.SplitN(u, ":", 4)
		if len(parts) == 4 {
			return "system:serviceaccount:" + parts[2] + ":"
		}
	case strings.HasPrefix(u, "system:node:"):
		return "system:node:"
	}
	return ""
}

func usernameOf(ev map[string]any) string {
	if u, ok := ev["user"].(map[string]any); ok {
		s, _ := u["username"].(string)
		return s
	}
	return ""
}

func topActors(m map[string]*ActorCount, n int) []ActorCount {
	var out []ActorCount
	for _, a := range m {
		out = append(out, *a)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Actor < out[j].Actor
	})
	if len(out) > n {
		out = out[:n]
	}
	return out
}

func actorList(as []ActorCount) string {
	var p []string
	for _, a := range as {
		p = append(p, fmt.Sprintf("%s (%d)", a.Actor, a.Count))
	}
	if len(p) == 0 {
		return "-"
	}
	return strings.Join(p, ", ")
}

func contains(xs []string, x string) bool {
	for _, y := range xs {
		if y == x {
			return true
		}
	}
	return false
}

func nonNil(xs []string) []string {
	if xs == nil {
		return []string{}
	}
	return xs
}

func dedupeStrings(in []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func round1(f float64) float64 { return float64(int64(f*10+0.5)) / 10 }
func round3(f float64) float64 { return float64(int64(f*1000+0.5)) / 1000 }
