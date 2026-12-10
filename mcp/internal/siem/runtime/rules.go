package runtime

import (
	"fmt"
	"sort"
	"strings"

	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/compile"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/fields"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/generate"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/ir"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/sigma"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/validate"
	"github.com/kubeseek-project/kubeseek/mcp/internal/version"
)

// Coverage values for one path step.
const (
	CoveredAudit   = "audit"
	CoveredRuntime = "runtime"
	CoveredNone    = "none"
)

// StepCoverage says which telemetry sees one path step.
type StepCoverage struct {
	ScenarioID string `json:"scenario_id"`
	PathID     string `json:"path_id"`
	StepID     string `json:"step_id"`
	Action     string `json:"action"`
	Telemetry  string `json:"telemetry"`
	RuleKey    string `json:"runtime_rule,omitempty"`
	Reason     string `json:"reason,omitempty"`
	Status     string `json:"evaluation_status,omitempty"`
}

// Key is the rule an entry compiles to (entries with same_as share one).
func (e *Entry) Key() string {
	if e.SameAs != "" {
		return e.SameAs
	}
	return e.Action
}

// Cover classifies every step of one extracted path. Steps with an audit
// signal stay audit; audit coverage gaps go to the runtime catalog.
func Cover(x *ir.IR, c *Catalog) []StepCoverage {
	audit := map[string]bool{}
	for _, s := range x.Signals {
		audit[s.StepID] = true
	}
	gaps := map[string]ir.Gap{}
	for _, g := range x.CoverageGaps {
		gaps[g.StepID] = g
	}
	var out []StepCoverage
	for _, st := range x.StepOrder {
		sc := StepCoverage{ScenarioID: x.Source.ScenarioID, PathID: x.Source.PathID, StepID: st, Status: x.Evaluation.Status}
		g, isGap := gaps[st]
		switch {
		case audit[st]:
			sc.Telemetry = CoveredAudit
			for _, s := range x.Signals {
				if s.StepID == st {
					sc.Action = s.Action
				}
			}
		case isGap:
			sc.Action = g.Action
			if e := c.Actions[g.Action]; e != nil {
				sc.Telemetry, sc.RuleKey = CoveredRuntime, e.Key()
			} else {
				sc.Telemetry, sc.Reason = CoveredNone, g.Reason
				if r, ok := c.NotObservable[g.Action]; ok {
					sc.Reason = r
				}
			}
		default:
			continue // a step the IR did not classify (identity switch bookkeeping)
		}
		out = append(out, sc)
	}
	return out
}

// Rule is one generated runtime rule.
type Rule struct {
	Key        string        `json:"key"`
	RuleID     string        `json:"rule_id"`
	Title      string        `json:"title"`
	Level      string        `json:"level"`
	Actions    []string      `json:"actions"`
	Steps      int           `json:"covered_steps"`
	Paths      int           `json:"covered_paths"`
	SigmaYAML  string        `json:"sigma_yaml"`
	SHA256     string        `json:"sha256"`
	Falco      FalcoRule     `json:"falco"`
	Sigma      *sigma.Rule   `json:"-"`
	Entry      *Entry        `json:"-"`
	Valid      bool          `json:"valid"`
	Errors     []string      `json:"errors,omitempty"`
	Warnings   []string      `json:"warnings,omitempty"`
	Tuning     []Suggestion  `json:"tuning,omitempty"`
	Score      *RuleScore    `json:"score,omitempty"`
	TunedScore *RuleScore    `json:"score_after_tuning,omitempty"`
	Queries    []TargetQuery `json:"queries,omitempty"`
}

// TargetQuery is a compiled SIEM query over forwarded Falco alerts.
type TargetQuery struct {
	Target   string   `json:"target"`
	Profile  string   `json:"profile"`
	Language string   `json:"language"`
	Query    string   `json:"query"`
	Warnings []string `json:"warnings,omitempty"`
}

// contextFields are printed by every Falco rule so the alert carries the
// workload it came from.
var contextFields = []string{"proc.name", "proc.exepath", "proc.cmdline", "proc.pname", "user.name", "container.id", "container.image.repository", "k8s.ns.name", "k8s.pod.name"}

// BuildOptions configure rule generation.
type BuildOptions struct {
	Date    string
	Targets []string // SIEM targets for queries; empty = none
	Index   map[string]string
}

// Build generates one rule per used catalog key from the step coverage.
// Keys never reached by a covered step are skipped.
func Build(c *Catalog, cov []StepCoverage, o BuildOptions) ([]*Rule, error) {
	type use struct {
		actions map[string]bool
		paths   map[string]bool
		steps   int
		best    string
	}
	uses := map[string]*use{}
	for _, s := range cov {
		if s.Telemetry != CoveredRuntime {
			continue
		}
		u := uses[s.RuleKey]
		if u == nil {
			u = &use{actions: map[string]bool{}, paths: map[string]bool{}}
			uses[s.RuleKey] = u
		}
		u.actions[s.Action] = true
		u.paths[s.ScenarioID+"/"+s.PathID] = true
		u.steps++
		if statusRank(s.Status) > statusRank(u.best) {
			u.best = s.Status
		}
	}
	var keys []string
	for k := range uses {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out []*Rule
	for _, k := range keys {
		e := c.Actions[k]
		if e == nil {
			return nil, fmt.Errorf("runtime: no catalog entry %s", k)
		}
		u := uses[k]
		var acts []string
		for a := range u.actions {
			acts = append(acts, a)
		}
		sort.Strings(acts)
		r, err := NewRule(e, acts, u.best, o.Date)
		if err != nil {
			return nil, err
		}
		r.Steps, r.Paths = u.steps, len(u.paths)
		r.Sigma.Description = describe(e, acts, r.Steps, r.Paths)
		if err := r.Finish(o); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}

func statusRank(s string) int {
	switch s {
	case "TRUE":
		return 3
	case "UNKNOWN", "NONE":
		return 2
	case "FALSE":
		return 1
	}
	return 0
}

func describe(e *Entry, actions []string, steps, paths int) string {
	return fmt.Sprintf("Observes the runtime behaviour %q, which the Kubernetes audit log cannot see. Covers engine action(s) %s on %d step(s) across %d KubeSeek attack path(s). "+
		"Runtime rules watch behaviour and do not confirm a compromise.", e.Title, strings.Join(actions, ", "), steps, paths)
}

// NewRule builds the Sigma rule for one catalog entry.
func NewRule(e *Entry, actions []string, status, date string) (*Rule, error) {
	key := e.Key()
	if status == "" {
		status = "UNKNOWN"
	}
	det := sigma.Detection{Condition: e.Detection.Condition}
	used := map[string]bool{}
	for _, it := range e.Detection.Items {
		cp := sigma.Item{Name: it.Name, Matches: append([]sigma.FieldMatch(nil), it.Matches...)}
		det.Items = append(det.Items, cp)
		for _, m := range it.Matches {
			used[m.Field] = true
		}
	}
	out := []string{}
	for _, f := range fields.AllFor(fields.Runtime) {
		if used[f.Name] {
			out = append(out, f.Name)
		}
	}
	for _, f := range contextFields {
		if !used[f] {
			out = append(out, f)
		}
	}
	r := &sigma.Rule{
		Title:          e.Title,
		ID:             sigma.RuleID("runtime", "kubeseek-runtime-catalog", key, []string{key}),
		Status:         "experimental",
		Description:    describe(e, actions, 0, 0),
		References:     []string{"kubeseek://runtime-catalog/" + key},
		Author:         "KubeSeek sigma generator " + version.Generator,
		Date:           date,
		Tags:           append([]string(nil), e.AttackTags...),
		Logsource:      sigma.Logsource{Category: e.Category, Product: "linux", Service: "falco"},
		Detection:      det,
		Fields:         out,
		FalsePositives: append([]string(nil), e.FalsePositives...),
		Level:          sigma.MinLevel(e.Level, generate.LevelCap(status, "runtime-catalog")),
		KubeSeek: &sigma.Lineage{
			DefinitionRef: "kubeseek://runtime-catalog/" + key, EvaluationStatus: status,
			GeneratorVersion: version.Generator, Grouping: "runtime", MappingSource: "runtime-catalog",
		},
	}
	return &Rule{Key: key, RuleID: r.ID, Title: r.Title, Level: r.Level, Actions: actions, Sigma: r, Entry: e}, nil
}

// Finish validates the rule, compiles it to Falco and to the SIEM targets.
// Call it again after changing the Sigma rule.
func (r *Rule) Finish(o BuildOptions) error {
	r.SigmaYAML = sigma.Emit(r.Sigma)
	r.SHA256 = sigma.SHA256(r.SigmaYAML)
	r.Level = r.Sigma.Level
	r.Errors, r.Warnings, r.Queries = nil, nil, nil
	parsed, res := validate.YAML(r.SigmaYAML, validate.Context{})
	r.Valid = res.Valid
	for _, e := range res.Errors {
		r.Errors = append(r.Errors, e.Code+" "+e.Path+": "+e.Message)
	}
	for _, w := range res.Warnings {
		r.Warnings = append(r.Warnings, w.Code+" "+w.Path+": "+w.Message)
	}
	if !r.Valid || parsed == nil {
		return nil
	}
	cond, warns, err := compile.FalcoCondition(parsed)
	if err != nil {
		r.Valid = false
		r.Errors = append(r.Errors, err.Error())
		return nil
	}
	for _, w := range warns {
		r.Warnings = append(r.Warnings, w.Code+" "+w.Path+": "+w.Message)
	}
	r.Falco = falcoRule(r, cond)
	for _, t := range o.Targets {
		for _, lang := range compile.Languages[t] {
			if lang == "lucene" {
				continue
			}
			q, err := compile.Compile(parsed, t, "", lang, nil)
			if err != nil {
				return fmt.Errorf("runtime %s %s: %w", r.Key, t, err)
			}
			tq := TargetQuery{Target: t, Profile: q.Profile, Language: lang, Query: q.Query}
			for _, w := range q.Warnings {
				tq.Warnings = append(tq.Warnings, w.Message)
			}
			r.Queries = append(r.Queries, tq)
		}
	}
	return nil
}
