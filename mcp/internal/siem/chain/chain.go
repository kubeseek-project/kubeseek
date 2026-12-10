// Package chain joins Kubernetes audit steps and runtime (Falco) steps of one
// attack path into workload chains: ordered sequences whose events all
// belong to the same workload (<namespace>/<workload>), e.g.
//
//	create a Deployment (audit, objectRef)  ->  shell reads the pod's service
//	account token (Falco)  ->  shell contacts the API server (Falco)  ->
//	Secret read with that pod-bound token (audit, user.extra pod-name)
//
// Each chain becomes a Sigma temporal_ordered correlation whose group-by alias
// names a KubeSeek workload entity key per referenced rule (fields.Entity*).
package chain

import (
	"fmt"
	"sort"
	"strings"

	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/fields"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/generate"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/ir"
	rt "github.com/kubeseek-project/kubeseek/mcp/internal/siem/runtime"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/sigma"
	"github.com/kubeseek-project/kubeseek/mcp/internal/version"
)

// Alias is the group-by alias every chain rule uses.
const Alias = "workload"

// Step is one step of a chain.
type Step struct {
	StepID    string   `json:"step_id"`
	Action    string   `json:"action"`
	Telemetry string   `json:"telemetry"`
	Key       string   `json:"entity_key"`
	RuleID    string   `json:"rule_id"`
	RuleKey   string   `json:"runtime_rule,omitempty"`
	SignalID  string   `json:"signal_id,omitempty"`
	Level     string   `json:"-"`
	Tags      []string `json:"-"`
	// Anchor is the audit request that names the workload (objectRef keys).
	Resource string `json:"resource,omitempty"`
}

// Plan is one chain of one path.
type Plan struct {
	ScenarioID string `json:"scenario_id"`
	PathID     string `json:"path_id"`
	Steps      []Step `json:"steps"`
}

// CrossTelemetry reports whether the chain joins audit and runtime steps.
func (p *Plan) CrossTelemetry() bool {
	a, r := false, false
	for _, s := range p.Steps {
		a = a || s.Telemetry == rt.CoveredAudit
		r = r || s.Telemetry == rt.CoveredRuntime
	}
	return a && r
}

// RuntimeRule is what planning needs to know about a runtime rule.
type RuntimeRule struct {
	ID    string
	Level string
	Tags  []string
}

// Inputs for planning one path.
type Inputs struct {
	IR       *ir.IR
	Coverage []rt.StepCoverage
	// AuditRules maps a signal id to the path's detection rule id.
	AuditRules map[string]string
	// RuntimeRules maps a runtime rule key to the shipped runtime rule.
	RuntimeRules map[string]RuntimeRule
}

// Actions with a fixed meaning for the entity.
const (
	ActReadProvidedToken = "read_provided_token"
	ActUseToken          = "use_token_for_api"
)

var anchorVerbs = map[string]bool{"create": true, "update": true, "patch": true}
var anchorSubs = map[string]bool{"exec": true, "attach": true, "portforward": true, "ephemeralcontainers": true}

// anchors reports whether an audit signal acts on one workload object.
func anchors(s *ir.Signal) bool {
	wl := false
	for _, r := range s.Resources {
		wl = wl || fields.WorkloadResources[r]
	}
	if !wl {
		return false
	}
	for _, sub := range s.Subs {
		if anchorSubs[sub] {
			return true
		}
	}
	if len(s.Subs) > 0 {
		return false // status, log, eviction ... do not start a workload
	}
	for _, v := range s.Verbs {
		if anchorVerbs[v] {
			return true
		}
	}
	return false
}

// PlanPath splits one path into workload chains.
//
// Walking the steps in order:
//   - a runtime step happens inside the current workload;
//   - an audit step that creates, patches or execs into a workload object
//     names the workload (objectRef). Before any runtime step it replaces an
//     earlier anchor (the last workload touched is the one that runs code);
//     after one it starts a new chain;
//   - after use_token_for_api in a chain that read the pod's own projected
//     token (read_provided_token), audit requests carry the pod's name in
//     user.extra and join the chain (token); a request that creates or
//     patches a workload with that token ends the chain (the next runtime
//     steps run in the new workload);
//   - other audit steps and steps nothing observes are skipped; another
//     identity switch stops token joins.
//
// A chain needs two distinct rules and at least one runtime step; a rule
// that repeats is kept once (one event would satisfy both positions).
func PlanPath(in Inputs) ([]Plan, []string) {
	x := in.IR
	cov := map[string]rt.StepCoverage{}
	for _, c := range in.Coverage {
		cov[c.StepID] = c
	}
	sig := map[string]*ir.Signal{}
	for _, s := range x.Signals {
		sig[s.StepID] = s
	}
	switches := map[string]bool{}
	for _, s := range x.IdentitySwitches {
		switches[s] = true
	}
	var plans []Plan
	var notes []string
	var cur []Step
	tokenRead, podToken := false, false
	flush := func() {
		if len(cur) >= 2 {
			p := Plan{ScenarioID: x.Source.ScenarioID, PathID: x.Source.PathID, Steps: cur}
			runtime := false
			for _, s := range cur {
				runtime = runtime || s.Telemetry == rt.CoveredRuntime
			}
			if runtime {
				plans = append(plans, p)
			}
		}
		cur, tokenRead = nil, false
	}
	add := func(s Step) {
		for _, c := range cur {
			if c.RuleID == s.RuleID {
				notes = append(notes, fmt.Sprintf("step %s (%s) uses the same rule as step %s; the chain keeps the earlier step", s.StepID, s.Action, c.StepID))
				return
			}
		}
		if n := len(cur); n > 0 && cur[n-1].Telemetry == rt.CoveredAudit && s.Telemetry == rt.CoveredAudit && cur[n-1].Key == s.Key {
			a, b := sig[cur[n-1].StepID], sig[s.StepID]
			if a != nil && b != nil && len(a.Selection) > 0 && generate.SameSignature(a, b) {
				return
			}
		}
		cur = append(cur, s)
	}
	hasJoined := func() bool {
		for _, c := range cur {
			if c.Telemetry == rt.CoveredRuntime || c.Key == fields.EntityToken {
				return true
			}
		}
		return false
	}
	for _, st := range x.StepOrder {
		c, ok := cov[st]
		if !ok {
			continue
		}
		if switches[st] {
			podToken = false
		}
		switch c.Telemetry {
		case rt.CoveredRuntime:
			r, ok := in.RuntimeRules[c.RuleKey]
			if !ok {
				continue
			}
			if c.Action == ActReadProvidedToken {
				tokenRead = true
			}
			add(Step{StepID: st, Action: c.Action, Telemetry: rt.CoveredRuntime, Key: fields.EntityRuntime, RuleID: r.ID, RuleKey: c.RuleKey, Level: r.Level, Tags: r.Tags})
			if c.Action == ActUseToken {
				podToken = tokenRead
			}
		case rt.CoveredAudit:
			s := sig[st]
			if s == nil {
				continue
			}
			id := in.AuditRules[s.SignalID]
			if id == "" {
				continue
			}
			step := Step{StepID: st, Action: s.Action, Telemetry: rt.CoveredAudit, RuleID: id, SignalID: s.SignalID, Level: s.DefaultLevel, Tags: s.AttackTags}
			if len(s.Resources) > 0 {
				step.Resource = s.Resources[0]
			}
			switch {
			case podToken:
				step.Key = fields.EntityToken
				add(step)
				if anchors(s) {
					notes = append(notes, fmt.Sprintf("step %s (%s) starts another workload with the pod's token; the chain ends there", st, s.Action))
					flush()
					podToken = false
				}
			case anchors(s):
				if hasJoined() {
					flush()
				} else {
					cur = nil
				}
				step.Key = fields.EntityObjectRef
				add(step)
			}
		}
	}
	flush()
	return plans, notes
}

// Request configures chain rules.
type Request struct {
	Timespan string // default 30m
	Date     string
	Status   string // evaluation status, caps the level
	Title    string // scenario title
	Tags     []string
}

// RuleID is the deterministic id of a chain.
func RuleID(p Plan) string {
	var ids []string
	for _, s := range p.Steps {
		ids = append(ids, s.StepID+"="+s.RuleID)
	}
	return sigma.RuleID("chain", p.ScenarioID, p.PathID, ids)
}

// Rule turns a plan into a Sigma correlation rule.
func Rule(p Plan, req Request) *sigma.Rule {
	if req.Timespan == "" {
		req.Timespan = "30m"
	}
	var refs, desc, sigs []string
	alias := map[string]string{}
	level := ""
	var tags []string
	for _, s := range p.Steps {
		refs = append(refs, s.RuleID)
		alias[s.RuleID] = s.Key
		where := "audit"
		if s.Telemetry == rt.CoveredRuntime {
			where = "Falco"
		}
		desc = append(desc, s.StepID+" "+s.Action+" ("+where+")")
		if sigma.LevelRank(s.Level) > sigma.LevelRank(level) {
			level = s.Level
		}
		tags = append(tags, s.Tags...)
		if s.SignalID != "" {
			sigs = append(sigs, s.SignalID)
		}
	}
	tags = append(tags, req.Tags...)
	where := p.ScenarioID + "/" + p.PathID
	kind := "Runtime"
	if p.CrossTelemetry() {
		kind = "Audit and Runtime"
	}
	r := &sigma.Rule{
		ID:     RuleID(p),
		Title:  "KubeSeek Workload Attack Chain, " + kind + " (" + where + ", " + p.Steps[0].StepID + "-" + p.Steps[len(p.Steps)-1].StepID + ")",
		Status: "experimental",
		Description: fmt.Sprintf("Observes one workload going through %s in this order within %s, following KubeSeek scenario %s path %s (%s). "+
			"Audit requests and Falco alerts are joined on <namespace>/<workload>: the object a request creates, patches or execs into, the pod a pod-bound service account token was issued to, or the pod a runtime event came from. "+
			"The scenario engine found this path reachable from cluster configuration; this rule watches for the behaviour and does not confirm a compromise.",
			strings.Join(desc, " -> "), req.Timespan, p.ScenarioID, p.PathID, req.Title),
		References: []string{"kubeseek://scenarios/" + p.ScenarioID + "/paths/" + p.PathID},
		Author:     "KubeSeek sigma generator " + version.Generator,
		Date:       req.Date,
		Tags:       uniq(tags),
		Correlation: &sigma.Correlation{
			Type: "temporal_ordered", Rules: refs, GroupBy: []string{Alias}, Timespan: req.Timespan,
			Aliases: map[string]map[string]string{Alias: alias},
		},
		FalsePositives: []string{"A deployment pipeline or operator that creates a workload whose own tooling then uses the same techniques (kubectl in a CI runner pod)"},
		Level:          sigma.MinLevel(level, generate.LevelCap(req.Status, "")),
	}
	r.KubeSeek = &sigma.Lineage{ScenarioID: p.ScenarioID, PathID: p.PathID, SignalIDs: sigs, EvaluationStatus: req.Status,
		GeneratorVersion: version.Generator, Grouping: "chain", MappingSource: "catalog"}
	return r
}

func uniq(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// Keys returns the entity key of each referenced rule, in correlation order.
func Keys(r *sigma.Rule) []string {
	var out []string
	if r.Correlation == nil || len(r.Correlation.GroupBy) != 1 {
		return out
	}
	al := r.Correlation.Aliases[r.Correlation.GroupBy[0]]
	for _, id := range r.Correlation.Rules {
		out = append(out, al[id])
	}
	return out
}

// IsChain reports whether a rule is a workload chain (a correlation grouped
// by an entity alias).
func IsChain(r *sigma.Rule) bool {
	if r == nil || r.Correlation == nil || len(r.Correlation.GroupBy) != 1 {
		return false
	}
	al := r.Correlation.Aliases[r.Correlation.GroupBy[0]]
	if len(al) == 0 {
		return false
	}
	for _, f := range al {
		if !fields.IsEntityKey(f) {
			return false
		}
	}
	return true
}

// SortPlans orders plans by scenario, path and first step.
func SortPlans(ps []Plan) {
	sort.SliceStable(ps, func(i, j int) bool {
		a, b := ps[i], ps[j]
		if a.ScenarioID != b.ScenarioID {
			return a.ScenarioID < b.ScenarioID
		}
		if a.PathID != b.PathID {
			return a.PathID < b.PathID
		}
		return a.Steps[0].StepID < b.Steps[0].StepID
	})
}
