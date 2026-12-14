// Package ir extracts the Detection IR (kubeseek.detection-ir.v1)
// from an engine scenario definition and, optionally, an engine report.
package ir

import (
	"fmt"
	"sort"
	"strings"

	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/catalog"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/definition"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/profiles"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/sigma"
	"github.com/kubeseek-project/kubeseek/mcp/internal/version"
)

// Format is the IR format id.
const Format = "kubeseek.detection-ir.v1"

// Source identifies where the IR came from.
type Source struct {
	ScenarioID         string  `json:"scenario_id"`
	DefinitionRef      string  `json:"definition_ref,omitempty"`
	DefinitionFile     string  `json:"definition_file"`
	ScenarioFileSHA256 string  `json:"scenario_file_sha256"`
	PathID             string  `json:"path_id"`
	ReportSHA256       *string `json:"report_sha256"`
}

// Evaluation is the engine verdict for the path.
type Evaluation struct {
	Status            string `json:"status"` // TRUE | FALSE | UNKNOWN | NONE
	ExecutionVerified bool   `json:"execution_verified"`
}

// SubjectOut is a subject with its username resolved.
type SubjectOut struct {
	Kind      string `json:"kind"`
	Namespace string `json:"namespace,omitempty"`
	Name      string `json:"name"`
	Username  string `json:"username"`
}

// ClusterContext carries metadata from witness candidates (never values).
type ClusterContext struct {
	Namespaces    []string            `json:"namespaces"`
	Subjects      []SubjectOut        `json:"subjects"`
	TargetObjects []definition.Target `json:"target_objects"`
}

// Signal is a step that the audit log can observe.
type Signal struct {
	SignalID           string                      `json:"signal_id"`
	StepID             string                      `json:"step_id"`
	Action             string                      `json:"action"`
	ActionTitle        string                      `json:"action_title"`
	Title              string                      `json:"title"`
	Observability      string                      `json:"observability"`
	AuditLevelRequired string                      `json:"audit_level_required"`
	Logsource          map[string]string           `json:"logsource"`
	Selection          map[string][]any            `json:"selection"`
	AnyOf              map[string]map[string][]any `json:"any_of,omitempty"`
	// Alternate is a second selection ORed with Selection: creating an object
	// with server-side apply is audited as verb patch with response code 201.
	Alternate              map[string][]any    `json:"alternate_selection,omitempty"`
	Outcome                map[string][]any    `json:"outcome,omitempty"`
	ScopeCandidates        map[string][]string `json:"scope_candidates"`
	DefaultLevel           string              `json:"default_level"`
	AttackTags             []string            `json:"attack_tags"`
	FalsePositives         []string            `json:"falsepositives,omitempty"`
	ResolvedFrom           map[string]string   `json:"resolved_from"`
	MappingSource          string              `json:"mapping_source"`
	PerTargetObservability map[string]string   `json:"per_target_observability,omitempty"`
	TuningHints            []catalog.Hint      `json:"tuning_hints,omitempty"`

	Match       []sigma.FieldMatch   `json:"-"`
	OutcomeM    []sigma.FieldMatch   `json:"-"`
	AnyOfM      []catalog.NamedMatch `json:"-"`
	AltM        []sigma.FieldMatch   `json:"-"`
	ScopeFields []string             `json:"-"`
	APIGroups   []string             `json:"-"`
	Resources   []string             `json:"-"`
	Subs        []string             `json:"-"`
	Verbs       []string             `json:"-"`
}

// Gap is a step that cannot become an audit-log rule.
type Gap struct {
	StepID             string   `json:"step_id"`
	Action             string   `json:"action"`
	Observability      string   `json:"observability"`
	Reason             string   `json:"reason"`
	SuggestedTelemetry []string `json:"suggested_telemetry,omitempty"`
}

// PolicyReq is an audit policy requirement.
type PolicyReq struct {
	Group     string   `json:"group"`
	Resources []string `json:"resources,omitempty"`
	Verbs     []string `json:"verbs,omitempty"`
	Level     string   `json:"level"`
}

// IR is the detection intermediate representation.
type IR struct {
	Format                  string         `json:"format"`
	GeneratorVersion        string         `json:"generator_version"`
	CatalogVersion          string         `json:"catalog_version"`
	Source                  Source         `json:"source"`
	ScenarioTitle           string         `json:"scenario_title"`
	ScenarioName            string         `json:"scenario_name"`
	Evaluation              Evaluation     `json:"evaluation"`
	TelemetryProfile        string         `json:"telemetry_profile"`
	ScenarioAttackTags      []string       `json:"scenario_attack_tags"`
	ClusterContext          ClusterContext `json:"cluster_context"`
	Signals                 []*Signal      `json:"signals"`
	CoverageGaps            []Gap          `json:"coverage_gaps"`
	AuditPolicyRequirements []PolicyReq    `json:"audit_policy_requirements"`
	StepOrder               []string       `json:"step_order"`
	IdentitySwitches        []string       `json:"identity_switch_steps,omitempty"`
}

// Signal returns a signal by id.
func (r *IR) Signal(id string) (*Signal, bool) {
	for _, s := range r.Signals {
		if s.SignalID == id {
			return s, true
		}
	}
	return nil, false
}

// Options control extraction.
type Options struct {
	Report  *definition.Report
	Targets map[string]*profiles.Profile // siem -> profile, for per-target observability
}

// Extract builds the IR for one scenario path.
func Extract(cat *catalog.Catalog, def *definition.Definition, pathID string, opt Options) (*IR, error) {
	p, ok := def.Path(pathID)
	if !ok {
		var ids []string
		for _, x := range def.Paths {
			ids = append(ids, x.ID)
		}
		return nil, fmt.Errorf("scenario %s has no path %q (paths: %s)", def.ID, pathID, strings.Join(ids, ", "))
	}
	out := &IR{
		Format:           Format,
		GeneratorVersion: version.Generator,
		CatalogVersion:   cat.Version,
		Source: Source{
			ScenarioID: def.ID, DefinitionFile: def.File,
			ScenarioFileSHA256: def.SHA256, PathID: p.ID,
		},
		ScenarioTitle:    def.Title(),
		ScenarioName:     def.Name,
		Evaluation:       Evaluation{Status: "NONE"},
		TelemetryProfile: cat.TelemetryProfile,
		ClusterContext:   ClusterContext{Namespaces: []string{}, Subjects: []SubjectOut{}, TargetObjects: []definition.Target{}},
		Signals:          []*Signal{},
		CoverageGaps:     []Gap{},
	}
	var bind *definition.Binding
	if opt.Report != nil {
		if err := opt.Report.CheckDefinition(def); err != nil {
			return nil, err
		}
		sha := opt.Report.SHA256
		out.Source.ReportSHA256 = &sha
		out.Source.DefinitionRef = opt.Report.DefinitionRef(def.ID)
		res, ok := opt.Report.Find(def.ID, p.ID)
		if !ok {
			return nil, fmt.Errorf("report has no result for %s/%s", def.ID, p.ID)
		}
		// execution_verified is always false: the engine infers reachability from configuration.
		out.Evaluation = Evaluation{Status: res.Status}
		bind = res.Bind(def)
		out.ClusterContext.Namespaces = bind.Namespaces
		for _, s := range bind.Subjects {
			out.ClusterContext.Subjects = append(out.ClusterContext.Subjects, SubjectOut{Kind: s.Kind, Namespace: s.Namespace, Name: s.Name, Username: s.Username()})
		}
		out.ClusterContext.TargetObjects = append(out.ClusterContext.TargetObjects, bind.Targets...)
	}
	mitre := []string{}
	for _, m := range def.Mitre {
		mitre = append(mitre, "attack."+strings.ToLower(m))
	}

	for _, st := range p.Steps {
		act := def.Actions[st.Use]
		out.StepOrder = append(out.StepOrder, st.ID)
		if cat.IdentityChanging[act.Name] {
			out.IdentitySwitches = append(out.IdentitySwitches, st.ID)
		}
		bound := bind.Step(st.ID)
		sig, gap := mapStep(cat, act, st, bound)
		if gap != nil {
			out.CoverageGaps = append(out.CoverageGaps, *gap)
			continue
		}
		// Scenario-level techniques describe the whole path; a step keeps its own
		// catalog techniques and only falls back to the scenario's.
		if len(sig.AttackTags) == 0 {
			sig.AttackTags = mitre
		}
		sig.ScopeCandidates = scopeCandidates(sig, out.ClusterContext)
		if bound != nil {
			if len(bound.Namespaces) > 0 {
				sig.ScopeCandidates["objectRef.namespace"] = sigma.SortedUnique(append(sig.ScopeCandidates["objectRef.namespace"], bound.Namespaces...))
			}
			if len(bound.Names) > 0 {
				sig.ScopeCandidates["objectRef.name"] = sigma.SortedUnique(append(sig.ScopeCandidates["objectRef.name"], bound.Names...))
			}
		}
		if len(opt.Targets) > 0 {
			sig.PerTargetObservability = map[string]string{}
			for siem, prof := range opt.Targets {
				sig.PerTargetObservability[siem] = TargetObservability(sig, prof)
			}
		}
		out.Signals = append(out.Signals, sig)
	}
	out.ScenarioAttackTags = mitre
	out.AuditPolicyRequirements = PolicyRequirements(out.Signals)
	return out, nil
}

func mapStep(cat *catalog.Catalog, act *definition.Action, st definition.Step, bound *definition.Bound) (*Signal, *Gap) {
	gap := func(obs, reason string, tel []string) (*Signal, *Gap) {
		return nil, &Gap{StepID: st.ID, Action: act.Name, Observability: obs, Reason: reason, SuggestedTelemetry: tel}
	}
	entry := cat.Actions[act.Name]
	if entry != nil && entry.Observability == catalog.NotObservable {
		return gap(catalog.NotObservable, entry.Reason, entry.SuggestedTelemetry)
	}
	req := entry.RequestFor(act.Selected)
	if req == nil {
		return gap(catalog.Unmapped, "the action declares no requests.selected field map; add a request block to the catalog", nil)
	}
	base := &Signal{
		SignalID:      "sig-" + st.ID + "-" + act.Name,
		StepID:        st.ID,
		Action:        act.Name,
		ActionTitle:   act.Title,
		Logsource:     map[string]string{"category": "application", "product": "kubernetes", "service": "audit"},
		ResolvedFrom:  map[string]string{},
		MappingSource: "definition",
	}

	if !req.HasAPI {
		op := req.Operation
		if definition.IsVar(op) {
			op = "default"
		}
		e := cat.Operation(op)
		if len(e.Match) == 0 {
			return gap(catalog.NotObservable, e.Reason, e.SuggestedTelemetry)
		}
		base.Title = e.Title
		base.Observability = catalog.Detectable
		base.AuditLevelRequired = "Metadata"
		base.Match = e.Match
		base.DefaultLevel = orDefault(e.Level, cat.DefaultLevel)
		base.AttackTags = e.AttackTags
		base.ScopeFields = e.ScopeFields
		base.FalsePositives = e.FalsePositives
		base.TuningHints = e.TuningHints
		base.MappingSource = "catalog-operation"
		base.ResolvedFrom["operation"] = req.Operation
		base.finish()
		return base, nil
	}

	resolve := func(key, v string) ([]string, bool) {
		if !definition.IsVar(v) {
			base.ResolvedFrom[key] = "definition"
			if v == "" {
				return nil, true
			}
			return []string{v}, true
		}
		if vals := bound.Get(key); len(vals) > 0 {
			base.ResolvedFrom[key] = "report (" + v + ")"
			return vals, true
		}
		if vals, src, ok := entry.Default(key, v); ok {
			base.ResolvedFrom[key] = src + " (" + v + ")"
			return vals, true
		}
		return nil, false
	}
	groups, okG := resolve("api_group", req.APIGroup)
	resources, okR := resolve("resource", req.Resource)
	subs, okS := resolve("subresource", req.Subresource)
	verbs, okV := resolve("verb", req.Verb)
	if !okR || !okV || !okS || len(resources) == 0 || len(verbs) == 0 {
		var missing []string
		for _, kv := range [][2]string{{"resource", req.Resource}, {"verb", req.Verb}, {"subresource", req.Subresource}} {
			if _, _, ok := entry.Default(kv[0], kv[1]); definition.IsVar(kv[1]) && !ok {
				missing = append(missing, kv[0]+"="+kv[1])
			}
		}
		return gap(catalog.Unmapped, "binding variables without a catalog default: "+strings.Join(missing, ", ")+"; add defaults to the catalog or pass a report that binds them", nil)
	}
	if !okG {
		groups = nil
	}
	if entry != nil {
		verbs = appendUnique(verbs, entry.ExtraVerbs...)
	}
	base.APIGroups, base.Resources, base.Subs, base.Verbs = groups, resources, subs, verbs

	base.Match = append(base.Match, sigma.FieldMatch{Field: "verb", Values: strValues(verbs)})
	base.Match = append(base.Match, sigma.FieldMatch{Field: "objectRef.resource", Values: strValues(resources)})
	// A wildcard resource (any custom resource) says nothing about the object
	// type by itself: the API group is what separates custom resources from
	// built-in ones, so it joins the selection.
	if hasWildcard(resources) && len(groups) > 0 {
		base.Match = append(base.Match, sigma.FieldMatch{Field: "objectRef.apiGroup", Values: strValues(groups)})
	}
	if len(subs) > 0 {
		base.Match = append(base.Match, sigma.FieldMatch{Field: "objectRef.subresource", Values: strValues(subs)})
	} else {
		// The definition (or catalog) says "no subresource": without this, a rule for
		// "create pods" also matches pods/binding (the scheduler, all day),
		// pods/eviction and pods/status.
		base.Match = append(base.Match, sigma.FieldMatch{Field: "objectRef.subresource", Modifiers: []string{"exists"}, Values: []sigma.Value{sigma.B(false)}})
	}
	base.Observability = catalog.Detectable
	base.AuditLevelRequired = "Metadata"
	base.DefaultLevel = cat.DefaultLevel
	base.ScopeFields = []string{"objectRef.namespace", "user.username"}
	base.Title = fallbackTitle(verbs, resources, subs)
	if entry != nil {
		base.MappingSource = "definition+catalog"
		if entry.Anonymous {
			base.Match = append(base.Match, sigma.FieldMatch{Field: "user.username", Values: strValues([]string{"system:anonymous"})})
		}
		// a catalog match narrows an API action to the one object the
		// action always targets (kube-system/aws-auth), from the URL
		base.Match = append(base.Match, entry.Match...)
		if entry.Title != "" {
			base.Title = entry.Title
		}
		base.DefaultLevel = orDefault(entry.Level, cat.DefaultLevel)
		base.AttackTags = entry.AttackTags
		if len(entry.ScopeFields) > 0 {
			base.ScopeFields = entry.ScopeFields
		}
		base.FalsePositives = entry.FalsePositives
		base.TuningHints = entry.TuningHints
		if len(entry.AnyOf) > 0 {
			base.AnyOfM = entry.AnyOf
			base.Observability = catalog.Partial
			base.AuditLevelRequired = "Request"
		}
	}
	if len(subs) == 0 && contains(verbs, "create") && !contains(verbs, "patch") {
		for _, m := range base.Match {
			if m.Field == "verb" {
				m = sigma.FieldMatch{Field: "verb", Values: strValues([]string{"patch"})}
			}
			base.AltM = append(base.AltM, m)
		}
		base.AltM = append(base.AltM, sigma.FieldMatch{Field: "responseStatus.code", Values: []sigma.Value{sigma.I(201)}})
	}
	if len(cat.SuccessCodes) > 0 {
		var vals []sigma.Value
		for _, c := range cat.SuccessCodes {
			vals = append(vals, sigma.I(c))
		}
		base.OutcomeM = []sigma.FieldMatch{{Field: "responseStatus.code", Values: vals}}
	}
	base.finish()
	return base, nil
}

func (s *Signal) finish() {
	s.Selection = matchesJSON(s.Match)
	if len(s.OutcomeM) > 0 {
		s.Outcome = matchesJSON(s.OutcomeM)
	}
	if len(s.AltM) > 0 {
		s.Alternate = matchesJSON(s.AltM)
	}
	if len(s.AnyOfM) > 0 {
		s.AnyOf = map[string]map[string][]any{}
		for _, a := range s.AnyOfM {
			s.AnyOf[a.Name] = matchesJSON(a.Matches)
		}
	}
	if s.AttackTags == nil {
		s.AttackTags = []string{}
	}
}

func fallbackTitle(verbs, resources, subs []string) string {
	r := strings.Join(resources, "/")
	if len(subs) > 0 {
		r += " " + strings.Join(subs, "/")
	}
	return "Kubernetes " + r + " " + strings.Join(verbs, "/")
}

func orDefault(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func appendUnique(base []string, add ...string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, s := range append(append([]string{}, base...), add...) {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func hasWildcard(xs []string) bool {
	for _, x := range xs {
		if strings.ContainsAny(x, "*?") {
			return true
		}
	}
	return false
}

func contains(xs []string, x string) bool {
	for _, y := range xs {
		if y == x {
			return true
		}
	}
	return false
}

func strValues(ss []string) []sigma.Value {
	out := make([]sigma.Value, len(ss))
	for i, s := range ss {
		out[i] = sigma.S(s)
	}
	return out
}

// TargetObservability downgrades observability for a data source.
func TargetObservability(s *Signal, p *profiles.Profile) string {
	if p == nil || len(p.ExcludedVerbs) == 0 || len(s.Verbs) == 0 {
		return s.Observability
	}
	excluded := map[string]bool{}
	for _, v := range p.ExcludedVerbs {
		excluded[v] = true
	}
	gone := 0
	for _, v := range s.Verbs {
		if excluded[v] {
			gone++
		}
	}
	switch {
	case gone == len(s.Verbs):
		return catalog.NotObservable
	case gone > 0:
		return catalog.Partial
	}
	return s.Observability
}

func matchesJSON(ms []sigma.FieldMatch) map[string][]any {
	out := map[string][]any{}
	for _, m := range ms {
		var vals []any
		for _, v := range m.Values {
			switch v.Kind {
			case sigma.VInt:
				vals = append(vals, v.I)
			case sigma.VBool:
				vals = append(vals, v.B)
			default:
				vals = append(vals, v.S)
			}
		}
		out[m.Key()] = vals
	}
	return out
}

func scopeCandidates(s *Signal, cc ClusterContext) map[string][]string {
	out := map[string][]string{}
	want := map[string]bool{}
	for _, f := range s.ScopeFields {
		want[f] = true
	}
	if want["objectRef.namespace"] && len(cc.Namespaces) > 0 {
		out["objectRef.namespace"] = cc.Namespaces
	}
	if want["user.username"] && len(cc.Subjects) > 0 {
		var u []string
		for _, x := range cc.Subjects {
			u = append(u, x.Username)
		}
		out["user.username"] = sigma.SortedUnique(u)
	}
	if want["objectRef.name"] {
		res := map[string]bool{}
		for _, r := range s.Resources {
			res[r] = true
		}
		var names []string
		for _, t := range cc.TargetObjects {
			k := strings.ToLower(t.Kind)
			if res[k] || res[k+"s"] {
				names = append(names, t.Name)
			}
		}
		if len(names) > 0 {
			out["objectRef.name"] = sigma.SortedUnique(names)
		}
	}
	return out
}

var resourceGroup = map[string]string{
	"pods": "", "secrets": "", "serviceaccounts": "", "nodes": "", "services": "", "endpoints": "",
	"events": "", "persistentvolumes": "", "persistentvolumeclaims": "", "namespaces": "", "configmaps": "",
	"deployments": "apps", "daemonsets": "apps", "statefulsets": "apps", "replicasets": "apps",
	"jobs": "batch", "cronjobs": "batch",
	"roles": "rbac.authorization.k8s.io", "clusterroles": "rbac.authorization.k8s.io",
	"rolebindings": "rbac.authorization.k8s.io", "clusterrolebindings": "rbac.authorization.k8s.io",
	"mutatingwebhookconfigurations": "admissionregistration.k8s.io", "validatingwebhookconfigurations": "admissionregistration.k8s.io",
	"validatingadmissionpolicies": "admissionregistration.k8s.io", "validatingadmissionpolicybindings": "admissionregistration.k8s.io",
	"mutatingadmissionpolicies": "admissionregistration.k8s.io", "mutatingadmissionpolicybindings": "admissionregistration.k8s.io",
	"endpointslices": "discovery.k8s.io", "apiservices": "apiregistration.k8s.io",
	"certificatesigningrequests": "certificates.k8s.io",
}

// PolicyRequirements derives audit policy needs from signals. Secrets are
// never requested above Metadata, because Request level would write Secret
// payloads into the audit log.
func PolicyRequirements(sigs []*Signal) []PolicyReq {
	type key struct{ group, level string }
	acc := map[key]*PolicyReq{}
	add := func(group, level string, res, verbs []string) {
		k := key{group, level}
		pr, ok := acc[k]
		if !ok {
			pr = &PolicyReq{Group: group, Level: level}
			acc[k] = pr
		}
		pr.Resources = sigma.SortedUnique(append(pr.Resources, res...))
		pr.Verbs = sigma.SortedUnique(append(pr.Verbs, verbs...))
	}
	for _, s := range sigs {
		if len(s.Resources) == 0 {
			add("*", "Metadata", nil, nil) // operation-level signals (impersonation) need all requests at Metadata
			continue
		}
		byGroup := map[string][]string{}
		for _, r := range s.Resources {
			g, ok := resourceGroup[r]
			if !ok && len(s.APIGroups) == 1 {
				g = s.APIGroups[0]
			}
			names := []string{r}
			if len(s.Subs) > 0 {
				names = nil
				for _, sub := range s.Subs {
					names = append(names, r+"/"+sub)
				}
			}
			byGroup[g] = append(byGroup[g], names...)
		}
		for g, res := range byGroup {
			level := s.AuditLevelRequired
			for _, r := range res {
				if r == "secrets" && level != "Metadata" {
					level = "Metadata"
				}
			}
			add(g, level, res, s.Verbs)
		}
	}
	out := []PolicyReq{}
	for _, v := range acc {
		out = append(out, *v)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Level != out[j].Level {
			return out[i].Level > out[j].Level
		}
		return out[i].Group < out[j].Group
	})
	return out
}
