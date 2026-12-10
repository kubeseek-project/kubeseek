package definition

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/sigma"
)

// ReportFormat is the engine report format this adapter reads.
const ReportFormat = "kubeseek.scenario-report.v1"

// Subject is an identity a path acts as.
type Subject struct {
	Kind      string `json:"kind"`
	Namespace string `json:"namespace,omitempty"`
	Name      string `json:"name"`
}

// Username returns the Kubernetes username.
func (s Subject) Username() string {
	if s.Kind == "ServiceAccount" {
		return "system:serviceaccount:" + s.Namespace + ":" + s.Name
	}
	return s.Name
}

// Target is an observed object a path step binds (metadata only).
type Target struct {
	Kind      string `json:"kind"`
	Namespace string `json:"namespace,omitempty"`
	Name      string `json:"name"`
}

// Bound is the set of concrete request values the witnesses bind for one
// step's selected request.
type Bound struct {
	APIGroups    []string `json:"api_group,omitempty"`
	Resources    []string `json:"resource,omitempty"`
	Subresources []string `json:"subresource,omitempty"`
	Verbs        []string `json:"verb,omitempty"`
	Namespaces   []string `json:"namespace,omitempty"`
	Names        []string `json:"name,omitempty"`
}

// Get returns the values for a request key.
func (b *Bound) Get(key string) []string {
	if b == nil {
		return nil
	}
	switch key {
	case "api_group":
		return b.APIGroups
	case "resource":
		return b.Resources
	case "subresource":
		return b.Subresources
	case "verb":
		return b.Verbs
	case "namespace":
		return b.Namespaces
	case "name":
		return b.Names
	}
	return nil
}

// PathResult is the engine verdict for one path. The path's witnesses
// (candidates whose result is true) are kept as the engine wrote them; Bind
// reads them against the path's definition.
type PathResult struct {
	ScenarioID        string
	DefinitionRef     string
	PathID            string
	Status            string // TRUE | FALSE | UNKNOWN
	Reason            string // the engine's result reason
	ExecutionVerified bool
	witnesses         []witness
}

// Witnesses is the number of witness candidates in the report.
func (p *PathResult) Witnesses() int {
	if p == nil {
		return 0
	}
	return len(p.witnesses)
}

// witness is one candidate whose result is true: its choices (entry and
// <step>.<binding> values) and its trace steps' resolved inputs.
type witness struct {
	choices map[string]any
	inputs  map[string]map[string]any // step id -> resolved_inputs
}

// Report is a parsed engine report.
type Report struct {
	SHA256  string
	paths   map[string]*PathResult // key scenario|path
	results map[string]scenarioResult
}

type scenarioResult struct {
	definitionRef string
	fileSHA256    string
}

type wireReport struct {
	Format  string          `json:"format"`
	Results *[]wireScenario `json:"results"`
}

type wireScenario struct {
	ID                string     `json:"id"`
	DefinitionRef     string     `json:"definition_ref"`
	FileSHA256        string     `json:"scenario_file_sha256"`
	ExecutionVerified bool       `json:"execution_verified"`
	Paths             []wirePath `json:"paths"`
}

type wirePath struct {
	ID         string          `json:"id"`
	Result     *wireResult     `json:"result"`
	Candidates []wireCandidate `json:"candidates"`
}

type wireResult struct {
	Value  json.RawMessage `json:"value"`
	Reason string          `json:"reason"`
}

type wireCandidate struct {
	Result  *wireResult     `json:"result"`
	Choices json.RawMessage `json:"choices"`
	Trace   json.RawMessage `json:"trace"`
}

type wireTrace struct {
	Steps []struct {
		Step           string         `json:"step"`
		ResolvedInputs map[string]any `json:"resolved_inputs"`
	} `json:"steps"`
}

// ParseReport parses a kubeseek.scenario-report.v1 document. A document
// that does not have that shape is an error, not an empty report: a verdict
// that cannot be read must not look like a path the engine did not find.
func ParseReport(b []byte) (*Report, error) {
	var w wireReport
	if err := json.Unmarshal(b, &w); err != nil {
		return nil, fmt.Errorf("report: %w", err)
	}
	if w.Format != ReportFormat {
		return nil, fmt.Errorf("report: format %q is not %s", w.Format, ReportFormat)
	}
	if w.Results == nil {
		return nil, fmt.Errorf("report: no results list")
	}
	r := &Report{SHA256: sigma.SHA256(string(b)), paths: map[string]*PathResult{}, results: map[string]scenarioResult{}}
	for _, res := range *w.Results {
		if res.ID == "" {
			return nil, fmt.Errorf("report: a result has no id")
		}
		if _, dup := r.results[res.ID]; dup {
			return nil, fmt.Errorf("report: scenario %s appears twice", res.ID)
		}
		r.results[res.ID] = scenarioResult{definitionRef: res.DefinitionRef, fileSHA256: res.FileSHA256}
		for _, p := range res.Paths {
			where := res.ID + "/" + p.ID
			if p.ID == "" {
				return nil, fmt.Errorf("report: scenario %s has a path without id", res.ID)
			}
			if _, dup := r.paths[res.ID+"|"+p.ID]; dup {
				return nil, fmt.Errorf("report: path %s appears twice", where)
			}
			if p.Result == nil {
				return nil, fmt.Errorf("report: path %s has no result", where)
			}
			st, err := value(p.Result.Value)
			if err != nil {
				return nil, fmt.Errorf("report: path %s: %w", where, err)
			}
			pr := &PathResult{ScenarioID: res.ID, DefinitionRef: res.DefinitionRef, PathID: p.ID, Status: st,
				Reason: p.Result.Reason, ExecutionVerified: res.ExecutionVerified}
			for i, c := range p.Candidates {
				if c.Result == nil {
					return nil, fmt.Errorf("report: path %s candidate %d has no result", where, i)
				}
				cs, err := value(c.Result.Value)
				if err != nil {
					return nil, fmt.Errorf("report: path %s candidate %d: %w", where, i, err)
				}
				if cs != "TRUE" {
					continue // only witnesses describe a reachable configuration
				}
				wt := witness{choices: map[string]any{}, inputs: map[string]map[string]any{}}
				if err := json.Unmarshal(c.Choices, &wt.choices); err != nil {
					return nil, fmt.Errorf("report: path %s candidate %d choices: %w", where, i, err)
				}
				var tr wireTrace
				if len(c.Trace) > 0 {
					if err := json.Unmarshal(c.Trace, &tr); err != nil {
						return nil, fmt.Errorf("report: path %s candidate %d trace: %w", where, i, err)
					}
				}
				for _, s := range tr.Steps {
					wt.inputs[s.Step] = s.ResolvedInputs
				}
				pr.witnesses = append(pr.witnesses, wt)
			}
			r.paths[res.ID+"|"+p.ID] = pr
		}
	}
	return r, nil
}

// value reads a result value: true, false or "UNKNOWN".
func value(raw json.RawMessage) (string, error) {
	switch strings.TrimSpace(string(raw)) {
	case "true":
		return "TRUE", nil
	case "false":
		return "FALSE", nil
	case `"UNKNOWN"`:
		return "UNKNOWN", nil
	}
	return "", fmt.Errorf("result value %s is not true, false or \"UNKNOWN\"", raw)
}

// Find returns the result for a path.
func (r *Report) Find(scenarioID, pathID string) (*PathResult, bool) {
	if r == nil {
		return nil, false
	}
	p, ok := r.paths[scenarioID+"|"+pathID]
	return p, ok
}

// DefinitionRef returns the engine's definition_ref for a scenario.
func (r *Report) DefinitionRef(id string) string {
	if r == nil {
		return ""
	}
	return r.results[id].definitionRef
}

// CheckDefinition fails when the report's result for def was computed from
// another definition file: its path ids and step bindings would not be the
// ones def describes. A scenario the report does not contain is not an
// error here; Find reports it.
func (r *Report) CheckDefinition(def *Definition) error {
	if r == nil || def == nil {
		return nil
	}
	s, ok := r.results[def.ID]
	if !ok {
		return nil
	}
	if s.fileSHA256 != def.SHA256 {
		got := s.fileSHA256
		if got == "" {
			got = "none"
		}
		return fmt.Errorf("the report's result for %s comes from another definition file (report scenario_file_sha256 %s, %s %s): run the engine with the same definitions", def.ID, got, def.File, def.SHA256)
	}
	return nil
}

// Statuses lists path statuses for one scenario.
func (r *Report) Statuses(scenarioID string) map[string]string {
	out := map[string]string{}
	if r == nil {
		return out
	}
	for _, p := range r.paths {
		if p.ScenarioID == scenarioID {
			out[p.PathID] = p.Status
		}
	}
	return out
}

// Binding is what a path's witnesses bind, read against the definition:
// the identities the path acts as (the start first, then the identities
// later steps act as, in step order), the observed objects its steps bind,
// the namespaces of the start and of the steps' requests (the start's
// first) and, per step id, the values of the step's selected request.
type Binding struct {
	Namespaces []string
	Subjects   []Subject
	Targets    []Target
	Steps      map[string]*Bound
}

// Step returns the request values bound for a step id.
func (b *Binding) Step(id string) *Bound {
	if b == nil {
		return nil
	}
	return b.Steps[id]
}

// Bind reads the witnesses against the path's definition. Only identifiers
// are copied out (kind, namespace, name, username, API group, resource,
// verb), each checked against Kubernetes naming rules, so request bodies,
// Secret data and tokens cannot reach a rule. A name is bound only when it
// names an observed object (one with a uid): a name the engine generated for
// an object the attacker would create says nothing about a real attack.
func (p *PathResult) Bind(def *Definition) *Binding {
	b := &Binding{Namespaces: []string{}, Subjects: []Subject{}, Targets: []Target{}, Steps: map[string]*Bound{}}
	if p == nil || def == nil {
		return b
	}
	path, ok := def.Path(p.PathID)
	if !ok {
		return b
	}
	subj := map[string]bool{}
	addSubject := func(s Subject, ok bool) {
		if ok && !subj[s.Username()] {
			subj[s.Username()] = true
			b.Subjects = append(b.Subjects, s)
		}
	}
	tgt := map[Target]bool{}
	start, others := "", map[string]bool{}
	acc := map[string]*boundAcc{}
	for _, w := range p.witnesses {
		e, _ := w.choices["entry"].(map[string]any)
		s, ok, ns := entrySubject(e)
		addSubject(s, ok)
		if start == "" {
			start = ns
		}
		for _, st := range path.Steps {
			act := def.Actions[st.Use]
			if act == nil {
				continue
			}
			for _, in := range act.IdentityInputs {
				if m, ok := w.inputs[st.ID][in].(map[string]any); ok {
					addSubject(identity(m))
				}
			}
			for _, t := range stepTargets(w.choices, st.ID) {
				if !tgt[t] {
					tgt[t] = true
					b.Targets = append(b.Targets, t)
				}
			}
			if act.Selected == nil {
				continue
			}
			a := acc[st.ID]
			if a == nil {
				a = &boundAcc{vals: map[string]map[string]bool{}}
				acc[st.ID] = a
			}
			sel := act.Selected
			for _, f := range [][2]string{{"api_group", sel.APIGroup}, {"resource", sel.Resource}, {"subresource", sel.Subresource},
				{"verb", sel.Verb}, {"namespace", sel.Namespace}, {"name", sel.Name}} {
				v, observed, ok := lookup(w.choices, st.ID, f[1])
				if !ok || v == "" {
					continue
				}
				switch f[0] {
				case "verb":
					ok = validVerb(v)
				case "name":
					ok = observed && validRef(v)
				default:
					ok = validRef(v)
				}
				if ok {
					a.add(f[0], v)
				}
			}
		}
	}
	for id, a := range acc {
		if bd := a.result(); bd != nil {
			b.Steps[id] = bd
			for _, ns := range bd.Namespaces {
				others[ns] = true
			}
		}
	}
	if start != "" {
		b.Namespaces = append(b.Namespaces, start)
		delete(others, start)
	}
	rest := make([]string, 0, len(others))
	for ns := range others {
		rest = append(rest, ns)
	}
	sort.Strings(rest)
	b.Namespaces = append(b.Namespaces, rest...)
	return b
}

// entrySubject reads the identity a path starts as and the start's
// namespace. The engine's entry is one of: execution (a container; its
// ServiceAccount is the identity its token carries), operator (an Identity)
// or control (a controller acting for a subject).
func entrySubject(e map[string]any) (Subject, bool, string) {
	if ex, ok := e["execution"].(map[string]any); ok {
		ns := ""
		// Every name read from the report is checked like this before it can
		// reach a rule or the model reading the IR.
		if pr, ok := ex["pod_ref"].(map[string]any); ok && validRef(str(pr["namespace"])) {
			ns = str(pr["namespace"])
		}
		if sa, ok := ex["serviceaccount_ref"].(map[string]any); ok {
			s, ok := refSubject(sa)
			return s, ok, ns
		}
		return Subject{}, false, ns
	}
	if op, ok := e["operator"].(map[string]any); ok {
		s, ok := identity(op)
		return s, ok, s.Namespace
	}
	if c, ok := e["control"].(map[string]any); ok {
		if sub, ok := c["subject"].(map[string]any); ok {
			s, ok := identity(sub)
			return s, ok, s.Namespace
		}
	}
	return Subject{}, false, ""
}

// identity reads an Identity row the way the engine authenticates it: its
// username, else the username of the credential it carries, else its
// resource_ref (a ServiceAccount or User). An identity taken on by
// impersonation is skipped: the audit event's user.username is then the
// impersonating user, not this one. Groups are never a username.
func identity(m map[string]any) (Subject, bool) {
	auth, _ := m["authentication"].(map[string]any)
	if str(auth["mode"]) == "IMPERSONATION" {
		return Subject{}, false
	}
	if u := str(m["username"]); u != "" {
		return userSubject(u)
	}
	if c, ok := auth["credential"].(map[string]any); ok && str(c["username"]) != "" {
		return userSubject(str(c["username"]))
	}
	rr, ok := m["resource_ref"].(map[string]any)
	if !ok {
		rr = m
	}
	return refSubject(rr)
}

func userSubject(u string) (Subject, bool) {
	if rest, ok := strings.CutPrefix(u, "system:serviceaccount:"); ok {
		ns, name, _ := strings.Cut(rest, ":")
		return refSubject(map[string]any{"kind": "ServiceAccount", "namespace": ns, "name": name})
	}
	if validUsername(u) {
		return Subject{Kind: "User", Name: u}, true
	}
	return Subject{}, false
}

func refSubject(r map[string]any) (Subject, bool) {
	kind, ns, name := str(r["kind"]), str(r["namespace"]), str(r["name"])
	switch kind {
	case "ServiceAccount":
		if ns != "" && name != "" && validRef(ns) && validRef(name) {
			return Subject{Kind: kind, Namespace: ns, Name: name}, true
		}
	case "User":
		return userSubject(name)
	}
	return Subject{}, false
}

// stepTargets reads the observed API objects a step's bindings hold: each
// <step>.<binding> value that is an object reference or a row with a
// resource_ref, and a proposal's target_ref.
func stepTargets(choices map[string]any, step string) []Target {
	keys := make([]string, 0)
	for k := range choices {
		if strings.HasPrefix(k, step+".") {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	var out []Target
	for _, k := range keys {
		m, ok := choices[k].(map[string]any)
		if !ok {
			continue
		}
		ref := m
		if r, ok := m["resource_ref"].(map[string]any); ok {
			ref = r
		} else if r, ok := m["target_ref"].(map[string]any); ok {
			ref = r
		}
		if t, ok := observedTarget(ref); ok {
			out = append(out, t)
		}
	}
	return out
}

// observedTarget accepts a reference to an object the snapshot holds: it
// has a uid and is a Kubernetes API object (KubeSeek's own kinds, such as
// host files, are not).
func observedTarget(r map[string]any) (Target, bool) {
	kind, ns, name := str(r["kind"]), str(r["namespace"]), str(r["name"])
	if str(r["uid"]) == "" || kind == "" || name == "" || !validKind(kind) || !validRef(ns) || !validRef(name) {
		return Target{}, false
	}
	if g, _, _ := strings.Cut(str(r["apiVersion"]), "/"); strings.HasSuffix(g, "kubeseek.io") {
		return Target{}, false
	}
	return Target{Kind: kind, Namespace: ns, Name: name}, true
}

// lookup resolves a request field of the definition ($bindings.<binding>.
// <path>) against a witness's <step>.<binding> choice. observed reports
// whether the value is a field of an observed object: a reference with a
// uid, or a proposal field equal to that of its observed target_ref.
func lookup(choices map[string]any, step, expr string) (val string, observed, ok bool) {
	rest, isBinding := strings.CutPrefix(expr, "$bindings.")
	if !isBinding {
		return "", false, false
	}
	parts := strings.Split(rest, ".")
	if len(parts) < 2 {
		return "", false, false
	}
	cur, _ := choices[step+"."+parts[0]].(map[string]any)
	for _, p := range parts[1 : len(parts)-1] {
		cur, _ = cur[p].(map[string]any)
	}
	if cur == nil {
		return "", false, false
	}
	leaf := parts[len(parts)-1]
	v, isStr := cur[leaf].(string)
	if !isStr {
		return "", false, false
	}
	if str(cur["uid"]) != "" {
		return v, true, true
	}
	if t, ok := cur["target_ref"].(map[string]any); ok && str(t["uid"]) != "" && str(t[leaf]) == v &&
		str(t["namespace"]) == str(cur["namespace"]) {
		return v, true, true
	}
	return v, false, true
}

func str(v any) string {
	s, _ := v.(string)
	return s
}

// validRef accepts Kubernetes object names, namespaces, resources and API
// groups (DNS-1123 subdomain characters; empty is allowed).
func validRef(s string) bool {
	if len(s) > 253 {
		return false
	}
	for _, r := range s {
		if !(r == '-' || r == '.' || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9')) {
			return false
		}
	}
	return true
}

func validKind(s string) bool {
	if len(s) > 63 {
		return false
	}
	for _, r := range s {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')) {
			return false
		}
	}
	return true
}

// validVerb accepts Kubernetes API verbs (get, create, escalate, ...).
func validVerb(s string) bool {
	if s == "" || len(s) > 32 {
		return false
	}
	for _, r := range s {
		if r < 'a' || r > 'z' {
			return false
		}
	}
	return true
}

// validUsername accepts usernames as the API server writes them in audit
// events (system:node:n1, alice@example.com).
func validUsername(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	for _, r := range s {
		if !(r == '-' || r == '.' || r == ':' || r == '_' || r == '@' || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')) {
			return false
		}
	}
	return true
}

type boundAcc struct{ vals map[string]map[string]bool }

func (b *boundAcc) add(k, v string) {
	if b.vals[k] == nil {
		b.vals[k] = map[string]bool{}
	}
	b.vals[k][v] = true
}

func (b *boundAcc) result() *Bound {
	get := func(k string) []string {
		var out []string
		for v := range b.vals[k] {
			out = append(out, v)
		}
		sort.Strings(out)
		return out
	}
	r := &Bound{APIGroups: get("api_group"), Resources: get("resource"), Subresources: get("subresource"), Verbs: get("verb"), Namespaces: get("namespace"), Names: get("name")}
	if len(r.APIGroups)+len(r.Resources)+len(r.Subresources)+len(r.Verbs)+len(r.Namespaces)+len(r.Names) == 0 {
		return nil
	}
	return r
}
