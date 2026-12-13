package engine

import (
	"fmt"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/kubeseek-project/kubeseek/contracts/wire"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
	"github.com/kubeseek-project/kubeseek/engine/internal/operators"
)

// Start capability gate: before enumerating the bindings of
// the first step, decide whether the start identity could pass the step's
// mandatory RBAC check for ANY request the step can form. The requests are
// enumerated statically from the action contract (literal fields and the
// action-proposal generator over the complete target domain). The RBAC
// test is an over-approximation (any namespace, resourceNames ignored), so
// a gate rejection is a proof that every candidate of that identity fails
// the mandatory check.

type rbacTriple struct{ Verb, Group, Resource, Sub string }

type startGate struct {
	applicable bool
	entryInput string // entry input that is the RBAC subject
	triples    []rbacTriple
	reason     string // why the gate does not apply
}

func (e *pathEval) gateSpec() *startGate {
	if e.gate != nil {
		return e.gate
	}
	e.gate = e.computeGate()
	return e.gate
}

func refName(v any, prefix string) (string, bool) {
	s, ok := v.(string)
	if !ok || !strings.HasPrefix(s, prefix) {
		return "", false
	}
	rest := strings.TrimPrefix(s, prefix)
	if strings.Contains(rest, ".") {
		return "", false
	}
	return rest, true
}

// isRBACCheck: a check whose failure is a mandatory RBAC denial.
func isRBACCheck(c map[string]any) bool {
	return c["check"] == "rbac.allowed" || c["check"] == "authorization.allowed" || c["check"] == "rbac.request_chain_allowed" || c["check"] == "rbac.impersonation_allowed" || c["check"] == "csr.issuance_allowed" ||
		c["check"] == "discovery.target_known"
}

// csrTriples: issuing a client certificate starts with creating the
// CertificateSigningRequest, whoever approves it.
var csrTriples = []rbacTriple{{"create", "certificates.k8s.io", "certificatesigningrequests", ""}}

// impersonationTriples are the request shapes that grant impersonation:
// any of them is needed to impersonate a user, group, ServiceAccount, UID
// or extra field.
var impersonationTriples = []rbacTriple{
	{"impersonate", "", "users", ""}, {"impersonate", "", "groups", ""}, {"impersonate", "", "serviceaccounts", ""},
	{"impersonate", "authentication.k8s.io", "userextras", ""}, {"impersonate", "authentication.k8s.io", "uids", ""},
}

// gatePair is one (subject input, request) a mandatory RBAC check decides
// in the step's before state.
type gatePair struct {
	input, request string
	subject        any          // a constant subject (input == "")
	triples        []rbacTriple // fixed request shapes (impersonation)
	// queryBinding: the discovery target binding whose rows are the
	// requests (discovery.target_known; their shapes: queryTriples)
	queryBinding string
}

// constSubject returns a literal subject with $context.cluster_id
// resolved, or nil when the subject references anything else.
func constSubject(v any, cid string) any {
	switch x := v.(type) {
	case string:
		if x == "$context.cluster_id" {
			return cid
		}
		if strings.HasPrefix(x, "$") {
			return nil
		}
		return x
	case map[string]any:
		out := map[string]any{}
		for k, e := range x {
			r := constSubject(e, cid)
			if r == nil && e != nil {
				return nil
			}
			out[k] = r
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			r := constSubject(e, cid)
			if r == nil && e != nil {
				return nil
			}
			out[i] = r
		}
		return out
	}
	return v
}

// gatePairs returns the pairs of a mandatory RBAC check. For a request
// chain only the first Kubernetes API request is decided in the before
// state (later ones follow the chain's intermediate states).
func gatePairs(chk map[string]any, reqs map[string]any, cid string) []gatePair {
	cw, _ := chk["with"].(map[string]any)
	if chk["check"] == "csr.issuance_allowed" {
		if cw["state"] != "$states.before" {
			return nil
		}
		in, ok := refName(cw["actor"], "$inputs.")
		if !ok {
			return nil
		}
		return []gatePair{{input: in, triples: csrTriples}}
	}
	if chk["check"] == "discovery.target_known" {
		// a permission query (method API_QUERY) is decided by
		// rbac.allowed of the actor for the query request, in an ALL with the
		// identity's usability and the API server's reachability
		if cw["state"] != "$states.before" {
			return nil
		}
		in, ok := refName(cw["actor"], "$inputs.")
		tb, ok2 := refName(cw["target"], "$bindings.")
		if !ok || !ok2 {
			return nil
		}
		return []gatePair{{input: in, queryBinding: tb}}
	}
	if chk["check"] == "rbac.impersonation_allowed" {
		if cw["state"] != "$states.before" {
			return nil
		}
		in, ok := refName(cw["subject"], "$inputs.")
		if !ok {
			return nil
		}
		return []gatePair{{input: in, triples: impersonationTriples}}
	}
	if chk["check"] == "rbac.allowed" || chk["check"] == "authorization.allowed" {
		if cw["state"] != "$states.before" {
			return nil
		}
		rn, ok2 := refName(cw["request"], "$requests.")
		if !ok2 {
			return nil
		}
		subjKey := "subject"
		if chk["check"] == "authorization.allowed" {
			subjKey = "actor" // authorization.allowed is rbac.allowed of the actor
		}
		if in, ok := refName(cw[subjKey], "$inputs."); ok {
			return []gatePair{{input: in, request: rn}}
		}
		if m, ok := cw[subjKey].(map[string]any); ok {
			if s := constSubject(m, cid); s != nil {
				return []gatePair{{request: rn, subject: s}}
			}
		}
		return nil
	}
	if cw["before_state"] != "$states.before" {
		return nil
	}
	list, _ := cw["requests"].([]any)
	if len(list) == 0 {
		return nil
	}
	rn, ok := refName(list[0], "$requests.")
	if !ok {
		return nil
	}
	req, _ := reqs[rn].(map[string]any)
	if t, ok := req["transport"].(string); ok && t != "KUBERNETES_API" {
		return nil
	}
	in, ok := refName(req["subject"], "$inputs.")
	if !ok {
		return nil
	}
	return []gatePair{{input: in, request: rn}}
}

func (e *pathEval) computeGate() *startGate {
	no := func(r string) *startGate { return &startGate{reason: r} }
	steps, _ := e.path.Doc["steps"].([]any)
	if len(steps) == 0 {
		return no("no_steps")
	}
	step, _ := steps[0].(map[string]any)
	with, _ := step["with"].(map[string]any)
	if with["state"] != "$states.current" {
		return no("first_step_state_not_observed")
	}
	actions, _ := e.def.Doc["actions"].(map[string]any)
	use, _ := step["use"].(string)
	doc, _ := actions[use].(map[string]any)
	states, _ := doc["states"].(map[string]any)
	before, _ := states["before"].(map[string]any)
	if before["from"] != "$inputs.state" {
		return no("before_state_not_input")
	}
	checks, _ := doc["checks"].(map[string]any)
	var mandatory []map[string]any
	var walk func(expr any)
	walk = func(expr any) {
		m, ok := expr.(map[string]any)
		if !ok {
			return
		}
		switch {
		case m["all"] != nil:
			for _, x := range m["all"].([]any) {
				walk(x)
			}
		case m["result"] != nil:
			if c, ok := checks[m["result"].(string)].(map[string]any); ok && isRBACCheck(c) {
				mandatory = append(mandatory, c)
			}
		case isRBACCheck(m):
			mandatory = append(mandatory, m)
		}
	}
	walk(doc["requires"])
	bindings, _ := doc["bindings"].(map[string]any)
	reqs, _ := doc["requests"].(map[string]any)
	for _, chk := range mandatory {
		for _, gp := range gatePairs(chk, reqs, e.oc.Snapshot.ClusterID) {
			if gp.input == "" {
				continue // constant subjects are decided by the step gate
			}
			entryName, ok := refName(with[gp.input], "$entry.")
			if !ok {
				continue
			}
			req, _ := reqs[gp.request].(map[string]any)
			triples, why := gp.triples, ""
			switch {
			case gp.queryBinding != "" && e.opt.NoQueryGate:
				continue
			case gp.queryBinding != "":
				qb, _ := bindings[gp.queryBinding].(map[string]any)
				triples, why = e.queryTriples(qb)
			case triples == nil:
				triples, why = e.requestTriples(req, bindings)
			}
			if why != "" {
				continue
			}
			return &startGate{applicable: true, entryInput: entryName, triples: triples}
		}
	}
	return no("no_statically_enumerable_mandatory_rbac_check")
}

// methodShapes are the (verb, subresource) a request candidate of a method
// group may choose for its verb field, by the Kubernetes operation the
// field names. Sub applies only when the request's subresource is
// itself a candidate field. Unlisted fields are any verb.
var methodShapes = map[string][]rbacTriple{
	"pod_verb":          {{Verb: "patch"}, {Verb: "update"}},
	"status_verb":       {{Verb: "patch", Sub: "status"}, {Verb: "update", Sub: "status"}},
	"policy_verb":       {{Verb: "create"}, {Verb: "update"}, {Verb: "patch"}},
	"registration_verb": {{Verb: "create"}, {Verb: "update"}, {Verb: "patch"}},
	"removal_verb":      {{Verb: "delete"}, {Verb: "deletecollection"}, {Verb: "create", Sub: "eviction"}},
}

// requestTriples enumerates (verb, group, resource, subresource) of a
// request whose fields are literals or proposal fields.
func (e *pathEval) requestTriples(req map[string]any, bindings map[string]any) ([]rbacTriple, string) {
	fields := []string{"verb", "api_group", "resource", "subresource"}
	if req == nil {
		return nil, "request_undefined"
	}
	proposalBinding := ""
	methodVerb, methodSub := "", false
	wild := map[string]bool{} // fields over-approximated as any value
	for _, f := range fields {
		v, ok := req[f]
		if !ok {
			if f == "subresource" || f == "api_group" {
				continue
			}
			return nil, "field_missing:" + f
		}
		s, isStr := v.(string)
		if !isStr {
			return nil, "field_not_string:" + f
		}
		if !strings.HasPrefix(s, "$") {
			continue
		}
		parts := strings.Split(strings.TrimPrefix(s, "$"), ".")
		if len(parts) == 3 && parts[0] == "bindings" && (f == "verb" || f == "subresource") {
			if pb, _ := bindings[parts[1]].(map[string]any); pb["from"] == "facts.method_request_candidates" {
				if f == "verb" {
					methodVerb = parts[2]
				} else {
					methodSub = true
				}
				continue
			}
		}
		enumerable := len(parts) == 3 && parts[0] == "bindings" && parts[2] == f
		if enumerable {
			pb, _ := bindings[parts[1]].(map[string]any)
			enumerable = pb["from"] == "context.action_proposals"
		}
		if !enumerable || (proposalBinding != "" && proposalBinding != parts[1]) {
			wild[f] = true // a value the gate cannot enumerate: any value
			continue
		}
		proposalBinding = parts[1]
	}
	lit := func(f string) string {
		if wild[f] {
			return operators.Wildcard
		}
		s, _ := req[f].(string)
		return s
	}
	// a request that declares its allowed verbs bounds an open verb field
	if allowed, ok := req["allowed_verbs"].([]any); ok && len(allowed) > 0 && (wild["verb"] || proposalBinding != "" && strings.HasPrefix(str(req["verb"]), "$bindings."+proposalBinding+".")) {
		var out []rbacTriple
		for _, v := range allowed {
			vs, isStr := v.(string)
			if !isStr {
				out = nil
				break
			}
			out = append(out, rbacTriple{vs, lit("api_group"), lit("resource"), lit("subresource")})
		}
		if out != nil {
			if proposalBinding != "" {
				// other proposal fields stay open
				for i := range out {
					for _, f := range []string{"api_group", "resource", "subresource"} {
						if strings.HasPrefix(str(req[f]), "$bindings."+proposalBinding+".") {
							switch f {
							case "api_group":
								out[i].Group = operators.Wildcard
							case "resource":
								out[i].Resource = operators.Wildcard
							case "subresource":
								out[i].Sub = operators.Wildcard
							}
						}
					}
				}
			}
			return out, ""
		}
	}
	if methodVerb != "" || methodSub {
		shapes, known := methodShapes[methodVerb]
		if !known {
			shapes = []rbacTriple{{Verb: operators.Wildcard, Sub: operators.Wildcard}}
		}
		var out []rbacTriple
		for _, sh := range shapes {
			t := rbacTriple{sh.Verb, lit("api_group"), lit("resource"), lit("subresource")}
			if methodVerb == "" {
				t.Verb = lit("verb")
			}
			if methodSub {
				t.Sub = sh.Sub
			}
			out = append(out, t)
		}
		return out, ""
	}
	if proposalBinding == "" {
		return []rbacTriple{{lit("verb"), lit("api_group"), lit("resource"), lit("subresource")}}, ""
	}
	if triples, why := e.proposalTriples(req, bindings, proposalBinding, lit); why == "" {
		return triples, ""
	}
	// the proposal domain is not enumerable: its fields are any value too
	any := func(f string) string {
		if s, _ := req[f].(string); strings.HasPrefix(s, "$bindings."+proposalBinding+".") {
			return operators.Wildcard
		}
		return lit(f)
	}
	return []rbacTriple{{any("verb"), any("api_group"), any("resource"), any("subresource")}}, ""
}

// queryTriples enumerates the request shapes of a discovery target
// binding over the observed state when every row is a permission query
// (method API_QUERY: the row is the API request). The domain must be
// complete and not empty (an empty target domain is not an RBAC denial); a
// `where` filter only keeps a subset of these shapes.
func (e *pathEval) queryTriples(decl map[string]any) ([]rbacTriple, string) {
	if decl == nil || (decl["state"] != nil && decl["state"] != "before") || decl["select"] == "ALL" {
		return nil, "query_binding_not_enumerable"
	}
	from, _ := decl["from"].(string)
	res := e.produce(e.currentState(), nil, from, map[string]any{})
	if !res.Complete || len(res.Rows) == 0 {
		return nil, "query_domain_not_enumerable"
	}
	seen := map[rbacTriple]bool{}
	var out []rbacTriple
	for _, r := range res.Rows {
		if r["method"] != "API_QUERY" {
			return nil, "discovery_method_not_api_query"
		}
		verb, vok := r["verb"].(string)
		group, gok := r["api_group"].(string)
		resource, rok := r["resource"].(string)
		sub, _ := r["subresource"].(string)
		if !vok || !gok || !rok || verb == "" || resource == "" {
			return nil, "query_request_not_enumerable"
		}
		tr := rbacTriple{verb, group, resource, sub}
		if !seen[tr] {
			seen[tr] = true
			out = append(out, tr)
		}
	}
	return out, ""
}

// proposalTriples enumerates the request shapes of an action-proposal
// binding over its complete target domain.
func (e *pathEval) proposalTriples(req map[string]any, bindings map[string]any, proposalBinding string, lit func(string) string) ([]rbacTriple, string) {
	pb, _ := bindings[proposalBinding].(map[string]any)
	if pb["from"] != "context.action_proposals" || (pb["state"] != nil && pb["state"] != "before") {
		return nil, "binding_not_action_proposals"
	}
	action, targetBinding := "", ""
	for _, w := range pb["where"].([]any) {
		wm, _ := w.(map[string]any)
		switch wm["field"] {
		case "action":
			action, _ = wm["eq"].(string)
		case "target_ref":
			s, _ := wm["eq"].(string)
			parts := strings.Split(strings.TrimPrefix(s, "$"), ".")
			if len(parts) == 3 && parts[0] == "bindings" && parts[2] == "resource_ref" {
				targetBinding = parts[1]
			}
		default:
			return nil, "proposal_filter_not_enumerable"
		}
	}
	tb, _ := bindings[targetBinding].(map[string]any)
	if action == "" || tb == nil || tb["where"] != nil || (tb["state"] != nil && tb["state"] != "before") {
		return nil, "target_domain_not_enumerable"
	}
	from, _ := tb["from"].(string)
	st := e.currentState()
	targets := e.produce(st, nil, from, map[string]any{})
	if !targets.Complete {
		return nil, "target_domain_incomplete"
	}
	seen := map[rbacTriple]bool{}
	var out []rbacTriple
	for _, t := range targets.Rows {
		ref, _ := t["resource_ref"].(map[string]any)
		// request shapes only: parameters are ignored (over-approximation)
		props := e.produce(st, nil, "context.action_proposals", map[string]any{"action": action, "target_ref": ref, "$request_shapes": true})
		if !props.Complete {
			return nil, "proposal_domain_incomplete"
		}
		for _, p := range props.Rows {
			get := func(f string) string {
				if strings.HasPrefix(str(req[f]), "$bindings."+proposalBinding+".") {
					if v, ok := p[f].(string); ok {
						return v
					}
					return operators.Wildcard // a shape the proposal leaves open
				}
				return lit(f)
			}
			tr := rbacTriple{get("verb"), get("api_group"), get("resource"), get("subresource")}
			if !seen[tr] {
				seen[tr] = true
				out = append(out, tr)
			}
		}
	}
	return out, ""
}

// startRefutation returns a decisive rejection when the start identity of
// the candidate cannot hold any request of the first step's mandatory RBAC
// check, or nil.
func (c *candidateRun) startRefutation() *evaluate.Result {
	g := c.e.gateSpec()
	if !g.applicable {
		return nil
	}
	row, ok := c.entry().(map[string]any)
	if !ok {
		return nil
	}
	subj, ok := operators.SubjectOf(row[g.entryInput])
	if !ok {
		return nil
	}
	view := operators.ViewOf(c.e.oc, c.e.currentState())
	if !view.Complete {
		return nil
	}
	var tried []any
	for _, t := range g.triples {
		if view.AllowsAnywhere(subj, t.Verb, t.Group, t.Resource, t.Sub) {
			return nil
		}
		// another authorizer (Node, Webhook, ...) may allow what
		// RBAC denies: no decisive refutation
		if may, _ := operators.NonRBACMayAllow(c.e.oc, subj, t.Verb, t.Group, t.Resource, t.Sub); may {
			return nil
		}
		tried = append(tried, tern(t.Verb == "", "*", t.Verb)+" "+t.Group+"/"+t.Resource+tern(t.Sub != "", "/"+t.Sub, ""))
	}
	if tried == nil {
		tried = []any{}
	}
	return evaluate.Decided(false, "start_capability_not_held", map[string]any{
		"subject": subj.User, "requests": tried, "basis": "RBAC_ANY_NAMESPACE_ANY_NAME_OVERAPPROXIMATION",
	})
}

func tern(c bool, a, b string) string {
	if c {
		return a
	}
	return b
}

// stepGate generalizes the start gate to any step: the step's mandatory
// RBAC check whose subject is a step input and whose request fields are
// literals or action-proposal fields. It is evaluated against the step's
// own before state, before any binding of the step is expanded.
type stepGate struct {
	applicable bool
	// prunable: the request of a mandatory RBAC check is known (its shapes
	// need not be enumerable) so binding rows can be refuted one by one
	prunable bool
	input    string
	triples  []rbacTriple
	// for row pruning: the request and the proposal binding it reads
	reqName         string
	proposalBinding string
	// constSubject is the literal subject of the check (input == "")
	constSubject any
}

// subjectValue is the RBAC subject the gate decides for this step.
func (g *stepGate) subjectValue(s *actionScope) any {
	if g.constSubject != nil {
		return g.constSubject
	}
	return s.inputValue(g.input)
}

func (e *pathEval) stepGateFor(action string) *stepGate {
	if e.stepGates == nil {
		e.stepGates = map[string]*stepGate{}
	}
	if g, ok := e.stepGates[action]; ok {
		return g
	}
	g := &stepGate{}
	e.stepGates[action] = g
	actions, _ := e.def.Doc["actions"].(map[string]any)
	doc, _ := actions[action].(map[string]any)
	states, _ := doc["states"].(map[string]any)
	before, _ := states["before"].(map[string]any)
	if before["from"] != "$inputs.state" {
		return g
	}
	checks, _ := doc["checks"].(map[string]any)
	var mandatory []map[string]any
	var walk func(expr any)
	walk = func(expr any) {
		m, ok := expr.(map[string]any)
		if !ok {
			return
		}
		switch {
		case m["all"] != nil:
			for _, x := range m["all"].([]any) {
				walk(x)
			}
		case m["result"] != nil:
			if c, ok := checks[m["result"].(string)].(map[string]any); ok && isRBACCheck(c) {
				mandatory = append(mandatory, c)
			}
		case isRBACCheck(m):
			mandatory = append(mandatory, m)
		}
	}
	walk(doc["requires"])
	bindings, _ := doc["bindings"].(map[string]any)
	reqs, _ := doc["requests"].(map[string]any)
	for _, chk := range mandatory {
		for _, gp := range gatePairs(chk, reqs, e.oc.Snapshot.ClusterID) {
			if gp.queryBinding != "" {
				// a step's before state may be hypothetical: its query rows
				// are not the observed ones queryTriples reads
				continue
			}
			req, _ := reqs[gp.request].(map[string]any)
			triples, why := gp.triples, ""
			if triples == nil {
				triples, why = e.requestTriples(req, bindings)
			}
			if why != "" {
				if !g.prunable && req != nil {
					g.prunable, g.input, g.constSubject = true, gp.input, gp.subject
					g.reqName, g.proposalBinding = gp.request, proposalBindingOf(req)
				}
				continue
			}
			g.applicable, g.prunable, g.input, g.triples = true, true, gp.input, triples
			g.constSubject = gp.subject
			g.reqName = gp.request
			g.proposalBinding = proposalBindingOf(req)
			return g
		}
	}
	return g
}

// stepRefutation decides the step F when its input identity cannot hold
// any request of the mandatory RBAC check in the step's before state.
func (s *actionScope) stepRefutation() *evaluate.Result {
	g := s.c.e.stepGateFor(s.action)
	if !g.applicable {
		return nil
	}
	subj, ok := operators.SubjectOf(g.subjectValue(s))
	if !ok {
		return nil
	}
	st, ok := s.states["before"].(StateRef)
	if !ok {
		return nil
	}
	view := operators.ViewOf(s.c.e.oc, st)
	if !view.Complete || len(view.Unresolved) > 0 {
		return nil
	}
	var tried []any
	for _, t := range g.triples {
		if view.AllowsAnywhere(subj, t.Verb, t.Group, t.Resource, t.Sub) {
			return nil
		}
		if may, _ := operators.NonRBACMayAllow(s.c.e.oc, subj, t.Verb, t.Group, t.Resource, t.Sub); may {
			return nil
		}
		tried = append(tried, tern(t.Verb == "", "*", t.Verb)+" "+t.Group+"/"+t.Resource+tern(t.Sub != "", "/"+t.Sub, ""))
	}
	if tried == nil {
		tried = []any{}
	}
	return evaluate.Decided(false, "step_capability_not_held", map[string]any{
		"subject": subj.User, "requests": tried, "basis": "RBAC_ANY_NAMESPACE_ANY_NAME_OVERAPPROXIMATION"})
}

// rbacRequest forms a request for an RBAC decision only: the fields RBAC
// reads, without the request fingerprint (speculative row pruning).
func (s *actionScope) rbacRequest(decl any) any {
	dm, ok := decl.(map[string]any)
	if !ok || dm["copy_of"] == nil {
		return s.resolve(decl)
	}
	base, ok := s.resolve(dm["copy_of"]).(map[string]any)
	if !ok {
		return missing("$requests", "copy_of_unresolved")
	}
	out := make(map[string]any, len(base))
	for k, v := range base {
		out[k] = v
	}
	if ov, ok := dm["overrides"].(map[string]any); ok {
		for _, k := range sortedKeys(ov) {
			setOverride(out, k, s.resolve(ov[k]))
		}
	}
	return out
}

// namespacePrefilter (index-based candidate generation): when the
// step's mandatory RBAC request takes its namespace from a field of binding
// `name`, a row whose namespace holds no grant of the subject that may
// match a request shape of the step (and the subject has no matching
// cluster-wide grant, no other authorizer may allow) is denied for every
// request it can form, so it is not made a candidate. The subject's
// namespaces come from the principal index; rows are bucketed by
// namespace once per row set, so a state's work is proportional to the
// rows of its own namespaces.
func (s *actionScope) namespacePrefilter(name string, rows []map[string]any) []map[string]any {
	g := s.c.e.stepGateFor(s.action)
	if !g.prunable || g.reqName == "" || len(rows) == 0 {
		return rows
	}
	decl, _ := s.reqDecl[g.reqName].(map[string]any)
	nsRef, _ := decl["namespace"].(string)
	prefix := "$bindings." + name + "."
	if !strings.HasPrefix(nsRef, prefix) {
		return rows
	}
	path := strings.Split(strings.TrimPrefix(nsRef, prefix), ".")
	st, ok := s.states["before"].(StateRef)
	if !ok {
		return rows
	}
	subj, ok := operators.SubjectOf(g.subjectValue(s))
	if !ok {
		return rows
	}
	shapes := [][4]string{{operators.Wildcard, operators.Wildcard, operators.Wildcard, operators.Wildcard}}
	if g.applicable && len(g.triples) > 0 {
		shapes = nil
		for _, t := range g.triples {
			shapes = append(shapes, [4]string{t.Verb, t.Group, t.Resource, t.Sub})
		}
	}
	set, cluster, ok := operators.NamespacesAllowing(s.c.e.oc, st, subj, shapes)
	if graphDebug {
		debugMu.Lock()
		prefilterStats[fmt.Sprintf("ok=%v cluster=%v applicable=%v shapes=%v", ok, cluster, g.applicable, len(shapes))]++
		debugMu.Unlock()
	}
	if !ok || cluster {
		return rows
	}
	buckets := s.c.e.nsBuckets(rows, path)
	var idx []int
	for ns, is := range buckets {
		if ns == "\x00" || set[ns] {
			idx = append(idx, is...)
		}
	}
	sort.Ints(idx)
	kept := make([]map[string]any, len(idx))
	for i, j := range idx {
		kept[i] = rows[j]
	}
	s.c.e.pruned += len(rows) - len(kept)
	return kept
}

// rowIndex is the request-to-principal index of one row set of an
// ancestor binding: the RBAC requests each row's proposals form (they do
// not depend on the subject), which rows must always be kept, and which
// rows a binding naming each principal may allow.
type rowIndex struct {
	rows    []map[string]any
	keep    []bool
	shapes  [][4]string
	grants  map[string][]int
	usable  bool
	reason  string
	nRows   int
	nShapes int
}

// indexPrefilter (index-based candidate generation) keeps, of the
// rows of an ancestor binding of the step's proposal binding, only those
// some request of which an RBAC binding naming the subject may allow (and
// rows whose proposals or requests are not fully known). The other rows are
// denied for every request they can form: rowRefutedVia would refute each
// of them. The index is built once per row set and before state; a state's
// work is then proportional to the rows its principals may act on.
func (s *actionScope) indexPrefilter(name string, rows []map[string]any) []map[string]any {
	if len(rows) == 0 || !s.proposalAncestor(name) {
		return rows
	}
	st, ok := s.states["before"].(StateRef)
	if !ok {
		return rows
	}
	g := s.c.e.stepGateFor(s.action)
	subj, ok := operators.SubjectOf(g.subjectValue(s))
	if !ok || operators.InSystemMasters(subj) {
		return rows
	}
	ix := s.rowIndexFor(name, rows, st)
	if ix == nil || !ix.usable {
		return rows
	}
	for _, sh := range ix.shapes {
		if may, _ := operators.NonRBACMayAllow(s.c.e.oc, subj, sh[0], sh[1], sh[2], sh[3]); may {
			return rows
		}
	}
	allow := make([]bool, len(rows))
	for _, p := range operators.SubjectPrincipals(subj) {
		for _, j := range ix.grants[p] {
			allow[j] = true
		}
	}
	kept := make([]map[string]any, 0, len(rows))
	for j, r := range rows {
		if allow[j] || ix.keep[j] {
			kept = append(kept, r)
		}
	}
	s.c.e.pruned += len(rows) - len(kept)
	return kept
}

// rowIndexFor builds (or reuses) the index of a row set.
func (s *actionScope) rowIndexFor(name string, rows []map[string]any, st StateRef) *rowIndex {
	g := s.c.e.stepGateFor(s.action)
	ix := &rowIndex{rows: rows, keep: make([]bool, len(rows))}
	pdecl, _ := s.bindingDecl[g.proposalBinding].(map[string]any)
	decl, reason := s.indexRequest(name, g, pdecl)
	if reason != "" {
		ix.reason = reason
		return ix
	}
	saved := s.c.trackers
	s.c.trackers = nil
	defer func() { s.c.trackers = saved }()
	// a binding without a filter has the same rows for every lineage of a
	// before state; a filtered one is keyed by the identity of its row set.
	// The action inputs the proposal generator reads are part of every row's
	// proposals, so they are part of the key
	inKey := s.action + "/" + name + "/" + st.ID + "/" + s.generatorInputKey(pdecl)
	key := inKey + "/" + strconv.Itoa(len(rows))
	filtered := false
	if bd, _ := s.bindingDecl[name].(map[string]any); bd["where"] != nil || bd["from"] == "context.action_proposals" || bd["from"] == "context.workload_requests" {
		filtered = true
	}
	// a filtered row set of an observed state is indexed row by row: its
	// rows are the cached source rows, so a row met by another
	// lineage's row set is not indexed again
	byRow := filtered && !st.Hypothetical
	if filtered && !byRow {
		key += "/" + strconv.FormatUint(uint64(reflect.ValueOf(rows).Pointer()), 16)
	}
	if ix, ok := s.c.e.rowIndexes[key]; ok && !byRow {
		return ix
	}
	if !byRow {
		defer func() {
			if s.c.e.rowIndexes == nil || len(s.c.e.rowIndexes) > 1024 {
				s.c.e.rowIndexes = map[string]*rowIndex{}
			}
			s.c.e.rowIndexes[key] = ix
		}()
	}
	from, _ := pdecl["from"].(string)
	where, _ := pdecl["where"].([]any)
	// requestsOf: the RBAC requests of one row's proposals; keep when they
	// are not fully known (the requests formed before that still count)
	requestsOf := func(row map[string]any) (reqs []operators.Request, keep bool) {
		tmp := *s
		tmp.bindings = map[string]any{name: row}
		tmp.requests = map[string]any{}
		tmp.inProgress = map[string]bool{}
		tmp.shapeOnly = !s.c.e.opt.NoShapeOnly
		res := s.c.e.produce(st, nil, from, hintsOf(pdecl, &tmp))
		if !res.Complete {
			return nil, true
		}
		for _, p := range res.Rows {
			if len(where) > 0 {
				match, unresolved := matchWhere(p, where, &tmp)
				if unresolved != "" {
					return reqs, true
				}
				if !match {
					continue
				}
			}
			tmp.bindings[g.proposalBinding] = p
			tmp.requests = map[string]any{}
			r := tmp.rbacRequest(decl)
			if operators.HasMissing(r) {
				return reqs, true
			}
			req, ok := operators.RequestOf(r)
			if !ok {
				return reqs, true
			}
			reqs = append(reqs, req)
		}
		return reqs, false
	}
	if byRow {
		return s.rowIndexByRow(inKey, rows, st, ix, requestsOf)
	}
	reqs := make([][]operators.Request, len(rows))
	shapes := map[[4]string]bool{}
	for j, row := range rows {
		reqs[j], ix.keep[j] = requestsOf(row)
		for _, req := range reqs[j] {
			shapes[[4]string{req.Verb, req.APIGroup, req.Resource, req.Subresource}] = true
		}
	}
	grants, ok := operators.RowGrantIndex(s.c.e.oc, st, reqs)
	if !ok {
		ix.reason = "rbac_view_undecided"
		return ix
	}
	for sh := range shapes {
		ix.shapes = append(ix.shapes, sh)
	}
	ix.grants, ix.usable, ix.nRows, ix.nShapes = grants, true, len(rows), len(shapes)
	return ix
}

// generatorInputKey digests the action inputs the proposal generator of
// pdecl reads (the hints hintsOf takes from the inputs: the generator
// inputs, the schedule and the operator). Resolving them binds what they
// refer to, as building the row requests does (with the read trackers
// off).
func (s *actionScope) generatorInputKey(pdecl map[string]any) string {
	if s.pathLevel {
		return ""
	}
	declared, _ := s.doc["inputs"].(map[string]any)
	var ins []string
	switch from, _ := pdecl["from"].(string); from {
	case "context.action_proposals":
		if _, ok := declared["schedule"]; ok {
			ins = append(ins, "schedule")
		}
		action := ""
		where, _ := pdecl["where"].([]any)
		for _, w := range where {
			wm, _ := w.(map[string]any)
			if wm["field"] == "action" {
				action, _ = wm["eq"].(string)
			}
		}
		for _, in := range facts.GeneratorInputs(action) {
			if !s.c.e.opt.NoShapeOnly && slices.Contains(facts.GeneratorBodyInputs(action), in) {
				continue // shape-only: the index forms requests only
			}
			if _, ok := declared[in]; ok && in != "schedule" {
				ins = append(ins, in)
			}
		}
	case "context.workload_requests":
		if _, ok := declared["operator"]; ok {
			ins = append(ins, "operator")
		}
	}
	var b strings.Builder
	for _, in := range ins {
		switch v := s.inputValue(in).(type) {
		case nil, operators.Missing, emptyDomain:
			b.WriteString(in + "=$unresolved;")
		case map[string]any:
			if in == "changed_subject" {
				// the generator sees the subject's reference only (hintsOf)
				b.WriteString(in + "=" + s.c.e.digestOf(map[string]any{"resource_ref": v["resource_ref"]}) + ";")
				continue
			}
			b.WriteString(in + "=" + s.c.e.digestOf(v) + ";")
		default:
			b.WriteString(in + "=" + s.c.e.digestOf(v) + ";")
		}
	}
	return b.String()
}

// indexRequest checks that the proposals and the request of the step gate
// read only the row and the proposal (then the index is the same for every
// lineage of a before state with the same generator inputs) and returns the
// request the index matches (the RBAC fields, or the copy).
func (s *actionScope) indexRequest(name string, g *stepGate, pdecl map[string]any) (any, string) {
	ck := s.action + "/" + name
	if r, ok := s.c.e.rowStatic[ck]; ok {
		return r.decl, r.reason
	}
	decl, reason := s.indexRequestOf(name, g, pdecl)
	if s.c.e.rowStatic == nil {
		s.c.e.rowStatic = map[string]rowStatic{}
	}
	s.c.e.rowStatic[ck] = rowStatic{decl: decl, reason: reason}
	return decl, reason
}

type rowStatic struct {
	decl   any
	reason string
}

func (s *actionScope) indexRequestOf(name string, g *stepGate, pdecl map[string]any) (any, string) {
	praw := s.c.e.canonOf(s.action+"/binding/"+g.proposalBinding, pdecl)
	// the proposals and the request may read only the row and the proposal:
	// then the index is the same for every lineage of this before state
	for _, k := range sortedKeys(s.bindingDecl) {
		if k != name && k != g.proposalBinding && (strings.Contains(praw, "$bindings."+k+".") || strings.Contains(praw, "\"$bindings."+k+"\"")) {
			return nil, "proposal_reads_other_binding"
		}
	}
	if strings.Contains(praw, "$inputs.") || strings.Contains(praw, "$requests.") || strings.Contains(praw, "$states.after") {
		return nil, "proposal_reads_lineage"
	}
	decl := s.reqDecl[g.reqName]
	full, _ := decl.(map[string]any)
	if full == nil {
		return nil, "request_not_declared"
	}
	if full["copy_of"] == nil {
		slim := map[string]any{}
		for _, f := range []string{"verb", "api_group", "resource", "subresource", "namespace", "name", "path"} {
			if v, ok := full[f]; ok {
				slim[f] = v
			}
		}
		decl = slim
	} else if ov, _ := full["overrides"].(map[string]any); len(ov) > 1 || (len(ov) == 1 && ov["subject"] == nil) {
		return nil, "request_overrides_other_fields"
	}
	draw := string(wire.MustCanonical(decl))
	for _, k := range sortedKeys(s.bindingDecl) {
		if k != name && k != g.proposalBinding && (strings.Contains(draw, "$bindings."+k+".") || strings.Contains(draw, "\"$bindings."+k+"\"")) {
			return nil, "request_reads_other_binding"
		}
	}
	if full["copy_of"] == nil && (strings.Contains(draw, "$inputs.") || strings.Contains(draw, "$requests.") || strings.Contains(draw, "$states.")) {
		return nil, "request_reads_lineage"
	}
	return decl, ""
}

// rowGrant is one row's part of a row index: the shapes of its requests,
// whether it must be kept, and the principals a binding naming which may
// allow one of its requests. A row's part depends only on the row and the
// before state (RowGrantIndex matches each row on its own).
type rowGrant struct {
	row        map[string]any // keeps the row (its address is the key) alive
	keep       bool
	shapes     [][4]string
	principals []string
}

// rowGrants caches the row parts of one action, binding and observed before
// state; undecided: the RBAC view cannot decide (no index).
type rowGrants struct {
	rows      map[uintptr]*rowGrant
	undecided bool
}

// rowIndexByRow builds the index of a filtered row set of an observed state
// from per-row parts, indexing only the rows no earlier row set had (a
// binding filtered by the lineage, such as KubeSeek-012's memberships of
// the changed subject, otherwise scans the whole RBAC view per lineage).
func (s *actionScope) rowIndexByRow(ck string, rows []map[string]any, st StateRef, ix *rowIndex,
	requestsOf func(map[string]any) ([]operators.Request, bool)) *rowIndex {
	e := s.c.e
	rc := e.rowGrants[ck]
	if rc == nil {
		if e.rowGrants == nil || len(e.rowGrants) > 256 {
			e.rowGrants = map[string]*rowGrants{}
		}
		rc = &rowGrants{rows: map[uintptr]*rowGrant{}}
		e.rowGrants[ck] = rc
	}
	if rc.undecided {
		ix.reason = "rbac_view_undecided"
		return ix
	}
	ids := make([]uintptr, len(rows))
	var fresh []*rowGrant
	var freshReqs [][]operators.Request
	for j, row := range rows {
		d := reflect.ValueOf(row).Pointer()
		ids[j] = d
		if _, ok := rc.rows[d]; ok {
			continue
		}
		reqs, keep := requestsOf(row)
		rg := &rowGrant{row: row, keep: keep}
		seen := map[[4]string]bool{}
		for _, req := range reqs {
			sh := [4]string{req.Verb, req.APIGroup, req.Resource, req.Subresource}
			if !seen[sh] {
				seen[sh] = true
				rg.shapes = append(rg.shapes, sh)
			}
		}
		rc.rows[d] = rg
		fresh = append(fresh, rg)
		freshReqs = append(freshReqs, reqs)
	}
	if len(fresh) > 0 {
		grants, ok := operators.RowGrantIndex(e.oc, st, freshReqs)
		if !ok {
			rc.undecided = true
			ix.reason = "rbac_view_undecided"
			return ix
		}
		for _, p := range sortedKeys(grants) {
			for _, j := range grants[p] {
				fresh[j].principals = append(fresh[j].principals, p)
			}
		}
	}
	shapes := map[[4]string]bool{}
	ix.grants = map[string][]int{}
	for j := range rows {
		rg := rc.rows[ids[j]]
		ix.keep[j] = rg.keep
		for _, sh := range rg.shapes {
			if !shapes[sh] {
				shapes[sh] = true
				ix.shapes = append(ix.shapes, sh)
			}
		}
		for _, p := range rg.principals {
			ix.grants[p] = append(ix.grants[p], j)
		}
	}
	ix.usable, ix.nRows, ix.nShapes = true, len(rows), len(shapes)
	return ix
}

// nsBuckets indexes a row set by the namespace at path ("\x00" when the
// row has none), cached by the identity of the row set.
func (e *pathEval) nsBuckets(rows []map[string]any, path []string) map[string][]int {
	key := strconv.FormatUint(uint64(reflect.ValueOf(rows).Pointer()), 16) + "/" + strconv.Itoa(len(rows)) + "/" + strings.Join(path, ".")
	if c, ok := e.nsIndex[key]; ok {
		return c.b
	}
	b := map[string][]int{}
	for i, r := range rows {
		ns, isStr := walkRef(r, path, "").(string)
		if !isStr {
			ns = "\x00"
		}
		b[ns] = append(b[ns], i)
	}
	if e.nsIndex == nil || len(e.nsIndex) > 4096 {
		e.nsIndex = map[string]nsBucket{}
	}
	// the entry keeps the row set alive, so its address is not reused
	e.nsIndex[key] = nsBucket{rows: rows, b: b}
	return b
}

// proposalAncestor reports whether the proposal binding of the step's
// mandatory RBAC request is filtered by binding `name` (a target binding
// the proposals are generated for).
func (s *actionScope) proposalAncestor(name string) bool {
	g := s.c.e.stepGateFor(s.action)
	if !g.prunable || g.proposalBinding == "" || g.proposalBinding == name || g.reqName == "" {
		return false
	}
	pdecl, _ := s.bindingDecl[g.proposalBinding].(map[string]any)
	if pdecl == nil || pdecl["select"] == "ALL" || (pdecl["state"] != nil && pdecl["state"] != "before") {
		return false
	}
	raw := s.c.e.canonOf(s.action+"/binding/"+g.proposalBinding, pdecl)
	return strings.Contains(raw, "$bindings."+name+".") || strings.Contains(raw, "\"$bindings."+name+"\"")
}

// rowRefutedVia (index-based candidate generation) reports whether
// every proposal generated for `row` of an ancestor binding is denied by
// the step's mandatory RBAC check: then every candidate with that row is F
// and the row is not made a candidate. The proposal domain must be
// complete and nothing new may be bound to find it.
func (s *actionScope) rowRefutedVia(name string, row map[string]any) (bool, []string) {
	g := s.c.e.stepGateFor(s.action)
	pdecl, _ := s.bindingDecl[g.proposalBinding].(map[string]any)
	st, ok := s.states["before"].(StateRef)
	if !ok || pdecl == nil {
		return false, nil
	}
	raw := s.c.e.canonOf(s.action+"/binding/"+g.proposalBinding, pdecl)
	if strings.Contains(raw, "$requests.") || strings.Contains(raw, "$states.after") || strings.Contains(raw, "$outputs.") {
		return false, nil
	}
	for _, k := range sortedKeys(s.bindingDecl) {
		if k == name || k == g.proposalBinding {
			continue
		}
		if strings.Contains(raw, "$bindings."+k+".") || strings.Contains(raw, "\"$bindings."+k+"\"") {
			if _, bound := s.bindings[k]; !bound {
				return false, nil
			}
		}
	}
	tmp := *s
	tmp.bindings = map[string]any{}
	for k, v := range s.bindings {
		tmp.bindings[k] = v
	}
	tmp.bindings[name] = row
	tmp.requests = map[string]any{}
	tmp.inProgress = map[string]bool{}
	tmp.shapeOnly = !s.c.e.opt.NoShapeOnly // rowRefuted forms the RBAC fields only
	saved := s.c.trackers
	s.c.trackers = nil
	defer func() { s.c.trackers = saved }()
	from, _ := pdecl["from"].(string)
	res := s.c.e.produce(st, nil, from, hintsOf(pdecl, &tmp))
	if !res.Complete {
		return false, nil
	}
	where, _ := pdecl["where"].([]any)
	var assumptions []string
	for _, p := range res.Rows {
		if len(where) > 0 {
			match, unresolved := matchWhere(p, where, &tmp)
			if unresolved != "" {
				return false, nil
			}
			if !match {
				continue
			}
		}
		refuted, asms := tmp.rowRefuted(g.proposalBinding, p)
		if !refuted {
			return false, nil
		}
		assumptions = append(assumptions, asms...)
	}
	return true, assumptions
}

// proposalBindingOf returns the binding whose fields a request reads.
func proposalBindingOf(req map[string]any) string {
	for _, f := range []string{"verb", "resource", "api_group", "name", "body", "copy_of"} {
		s, _ := req[f].(string)
		parts := strings.Split(strings.TrimPrefix(s, "$"), ".")
		if strings.HasPrefix(s, "$bindings.") && len(parts) >= 2 {
			return parts[1]
		}
	}
	return ""
}

// rowRefuted reports whether the step's mandatory RBAC check is denied for
// the request formed with `row` as the proposal binding. Used to drop
// rows while the binding is generated: such a candidate is F anyway.
func (s *actionScope) rowRefuted(name string, row map[string]any) (bool, []string) {
	g := s.c.e.stepGateFor(s.action)
	if !g.prunable || g.proposalBinding != name || g.reqName == "" {
		return false, nil
	}
	st, ok := s.states["before"].(StateRef)
	if !ok {
		return false, nil
	}
	// only the fields RBAC decides on are formed (a body or options the
	// request also carries never change the authorization decision)
	decl := s.reqDecl[g.reqName]
	if full, ok := decl.(map[string]any); ok && full["copy_of"] == nil {
		slim := map[string]any{}
		for _, f := range []string{"verb", "api_group", "resource", "subresource", "namespace", "name", "path"} {
			if v, ok := full[f]; ok {
				slim[f] = v
			}
		}
		decl = slim
	}
	// speculation must not bind anything new: every other binding the
	// request reads has to be bound already
	raw := s.c.e.canonOf(s.action+"/request/"+g.reqName, decl)
	for _, k := range sortedKeys(s.bindingDecl) {
		if k == name {
			continue
		}
		if strings.Contains(raw, "$bindings."+k+".") || strings.Contains(raw, "\"$bindings."+k+"\"") {
			if _, bound := s.bindings[k]; !bound {
				return false, nil
			}
		}
	}
	if strings.Contains(raw, "$requests.") || strings.Contains(raw, "$states.after") || strings.Contains(raw, "$outputs.") {
		return false, nil
	}
	tmp := *s
	tmp.bindings = map[string]any{}
	for k, v := range s.bindings {
		tmp.bindings[k] = v
	}
	tmp.bindings[name] = row
	tmp.requests = map[string]any{}
	tmp.inProgress = map[string]bool{}
	tmp.reqDecl = map[string]any{}
	for k, v := range s.reqDecl {
		tmp.reqDecl[k] = v
	}
	tmp.reqDecl[g.reqName] = decl
	saved := s.c.trackers
	s.c.trackers = nil // speculative resolution records no dependencies
	req := tmp.rbacRequest(decl)
	s.c.trackers = saved
	if _, missing := req.(operators.Missing); missing {
		return false, nil
	}
	r := operators.Call(s.c.e, "rbac.allowed", map[string]any{"subject": g.subjectValue(s), "request": req, "state": st})
	if r.Value != evaluate.False {
		return false, nil
	}
	return true, append([]string(nil), r.Assumptions...)
}

// canonOf caches the canonical text of a static declaration.
func (e *pathEval) canonOf(key string, decl any) string {
	if e.canon == nil {
		e.canon = map[string]string{}
	}
	if s, ok := e.canon[key]; ok {
		return s
	}
	s := string(wire.MustCanonical(decl))
	e.canon[key] = s
	return s
}

type nsBucket struct {
	rows []map[string]any
	b    map[string][]int
}

var prefilterStats = map[string]int{}
