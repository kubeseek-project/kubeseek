package operators

import (
	"fmt"
	"sort"
	"strings"
	"sync"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
)

// ---- RBAC object view of a (possibly hypothetical) state ----------------

// rbacObject is one Role/ClusterRole/RoleBinding/ClusterRoleBinding.
type rbacObject struct {
	Kind, Namespace, Name string
	Doc                   map[string]any // properties (rules, roleRef, subjects)
	Ref                   map[string]any
	Hypothetical          bool
	Labels                map[string]any // object labels (ClusterRole aggregation)
}

// RBACView is the authorization data of one state. The observed state's
// view holds every object; a hypothetical state's view holds only the
// objects its own requests changed on top of its parent state's view
// (incremental views), so deriving a state costs the size of its
// change, not of the cluster.
type RBACView struct {
	base       *RBACView
	own        map[string]*rbacObject // kind/ns/name; nil marks a deletion
	Complete   bool
	Reason     string
	Unresolved []string // hypothetical changes that could not be applied

	// principal index (index-based candidate generation): principal
	// ("U:<user>", "G:<group>", "SA:<ns>/<name>") -> sorted binding keys.
	// The observed view builds it on first use; a derived view records the
	// principals its own binding changes touched.
	idx     map[string][]string
	idxOnce sync.Once
	aggOnce sync.Once
	aggUnr  bool
}

var rbacKinds = map[string]string{"roles": "Role", "clusterroles": "ClusterRole", "rolebindings": "RoleBinding", "clusterrolebindings": "ClusterRoleBinding"}

func objKey(kind, ns, name string) string { return kind + "/" + ns + "/" + name }

var (
	viewMu    sync.Mutex
	viewCache = map[viewKey]*RBACView{}
)

type viewKey struct {
	ctx   *observation.Context
	state string
}

// ViewOf returns the RBAC view of a state, cached by context and state id
// (a state id is the digest of its base and applied requests).
func ViewOf(oc *observation.Context, st facts.State) *RBACView {
	k := viewKey{oc, st.ID}
	viewMu.Lock()
	if v, ok := viewCache[k]; ok {
		viewMu.Unlock()
		return v
	}
	viewMu.Unlock()
	v := buildView(oc, st)
	viewMu.Lock()
	if len(viewCache) > 65536 {
		viewCache = map[viewKey]*RBACView{}
	}
	viewCache[k] = v
	viewMu.Unlock()
	return v
}

// buildView builds the RBAC view of a state: a hypothetical state starts
// from its parent's view (or the observed view when the parent is unknown)
// and applies its own requests in order.
func buildView(oc *observation.Context, st facts.State) *RBACView {
	if !st.Hypothetical {
		return observedView(oc)
	}
	var base *RBACView
	reqs := st.Applied
	if st.Parent != nil && len(st.Parent.Applied) <= len(st.Applied) {
		base = ViewOf(oc, *st.Parent)
		reqs = st.Applied[len(st.Parent.Applied):]
	} else {
		base = ViewOf(oc, facts.Observed(oc))
	}
	v := &RBACView{base: base, own: map[string]*rbacObject{}, Complete: base.Complete, Reason: base.Reason,
		Unresolved: append([]string(nil), base.Unresolved...)}
	changed := false
	for _, req := range reqs {
		if v.apply(oc, req) {
			changed = true
		}
	}
	if changed {
		v.aggregate()
	}
	return v
}

func observedView(oc *observation.Context) *RBACView {
	ix := facts.IndexOf(oc)
	v := &RBACView{own: map[string]*rbacObject{}, Complete: true}
	for _, kind := range []string{"Role", "ClusterRole", "RoleBinding", "ClusterRoleBinding"} {
		if ok, why := ix.CollectionComplete(kind); !ok {
			v.Complete, v.Reason = false, why
		}
		for _, r := range ix.Kind(kind) {
			v.own[objKey(kind, r.Ref.Namespace, r.Ref.Name)] = &rbacObject{Kind: kind, Namespace: r.Ref.Namespace, Name: r.Ref.Name, Doc: r.Properties, Ref: r.Ref.Wire(), Labels: r.Labels}
		}
	}
	return v
}

// get returns the object under key, nil when absent.
func (v *RBACView) get(key string) *rbacObject {
	for x := v; x != nil; x = x.base {
		if o, ok := x.own[key]; ok {
			return o
		}
	}
	return nil
}

// each visits every object of the view once.
func (v *RBACView) each(fn func(key string, o *rbacObject)) {
	if v.base == nil {
		for k, o := range v.own {
			if o != nil {
				fn(k, o)
			}
		}
		return
	}
	seen := map[string]bool{}
	for x := v; x != nil; x = x.base {
		for k, o := range x.own {
			if seen[k] {
				continue
			}
			seen[k] = true
			if o != nil {
				fn(k, o)
			}
		}
	}
}

func isBindingKind(kind string) bool { return kind == "RoleBinding" || kind == "ClusterRoleBinding" }

// principalsOf lists the index principals a binding names.
func principalsOf(b *rbacObject) []string {
	var out []string
	subjects, _ := b.Doc["subjects"].([]any)
	for _, x := range subjects {
		sm, _ := x.(map[string]any)
		switch str(sm["kind"]) {
		case "User":
			out = append(out, "U:"+str(sm["name"]))
		case "Group":
			out = append(out, "G:"+str(sm["name"]))
		case "ServiceAccount":
			ns := str(sm["namespace"])
			if ns == "" {
				ns = b.Namespace
			}
			out = append(out, "SA:"+ns+"/"+str(sm["name"]))
		}
	}
	return out
}

// principalKeys returns the sorted binding keys naming a principal.
func (v *RBACView) principalKeys(p string) []string {
	for x := v; x != nil; x = x.base {
		if x.base == nil {
			x.idxOnce.Do(func() {
				idx := map[string][]string{}
				for k, o := range x.own {
					if o != nil && isBindingKind(o.Kind) {
						for _, p := range principalsOf(o) {
							idx[p] = append(idx[p], k)
						}
					}
				}
				for p := range idx {
					sort.Strings(idx[p])
					idx[p] = dedupSorted(idx[p])
				}
				x.idx = idx
			})
			return x.idx[p]
		}
		if keys, ok := x.idx[p]; ok {
			return keys
		}
	}
	return nil
}

func dedupSorted(s []string) []string {
	out := s[:0]
	for i, x := range s {
		if i == 0 || x != s[i-1] {
			out = append(out, x)
		}
	}
	return out
}

// set replaces (o != nil) or deletes (o == nil) an object in a derived
// view and keeps the principal index current.
func (v *RBACView) set(key string, o *rbacObject) {
	old := v.get(key)
	v.own[key] = o
	touched := map[string]bool{}
	if old != nil && isBindingKind(old.Kind) {
		for _, p := range principalsOf(old) {
			touched[p] = true
		}
	}
	if o != nil && isBindingKind(o.Kind) {
		for _, p := range principalsOf(o) {
			touched[p] = true
		}
	}
	if len(touched) == 0 {
		return
	}
	if v.idx == nil {
		v.idx = map[string][]string{}
	}
	for p := range touched {
		keys := append([]string(nil), v.principalKeys(p)...)
		kept := keys[:0]
		for _, k := range keys {
			if k != key {
				kept = append(kept, k)
			}
		}
		if o != nil && isBindingKind(o.Kind) {
			for _, q := range principalsOf(o) {
				if q == p {
					kept = append(kept, key)
					break
				}
			}
		}
		sort.Strings(kept)
		v.idx[p] = kept
	}
}

// bindingKeysFor returns, sorted, the keys of the bindings that may name
// the subject (its user, groups and ServiceAccount).
func (v *RBACView) bindingKeysFor(s Subject) []string {
	var ps []string
	if s.User != "" {
		ps = append(ps, "U:"+s.User)
	}
	for _, g := range s.Groups {
		ps = append(ps, "G:"+g)
	}
	if s.SAName != "" {
		ps = append(ps, "SA:"+s.SANS+"/"+s.SAName)
	}
	var out []string
	for _, p := range ps {
		out = append(out, v.principalKeys(p)...)
	}
	sort.Strings(out)
	return dedupSorted(out)
}

// aggregate follows the ClusterRole aggregation
// controller after hypothetical ClusterRole changes: an aggregated
// ClusterRole's rules are the union (without repeats) of the rules of every
// other ClusterRole its clusterRoleSelectors select, recomputed — so a
// changed or deleted ClusterRole takes its rules out — and repeated until
// nothing changes (an aggregated ClusterRole may select another).
func (v *RBACView) aggregate() {
	for round := 0; round < 16; round++ {
		var keys []string
		roles := map[string]*rbacObject{}
		v.each(func(k string, o *rbacObject) {
			if o.Kind == "ClusterRole" {
				keys = append(keys, k)
				roles[k] = o
			}
		})
		sort.Strings(keys)
		changed := false
		for _, ak := range keys {
			agg := roles[ak]
			// the controller rewrites every ClusterRole with an
			// aggregationRule, to no rules when it selects nothing
			if ar, has := agg.Doc["aggregationRule"]; !has || ar == nil {
				continue
			}
			sels := asList(get(agg.Doc, "aggregationRule", "clusterRoleSelectors"))
			matches := func(o *rbacObject) bool {
				for _, s := range sels {
					sm, _ := s.(map[string]any)
					if SelectorMatches(sm, o.Labels) {
						return true
					}
				}
				return false
			}
			rules := []any{}
			seen := map[string]bool{}
			for _, k := range keys {
				o := roles[k]
				if o == agg || !matches(o) {
					continue
				}
				for _, r := range asList(o.Doc["rules"]) {
					if d := wire.MustDigest(r); !seen[d] {
						seen[d] = true
						rules = append(rules, r)
					}
				}
			}
			if wire.Equal(rules, asList(agg.Doc["rules"])) || (len(rules) == 0 && len(asList(agg.Doc["rules"])) == 0) {
				continue
			}
			doc := map[string]any{}
			for k, x := range agg.Doc {
				doc[k] = x
			}
			doc["rules"] = rules
			cp := *agg
			cp.Doc, cp.Hypothetical = doc, true
			v.set(ak, &cp)
			roles[ak] = &cp
			changed = true
		}
		if !changed {
			return
		}
	}
	v.Unresolved = append(v.Unresolved, "clusterrole_aggregation_not_converging")
}

// apply applies one hypothetical request; it reports whether a ClusterRole
// changed (aggregation must then be recomputed).
func (v *RBACView) apply(oc *observation.Context, req map[string]any) bool {
	kind := rbacKinds[str(req["resource"])]
	if kind == "" || (str(req["api_group"]) != "rbac.authorization.k8s.io" && req["api_group"] != nil) {
		return false
	}
	labelsOf := func(doc map[string]any, base map[string]any) map[string]any {
		out := map[string]any{}
		for k, x := range base {
			out[k] = x
		}
		if l, ok := get(doc, "metadata", "labels").(map[string]any); ok {
			for k, x := range l {
				if x == nil {
					delete(out, k)
				} else {
					out[k] = x
				}
			}
		}
		return out
	}
	ns, name := str(req["namespace"]), str(req["name"])
	body, _ := req["body"].(map[string]any)
	if body != nil {
		if md, ok := body["metadata"].(map[string]any); ok {
			if n := str(md["name"]); n != "" && name == "" {
				name = n
			}
			if n := str(md["namespace"]); n != "" && ns == "" {
				ns = n
			}
		}
	}
	if kind == "ClusterRole" || kind == "ClusterRoleBinding" {
		ns = ""
	}
	key := objKey(kind, ns, name)
	isCR := kind == "ClusterRole"
	switch str(req["verb"]) {
	case "create", "update":
		if body == nil || name == "" {
			v.Unresolved = append(v.Unresolved, key)
			return false
		}
		v.set(key, &rbacObject{Kind: kind, Namespace: ns, Name: name, Doc: body, Hypothetical: true, Labels: labelsOf(body, nil),
			Ref: map[string]any{"cluster_id": oc.Snapshot.ClusterID, "apiVersion": "rbac.authorization.k8s.io/v1", "kind": kind, "namespace": ns, "name": name, "uid": ""}})
		return isCR
	case "patch":
		cur := v.get(key)
		if cur == nil || body == nil {
			v.Unresolved = append(v.Unresolved, key)
			return false
		}
		merged := mergePatch(cur.Doc, body)
		v.set(key, &rbacObject{Kind: kind, Namespace: ns, Name: name, Doc: merged, Ref: cur.Ref, Hypothetical: true, Labels: labelsOf(body, cur.Labels)})
		return isCR
	case "delete":
		cur := v.get(key)
		if cur != nil {
			v.set(key, nil)
			// an aggregated ClusterRole that selected it is recomputed
			return isCR
		}
	}
	return false
}

// mergePatch applies a JSON merge patch (RFC 7386) to a copy of doc.
func mergePatch(doc map[string]any, patch map[string]any) map[string]any {
	out := wire.Clone(doc).(map[string]any)
	for k, p := range patch {
		if p == nil {
			delete(out, k)
			continue
		}
		if pm, ok := p.(map[string]any); ok {
			if cm, ok := out[k].(map[string]any); ok {
				out[k] = mergePatch(cm, pm)
				continue
			}
		}
		out[k] = wire.Clone(p)
	}
	return out
}

// ---- subjects and requests ----------------------------------------------

// Subject is the authenticated principal of a request.
type Subject struct {
	User      string
	Groups    []string
	SANS      string // ServiceAccount namespace, when the subject is a SA
	SAName    string
	Anonymous bool
	// NotIAM: authenticated by a client certificate or taken on by
	// impersonation, so the EKS IAM authenticator never maps it: an aws-auth
	// row or access entry naming the same user adds nothing to it
	NotIAM bool
}

// SubjectOf decodes an identity row, an RBAC subject object or a user name.
func SubjectOf(v any) (Subject, bool) {
	switch x := v.(type) {
	case string:
		if strings.HasPrefix(x, "system:serviceaccount:") {
			p := strings.SplitN(strings.TrimPrefix(x, "system:serviceaccount:"), ":", 2)
			if len(p) == 2 {
				return saSubject(p[0], p[1]), true
			}
		}
		if x == "system:anonymous" {
			return Subject{User: x, Groups: []string{"system:unauthenticated"}, Anonymous: true}, true
		}
		return Subject{User: x, Groups: []string{"system:authenticated"}}, x != ""
	case map[string]any:
		if str(get(x, "authentication", "mode")) == "IMPERSONATION" {
			// an identity taken on by impersonation is the user the API
			// server acts as — the impersonated user with the groups of the
			// headers
			if req, ok := get(x, "authentication", "request").(map[string]any); ok {
				return ImpersonatedSubject(req)
			}
			return Subject{}, false
		}
		if u := str(x["username"]); u != "" {
			s, _ := SubjectOf(u)
			// only the ServiceAccount token authenticator adds the
			// ServiceAccount groups; a client certificate whose CN looks like
			// a ServiceAccount user carries its O groups and
			// system:authenticated only (RBAC ServiceAccount subjects still
			// match it by user name)
			x509 := str(x["kind"]) == "X509_CLIENT_CERTIFICATE" || str(get(x, "authentication", "kind")) == "X509_CLIENT_CERTIFICATE"
			if x509 && s.SAName != "" {
				s.Groups = []string{"system:authenticated"}
			}
			s.NotIAM = x509
			if gs, ok := x["groups"].([]any); ok {
				defaults := s.Groups
				s.Groups = nil
				for _, g := range gs {
					s.Groups = append(s.Groups, str(g))
				}
				// the authenticators always add the ServiceAccount
				// groups to a ServiceAccount token, and every authenticated
				// user gets system:authenticated (AuthenticatedGroupAdder),
				// whatever groups the credential states (a client
				// certificate's O fields, for example)
				if !s.Anonymous {
					for _, g := range defaults {
						if !has(s.Groups, g) {
							s.Groups = append(s.Groups, g)
						}
					}
				}
			}
			return s, true
		}
		// an identity carried by its obtained credential (a client
		// certificate's CN/O) authenticates as that credential's subject
		if c, ok := get(x, "authentication", "credential").(map[string]any); ok && str(c["username"]) != "" {
			return SubjectOf(c)
		}
		ref, _ := x["resource_ref"].(map[string]any)
		if ref == nil {
			ref = x
		}
		switch str(ref["kind"]) {
		case "ServiceAccount":
			return saSubject(str(ref["namespace"]), str(ref["name"])), str(ref["name"]) != ""
		case "User":
			return SubjectOf(str(ref["name"]))
		case "Group":
			return Subject{Groups: []string{str(ref["name"])}}, str(ref["name"]) != ""
		}
	}
	return Subject{}, false
}

func saSubject(ns, name string) Subject {
	return Subject{User: "system:serviceaccount:" + ns + ":" + name, SANS: ns, SAName: name,
		Groups: []string{"system:serviceaccounts", "system:serviceaccounts:" + ns, "system:authenticated"}}
}

// Request is a resource or non-resource API request.
type Request struct {
	Verb, APIGroup, Resource, Subresource, Namespace, Name string
	NonResourcePath                                        string
}

// RequestOf decodes a DSL request object.
func RequestOf(v any) (Request, bool) {
	m, ok := v.(map[string]any)
	if !ok {
		return Request{}, false
	}
	r := Request{Verb: str(m["verb"]), APIGroup: str(m["api_group"]), Resource: str(m["resource"]),
		Subresource: str(m["subresource"]), Namespace: str(m["namespace"]), Name: str(m["name"]),
		NonResourcePath: str(m["path"])}
	if r.Verb == "" || (r.Resource == "" && r.NonResourcePath == "") {
		return r, false
	}
	return r, true
}

func str(v any) string { s, _ := v.(string); return s }

// ---- authorization ------------------------------------------------------

// Grant is the rule that allowed a request.
type Grant struct {
	Binding, Role map[string]any
	Rule          map[string]any
	// Hypothetical: the binding or the role is a change of the state, not
	// an observed object (AuthorizeAll)
	Hypothetical bool
}

// AuthorizeAll returns every binding's first grant of the request, in
// binding key order (Authorize stops at the first binding). Removing the
// request's permission means removing or narrowing all of them.
func (v *RBACView) AuthorizeAll(s Subject, r Request) []Grant {
	var out []Grant
	for _, k := range v.bindingKeysFor(s) {
		b := v.get(k)
		if b == nil || (b.Kind != "RoleBinding" && b.Kind != "ClusterRoleBinding") {
			continue
		}
		if b.Kind == "RoleBinding" && (r.Namespace != b.Namespace || r.NonResourcePath != "") {
			continue
		}
		if !bindsSubject(b, s) {
			continue
		}
		role := v.roleOf(b)
		if role == nil {
			continue
		}
		rules, _ := role.Doc["rules"].([]any)
		for _, rule := range rules {
			rm, _ := rule.(map[string]any)
			if ruleAllows(rm, r) {
				out = append(out, Grant{Binding: b.Ref, Role: role.Ref, Rule: rm, Hypothetical: b.Hypothetical || role.Hypothetical})
				break
			}
		}
	}
	return out
}

// rbacEnabler is the fix point of a request RBAC grants: the observed
// bindings that grant it. There is none when a grant is
// a change of the state (an earlier step made it; that step's own grant is
// the fix point) or when an authorizer other than RBAC may allow the
// request as well (removing the bindings would not deny it).
//
// The list is interned per context, subject, request and binding set: a
// path decides the same grant in many states, and every RBAC result keeps
// only a pointer to the shared list.
func rbacEnabler(oc *observation.Context, v *RBACView, subj Subject, req Request) *evaluate.Enablers {
	grants := v.AuthorizeAll(subj, req)
	if len(grants) == 0 {
		return nil
	}
	keys := make([]string, 0, len(grants))
	var same strings.Builder // the grants' objects themselves (a view may rebuild a role)
	for _, g := range grants {
		if g.Hypothetical {
			return nil
		}
		keys = append(keys, str(g.Binding["kind"])+"/"+str(g.Binding["namespace"])+"/"+str(g.Binding["name"]))
		fmt.Fprintf(&same, "%p,%p,%p;", g.Binding, g.Role, g.Rule)
	}
	// what the list reads: the subject, the request without its object name
	// (the label leaves it out; a resourceNames rule is in the grants)
	ik := enablerKey{oc, strings.Join([]string{subj.User, strings.Join(subj.Groups, ","), subj.SANS, subj.SAName,
		fmt.Sprint(subj.Anonymous), req.Verb, req.APIGroup, req.Resource, req.Subresource, req.Namespace,
		req.NonResourcePath, same.String()}, "\x00")}
	enablerMu.Lock()
	e, ok := enablerCache[ik]
	enablerMu.Unlock()
	if ok {
		return e
	}
	e = buildRBACEnabler(oc, subj, req, grants, keys)
	enablerMu.Lock()
	if len(enablerCache) > 16384 {
		enablerCache = map[enablerKey]*evaluate.Enablers{}
	}
	enablerCache[ik] = e
	enablerMu.Unlock()
	return e
}

var (
	enablerMu    sync.Mutex
	enablerCache = map[enablerKey]*evaluate.Enablers{}
)

type enablerKey struct {
	ctx *observation.Context
	key string
}

func buildRBACEnabler(oc *observation.Context, subj Subject, req Request, grants []Grant, keys []string) *evaluate.Enablers {
	if may, _ := NonRBACMayAllow(oc, subj, req.Verb, req.APIGroup, req.Resource, req.Subresource); may {
		return nil
	}
	objs := make([]map[string]any, 0, len(grants))
	gs := make([]any, 0, len(grants))
	for _, g := range grants {
		objs = append(objs, g.Binding)
		gs = append(gs, map[string]any{"binding": g.Binding, "role": g.Role, "rule": g.Rule})
	}
	return &evaluate.Enablers{List: []*evaluate.Enabler{{
		Kind: "RBAC_GRANT", Key: "RBAC_GRANT|" + strings.Join(keys, ","), Objects: objs,
		Detail: map[string]any{"grants": gs, "subject": subj.User}, Request: requestLabel(req),
		Fix: "remove_or_narrow_bindings",
	}}}
}

// requestLabel is a short form of a request: verb group/resource[/sub]
// [name] [in namespace].
func requestLabel(r Request) string {
	if r.NonResourcePath != "" {
		return r.Verb + " " + r.NonResourcePath
	}
	res := r.Resource
	if r.APIGroup != "" {
		res = r.APIGroup + "/" + res
	}
	if r.Subresource != "" {
		res += "/" + r.Subresource
	}
	s := r.Verb + " " + res
	if r.Namespace != "" {
		s += " in " + r.Namespace
	}
	return s
}

// Authorize evaluates RBAC for subject and request in the view. It returns
// the first matching grant, or nil when no observed rule allows it.
func (v *RBACView) Authorize(s Subject, r Request) *Grant {
	// only the bindings that may name the subject, in key order (the first
	// matching grant in key order is reported, as over all objects)
	for _, k := range v.bindingKeysFor(s) {
		b := v.get(k)
		if b == nil {
			continue
		}
		if b.Kind != "RoleBinding" && b.Kind != "ClusterRoleBinding" {
			continue
		}
		if b.Kind == "RoleBinding" && (r.Namespace != b.Namespace || r.NonResourcePath != "") {
			continue
		}
		if !bindsSubject(b, s) {
			continue
		}
		role := v.roleOf(b)
		if role == nil {
			continue
		}
		rules, _ := role.Doc["rules"].([]any)
		for _, rule := range rules {
			rm, _ := rule.(map[string]any)
			if ruleAllows(rm, r) {
				return &Grant{Binding: b.Ref, Role: role.Ref, Rule: rm}
			}
		}
	}
	return nil
}

// RulesFor lists the rules RBAC grants the subject in a namespace, as the
// API server's RBAC RulesFor does for a SelfSubjectRulesReview: the rules
// of the roles of the ClusterRoleBindings and of the namespace's
// RoleBindings that bind the subject, in binding key order.
func (v *RBACView) RulesFor(s Subject, ns string) []map[string]any {
	var out []map[string]any
	for _, k := range v.bindingKeysFor(s) {
		b := v.get(k)
		if b == nil || !isBindingKind(b.Kind) || (b.Kind == "RoleBinding" && b.Namespace != ns) || !bindsSubject(b, s) {
			continue
		}
		role := v.roleOf(b)
		if role == nil {
			continue
		}
		rules, _ := role.Doc["rules"].([]any)
		for _, rule := range rules {
			if rm, ok := rule.(map[string]any); ok {
				out = append(out, rm)
			}
		}
	}
	return out
}

func init() {
	// KubeSeek-012: the answer of a SelfSubjectRulesReview
	facts.SelfRules = func(env *facts.Env, identity any, ns string) ([]map[string]any, bool, string) {
		s, ok := SubjectOf(identity)
		if !ok {
			return nil, false, "discovery_sender_unresolved"
		}
		v := ViewOf(env.Ctx, env.State)
		rules := v.RulesFor(s, ns)
		if rules == nil {
			rules = []map[string]any{}
		}
		if !v.Complete || len(v.Unresolved) > 0 {
			reason := v.Reason
			if reason == "" {
				reason = "rbac_view_incomplete"
			}
			return rules, false, reason
		}
		return rules, true, ""
	}
}

// heldNonResource: for the escalation check the API server collects
// the rules of every binding that applies in the namespace
// (RulesFor(namespace)), including the nonResourceURLs of a ClusterRole a
// RoleBinding there references; they do not authorize a request (only a
// ClusterRoleBinding does) but they count as held.
func (v *RBACView) heldNonResource(s Subject, r Request, ns string) *Grant {
	if r.NonResourcePath == "" || ns == "" {
		return nil
	}
	for _, k := range v.bindingKeysFor(s) {
		b := v.get(k)
		if b == nil || b.Kind != "RoleBinding" || b.Namespace != ns || !bindsSubject(b, s) {
			continue
		}
		role := v.roleOf(b)
		if role == nil {
			continue
		}
		rules, _ := role.Doc["rules"].([]any)
		for _, rule := range rules {
			rm, _ := rule.(map[string]any)
			if ruleAllows(rm, r) {
				return &Grant{Binding: b.Ref, Role: role.Ref, Rule: rm}
			}
		}
	}
	return nil
}

func (v *RBACView) roleOf(b *rbacObject) *rbacObject {
	rr, _ := b.Doc["roleRef"].(map[string]any)
	kind, name := str(rr["kind"]), str(rr["name"])
	ns := ""
	if kind == "Role" {
		if b.Kind != "RoleBinding" {
			return nil
		}
		ns = b.Namespace
	}
	return v.get(objKey(kind, ns, name))
}

func bindsSubject(b *rbacObject, s Subject) bool {
	subjects, _ := b.Doc["subjects"].([]any)
	for _, x := range subjects {
		sm, _ := x.(map[string]any)
		switch str(sm["kind"]) {
		case "User":
			if s.User != "" && str(sm["name"]) == s.User {
				return true
			}
		case "Group":
			for _, g := range s.Groups {
				if g == str(sm["name"]) {
					return true
				}
			}
		case "ServiceAccount":
			ns := str(sm["namespace"])
			if ns == "" {
				ns = b.Namespace
			}
			if s.SAName != "" && ns == s.SANS && str(sm["name"]) == s.SAName {
				return true
			}
		}
	}
	return false
}

func strs(v any) []string {
	var out []string
	if l, ok := v.([]any); ok {
		for _, x := range l {
			out = append(out, str(x))
		}
	}
	return out
}

func has(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// ruleAllows implements RBAC PolicyRule matching.
func ruleAllows(rule map[string]any, r Request) bool {
	verbs := strs(rule["verbs"])
	if !has(verbs, "*") && !has(verbs, r.Verb) {
		return false
	}
	if r.NonResourcePath != "" {
		for _, u := range strs(rule["nonResourceURLs"]) {
			if u == "*" || u == r.NonResourcePath || (strings.HasSuffix(u, "*") && strings.HasPrefix(r.NonResourcePath, strings.TrimSuffix(u, "*"))) {
				return true
			}
		}
		return false
	}
	groups := strs(rule["apiGroups"])
	if !has(groups, "*") && !has(groups, r.APIGroup) {
		return false
	}
	combined := r.Resource
	if r.Subresource != "" {
		combined += "/" + r.Subresource
	}
	ok := false
	for _, res := range strs(rule["resources"]) {
		if res == "*" || res == combined || (r.Subresource != "" && res == "*/"+r.Subresource) {
			ok = true
		}
	}
	if !ok {
		return false
	}
	names := strs(rule["resourceNames"])
	if len(names) == 0 {
		return true
	}
	// a create of an object (no subresource) is a collection request —
	// the URL names no object, so the authorizer sees no name and a rule
	// restricted by resourceNames does not allow it, whatever name the body
	// gives
	if r.Verb == "create" && r.Subresource == "" {
		return false
	}
	return r.Name != "" && has(names, r.Name)
}

// ---- operations -----------------------------------------------------------

// ContextEnv is implemented by engine environments that expose the run
// context and the scope gates of the path.
type ContextEnv interface {
	Env
	Context() *observation.Context
}

func init() {
	Register("rbac.allowed", rbacAllowed)
	Register("rbac.rules_held", rbacRulesHeld)
	Register("rbac.role_attached", rbacRoleAttached)
	Register("rbac.binding_effect", rbacBindingEffect)
	Register("rbac.binding_edit_legal", rbacBindingEditLegal)
	Register("rbac.impersonation_allowed", rbacImpersonation)
}

func stateOf(args map[string]any, key string) (facts.State, bool) {
	s, ok := args[key].(facts.State)
	return s, ok
}

func ctxOf(env Env) *observation.Context {
	if ce, ok := env.(ContextEnv); ok {
		return ce.Context()
	}
	return nil
}

// authorize decides one request against the observed authorizer chain: an
// RBAC grant or denial is decisive only where the chain's other authorizers
// cannot change it.
func authorize(env Env, st facts.State, subj Subject, req Request, label string) *evaluate.Result {
	oc := ctxOf(env)
	if oc == nil {
		return evaluate.Unresolved(evaluate.StatusEngineUnsupported, "context_unavailable", nil)
	}
	v := ViewOf(oc, st)
	details := map[string]any{"verb": req.Verb, "api_group": req.APIGroup, "resource": req.Resource,
		"subresource": req.Subresource, "namespace": req.Namespace, "name": req.Name, "subject": subj.User,
		"authorizer_basis": "RBAC_OBSERVED"}
	if req.NonResourcePath != "" {
		details["path"] = req.NonResourcePath
	}
	// kube-apiserver puts a privileged-group authorizer for system:masters in
	// front of the configured chain: it allows every request
	if inSystemMasters(subj) {
		details["authorizer_basis"] = "SYSTEM_MASTERS"
		return evaluate.Decided(true, label+"_system_masters", details)
	}
	if g := v.Authorize(subj, req); g != nil {
		// the authorizers run in --authorization-mode order and only a
		// Webhook (or AlwaysDeny) can deny; an RBAC grant counts only when
		// RBAC is in the observed chain, and a Webhook before it may deny
		if modes, ok := authorizationModes(oc); ok {
			rbacAt := -1
			for i, m := range modes {
				if strings.TrimSpace(m) == "RBAC" {
					rbacAt = i
					break
				}
			}
			if rbacAt >= 0 {
				for _, m := range modes[:rbacAt] {
					switch strings.TrimSpace(m) {
					case "AlwaysDeny":
						return evaluate.Decided(false, label+"_always_deny_before_rbac", details)
					case "Webhook":
						return evaluate.Unresolved(evaluate.StatusInputMissing, "authorization_webhook_before_rbac_may_deny", details)
					}
				}
				r := evaluate.Decided(true, label+"_rbac_granted", details, map[string]any{"binding": g.Binding, "role": g.Role, "rule": g.Rule})
				r.Enablers = rbacEnabler(oc, v, subj, req)
				return r
			}
			// RBAC is not configured: its grant authorizes nothing
		} else {
			r := evaluate.Decided(true, label+"_rbac_granted", details, map[string]any{"binding": g.Binding, "role": g.Role, "rule": g.Rule})
			r.Enablers = rbacEnabler(oc, v, subj, req)
			return r
		}
	}
	eksRes, eksPolicyUnknown := eksDirectAuthorize(env, oc, v, subj, req, label, details)
	if eksRes != nil {
		return eksRes
	}
	if !v.Complete {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "rbac_collection_incomplete:"+v.Reason, details)
	}
	if len(v.Unresolved) > 0 {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "hypothetical_rbac_change_unresolved", details)
	}
	if may, why := NonRBACMayAllow(oc, subj, req.Verb, req.APIGroup, req.Resource, req.Subresource); may {
		if why == "authorization_modes_not_observed" {
			if r := eksDefaultChainAuthorize(env, oc, subj, req, label, eksPolicyUnknown, details); r != nil {
				return r
			}
		}
		// the Node authorizer decides object requests by the node graph:
		// only objects the Pods bound to the node use are reachable
		if why == "node_authorizer_may_allow" {
			if node, ok := nodeNameOfSubject(subj); ok {
				switch nodeGraphReaches(oc, node, req) {
				case evaluate.False:
					details["authorizer_basis"] = "RBAC_AND_NODE_GRAPH_OBSERVED"
					return evaluate.Decided(false, label+"_node_graph_denied", details)
				case evaluate.True:
					details["authorizer_basis"] = "NODE_GRAPH"
					return evaluate.Decided(true, label+"_node_graph_allowed", details)
				}
				// requests the Node authorizer allows by its static node rules
				// (Pod create/delete for mirror Pods, events, CSRs, reviews,
				// reads of Services and Endpoints, ...) are authorized; the
				// NodeRestriction admission plugin limits them afterwards
				if !nodeGraphGuarded(oc, req) {
					details["authorizer_basis"] = "NODE_AUTHORIZER_RULES"
					return evaluate.Decided(true, label+"_node_authorizer_rules_allow", details)
				}
			}
		}
		return evaluate.Unresolved(evaluate.StatusInputMissing, why, details)
	}
	// an EKS mapping of the subject that could not be decided may grant req
	if eksPolicyUnknown != "" {
		return evaluate.Unresolved(evaluate.StatusInputMissing, eksPolicyUnknown, details)
	}
	return evaluate.Decided(false, label+"_rbac_denied", details)
}

// nodeGraphReaches decides a node identity's request on an object the Node
// authorizer guards with its graph (the ServiceAccount token, Secret,
// ConfigMap, PersistentVolumeClaim or PersistentVolume of a Pod bound to the
// node): True when an observed Pod on the node references the object, False
// when the Pods are fully observed and none does, Unknown otherwise
// (including requests the graph does not decide here).
func nodeGraphReaches(oc *observation.Context, node string, req Request) evaluate.Value {
	// node authorizer (AuthorizeNodeWithSelectors): a node reads only
	// its own Node object; it gets a Pod only through the graph (Pods bound
	// to it) and lists or watches Pods only with a spec.nodeName=<node> field
	// selector, which the engine's requests never carry. With the gate off
	// the static node rules allow these reads (nodeGraphGuarded); undecided,
	// a read is allowed only when the selector rules allow it too.
	if req.APIGroup == "" && req.Subresource == "" && (req.Resource == "nodes" || req.Resource == "pods") && (req.Verb == "get" || req.Verb == "list" || req.Verb == "watch") {
		v := nodeSelectorRules(oc, node, req)
		if v == evaluate.True {
			return v
		}
		switch g := facts.FeatureGate(oc, facts.APIServer, "", nodeSelectorsGate); {
		case !g.Decided:
			return evaluate.Unknown
		case !g.Enabled:
			return evaluate.Unknown // not guarded: the static node rules allow it
		}
		return v
	}
	return nodeGraphReachesObjects(oc, node, req)
}

const nodeSelectorsGate = "AuthorizeNodeWithSelectors"

// nodeSelectorRules decides a node's Node and Pod reads under the selector
// rules (AuthorizeNodeWithSelectors on).
func nodeSelectorRules(oc *observation.Context, node string, req Request) evaluate.Value {
	if req.APIGroup == "" && req.Subresource == "" {
		switch req.Resource {
		case "nodes":
			switch req.Verb {
			case "get", "list", "watch":
				if req.Name == node {
					return evaluate.True
				}
				if req.Name == Wildcard {
					return evaluate.Unknown
				}
				return evaluate.False
			}
		case "pods":
			switch req.Verb {
			case "list", "watch":
				if req.Name == "" {
					return evaluate.False
				}
				fallthrough
			case "get":
				if req.Name == "" || req.Name == Wildcard || req.Namespace == Wildcard {
					return evaluate.Unknown
				}
				p := facts.IndexOf(oc).Find("Pod", req.Namespace, req.Name)
				if p == nil {
					if ok, _ := facts.IndexOf(oc).CollectionComplete("Pod"); ok {
						return evaluate.False
					}
					return evaluate.Unknown
				}
				if str(get(facts.PodSpec(p), "nodeName")) == node {
					return evaluate.True
				}
				return evaluate.False
			}
		}
	}
	return evaluate.Unknown
}

// nodeGraphReachesObjects decides a node's request on an object the Node
// authorizer reaches through its graph (see nodeGraphReaches).
func nodeGraphReachesObjects(oc *observation.Context, node string, req Request) evaluate.Value {
	kind := ""
	switch {
	case req.APIGroup == "" && req.Resource == "serviceaccounts" && req.Subresource == "" && req.Verb == "get":
		// get of a ServiceAccount a Pod on the node uses (graph)
		kind = "token"
	case req.APIGroup == "" && req.Resource == "serviceaccounts" && req.Subresource == "token" && req.Verb == "create":
		kind = "token"
	case req.APIGroup == "" && req.Subresource == "" && req.Verb == "get" &&
		(req.Resource == "secrets" || req.Resource == "configmaps" || req.Resource == "persistentvolumeclaims" || req.Resource == "persistentvolumes"):
		kind = req.Resource
	default:
		return evaluate.Unknown
	}
	if req.Name == "" || req.Name == Wildcard || req.Namespace == Wildcard {
		return evaluate.Unknown
	}
	ix := facts.IndexOf(oc)
	if ok, _ := ix.CollectionComplete("Pod"); !ok {
		return evaluate.Unknown
	}
	unknown := false
	for _, p := range ix.Kind("Pod") {
		spec := facts.PodSpec(p)
		if spec == nil || isUnknownMarker(spec) {
			unknown = true
			continue
		}
		if str(spec["nodeName"]) != node {
			continue
		}
		ns := p.Ref.Namespace
		switch kind {
		case "token":
			if sa, ok := facts.PodServiceAccount(p); ok && ns == req.Namespace && sa == req.Name {
				return evaluate.True
			}
		case "secrets":
			if ns == req.Namespace && has(facts.PodSecretRefs(spec), req.Name) {
				return evaluate.True
			}
			switch pvSecretReferenceOf(ix, ns, p.Ref.Name, spec, req.Namespace, req.Name) {
			case evaluate.True:
				return evaluate.True
			case evaluate.Unknown:
				unknown = true
			}
		case "configmaps":
			if ns == req.Namespace && has(podConfigMapRefs(spec), req.Name) {
				return evaluate.True
			}
		case "persistentvolumeclaims", "persistentvolumes":
			for _, v := range asList(spec["volumes"]) {
				vm, _ := v.(map[string]any)
				claim := str(get(vm, "persistentVolumeClaim", "claimName"))
				if claim == "" && vm["ephemeral"] != nil {
					// a generic ephemeral volume's claim is <pod>-<volume>
					claim = p.Ref.Name + "-" + str(vm["name"])
				}
				if claim == "" {
					continue
				}
				if kind == "persistentvolumeclaims" {
					if ns == req.Namespace && claim == req.Name {
						return evaluate.True
					}
					continue
				}
				pvc := ix.Find("PersistentVolumeClaim", ns, claim)
				if pvc == nil {
					unknown = true
				} else if str(get(pvc.Properties, "spec", "volumeName")) == req.Name {
					return evaluate.True
				}
			}
		}
	}
	if unknown {
		return evaluate.Unknown
	}
	return evaluate.False
}

// nodeGraphGuarded: requests the Node authorizer decides with its graph
// (objects reachable from the node's Pods, the node's own lease, CSINode and
// VolumeAttachments, ResourceClaims and ResourceSlices) rather than by its
// static rules.
func nodeGraphGuarded(oc *observation.Context, req Request) bool {
	switch req.APIGroup + "/" + req.Resource {
	case "/secrets", "/configmaps", "/persistentvolumeclaims", "/persistentvolumes",
		"coordination.k8s.io/leases", "storage.k8s.io/csinodes", "storage.k8s.io/volumeattachments",
		"resource.k8s.io/resourceclaims", "resource.k8s.io/resourceslices":
		return true
	case "/serviceaccounts":
		return req.Subresource == "token" || (req.Subresource == "" && req.Verb == "get")
	case "/nodes", "/pods":
		// reads are decided by name or graph (selector rules); with the
		// gate off the static node rules allow them
		if g := facts.FeatureGate(oc, facts.APIServer, "", nodeSelectorsGate); g.Decided && !g.Enabled {
			return false
		}
		return req.Subresource == "" && (req.Verb == "get" || req.Verb == "list" || req.Verb == "watch")
	}
	return false
}

// podConfigMapRefs lists the ConfigMaps a Pod spec references.
func podConfigMapRefs(spec map[string]any) []string {
	var out []string
	for _, v := range asList(spec["volumes"]) {
		vm, _ := v.(map[string]any)
		if n := str(get(vm, "configMap", "name")); n != "" {
			out = append(out, n)
		}
		for _, s := range asList(get(vm, "projected", "sources")) {
			if n := str(get(s.(map[string]any), "configMap", "name")); n != "" {
				out = append(out, n)
			}
		}
	}
	for _, c := range containersOf(spec) {
		for _, e := range asList(c["env"]) {
			if n := str(get(e.(map[string]any), "valueFrom", "configMapKeyRef", "name")); n != "" {
				out = append(out, n)
			}
		}
		for _, f := range asList(c["envFrom"]) {
			if n := str(get(f.(map[string]any), "configMapRef", "name")); n != "" {
				out = append(out, n)
			}
		}
	}
	return out
}

func rbacAllowed(env Env, args map[string]any) *evaluate.Result {
	st, ok := stateOf(args, "state")
	if !ok {
		return evaluate.Unresolved(evaluate.StatusInputInvalid, "state_argument_invalid", nil)
	}
	subj, ok := SubjectOf(args["subject"])
	if !ok {
		return evaluate.Unresolved(evaluate.StatusInputInvalid, "subject_argument_invalid", nil)
	}
	req, ok := RequestOf(args["request"])
	if !ok {
		return evaluate.Unresolved(evaluate.StatusInputInvalid, "request_argument_invalid", nil)
	}
	return authorize(env, st, subj, req, "request")
}

// inSystemMasters: the subject belongs to the system:masters group.
func inSystemMasters(s Subject) bool {
	for _, g := range s.Groups {
		if g == "system:masters" {
			return true
		}
	}
	return false
}

// rbacRulesHeld checks RBAC escalation prevention: the actor must already
// hold every permission of the rules (in the namespace, if given).
func rbacRulesHeld(env Env, args map[string]any) *evaluate.Result {
	st, ok := stateOf(args, "state")
	if !ok {
		return evaluate.Unresolved(evaluate.StatusInputInvalid, "state_argument_invalid", nil)
	}
	subj, ok := SubjectOf(args["actor"])
	if !ok {
		return evaluate.Unresolved(evaluate.StatusInputInvalid, "actor_argument_invalid", nil)
	}
	rules, ok := args["proposal"].([]any)
	if !ok {
		return evaluate.Unresolved(evaluate.StatusInputInvalid, "rules_argument_invalid", nil)
	}
	ns := str(args["namespace"])
	// the RBAC escalation check is skipped for system:masters
	if inSystemMasters(subj) {
		return evaluate.Decided(true, "rules_held_system_masters", nil)
	}
	oc := ctxOf(env)
	eksUndecided := ""
	var eksAssumed []string
	if oc != nil && subj.User != "" && !subj.NotIAM && !strings.HasPrefix(subj.User, "system:serviceaccount:") {
		for _, p := range EKSIAMPrincipalsOf(oc) {
			if !eksPrincipalMatchesUser(p, subj.User) {
				continue
			}
			if p.Undecided != "" {
				eksUndecided = p.Undecided
				continue
			}
			if p.NeedsAssumption != "" {
				if !modelActive(env) {
					eksUndecided = "eks_authentication_mode_unknown"
					continue
				}
				eksAssumed = appendUniqueStrings(eksAssumed, p.NeedsAssumption)
			}
			if p.SystemMasters {
				r := evaluate.Decided(true, "rules_held_eks_iam_system_masters", map[string]any{"eks_principal_arn": p.PrincipalARN})
				if p.NeedsAssumption != "" {
					r.Assumptions = []string{p.NeedsAssumption}
				}
				return r
			}
			if len(p.Groups) > 0 {
				subj.Groups = appendUniqueStrings(append([]string(nil), subj.Groups...), p.Groups...)
			}
		}
	}
	v := ViewOf(oc, st)
	for _, rule := range rules {
		rm, _ := rule.(map[string]any)
		for _, req := range expandRule(rm, ns) {
			g := v.Authorize(subj, req)
			if g == nil {
				g = v.heldNonResource(subj, req, ns)
			}
			if g == nil || (isWildcard(rm) && !grantIsWildcard(g.Rule, rm)) {
				if !v.Complete {
					return evaluate.Unresolved(evaluate.StatusInputMissing, "rbac_collection_incomplete:"+v.Reason, nil)
				}
				// a hypothetical change that could not be applied may grant
				// the missing rule
				if len(v.Unresolved) > 0 {
					return evaluate.Unresolved(evaluate.StatusInputMissing, "hypothetical_rbac_change_unresolved", nil)
				}
				if eksUndecided != "" {
					return evaluate.Unresolved(evaluate.StatusInputMissing, eksUndecided, nil)
				}
				if oc != nil && subj.User != "" && !strings.HasPrefix(subj.User, "system:serviceaccount:") && eksHasMatchingTemplateUsername(oc, subj.User) {
					return evaluate.Unresolved(evaluate.StatusInputMissing, "eks_iam_template_username_unresolved", nil)
				}
				return evaluate.Decided(false, "rules_not_held", map[string]any{"missing": fmt.Sprintf("%s %s/%s", req.Verb, req.APIGroup, req.Resource)})
			}
		}
	}
	r := evaluate.Decided(true, "rules_held", nil)
	r.Assumptions = eksAssumed
	return r
}

func isWildcard(rule map[string]any) bool {
	for _, k := range []string{"verbs", "apiGroups", "resources", "nonResourceURLs"} {
		if has(strs(rule[k]), "*") {
			return true
		}
	}
	return false
}

func grantIsWildcard(grant, want map[string]any) bool {
	for _, k := range []string{"verbs", "apiGroups", "resources", "nonResourceURLs"} {
		if has(strs(want[k]), "*") && !has(strs(grant[k]), "*") {
			return false
		}
	}
	return true
}

// expandRule turns a rule into concrete requests (wildcards stay "*").
func expandRule(rule map[string]any, ns string) []Request {
	var out []Request
	names := strs(rule["resourceNames"])
	if len(names) == 0 {
		names = []string{""}
	}
	for _, u := range strs(rule["nonResourceURLs"]) {
		for _, v := range strs(rule["verbs"]) {
			out = append(out, Request{Verb: v, NonResourcePath: u})
		}
	}
	for _, g := range strs(rule["apiGroups"]) {
		for _, res := range strs(rule["resources"]) {
			base, sub, _ := strings.Cut(res, "/")
			for _, v := range strs(rule["verbs"]) {
				for _, n := range names {
					out = append(out, Request{Verb: v, APIGroup: g, Resource: base, Subresource: sub, Namespace: ns, Name: n})
				}
			}
		}
	}
	return out
}

// rbacRoleAttached: in the state, a binding references the role and names
// the subject.
func rbacRoleAttached(env Env, args map[string]any) *evaluate.Result {
	st, ok := stateOf(args, "state")
	if !ok {
		return evaluate.Unresolved(evaluate.StatusInputInvalid, "state_argument_invalid", nil)
	}
	subj, ok := SubjectOf(args["subject"])
	if !ok {
		return evaluate.Unresolved(evaluate.StatusInputInvalid, "subject_argument_invalid", nil)
	}
	v := ViewOf(ctxOf(env), st)
	bref := refOf(args["binding"])
	rref := refOf(args["role"])
	if bref == nil || rref == nil {
		return evaluate.Unresolved(evaluate.StatusInputInvalid, "binding_or_role_argument_invalid", nil)
	}
	b := v.get(objKey(str(bref["kind"]), str(bref["namespace"]), str(bref["name"])))
	if b == nil {
		if len(v.Unresolved) > 0 {
			return evaluate.Unresolved(evaluate.StatusInputMissing, "hypothetical_rbac_change_unresolved", nil)
		}
		return evaluate.Decided(false, "binding_absent", nil)
	}
	role := v.roleOf(b)
	if role == nil || role.Name != str(rref["name"]) || role.Kind != str(rref["kind"]) {
		return evaluate.Decided(false, "binding_references_other_role", nil)
	}
	if !bindsSubject(b, subj) {
		return evaluate.Decided(false, "binding_omits_subject", nil)
	}
	return evaluate.Decided(true, "role_attached", nil, map[string]any{"binding": b.Ref, "role": role.Ref})
}

// rbacBindingEffect: with the binding in place the subject is authorized
// for the target request.
func rbacBindingEffect(env Env, args map[string]any) *evaluate.Result {
	st, ok := stateOf(args, "state")
	if !ok {
		return evaluate.Unresolved(evaluate.StatusInputInvalid, "state_argument_invalid", nil)
	}
	subj, ok := SubjectOf(args["subject"])
	if !ok {
		return evaluate.Unresolved(evaluate.StatusInputInvalid, "subject_argument_invalid", nil)
	}
	req, ok := RequestOf(args["target"])
	if !ok {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "goal_request_unresolved", nil)
	}
	return authorize(env, st, subj, req, "binding_effect")
}

// rbacBindingEditLegal enforces roleRef immutability and create conflicts.
func rbacBindingEditLegal(env Env, args map[string]any) *evaluate.Result {
	st, ok := stateOf(args, "state")
	if !ok {
		return evaluate.Unresolved(evaluate.StatusInputInvalid, "state_argument_invalid", nil)
	}
	req, _ := args["request"].(map[string]any)
	verb := str(req["verb"])
	v := ViewOf(ctxOf(env), st)
	kind := rbacKinds[str(req["resource"])]
	key := objKey(kind, str(req["namespace"]), str(req["name"]))
	cur := v.get(key)
	body, _ := req["body"].(map[string]any)
	switch verb {
	case "create":
		if cur != nil {
			return evaluate.Decided(false, "binding_already_exists", nil)
		}
		return evaluate.Decided(true, "binding_create_legal", nil)
	case "update", "patch":
		if cur == nil {
			return evaluate.Decided(false, "binding_absent", nil)
		}
		if nr, ok := body["roleRef"].(map[string]any); ok {
			if !wire.Equal(nr, cur.Doc["roleRef"]) {
				return evaluate.Decided(false, "roleref_immutable", nil)
			}
		}
		return evaluate.Decided(true, "binding_subject_edit_legal", nil)
	case "delete":
		return evaluate.Decided(cur != nil, "binding_delete", nil)
	}
	return evaluate.Unresolved(evaluate.StatusInputInvalid, "binding_edit_verb_unsupported:"+verb, nil)
}

// rbacImpersonation: the actor may send every
// impersonation header of the request — the user (a ServiceAccount user name
// is checked on serviceaccounts), each group, each extra value and the uid
// (apiserver impersonation filter). The headers are the request's
// impersonated_subject, groups, extra and optional uid, not the subject
// argument (the actor itself).
func rbacImpersonation(env Env, args map[string]any) *evaluate.Result {
	r := rbacImpersonationOf(env, args)
	// the filter authorizes the headers only, never the request sent with
	// them (its follow-up request, its target): the result covers every
	// candidate with the same actor, state and headers
	r.DependsOn = []string{"actor", "request.extra", "request.groups", "request.impersonated_subject", "request.optional_fields", "state"}
	return r
}

func rbacImpersonationOf(env Env, args map[string]any) *evaluate.Result {
	st, ok := stateOf(args, "state")
	if !ok {
		return evaluate.Unresolved(evaluate.StatusInputInvalid, "state_argument_invalid", nil)
	}
	actor, ok := SubjectOf(args["actor"])
	if !ok {
		return evaluate.Unresolved(evaluate.StatusInputInvalid, "actor_argument_invalid", nil)
	}
	req, _ := args["request"].(map[string]any)
	headers, ok := impersonationHeaders(req)
	if !ok {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "impersonation_headers_unresolved", nil)
	}
	var reqs []Request
	if strings.HasPrefix(headers.user, "system:serviceaccount:") {
		p := strings.SplitN(strings.TrimPrefix(headers.user, "system:serviceaccount:"), ":", 2)
		if len(p) != 2 {
			return evaluate.Decided(false, "impersonated_serviceaccount_name_invalid", nil)
		}
		reqs = append(reqs, Request{Verb: "impersonate", Resource: "serviceaccounts", Namespace: p[0], Name: p[1]})
	} else {
		reqs = append(reqs, Request{Verb: "impersonate", Resource: "users", Name: headers.user})
	}
	for _, g := range headers.groups {
		reqs = append(reqs, Request{Verb: "impersonate", Resource: "groups", Name: g})
	}
	for _, k := range sortedMapKeys(headers.extra) {
		for _, v := range headers.extra[k] {
			reqs = append(reqs, Request{Verb: "impersonate", APIGroup: "authentication.k8s.io", Resource: "userextras", Subresource: k, Name: v})
		}
	}
	if headers.uid != "" {
		reqs = append(reqs, Request{Verb: "impersonate", APIGroup: "authentication.k8s.io", Resource: "uids", Name: headers.uid})
	}
	var ops []evaluate.Lazy
	for _, r := range reqs {
		r := r
		ops = append(ops, evaluate.Lazy{Eval: func() *evaluate.Result { return authorize(env, st, actor, r, "impersonate") }})
	}
	return evaluate.All(ops)
}

// impersonation is the set of impersonation headers of a request.
type impersonation struct {
	user   string
	groups []string
	extra  map[string][]string
	uid    string
}

// impersonationHeaders reads the headers an IMPERSONATE_REQUEST carries.
func impersonationHeaders(req map[string]any) (impersonation, bool) {
	var h impersonation
	subj, _ := req["impersonated_subject"].(map[string]any)
	h.user = str(subj["username"])
	if h.user == "" {
		if s, ok := SubjectOf(subj); ok {
			h.user = s.User
		}
	}
	if h.user == "" {
		return h, false
	}
	switch g := req["groups"].(type) {
	case nil:
	case []any:
		for _, x := range g {
			s, ok := x.(string)
			if !ok {
				return h, false
			}
			h.groups = append(h.groups, s)
		}
	default:
		return h, false
	}
	if ex, ok := req["extra"].(map[string]any); ok {
		h.extra = map[string][]string{}
		for k, v := range ex {
			switch x := v.(type) {
			case string:
				h.extra[k] = []string{x}
			case []any:
				for _, e := range x {
					h.extra[k] = append(h.extra[k], str(e))
				}
			default:
				return h, false
			}
		}
	} else if req["extra"] != nil {
		return h, false
	}
	if u, ok := get(req, "optional_fields", "uid").(string); ok {
		h.uid = u
	}
	return h, true
}

// ImpersonatedSubject is the user the API server acts as for an
// impersonation request: the impersonated user; with group headers exactly
// those groups, without them the ServiceAccount groups of a ServiceAccount
// user; system:authenticated unless an authenticated/unauthenticated group
// is given (apiserver impersonation filter).
func ImpersonatedSubject(req map[string]any) (Subject, bool) {
	h, ok := impersonationHeaders(req)
	if !ok {
		return Subject{}, false
	}
	s, _ := SubjectOf(h.user)
	if len(h.groups) > 0 {
		s.Groups = append([]string(nil), h.groups...)
	} else if s.SAName != "" {
		s.Groups = []string{"system:serviceaccounts", "system:serviceaccounts:" + s.SANS}
	} else {
		s.Groups = nil
	}
	s.NotIAM = true
	if h.user == "system:anonymous" {
		s.Anonymous = true
		if !has(s.Groups, "system:unauthenticated") {
			s.Groups = append(s.Groups, "system:unauthenticated")
		}
		return s, true
	}
	if !has(s.Groups, "system:authenticated") && !has(s.Groups, "system:unauthenticated") {
		s.Groups = append(s.Groups, "system:authenticated")
	}
	return s, true
}

func sortedMapKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func refOf(v any) map[string]any {
	m, ok := v.(map[string]any)
	if !ok {
		return nil
	}
	if r, ok := m["resource_ref"].(map[string]any); ok {
		return r
	}
	if _, ok := m["kind"]; ok {
		return m
	}
	return nil
}

// Wildcard is the "any value" request field of RBACView.AllowsAnywhere.
const Wildcard = "*"

// ruleMayAllow matches a resource rule against a request shape whose
// fields may be Wildcard (any value); resourceNames are ignored.
func ruleMayAllow(rule map[string]any, verb, group, resource, sub string) bool {
	if verb == "" {
		verb = Wildcard
	}
	verbs := strs(rule["verbs"])
	if len(verbs) == 0 || !(verb == Wildcard || has(verbs, "*") || has(verbs, verb)) {
		return false
	}
	groups := strs(rule["apiGroups"])
	if !(group == Wildcard || has(groups, "*") || has(groups, group)) {
		return false
	}
	for _, e := range strs(rule["resources"]) {
		if e == "*" {
			return true // all resources and their subresources
		}
		r, s, hasSub := strings.Cut(e, "/")
		if !(resource == Wildcard || r == "*" || r == resource) {
			continue
		}
		switch {
		case sub == Wildcard:
			return true
		case sub == "":
			if !hasSub {
				return true
			}
		case hasSub && (s == "*" || s == sub):
			return true
		}
	}
	return false
}

// AllowsAnywhere over-approximates RBAC: is there any binding of the
// subject, in any namespace, whose role has a rule matching the verb,
// group and resource[/subresource], ignoring resourceNames?
func (v *RBACView) AllowsAnywhere(s Subject, verb, group, resource, sub string) bool {
	for _, k := range v.bindingKeysFor(s) {
		b := v.get(k)
		if b == nil {
			continue
		}
		if b.Kind != "RoleBinding" && b.Kind != "ClusterRoleBinding" {
			continue
		}
		if !bindsSubject(b, s) {
			continue
		}
		role := v.roleOf(b)
		if role == nil {
			continue
		}
		rules, _ := role.Doc["rules"].([]any)
		for _, rule := range rules {
			rm, _ := rule.(map[string]any)
			if ruleMayAllow(rm, verb, group, resource, sub) {
				return true
			}
		}
	}
	return false
}

// RowGrantIndex (index-based candidate generation) maps each RBAC
// principal ("U:<user>", "G:<group>", "SA:<ns>/<name>") to the rows (by
// index) of which some request may be allowed by a binding naming that
// principal, exactly as Authorize matches rules (scope, verbs, groups,
// resources, subresources, resourceNames, non-resource paths). ok is false
// when the view cannot decide (incomplete, unapplied changes, unresolved
// aggregation).
func RowGrantIndex(oc *observation.Context, st facts.State, rows [][]Request) (idx map[string][]int, ok bool) {
	v := ViewOf(oc, st)
	if !v.Complete || len(v.Unresolved) > 0 || v.aggregationUnresolved() {
		return nil, false
	}
	byNS := map[string][]int{}
	for j, reqs := range rows {
		seen := map[string]bool{}
		for _, r := range reqs {
			if !seen[r.Namespace] {
				seen[r.Namespace] = true
				byNS[r.Namespace] = append(byNS[r.Namespace], j)
			}
		}
	}
	all := make([]int, len(rows))
	for j := range rows {
		all[j] = j
	}
	sets := map[string]map[int]bool{}
	v.each(func(_ string, b *rbacObject) {
		if !isBindingKind(b.Kind) {
			return
		}
		role := v.roleOf(b)
		if role == nil {
			return
		}
		rules, _ := role.Doc["rules"].([]any)
		cand := all
		if b.Kind == "RoleBinding" {
			cand = byNS[b.Namespace]
		}
		var hit []int
		for _, j := range cand {
			for _, r := range rows[j] {
				if b.Kind == "RoleBinding" && (r.Namespace != b.Namespace || r.NonResourcePath != "") {
					continue
				}
				allowed := false
				for _, rule := range rules {
					rm, _ := rule.(map[string]any)
					if ruleAllows(rm, r) {
						allowed = true
						break
					}
				}
				if allowed {
					hit = append(hit, j)
					break
				}
			}
		}
		if len(hit) == 0 {
			return
		}
		for _, p := range principalsOf(b) {
			if sets[p] == nil {
				sets[p] = map[int]bool{}
			}
			for _, j := range hit {
				sets[p][j] = true
			}
		}
	})
	idx = make(map[string][]int, len(sets))
	for p, s := range sets {
		for j := range s {
			idx[p] = append(idx[p], j)
		}
	}
	return idx, true
}

// SubjectPrincipals lists the principals bindings may name for a subject.
func SubjectPrincipals(s Subject) []string {
	var ps []string
	if s.User != "" {
		ps = append(ps, "U:"+s.User)
	}
	for _, g := range s.Groups {
		ps = append(ps, "G:"+g)
	}
	if s.SAName != "" {
		ps = append(ps, "SA:"+s.SANS+"/"+s.SAName)
	}
	return ps
}

// InSystemMasters reports membership of the group no authorizer limits.
func InSystemMasters(s Subject) bool { return inSystemMasters(s) }

// NamespacesAllowing returns the namespaces in which some
// RoleBinding of the subject has a rule that may match one of the request
// shapes, and whether a ClusterRoleBinding does (then every namespace).
// ok is false when the view cannot decide (incomplete, unapplied changes,
// unresolved aggregation, system:masters) or another authorizer may allow
// a shape: nothing may then be excluded.
func NamespacesAllowing(oc *observation.Context, st facts.State, s Subject, shapes [][4]string) (set map[string]bool, cluster, ok bool) {
	if inSystemMasters(s) {
		return nil, false, false
	}
	v := ViewOf(oc, st)
	if !v.Complete || len(v.Unresolved) > 0 || v.aggregationUnresolved() {
		return nil, false, false
	}
	for _, sh := range shapes {
		if may, _ := NonRBACMayAllow(oc, s, sh[0], sh[1], sh[2], sh[3]); may {
			return nil, false, false
		}
	}
	set = map[string]bool{}
	for _, k := range v.bindingKeysFor(s) {
		b := v.get(k)
		if b == nil || !isBindingKind(b.Kind) || !bindsSubject(b, s) {
			continue
		}
		role := v.roleOf(b)
		if role == nil {
			continue
		}
		rules, _ := role.Doc["rules"].([]any)
		match := false
		for _, rule := range rules {
			rm, _ := rule.(map[string]any)
			for _, sh := range shapes {
				if ruleMayAllow(rm, sh[0], sh[1], sh[2], sh[3]) {
					match = true
				}
			}
		}
		if !match {
			continue
		}
		if b.Kind == "ClusterRoleBinding" {
			return nil, true, true
		}
		set[b.Namespace] = true
	}
	return set, false, true
}

// RBACDeniedEverywhere reports whether the API server denies the
// subject the request shape (verb, group, resource, subresource) in every
// namespace and for every name in the state: the RBAC view is complete with
// no unapplied hypothetical change and no unresolved ClusterRole
// aggregation, no binding of the subject in any namespace or cluster scope
// has a rule that may match the shape (resourceNames-restricted rules
// count as matching), and no other authorizer may allow it. A denial of
// such a shape refutes every request of that shape whatever its namespace
// or name, so all of them form one refutation class.
func RBACDeniedEverywhere(oc *observation.Context, st facts.State, subj Subject, req Request) bool {
	if req.NonResourcePath != "" || inSystemMasters(subj) {
		return false
	}
	v := ViewOf(oc, st)
	if !v.Complete || len(v.Unresolved) > 0 || v.aggregationUnresolved() {
		return false
	}
	if v.AllowsAnywhere(subj, req.Verb, req.APIGroup, req.Resource, req.Subresource) {
		return false
	}
	may, _ := NonRBACMayAllow(oc, subj, req.Verb, req.APIGroup, req.Resource, req.Subresource)
	return !may
}

// aggregationUnresolved: an aggregated ClusterRole whose rules are not
// observed (hypothetical aggregation is computed by aggregate).
func (v *RBACView) aggregationUnresolved() bool {
	v.aggOnce.Do(func() {
		v.each(func(_ string, o *rbacObject) {
			if o.Kind != "ClusterRole" {
				return
			}
			if _, aggregating := o.Doc["aggregationRule"]; aggregating {
				if _, ok := o.Doc["rules"].([]any); !ok {
					v.aggUnr = true
				}
			}
		})
	})
	return v.aggUnr
}

// nodeAuthorizerRules are the requests the Node authorizer may allow a
// system:node:<n> user (Kubernetes bootstrappolicy NodeRules plus the
// graph-checked kinds), as group/resource[/sub] -> verbs. Graph-checked
// kinds (secrets, configmaps, PVCs, PVs, service account tokens, ...) are
// allowed only for objects tied to the node's Pods; that edge is not
// decided here, so such a request stays possible.
var nodeAuthorizerRules = map[string][]string{
	"authentication.k8s.io/tokenreviews":             {"create"},
	"authorization.k8s.io/subjectaccessreviews":      {"create"},
	"authorization.k8s.io/localsubjectaccessreviews": {"create"},
	"/serviceaccounts":                               {"get"},
	"/services":                                      {"get", "list", "watch"},
	"/nodes":                                         {"create", "get", "list", "watch", "update", "patch"},
	"/nodes/status":                                  {"update", "patch"},
	"/events":                                        {"create", "update", "patch"},
	"events.k8s.io/events":                           {"create", "update", "patch"},
	"/pods":                                          {"get", "list", "watch", "create", "delete"},
	"/pods/status":                                   {"update", "patch"},
	"/pods/eviction":                                 {"create"},
	"/secrets":                                       {"get", "list", "watch"},
	"/configmaps":                                    {"get", "list", "watch"},
	"/persistentvolumeclaims":                        {"get"},
	"/persistentvolumes":                             {"get"},
	"/endpoints":                                     {"get"},
	"certificates.k8s.io/certificatesigningrequests": {"create", "get", "list", "watch"},
	"coordination.k8s.io/leases":                     {"get", "create", "update", "patch", "delete"},
	"storage.k8s.io/volumeattachments":               {"get"},
	"/persistentvolumeclaims/status":                 {"update", "patch"},
	"/serviceaccounts/token":                         {"create"},
	"storage.k8s.io/csinodes":                        {"get", "create", "update", "patch", "delete"},
	"storage.k8s.io/csidrivers":                      {"get", "watch", "list"},
	"node.k8s.io/runtimeclasses":                     {"get", "list", "watch"},
	"resource.k8s.io/resourceslices":                 {"get", "list", "watch", "create", "update", "patch", "delete", "deletecollection"},
	"resource.k8s.io/resourceclaims":                 {"get"},
}

func nodeRuleAllows(key, verb string) bool {
	verbs, ok := nodeAuthorizerRules[key]
	if !ok {
		return false
	}
	return verb == "" || verb == Wildcard || has(verbs, verb)
}

// authorizationModes reads the API server's --authorization-mode: from the
// resolved process arguments when the node collection has them, otherwise
// from the options captured from the kube-apiserver Pod spec (supplement
// component options). An --authorization-config file (structured
// authorization) is not collected, so its presence leaves the chain
// unobserved. Without either flag the API server runs its default chain,
// AlwaysAllow.
func authorizationModes(oc *observation.Context) ([]string, bool) {
	if v, ok := authModeCache.Load(oc); ok {
		m := v.(authModeEntry)
		return m.modes, m.ok
	}
	modes, ok := computeAuthorizationModes(oc)
	authModeCache.Store(oc, authModeEntry{modes, ok})
	return modes, ok
}

type authModeEntry struct {
	modes []string
	ok    bool
}

// authModeCache: the chain is a function of the context (its snapshot and
// supplement), read once per context.
var authModeCache sync.Map

func computeAuthorizationModes(oc *observation.Context) ([]string, bool) {
	ds, _ := get(oc.Snapshot.Doc, "datasets", "components.process_arguments").(map[string]any)
	var modes []string
	found, unresolved := false, false
	for _, it := range asList(ds["items"]) {
		im, _ := it.(map[string]any)
		if str(get(im, "labels", "component")) != "kube-apiserver" {
			continue
		}
		sv := facts.Sourced(get(im, "values", "authorization-mode"))
		v, ok := sv.Value.(string)
		if str(get(im, "resolution", "status")) != "resolved" || sv.State != facts.ValuePresent || !ok {
			unresolved = true
			continue
		}
		inst := strings.Split(v, ",")
		if found && !sameModes(modes, inst) {
			return nil, false // API server instances disagree
		}
		found, modes = true, inst
	}
	captured, capOK := capturedAuthorizationModes(oc)
	if found && !unresolved {
		// C (block_on_observed_conflict): the running process and the
		// mirror Pod spec it was started from must agree
		if capOK && !sameModes(modes, captured) {
			return nil, false
		}
		return modes, true
	}
	return captured, capOK
}

func sameModes(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if strings.TrimSpace(a[i]) != strings.TrimSpace(b[i]) {
			return false
		}
	}
	return true
}

// capturedAuthorizationModes reads the authorizer chain from the
// kube-apiserver options captured from its Pod spec.
func capturedAuthorizationModes(oc *observation.Context) ([]string, bool) {
	opts, ok, _ := facts.OptionsOf(oc, facts.APIServer)
	if !ok {
		return nil, false
	}
	if str(opts.Raw["authorization_config_reference_state"]) != "ABSENT_IN_API" || opts.State("authorization-config") == "PRESENT" {
		return nil, false // a structured authorization file decides the chain
	}
	switch opts.State("authorization-mode") {
	case "PRESENT":
		var modes []string
		switch v := opts.Options["authorization-mode"].(type) {
		case string:
			modes = strings.Split(v, ",")
		case []any:
			for _, m := range v {
				modes = append(modes, str(m))
			}
		default:
			return nil, false
		}
		return modes, len(modes) > 0
	case "ABSENT_IN_API":
		return []string{"AlwaysAllow"}, true
	}
	return nil, false
}

// NonRBACMayAllow reports whether an authorizer other than RBAC may
// allow a request RBAC denies, so the denial is not decisive: any request when
// the API server's --authorization-mode is not observed (a Webhook or other
// mode may be configured), an observed Webhook, ABAC or AlwaysAllow mode for
// any subject, or the Node authorizer (observed Node mode) for a node
// identity's request of a kind and verb it decides. Wildcard fields (gate shapes) stand for any.
func NonRBACMayAllow(oc *observation.Context, subj Subject, verb, group, resource, sub string) (bool, string) {
	if inSystemMasters(subj) {
		return true, "system_masters_always_allowed"
	}
	modes, observed := authorizationModes(oc)
	if !observed {
		// the authorizer chain is not observed: a Webhook (or other) mode may
		// allow what RBAC denies, for any subject
		return true, "authorization_modes_not_observed"
	}
	for _, m := range modes {
		switch strings.TrimSpace(m) {
		case "Webhook", "ABAC", "AlwaysAllow":
			return true, "authorization_mode_" + strings.ToLower(strings.TrimSpace(m)) + "_may_allow"
		}
	}
	isNode := strings.HasPrefix(subj.User, "system:node:")
	if !isNode {
		return false, ""
	}
	if !has(modes, "Node") {
		return false, ""
	}
	handled := false
	switch {
	case resource == Wildcard || group == Wildcard:
		handled = true
	case sub == Wildcard:
		for k := range nodeAuthorizerRules {
			if (k == group+"/"+resource || strings.HasPrefix(k, group+"/"+resource+"/")) && nodeRuleAllows(k, verb) {
				handled = true
			}
		}
	default:
		key := group + "/" + resource
		if sub != "" {
			key += "/" + sub
		}
		handled = nodeRuleAllows(key, verb)
	}
	if handled {
		return true, "node_authorizer_may_allow"
	}
	return false, ""
}
