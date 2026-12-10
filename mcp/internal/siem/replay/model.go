// Package replay turns a KubeSeek attack path into the Kubernetes audit events
// an attacker would actually leave behind, mixes them with a benign cluster
// baseline and measures how the generated rules perform (detection rate per
// client variant, false positives per day, whole-path sequence detection).
//
// The event model is deliberately independent of the rule generator: request
// shapes come from the engine definition (and the report's bound values), but
// how real clients turn a request into audit events (kubectl exec over
// WebSocket logs verb get, server-side apply logs patch, list instead of get,
// privileged init containers ...) is encoded here, not in the catalog. A rule
// that only mirrors the catalog therefore gets caught when the catalog is
// wrong about client behaviour.
package replay

import (
	"crypto/sha1"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/catalog"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/definition"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/eval"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/sigma"
)

// Format ids.
const (
	CorpusFormat = "kubeseek.replay-corpus.v1"
	ScoreFormat  = "kubeseek.replay-score.v1"
)

// Event kinds. Attack kinds (primary, variant, alternate) must be detected;
// probe (a denied attempt) is informational; noise and lookalike are benign.
const (
	KindPrimary   = "primary"
	KindVariant   = "variant"
	KindAlternate = "alternate"
	KindProbe     = "probe"
	KindNoise     = "noise"
	KindLookalike = "lookalike"
)

// IsAttack reports whether a kind is attacker activity that rules must see.
func IsAttack(kind string) bool {
	return kind == KindPrimary || kind == KindVariant || kind == KindAlternate
}

// Base is the start of the synthetic day every corpus uses. Fixed so output is
// reproducible byte for byte.
var Base = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

// Labelled is one audit event with its ground truth.
type Labelled struct {
	ID      string         `json:"audit_id"`
	Kind    string         `json:"kind"`
	Step    string         `json:"step_id,omitempty"`
	Action  string         `json:"action,omitempty"`
	Variant string         `json:"variant"`
	Chain   string         `json:"chain,omitempty"`
	Actor   string         `json:"actor,omitempty"`
	Event   map[string]any `json:"event"`
}

// Request is the API request a step makes, after binding resolution.
type Request struct {
	APIGroup     string            `json:"api_group"`
	Resources    []string          `json:"resources"`
	Subresource  string            `json:"subresource,omitempty"`
	Verbs        []string          `json:"verbs"`
	Operation    string            `json:"operation,omitempty"`
	Namespace    string            `json:"namespace,omitempty"`
	Name         string            `json:"name,omitempty"`
	ResolvedFrom map[string]string `json:"resolved_from"`
}

// StepPlan describes how one path step was replayed.
type StepPlan struct {
	StepID     string   `json:"step_id"`
	Action     string   `json:"action"`
	Observable bool     `json:"observable"`
	Reason     string   `json:"reason,omitempty"`
	Request    *Request `json:"request,omitempty"`
	Actor      string   `json:"actor"`
	Variants   []string `json:"variants"`
}

// Chain is one end-to-end replay of the path by one actor.
type Chain struct {
	Name   string   `json:"name"`
	Actor  string   `json:"actor"`
	Events []string `json:"audit_ids"`
	Start  string   `json:"start"`
}

// Attack is the replay of one path.
type Attack struct {
	ScenarioID string      `json:"scenario_id"`
	PathID     string      `json:"path_id"`
	Steps      []StepPlan  `json:"steps"`
	Chains     []Chain     `json:"chains"`
	Events     []*Labelled `json:"-"`
}

// Options control attack synthesis.
type Options struct {
	Report  *definition.Report
	StepGap time.Duration // default 90s
	// MaxChains caps the number of end-to-end chains (primary + variants). Default 4.
	MaxChains int
}

// variant is one way a client turns a request into an audit event.
type variant struct {
	name     string
	kind     string
	verb     string
	resource string
	group    string
	sub      string
	code     int
	agent    string
	noName   bool
	body     map[string]any
}

// Synthesize builds the attack events for one path.
func Synthesize(cat *catalog.Catalog, def *definition.Definition, pathID string, opt Options) (*Attack, error) {
	p, ok := def.Path(pathID)
	if !ok {
		return nil, fmt.Errorf("scenario %s has no path %q", def.ID, pathID)
	}
	if opt.StepGap <= 0 {
		opt.StepGap = 90 * time.Second
	}
	if opt.MaxChains <= 0 {
		opt.MaxChains = 4
	}
	var bind *definition.Binding
	if opt.Report != nil {
		if err := opt.Report.CheckDefinition(def); err != nil {
			return nil, err
		}
		if res, ok := opt.Report.Find(def.ID, p.ID); ok {
			bind = res.Bind(def)
		}
	}
	ns := "ks-replay"
	if bind != nil && len(bind.Namespaces) > 0 {
		ns = bind.Namespaces[0]
	}
	var subjects []string
	if bind != nil {
		for _, s := range bind.Subjects {
			subjects = append(subjects, s.Username())
		}
	}
	actor := "system:serviceaccount:" + ns + ":ks-replay-foothold"
	if len(subjects) > 0 {
		actor = subjects[0]
	}
	if len(p.Steps) > 0 {
		if a := def.Actions[p.Steps[0].Use]; a != nil && strings.Contains(a.Name, "anonymous") {
			actor = "system:anonymous"
		}
	}
	impersonating := ""
	at := &Attack{ScenarioID: def.ID, PathID: p.ID}

	var plans []stepVariants
	for _, st := range p.Steps {
		act := def.Actions[st.Use]
		sp := StepPlan{StepID: st.ID, Action: st.Use, Actor: actor, Variants: []string{}}
		if act == nil {
			sp.Reason = "the definition has no action " + st.Use
			plans = append(plans, stepVariants{plan: sp})
			continue
		}
		bound := bind.Step(st.ID)
		req, reason := resolve(cat, act, bound, ns, bind)
		sv := stepVariants{req: req, actor: actor, imp: impersonating}
		if e := cat.Actions[act.Name]; e != nil && e.Actor != "" {
			// a controller sends this request on the attacker's behalf
			sv.actor, sp.Actor, sv.imp = e.Actor, e.Actor, ""
		}
		switch {
		case req == nil:
			sp.Reason = reason
		case req.Operation == "IMPERSONATE_REQUEST":
			target := "system:serviceaccount:kube-system:ks-replay-privileged"
			if len(subjects) > 1 {
				target = subjects[1]
			}
			impersonating = target
			sv.imp = target
			sv.vars = []variant{
				{name: "kubectl --as (access review)", kind: KindPrimary, verb: "create", group: "authorization.k8s.io", resource: "selfsubjectaccessreviews", code: 201, agent: kubectl, noName: true},
				{name: "kubectl get --as", kind: KindVariant, verb: "list", resource: "pods", code: 200, agent: kubectl, noName: true},
			}
			sp.Observable = true
		case req.Operation != "":
			sp.Reason = "operation " + req.Operation + " never reaches the API server"
		default:
			if nodeCredentialActions[act.Name] && !strings.HasPrefix(actor, "system:node:") {
				// These actions act with a node's credentials.
				actor = "system:node:ks-replay-node"
				sv.actor, sp.Actor = actor, actor
			}
			sv.vars = clientVariants(act.Name, req, strings.HasPrefix(actor, "system:node:"))
			sp.Observable = len(sv.vars) > 0
		}
		sp.Request = req
		for _, v := range sv.vars {
			sp.Variants = append(sp.Variants, v.kind+": "+v.name)
		}
		sv.plan = sp
		plans = append(plans, sv)
		if cat.IdentityChanging[act.Name] {
			actor = switchedIdentity(act.Name, ns, bound, subjects)
			impersonating = ""
		}
	}

	// Chains: chain k uses variant k of each step (falling back to the
	// primary), so every client variant is exercised in a full sequence.
	maxV := 1
	for _, sv := range plans {
		n := 0
		for _, v := range sv.vars {
			if v.kind != KindProbe {
				n++
			}
		}
		if n > maxV {
			maxV = n
		}
	}
	if maxV > opt.MaxChains {
		maxV = opt.MaxChains
	}
	for k := 0; k < maxV; k++ {
		start := Base.Add(2*time.Hour + time.Duration(k)*3*time.Hour + time.Duration(seed(def.ID+p.ID)%600)*time.Second)
		ch := Chain{Name: "primary", Actor: plans0Actor(plans), Start: start.Format(time.RFC3339)}
		if k > 0 {
			ch.Name = fmt.Sprintf("variant-%d", k)
		}
		t := start
		for _, sv := range plans {
			if len(sv.vars) == 0 {
				continue
			}
			var attack []variant
			for _, v := range sv.vars {
				if v.kind != KindProbe {
					attack = append(attack, v)
				}
			}
			v := attack[0]
			if k < len(attack) {
				v = attack[k]
			}
			ev := buildEvent(v, sv.req, sv.actor, sv.imp, t, def.ID, p.ID, ch.Name, sv.plan.StepID)
			at.Events = append(at.Events, &Labelled{ID: ev["auditID"].(string), Kind: v.kind, Step: sv.plan.StepID, Action: sv.plan.Action, Variant: v.name, Chain: ch.Name, Actor: sv.actor, Event: normalize(ev)})
			ch.Events = append(ch.Events, ev["auditID"].(string))
			t = t.Add(opt.StepGap)
		}
		if len(ch.Events) > 0 {
			at.Chains = append(at.Chains, ch)
		}
	}
	// Variants beyond MaxChains and denied probes are emitted standalone.
	t := Base.Add(20 * time.Hour)
	for _, sv := range plans {
		var attack []variant
		for _, v := range sv.vars {
			if v.kind != KindProbe {
				attack = append(attack, v)
			}
		}
		for i, v := range sv.vars {
			standalone := v.kind == KindProbe
			if !standalone {
				idx := -1
				for j, a := range attack {
					if a.name == v.name {
						idx = j
					}
				}
				standalone = idx >= maxV
			}
			if !standalone {
				continue
			}
			ev := buildEvent(v, sv.req, sv.actor, sv.imp, t.Add(time.Duration(i)*time.Second), def.ID, p.ID, "standalone", sv.plan.StepID)
			at.Events = append(at.Events, &Labelled{ID: ev["auditID"].(string), Kind: v.kind, Step: sv.plan.StepID, Action: sv.plan.Action, Variant: v.name, Actor: sv.actor, Event: normalize(ev)})
		}
		t = t.Add(time.Minute)
	}
	for _, sv := range plans {
		at.Steps = append(at.Steps, sv.plan)
	}
	return at, nil
}

// stepVariants is one step's replay state; vars[0] is the primary.
type stepVariants struct {
	plan  StepPlan
	req   *Request
	vars  []variant
	actor string
	imp   string
}

func plans0Actor(plans []stepVariants) string {
	for _, p := range plans {
		if len(p.vars) > 0 {
			return p.actor
		}
	}
	if len(plans) > 0 {
		return plans[0].actor
	}
	return ""
}

const kubectl = "kubectl/v1.31.2 (linux/amd64) kubernetes/5864a46"

// nodeCredentialActions are the actions (KubeSeek-041) that send their
// request with a node's credentials.
var nodeCredentialActions = map[string]bool{"request_bound_pod_token": true, "read_pod_referenced_secret": true}

// resolve fills a step's request from the definition, the report's bound
// values and, last, the catalog's binding defaults.
func resolve(cat *catalog.Catalog, act *definition.Action, bound *definition.Bound, ns string, bind *definition.Binding) (*Request, string) {
	entry := cat.Actions[act.Name]
	if entry != nil && entry.Observability == catalog.NotObservable {
		return nil, entry.Reason
	}
	sel := entry.RequestFor(act.Selected)
	if sel == nil {
		return nil, "the action declares no requests.selected field map"
	}
	if !sel.HasAPI {
		return &Request{Operation: sel.Operation, ResolvedFrom: map[string]string{"operation": "definition"}}, ""
	}
	r := &Request{ResolvedFrom: map[string]string{}, Namespace: ns}
	get := func(key, v string) ([]string, bool) {
		if !definition.IsVar(v) {
			r.ResolvedFrom[key] = "definition"
			if v == "" {
				return nil, true
			}
			return []string{v}, true
		}
		if vals := bound.Get(key); len(vals) > 0 {
			r.ResolvedFrom[key] = "report"
			return vals, true
		}
		if vals, src, ok := entry.Default(key, v); ok {
			r.ResolvedFrom[key] = src
			return vals, true
		}
		return nil, false
	}
	groups, _ := get("api_group", sel.APIGroup)
	resources, okR := get("resource", sel.Resource)
	subs, okS := get("subresource", sel.Subresource)
	verbs, okV := get("verb", sel.Verb)
	if !okR || !okV || !okS || len(resources) == 0 || len(verbs) == 0 {
		return nil, "the request has binding variables neither the report nor the catalog resolves"
	}
	if len(groups) > 0 {
		r.APIGroup = groups[0]
	}
	if len(subs) > 0 {
		r.Subresource = subs[0]
	}
	// A wildcard default stands for any custom resource: the replay sends
	// one concrete custom resource in a CRD-style group.
	if strings.ContainsAny(strings.Join(resources, ""), "*?") {
		resources = []string{"widgets"}
		if r.APIGroup == "" || strings.ContainsAny(r.APIGroup, "*?") {
			r.APIGroup = "example.kubeseek.io"
		}
	}
	r.Resources, r.Verbs = resources, verbs
	if bound != nil && len(bound.Namespaces) > 0 {
		r.Namespace = bound.Namespaces[0]
	}
	if bound != nil && len(bound.Names) > 0 {
		r.Name = bound.Names[0]
	}
	if r.Name == "" && bind != nil {
		for _, t := range bind.Targets {
			k := strings.ToLower(t.Kind)
			if k == strings.TrimSuffix(resources[0], "s") || k+"s" == resources[0] {
				r.Name = t.Name
				if t.Namespace != "" {
					r.Namespace = t.Namespace
				}
				break
			}
		}
	}
	if r.Name == "" {
		r.Name = "ks-replay-" + strings.TrimSuffix(resources[0], "s")
	}
	return r, ""
}

// clientVariants is the client behaviour model: the audit events real tools
// produce for one declared request.
func clientVariants(action string, r *Request, nodeActor bool) []variant {
	var out []variant
	add := func(v variant) {
		if v.group == "" {
			v.group = r.APIGroup
		}
		if v.sub == "" {
			v.sub = r.Subresource
		}
		if v.agent == "" {
			v.agent = kubectl
		}
		if v.code == 0 {
			v.code = 200
		}
		out = append(out, v)
	}
	for ri, res := range r.Resources {
		kind := KindPrimary
		if ri > 0 {
			kind = KindVariant
		}
		label := res
		if r.Subresource != "" {
			label += "/" + r.Subresource
		}
		for vi, verb := range r.Verbs {
			k := kind
			if vi > 0 {
				k = KindVariant
			}
			switch {
			case r.Subresource == "exec" || r.Subresource == "attach" || r.Subresource == "portforward":
				add(variant{name: "kubectl " + r.Subresource + " over WebSocket (" + label + ")", kind: k, verb: "get", resource: res, code: 101})
				add(variant{name: "kubectl " + r.Subresource + " over SPDY (" + label + ")", kind: KindVariant, verb: "create", resource: res, code: 101})
			case res == "nodes" && r.Subresource == "proxy":
				add(variant{name: "kubelet API POST through the API server proxy", kind: k, verb: "create", resource: res})
				add(variant{name: "kubelet API GET through the API server proxy", kind: KindVariant, verb: "get", resource: res})
				add(variant{name: "kubelet exec over WebSocket through the proxy", kind: KindVariant, verb: "get", resource: res, code: 101})
			case r.Subresource == "token" && verb == "create":
				add(variant{name: "TokenRequest (" + label + ")", kind: k, verb: "create", resource: res, code: 201})
			case r.Subresource == "eviction":
				add(variant{name: "eviction (" + label + ")", kind: k, verb: "create", resource: res, code: 201})
				add(variant{name: "plain pod delete instead of eviction", kind: KindAlternate, verb: "delete", resource: res, sub: "-"})
			case verb == "get" && r.Subresource == "" && nodeActor && res == "secrets":
				// The Node authorizer only lets a kubelet get Secrets its pods reference.
				add(variant{name: "get by name with node credentials (" + label + ")", kind: k, verb: "get", resource: res})
			case verb == "get" && r.Subresource == "":
				add(variant{name: "get by name (" + label + ")", kind: k, verb: "get", resource: res})
				add(variant{name: "list all (" + label + ")", kind: KindVariant, verb: "list", resource: res, noName: true})
				add(variant{name: "watch (" + label + ")", kind: KindVariant, verb: "watch", resource: res, noName: true})
			case verb == "list":
				add(variant{name: "list (" + label + ")", kind: k, verb: "list", resource: res, noName: true})
				add(variant{name: "watch (" + label + ")", kind: KindVariant, verb: "watch", resource: res, noName: true})
			case verb == "create":
				add(variant{name: "kubectl create (" + label + ")", kind: k, verb: "create", resource: res, code: 201})
				add(variant{name: "kubectl apply --server-side on a new object (" + label + ")", kind: KindVariant, verb: "patch", resource: res, code: 201, agent: kubectl + " (server-side apply)"})
			case verb == "update" || verb == "patch":
				add(variant{name: "kubectl patch (" + label + ")", kind: k, verb: "patch", resource: res})
				add(variant{name: "kubectl replace / PUT (" + label + ")", kind: KindVariant, verb: "update", resource: res})
			case verb == "delete":
				add(variant{name: "delete (" + label + ")", kind: k, verb: "delete", resource: res})
				add(variant{name: "delete --all / deletecollection (" + label + ")", kind: KindVariant, verb: "deletecollection", resource: res, noName: true})
			default:
				add(variant{name: verb + " (" + label + ")", kind: k, verb: verb, resource: res})
			}
		}
	}
	out = dedupeVariants(out)
	out = append(out, bodyVariants(action, r, out)...)
	attachBodies(action, r, out)
	// A denied attempt: rules ignore 4xx by default, so this documents probing.
	if len(out) > 0 {
		p := out[0]
		p.name = "denied attempt (" + p.verb + " " + p.resource + ", 403)"
		p.kind = KindProbe
		p.code = 403
		p.body = nil
		out = append(out, p)
	}
	return out
}

func dedupeVariants(in []variant) []variant {
	seen := map[string]bool{}
	var out []variant
	for _, v := range in {
		k := v.verb + "|" + v.resource + "|" + v.sub + "|" + fmt.Sprint(v.code)
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, v)
	}
	return out
}

// bodyVariants adds request-body techniques that keep the attacker's goal but
// change the JSON path (privileged init containers, controller templates ...).
func bodyVariants(action string, r *Request, base []variant) []variant {
	if len(base) == 0 {
		return nil
	}
	var out []variant
	if isPrivileged(action) {
		p := base[0]
		pod := func(spec map[string]any) map[string]any {
			return map[string]any{"apiVersion": "v1", "kind": "Pod", "metadata": map[string]any{"name": "ks-replay-pod"}, "spec": spec}
		}
		ctr := func(sc map[string]any) map[string]any {
			c := map[string]any{"name": "c", "image": "busybox:1.36"}
			if sc != nil {
				c["securityContext"] = sc
			}
			return c
		}
		mk := func(name, kind string, spec map[string]any) variant {
			v := p
			v.name, v.kind, v.body, v.resource = name, kind, pod(spec), "pods"
			return v
		}
		out = append(out,
			mk("hostPID pod", KindVariant, map[string]any{"hostPID": true, "containers": []any{ctr(nil)}}),
			mk("hostNetwork pod", KindVariant, map[string]any{"hostNetwork": true, "containers": []any{ctr(nil)}}),
			mk("hostPath volume pod", KindVariant, map[string]any{"containers": []any{ctr(nil)}, "volumes": []any{map[string]any{"name": "host", "hostPath": map[string]any{"path": "/"}}}}),
			mk("privileged init container", KindVariant, map[string]any{"initContainers": []any{ctr(map[string]any{"privileged": true})}, "containers": []any{ctr(nil)}}),
		)
		d := p
		d.name, d.kind, d.resource, d.group = "privileged pod template in a Deployment", KindAlternate, "deployments", "apps"
		d.body = map[string]any{"apiVersion": "apps/v1", "kind": "Deployment", "metadata": map[string]any{"name": "ks-replay"},
			"spec": map[string]any{"template": map[string]any{"spec": map[string]any{"containers": []any{ctr(map[string]any{"privileged": true})}}}}}
		out = append(out, d)
	}
	return out
}

func isPrivileged(action string) bool {
	return strings.Contains(action, "privileged") || strings.Contains(action, "scc")
}

// attachBodies gives primary create/update events the request body an
// attacker would send, so Request-level rules have something to inspect.
func attachBodies(action string, r *Request, vs []variant) {
	for i := range vs {
		v := &vs[i]
		if v.body != nil || (v.verb != "create" && v.verb != "patch" && v.verb != "update") || v.sub != "" && v.sub != "-" {
			continue
		}
		switch {
		case isPrivileged(action) && v.resource == "pods":
			v.body = map[string]any{"apiVersion": "v1", "kind": "Pod", "metadata": map[string]any{"name": "ks-replay-pod"},
				"spec": map[string]any{"containers": []any{map[string]any{"name": "c", "image": "busybox:1.36", "securityContext": map[string]any{"privileged": true}}}}}
		case strings.Contains(action, "hostpath") && v.resource == "persistentvolumes":
			v.body = map[string]any{"apiVersion": "v1", "kind": "PersistentVolume", "metadata": map[string]any{"name": "ks-replay-pv"},
				"spec": map[string]any{"capacity": map[string]any{"storage": "1Gi"}, "hostPath": map[string]any{"path": "/"}}}
		case v.resource == "rolebindings" || v.resource == "clusterrolebindings":
			v.body = map[string]any{"roleRef": map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "cluster-admin"},
				"subjects": []any{map[string]any{"kind": "ServiceAccount", "name": "ks-replay-foothold", "namespace": r.Namespace}}}
		case v.resource == "roles" || v.resource == "clusterroles":
			v.body = map[string]any{"rules": []any{map[string]any{"apiGroups": []any{"*"}, "resources": []any{"*"}, "verbs": []any{"*"}}}}
		case v.resource == "pods" && strings.Contains(action, "_sa"):
			v.body = map[string]any{"apiVersion": "v1", "kind": "Pod", "metadata": map[string]any{"name": "ks-replay-pod"},
				"spec": map[string]any{"serviceAccountName": "ks-replay-privileged", "containers": []any{map[string]any{"name": "c", "image": "busybox:1.36"}}}}
		}
	}
}

func switchedIdentity(action, ns string, b *definition.Bound, subjects []string) string {
	switch action {
	case "use_token_for_api":
		if b != nil && len(b.Names) > 0 {
			return "system:serviceaccount:" + ns + ":" + b.Names[0]
		}
		if len(subjects) > 1 {
			return subjects[len(subjects)-1]
		}
		return "system:serviceaccount:" + ns + ":ks-replay-stolen"
	case "issue_client_certificate":
		return "ks-replay-cert-user"
	case "relocate_victim_pod":
		return "system:node:ks-replay-node"
	}
	return "system:serviceaccount:" + ns + ":ks-replay-next"
}

var namespaced = map[string]bool{
	"nodes": false, "namespaces": false, "persistentvolumes": false, "clusterroles": false, "clusterrolebindings": false,
	"mutatingwebhookconfigurations": false, "validatingwebhookconfigurations": false, "validatingadmissionpolicies": false,
	"validatingadmissionpolicybindings": false, "mutatingadmissionpolicies": false, "mutatingadmissionpolicybindings": false,
	"apiservices": false, "certificatesigningrequests": false, "selfsubjectaccessreviews": false,
}

func isNamespaced(res string) bool {
	v, ok := namespaced[res]
	return !ok || v
}

func buildEvent(v variant, r *Request, actor, imp string, t time.Time, scenario, path, chain, step string) map[string]any {
	ns, name := "", ""
	if r != nil {
		ns, name = r.Namespace, r.Name
	}
	if !isNamespaced(v.resource) {
		ns = ""
	}
	if v.noName {
		name = ""
	}
	if v.resource == "selfsubjectaccessreviews" {
		ns = ""
	}
	sub := v.sub
	if sub == "-" {
		sub = ""
	}
	obj := map[string]any{"resource": v.resource}
	if v.group != "" {
		obj["apiGroup"] = v.group
		obj["apiVersion"] = "v1"
	} else {
		obj["apiVersion"] = "v1"
	}
	if sub != "" {
		obj["subresource"] = sub
	}
	if ns != "" {
		obj["namespace"] = ns
	}
	if name != "" {
		obj["name"] = name
	}
	id := sigma.UUIDv5(sigma.NamespaceKubeSeek, "replay|"+scenario+"|"+path+"|"+chain+"|"+step+"|"+v.name)
	user := map[string]any{"username": actor, "groups": groupsFor(actor)}
	ev := map[string]any{
		"apiVersion": "audit.k8s.io/v1", "kind": "Event", "level": "Metadata", "auditID": id,
		"stage": "ResponseComplete", "requestURI": uri(v, ns, name, sub), "verb": v.verb,
		"user": user, "sourceIPs": []any{"10.244.7." + fmt.Sprint(1+seed(actor)%200)}, "userAgent": v.agent,
		"objectRef": obj, "responseStatus": map[string]any{"metadata": map[string]any{}, "code": v.code},
		"requestReceivedTimestamp": t.UTC().Format("2006-01-02T15:04:05.000000Z"),
		"stageTimestamp":           t.Add(40 * time.Millisecond).UTC().Format("2006-01-02T15:04:05.000000Z"),
		"annotations":              map[string]any{"authorization.k8s.io/decision": decision(v.code)},
	}
	if imp != "" {
		ev["impersonatedUser"] = map[string]any{"username": imp}
	}
	if v.body != nil && v.resource != "secrets" {
		ev["level"] = "Request"
		ev["requestObject"] = v.body
	}
	return ev
}

func decision(code int) string {
	if code == 401 || code == 403 {
		return "forbid"
	}
	return "allow"
}

func groupsFor(user string) []any {
	switch {
	case user == "system:anonymous":
		return []any{"system:unauthenticated"}
	case strings.HasPrefix(user, "system:serviceaccount:"):
		parts := strings.Split(user, ":")
		return []any{"system:serviceaccounts", "system:serviceaccounts:" + parts[2], "system:authenticated"}
	case strings.HasPrefix(user, "system:node:"):
		return []any{"system:nodes", "system:authenticated"}
	}
	return []any{"system:authenticated"}
}

func uri(v variant, ns, name, sub string) string {
	prefix := "/api/v1"
	if v.group != "" {
		prefix = "/apis/" + v.group + "/v1"
	}
	p := prefix
	if ns != "" {
		p += "/namespaces/" + ns
	}
	p += "/" + v.resource
	if name != "" {
		p += "/" + name
	}
	if sub != "" {
		p += "/" + sub
	}
	if v.verb == "watch" {
		p += "?watch=true"
	}
	return p
}

// normalize round-trips through JSON so numbers are json.Number exactly like
// events decoded from a log file.
func normalize(ev map[string]any) map[string]any {
	b, _ := json.Marshal(ev)
	out, _ := eval.DecodeEvent(b)
	return out
}

func seed(s string) uint32 {
	h := sha1.Sum([]byte(s))
	return binary.BigEndian.Uint32(h[:4])
}

// SortEvents orders events by time, then audit id.
func SortEvents(evs []*Labelled) {
	sort.SliceStable(evs, func(i, j int) bool {
		ti, _ := evs[i].Event["requestReceivedTimestamp"].(string)
		tj, _ := evs[j].Event["requestReceivedTimestamp"].(string)
		if ti != tj {
			return ti < tj
		}
		return evs[i].ID < evs[j].ID
	})
}
