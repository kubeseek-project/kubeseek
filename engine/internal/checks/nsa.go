package checks

import (
	"strconv"
	"strings"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
)

// The checks from the NSA/CISA Kubernetes Hardening Guide that the API
// objects decide (docs/posture-checks-design.md 4.3). Each check states
// one fact about the configuration; whether the fact leads anywhere is
// what the attack paths judge (5.3 links the two).

// objectJudge judges one Namespace, Service, Role or binding.
type objectJudge func(e *env, r *observation.Resource) judgement

// objectJudges are the judges of the checks whose target is not a Pod.
var objectJudges = map[string]objectJudge{
	"ns.pod-security-label":      judgePodSecurityLabel,
	"ns.resource-quota":          judgeResourceQuota,
	"ns.no-network-policy":       judgeNetworkPolicy,
	"ns.no-default-deny":         judgeDefaultDeny,
	"svc.unrestricted-exposure":  judgeServiceExposure,
	"rbac.cluster-admin-binding": judgeClusterAdminBinding,
	"rbac.wildcard":              judgeWildcard,
	"rbac.secret-read":           judgeSecretRead,
	"rbac.pod-create-exec":       judgePodCreateExec,
	"rbac.escalation-verbs":      judgeEscalationVerbs,
	"rbac.nodes-proxy":           judgeNodesProxy,
	"rbac.anonymous-binding":     judgeAnonymousBinding,
}

func init() {
	for id, j := range map[string]judge{
		"pod.writable-root-fs": judgeWritableRootFS,
		"pod.resource-limits":  judgeResourceLimits,
		"sa.token-automount":   judgeTokenAutomount,
		"sa.default-account":   judgeDefaultAccount,
		"image.unpinned-tag":   judgeUnpinnedImage,
		"secret.env-injection": judgeSecretEnv,
	} {
		judges[id] = j
	}
}

// bootstrapRBAC reports a Role, ClusterRole or binding the API server
// creates and reconciles at every start (label
// kubernetes.io/bootstrapping=rbac-defaults): changes to it do not last, so
// the RBAC checks do not list it.
func bootstrapRBAC(r *observation.Resource) bool {
	v, _ := r.Labels["kubernetes.io/bootstrapping"].(string)
	return v == "rbac-defaults"
}

// ---- Pod checks -----------------------------------------------------------------

func judgeWritableRootFS(p *podView) judgement {
	var t tally
	p.securityContexts(&t, false, func(c, prefix string, sc map[string]any) {
		raw := get(sc, "readOnlyRootFilesystem")
		v, ok := t.at(c, prefix+".readOnlyRootFilesystem", sc, "readOnlyRootFilesystem").(bool)
		switch {
		case ok && !v:
			t.failed(c, prefix+".readOnlyRootFilesystem", v)
		case !ok && raw == nil:
			t.missing(c, prefix+".readOnlyRootFilesystem")
		}
	})
	// Windows containers cannot set it
	return linuxOnly(p, &t)
}

// limitedResources are the resources every container should have a limit
// for; resourceContainers the lists that can set one (ephemeral
// containers cannot).
var (
	limitedResources   = []string{"cpu", "memory"}
	resourceContainers = map[string]bool{"initContainers": true, "containers": true}
)

func judgeResourceLimits(p *podView) judgement {
	var t tally
	// Pod-level limits bound every container together
	podLimit := map[string]bool{}
	lim := t.at2("", "spec", p.spec, "resources", "limits")
	for _, res := range limitedResources {
		if t.at("", "spec.resources.limits."+res, lim, res) != nil {
			podLimit[res] = true
		}
	}
	// a withheld Pod-level limit may cover the containers
	podUnknown := len(t.unknown) > 0
	for _, c := range p.containers {
		if !resourceContainers[c.list] {
			continue
		}
		before := len(t.unknown)
		limits := t.at2(c.name, "", c.m, "resources", "limits")
		for _, res := range limitedResources {
			if podLimit[res] {
				continue
			}
			if t.at(c.name, "resources.limits."+res, limits, res) == nil && len(t.unknown) == before && !podUnknown {
				t.missing(c.name, "resources.limits."+res)
			}
		}
	}
	return t.done()
}

// serviceAccountOf is the service account a Pod runs as and whether the
// spec names it (spec.serviceAccountName, else the older
// spec.serviceAccount, else "default").
func (p *podView) serviceAccountOf(t *tally) (name, field string, named bool) {
	if s, _ := t.at("", "spec.serviceAccountName", p.spec, "serviceAccountName").(string); s != "" {
		return s, "spec.serviceAccountName", true
	}
	if s, _ := t.at("", "spec.serviceAccount", p.spec, "serviceAccount").(string); s != "" {
		return s, "spec.serviceAccount", true
	}
	return "default", "spec.serviceAccountName", false
}

func judgeDefaultAccount(p *podView) judgement {
	var t tally
	if p.mirror {
		// a static Pod runs without a service account
		return t.done()
	}
	name, field, named := p.serviceAccountOf(&t)
	switch {
	case len(t.unknown) > 0:
	case name != "default":
	case named:
		t.failed("", field, name)
	default:
		t.missing("", field)
	}
	return t.done()
}

func judgeTokenAutomount(p *podView) judgement {
	var t tally
	if p.mirror {
		return t.done()
	}
	// the Pod field wins over its service account's
	podRaw := get(p.spec, "automountServiceAccountToken")
	if v, ok := t.at("", "spec.automountServiceAccountToken", p.spec, "automountServiceAccountToken").(bool); ok {
		if v {
			t.failed("", "spec.automountServiceAccountToken", v)
		}
		return t.done()
	} else if podRaw != nil {
		return t.done() // withheld
	}
	name, _, _ := p.serviceAccountOf(&t)
	if len(t.unknown) > 0 {
		return t.done()
	}
	saField := "serviceaccount " + name + ".automountServiceAccountToken"
	sa := p.env.find(serviceAccountCollection, p.res.Ref.Namespace, name)
	if sa == nil {
		t.notCollected("", saField)
		return t.done()
	}
	saRaw := get(sa.Properties, "automountServiceAccountToken")
	v, ok := t.at("", saField, sa.Properties, "automountServiceAccountToken").(bool)
	switch {
	case ok && !v:
	case ok:
		t.missing("", "spec.automountServiceAccountToken")
		t.failed("", saField, v)
	case saRaw == nil:
		// neither sets it: the token is mounted
		t.missing("", "spec.automountServiceAccountToken")
		t.missing("", saField)
	}
	return t.done()
}

func judgeUnpinnedImage(p *podView) judgement {
	var t tally
	for _, c := range p.containers {
		image, _ := t.at(c.name, "image", c.m, "image").(string)
		if image == "" || strings.Contains(image, "@") {
			continue // no image read, or pinned by digest
		}
		last := image[strings.LastIndex(image, "/")+1:]
		i := strings.LastIndex(last, ":")
		if i < 0 || last[i+1:] == "latest" {
			t.failed(c.name, "image", image)
		}
	}
	return t.done()
}

func judgeSecretEnv(p *podView) judgement {
	var t tally
	for _, c := range p.containers {
		env, _ := t.at(c.name, "env", c.m, "env").([]any)
		for _, item := range env {
			if withheld(item) {
				t.withheldAt(c.name, "env")
				continue
			}
			name, _ := get(item, "name").(string)
			ref := t.at2(c.name, "env["+name+"]", item, "valueFrom", "secretKeyRef")
			if ref != nil {
				t.failed(c.name, "env["+name+"].valueFrom.secretKeyRef.name", get(ref, "name"))
			}
		}
		from, _ := t.at(c.name, "envFrom", c.m, "envFrom").([]any)
		for _, item := range from {
			if withheld(item) {
				t.withheldAt(c.name, "envFrom")
				continue
			}
			if ref := t.at(c.name, "envFrom.secretRef", item, "secretRef"); ref != nil {
				t.failed(c.name, "envFrom.secretRef.name", get(ref, "name"))
			}
		}
	}
	return t.done()
}

// ---- Namespace checks -----------------------------------------------------------

// psaEnforce is the namespace label of the Pod Security Admission enforce
// level.
const psaEnforce = "pod-security.kubernetes.io/enforce"

func judgePodSecurityLabel(_ *env, r *observation.Resource) judgement {
	var t tally
	field := "metadata.labels[" + psaEnforce + "]"
	switch v, present := r.Labels[psaEnforce]; {
	case !present:
		t.missing("", field)
	case v != "baseline" && v != "restricted":
		t.failed("", field, v)
	}
	return t.done()
}

// presence judges a check that passes when the namespace holds at least
// one object of the collections: it fails when none is listed and every
// collection is complete, and is unknown when one is not.
func presence(e *env, namespace string, kinds map[string]string, order []string) judgement {
	var t tally
	for _, kind := range order {
		if len(e.inNamespace(kinds[kind], namespace)) > 0 {
			return t.done()
		}
	}
	for _, kind := range order {
		if e.complete(kinds[kind]) {
			t.missing("", kind)
		} else {
			t.notCollected("", kind)
		}
	}
	if len(t.unknown) > 0 {
		t.fail = nil
	}
	return t.done()
}

var quotaKinds = map[string]string{"ResourceQuota": quotaCollection, "LimitRange": limitRangeCollection}

func judgeResourceQuota(e *env, r *observation.Resource) judgement {
	return presence(e, r.Ref.Name, quotaKinds, []string{"ResourceQuota", "LimitRange"})
}

var netpolKinds = map[string]string{"NetworkPolicy": netpolCollection}

func judgeNetworkPolicy(e *env, r *observation.Resource) judgement {
	return presence(e, r.Ref.Name, netpolKinds, []string{"NetworkPolicy"})
}

// policyDirections are the NetworkPolicy directions (policyTypes values).
var policyDirections = []string{"Ingress", "Egress"}

// directionPeers are, for each rule of a NetworkPolicy spec in a direction,
// the rule's peers (empty for a rule without peers).
func directionPeers(spec any, direction string) [][]any {
	var out [][]any
	if direction == "Ingress" {
		rules, _ := get(spec, "ingress").([]any)
		for _, rule := range rules {
			peers, _ := get(rule, "from").([]any)
			out = append(out, peers)
		}
		return out
	}
	rules, _ := get(spec, "egress").([]any)
	for _, rule := range rules {
		peers, _ := get(rule, "to").([]any)
		out = append(out, peers)
	}
	return out
}

// judgeDefaultDeny passes when, for each direction, a NetworkPolicy of the
// namespace selects every Pod (an empty podSelector), covers the direction
// and has no rule for it without peers (such a rule admits every peer).
// Then every Pod of the namespace is isolated: only what a policy allows
// gets through.
func judgeDefaultDeny(e *env, r *observation.Resource) judgement {
	var t tally
	denied := map[string]bool{}
	for _, np := range e.inNamespace(netpolCollection, r.Ref.Name) {
		spec := t.at("", "NetworkPolicy "+np.Ref.Name+".spec", np.Properties, "spec")
		sel := t.at("", "NetworkPolicy "+np.Ref.Name+".spec.podSelector", spec, "podSelector")
		if spec == nil || !selectsAll(sel) {
			continue
		}
		types, _ := t.at("", "NetworkPolicy "+np.Ref.Name+".spec.policyTypes", spec, "policyTypes").([]any)
		for _, d := range policyDirections {
			rules := directionPeers(spec, d)
			covered := false
			if len(types) > 0 {
				for _, ty := range types {
					covered = covered || ty == d
				}
			} else {
				// without policyTypes: Ingress always, Egress when it has rules
				covered = d == "Ingress" || len(rules) > 0
			}
			if !covered {
				continue
			}
			admitsAll := false
			for _, peers := range rules {
				admitsAll = admitsAll || len(peers) == 0
			}
			if !admitsAll {
				denied[d] = true
			}
		}
	}
	complete := e.complete(netpolCollection)
	for _, d := range policyDirections {
		if denied[d] {
			continue
		}
		if complete {
			t.missing("", "NetworkPolicy default deny "+d)
		} else {
			t.notCollected("", "NetworkPolicy default deny "+d)
		}
	}
	if len(t.unknown) > 0 {
		t.fail = nil
	}
	return t.done()
}

// selectsAll reports an empty label selector (it selects every Pod).
func selectsAll(sel any) bool {
	m, ok := sel.(map[string]any)
	if !ok || withheld(m) {
		return false
	}
	labels, _ := get(m, "matchLabels").(map[string]any)
	exprs, _ := get(m, "matchExpressions").([]any)
	return len(labels) == 0 && len(exprs) == 0
}

// ---- Service checks -------------------------------------------------------------

// openRanges are source ranges that admit every address.
var openRanges = map[string]bool{"0.0.0.0/0": true, "::/0": true}

// judgeServiceExposure fails a Service reachable from outside the cluster
// without a source range: a NodePort Service (every node opens the port), a
// LoadBalancer without loadBalancerSourceRanges (or with an open range), and
// any Service with externalIPs.
func judgeServiceExposure(_ *env, r *observation.Resource) judgement {
	var t tally
	spec := t.at("", "spec", r.Properties, "spec")
	typ, _ := t.at("", "spec.type", spec, "type").(string)
	switch typ {
	case "NodePort":
		t.failed("", "spec.type", typ)
	case "LoadBalancer":
		if serviceLoadBalancerInternal(r.Properties) {
			break
		}
		before := len(t.unknown)
		ranges, _ := t.at("", "spec.loadBalancerSourceRanges", spec, "loadBalancerSourceRanges").([]any)
		if len(t.unknown) > before {
			break
		}
		open := len(ranges) == 0
		for _, s := range ranges {
			cidr, _ := s.(string)
			open = open || openRanges[cidr]
		}
		if open {
			if len(ranges) == 0 {
				t.missing("", "spec.loadBalancerSourceRanges")
			} else {
				t.failed("", "spec.loadBalancerSourceRanges", ranges)
			}
		}
	}
	if ips, _ := t.at("", "spec.externalIPs", spec, "externalIPs").([]any); len(ips) > 0 {
		t.failed("", "spec.externalIPs", ips)
	}
	return t.done()
}

// serviceLoadBalancerInternal matches the KubeSeek-065 rule (facts/exposure.go):
// aws-load-balancer-scheme is read only by the AWS Load Balancer Controller
// (not by cloud-provider-aws), so scheme=internal or the controller's default
// is trusted only when aws-load-balancer-type is "external" or "nlb-ip".
// Without that evidence, only aws-load-balancer-internal=true (or 0.0.0.0/0)
// marks the LoadBalancer internal, and scheme=internet-facing always keeps it
// external.
func serviceLoadBalancerInternal(props map[string]any) bool {
	ann, _ := get(props, "metadata", "annotations").(map[string]any)
	if ann == nil {
		return false
	}
	strVal := func(k string) string {
		s, _ := ann[k].(string)
		return strings.ToLower(strings.TrimSpace(s))
	}
	scheme := strVal("service.beta.kubernetes.io/aws-load-balancer-scheme")
	if scheme == "internet-facing" {
		return false
	}
	internal := strVal("service.beta.kubernetes.io/aws-load-balancer-internal")
	lbType := strVal("service.beta.kubernetes.io/aws-load-balancer-type")
	if lbType == "external" || lbType == "nlb-ip" {
		if scheme != "" {
			return scheme == "internal"
		}
		return internal == "" || internal == "true" || internal == "0.0.0.0/0"
	}
	return internal == "true" || internal == "0.0.0.0/0"
}

// ---- RBAC checks ----------------------------------------------------------------

// rbacRule is one rule of a Role or ClusterRole.
type rbacRule struct {
	index                           int
	groups, resources, verbs, names []string
}

// rules reads the rules of a Role or ClusterRole; a withheld rule is
// recorded.
func rules(t *tally, r *observation.Resource) []rbacRule {
	list, _ := t.at("", "rules", r.Properties, "rules").([]any)
	var out []rbacRule
	for i, v := range list {
		if withheld(v) {
			t.withheldAt("", "rules["+strconv.Itoa(i)+"]")
			continue
		}
		out = append(out, rbacRule{index: i,
			groups: strs(get(v, "apiGroups")), resources: strs(get(v, "resources")),
			verbs: strs(get(v, "verbs")), names: strs(get(v, "resourceNames"))})
	}
	return out
}

func strs(v any) []string {
	list, _ := v.([]any)
	out := make([]string, 0, len(list))
	for _, x := range list {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func has(list []string, s string) bool {
	for _, x := range list {
		if x == s || x == "*" {
			return true
		}
	}
	return false
}

// grants reports whether the rule allows a verb on a resource of a group,
// as the RBAC authorizer matches: "*" matches any group, resource and verb,
// and "*/sub" any resource's subresource sub. resourceNames is not read.
func (r rbacRule) grants(group, resource, verb string) bool {
	if !has(r.groups, group) || !has(r.verbs, verb) {
		return false
	}
	_, sub, isSub := strings.Cut(resource, "/")
	for _, x := range r.resources {
		if x == "*" || x == resource || (isSub && x == "*/"+sub) {
			return true
		}
	}
	return false
}

func (r rbacRule) evidence() (string, any) {
	m := map[string]any{"apiGroups": anys(r.groups), "resources": anys(r.resources), "verbs": anys(r.verbs)}
	if len(r.names) > 0 {
		m["resourceNames"] = anys(r.names)
	}
	return "rules[" + strconv.Itoa(r.index) + "]", m
}

func anys(s []string) []any {
	out := make([]any, len(s))
	for i, x := range s {
		out[i] = x
	}
	return out
}

// judgeRules fails a role with a rule bad matches.
func judgeRules(r *observation.Resource, bad func(rbacRule) bool) judgement {
	var t tally
	for _, rule := range rules(&t, r) {
		if bad(rule) {
			field, v := rule.evidence()
			t.failed("", field, v)
		}
	}
	return t.done()
}

func judgeWildcard(_ *env, r *observation.Resource) judgement {
	return judgeRules(r, func(rule rbacRule) bool {
		for _, v := range rule.verbs {
			if v == "*" {
				return true
			}
		}
		for _, res := range rule.resources {
			if strings.Contains(res, "*") {
				return true
			}
		}
		return false
	})
}

// readVerbs are the verbs that return Secret contents.
var readVerbs = []string{"get", "list", "watch"}

func judgeSecretRead(_ *env, r *observation.Resource) judgement {
	return judgeRules(r, func(rule rbacRule) bool {
		if len(rule.names) > 0 {
			return false // only the named Secrets
		}
		for _, v := range readVerbs {
			if rule.grants("", "secrets", v) {
				return true
			}
		}
		return false
	})
}

// podEntry are the resources whose create runs code in a Pod: a new Pod, or
// a command in a running container.
var podEntry = []string{"pods", "pods/exec", "pods/attach"}

func judgePodCreateExec(_ *env, r *observation.Resource) judgement {
	return judgeRules(r, func(rule rbacRule) bool {
		for _, res := range podEntry {
			if rule.grants("", res, "create") {
				return true
			}
		}
		return false
	})
}

// escalation are the verbs that grant more than the holder has: bind and
// escalate on roles, impersonate on identities.
var escalation = []struct{ group, resource, verb string }{
	{rbacGroup, "roles", "bind"}, {rbacGroup, "clusterroles", "bind"},
	{rbacGroup, "roles", "escalate"}, {rbacGroup, "clusterroles", "escalate"},
	{"", "users", "impersonate"}, {"", "groups", "impersonate"}, {"", "serviceaccounts", "impersonate"},
	{"", "uids", "impersonate"},
}

func judgeEscalationVerbs(_ *env, r *observation.Resource) judgement {
	return judgeRules(r, func(rule rbacRule) bool {
		for _, x := range escalation {
			if rule.grants(x.group, x.resource, x.verb) {
				return true
			}
		}
		return false
	})
}

func judgeNodesProxy(_ *env, r *observation.Resource) judgement {
	return judgeRules(r, func(rule rbacRule) bool {
		for _, v := range []string{"get", "create", "update", "patch", "delete", "list", "watch"} {
			if rule.grants("", "nodes/proxy", v) {
				return true
			}
		}
		return false
	})
}

// subjects reads the subjects of a binding; a withheld subject is recorded.
func subjects(t *tally, r *observation.Resource) []map[string]any {
	list, _ := t.at("", "subjects", r.Properties, "subjects").([]any)
	var out []map[string]any
	for i, v := range list {
		m, _ := v.(map[string]any)
		if m == nil || withheld(m) {
			t.withheldAt("", "subjects["+strconv.Itoa(i)+"]")
			continue
		}
		out = append(out, m)
	}
	return out
}

func subjectOf(s map[string]any) map[string]any {
	out := map[string]any{"kind": get(s, "kind"), "name": get(s, "name")}
	if ns, ok := get(s, "namespace").(string); ok && ns != "" {
		out["namespace"] = ns
	}
	return out
}

// adminGroups are the groups a cluster grants cluster-admin to by design:
// system:masters (bypasses authorization) and the group of kubeadm's
// admin.conf from 1.29.
var adminGroups = map[string]bool{"system:masters": true, "kubeadm:cluster-admins": true}

func judgeClusterAdminBinding(_ *env, r *observation.Resource) judgement {
	var t tally
	ref := t.at("", "roleRef", r.Properties, "roleRef")
	if get(ref, "kind") != "ClusterRole" || get(ref, "name") != "cluster-admin" {
		return t.done()
	}
	for _, s := range subjects(&t, r) {
		kind, _ := get(s, "kind").(string)
		name, _ := get(s, "name").(string)
		if kind == "Group" && adminGroups[name] {
			continue
		}
		t.failed("", "subjects", subjectOf(s))
	}
	return t.done()
}

func judgeAnonymousBinding(_ *env, r *observation.Resource) judgement {
	var t tally
	for _, s := range subjects(&t, r) {
		kind, _ := get(s, "kind").(string)
		name, _ := get(s, "name").(string)
		if (kind == "User" && name == "system:anonymous") || (kind == "Group" && name == "system:unauthenticated") {
			t.failed("", "subjects", subjectOf(s))
		}
	}
	return t.done()
}
