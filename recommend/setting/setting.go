// Package setting grades what a remediation candidate takes away: the
// impact class of the settings (RBAC rules, host access settings, kubelet
// settings, an automounted token's permissions) the candidate removes, and
// how widely they apply (policy/setting-impact.yaml).
// The grade looks at the settings only, never at how many paths use them.
package setting

import (
	"fmt"
	"sort"
	"strings"

	"github.com/kubeseek-project/kubeseek/recommend/adapter"
	"github.com/kubeseek-project/kubeseek/recommend/candidate"
	"github.com/kubeseek-project/kubeseek/recommend/cluster"
	"github.com/kubeseek-project/kubeseek/recommend/policy"
)

// Scope levels (setting-impact.yaml scope_levels).
const (
	ScopeNarrow    = 1 // one named object; one node
	ScopeNamespace = 2 // a whole namespace; several nodes
	ScopeCluster   = 3 // the whole cluster; every node
)

// ReasonUnclassified: no setting of the candidate is in the table.
const ReasonUnclassified = "setting_unclassified"

// Match is one removed setting the table classifies.
type Match struct {
	Row     string `json:"row"`
	Class   string `json:"class"`
	Score   int    `json:"score"`
	Scope   int    `json:"scope"`
	Setting string `json:"setting"`
}

// Grade is the setting grade of one candidate.
type Grade struct {
	Score int
	Class string
	Scope int
	// Rows are the table rows that give the score (at the top scope first).
	Rows []string
	// Matches are every classified setting; Unclassified the settings no
	// row scores (shown apart, never read as low risk).
	Matches      []Match
	Unclassified []string
	// Reason is set when the candidate has no classified setting.
	Reason string
}

// Of grades a candidate.
func Of(c *candidate.Candidate, ix *cluster.Index, t *policy.SettingImpact) Grade {
	g := &grader{ix: ix, t: t}
	switch c.Family {
	case candidate.FamilyBindingRemove:
		g.bindingRemoval(c)
	case candidate.FamilyRuleNarrow:
		g.ruleNarrowing(c)
	case candidate.FamilyWorkloadSecurity:
		g.workload(c)
	case candidate.FamilyNodeSetting:
		g.node(c)
	case candidate.FamilyAutomount:
		g.token(c)
	case candidate.FamilyIAMTrust:
		g.cloud(c, candidate.IAMTrustSetting)
	case candidate.FamilyPodIdentity:
		g.cloud(c, candidate.PodIdentityAssociationSetting)
	default:
		g.unclassified("family " + c.Family)
	}
	return g.grade()
}

type grader struct {
	ix      *cluster.Index
	t       *policy.SettingImpact
	matches []Match
	uncl    []string
}

func (g *grader) unclassifiedf(format string, a ...any) { g.unclassified(fmt.Sprintf(format, a...)) }
func (g *grader) unclassified(s string)                 { g.uncl = append(g.uncl, s) }

func (g *grader) grade() Grade {
	out := Grade{Matches: g.matches, Unclassified: uniqSorted(g.uncl)}
	sort.SliceStable(out.Matches, func(i, j int) bool {
		a, b := out.Matches[i], out.Matches[j]
		if a.Score != b.Score {
			return a.Score > b.Score
		}
		if a.Scope != b.Scope {
			return a.Scope > b.Scope
		}
		return a.Row < b.Row
	})
	if len(out.Matches) == 0 {
		out.Reason = ReasonUnclassified
		return out
	}
	top := out.Matches[0]
	out.Score, out.Class, out.Scope = top.Score, top.Class, top.Scope
	for _, m := range out.Matches {
		if m.Score == top.Score {
			out.Rows = append(out.Rows, m.Row)
		}
	}
	out.Rows = uniqSorted(out.Rows)
	return out
}

func (g *grader) add(row, class string, scope int, setting string) {
	if class == policy.Unclassified {
		g.unclassifiedf("%s (%s)", setting, row)
		return
	}
	g.matches = append(g.matches, Match{Row: row, Class: class, Score: g.t.Score(class), Scope: scope, Setting: setting})
}

// ---- RBAC ----

// bindingCtx is where a rule is granted: cluster-wide (ClusterRoleBinding)
// or in one namespace (RoleBinding).
type bindingCtx struct {
	clusterWide bool
	namespace   string
	label       string
}

func ctxOf(kind, ns, name string) bindingCtx {
	b := bindingCtx{clusterWide: kind == "ClusterRoleBinding", namespace: ns}
	b.label = kind + " " + name
	if ns != "" {
		b.label = kind + " " + ns + "/" + name
	}
	return b
}

// bindingRemoval: every rule of the role each removed binding references.
func (g *grader) bindingRemoval(c *candidate.Candidate) {
	for _, o := range c.Alternative {
		ctx := ctxOf(o.Kind, o.Namespace, o.Name)
		var rules []adapter.Rule
		if b, ok := g.ix.Lookup(o); ok {
			if r, ok := g.ix.RoleOf(b); ok {
				rules = cluster.Rules(r)
			}
		}
		if rules == nil {
			// the role is not observed: the rules the engine reported
			for _, gr := range c.Grants() {
				if gr.Binding.Kind == o.Kind && gr.Binding.Namespace == o.Namespace && gr.Binding.Name == o.Name {
					rules = append(rules, gr.Rule)
				}
			}
		}
		if len(rules) == 0 {
			g.unclassifiedf("%s: role not observed", ctx.label)
			continue
		}
		g.rules(rules, rules, []bindingCtx{ctx}, "")
	}
}

// ruleNarrowing: only the verbs removed, in every binding of the role.
func (g *grader) ruleNarrowing(c *candidate.Candidate) {
	for _, ch := range c.Changes {
		var all []adapter.Rule
		var ctxs []bindingCtx
		if role, ok := g.ix.Lookup(ch.Object); ok {
			all = cluster.Rules(role)
			for _, b := range g.ix.BindingsOf(role) {
				ctxs = append(ctxs, ctxOf(b.Ref.Kind, b.Ref.Namespace, b.Ref.Name))
			}
		}
		if len(ctxs) == 0 {
			for _, o := range c.Alternative {
				ctxs = append(ctxs, ctxOf(o.Kind, o.Namespace, o.Name))
			}
		}
		var removed []adapter.Rule
		for _, rc := range ch.Rules {
			r := rc.Rule
			r.Verbs = rc.RemovedVerbs
			removed = append(removed, r)
		}
		if all == nil {
			all = removed
		}
		if len(removed) == 0 {
			g.unclassifiedf("%s: no rule to narrow", ch.Object.Label())
			continue
		}
		g.rules(removed, all, ctxs, "")
	}
}

// rules classifies each removed rule in each binding context. context are
// all the rules held with them (for rows that need two grants).
func (g *grader) rules(removed, context []adapter.Rule, ctxs []bindingCtx, prefix string) {
	for _, rule := range removed {
		desc := describeRule(rule)
		if len(rule.NonResourceURLs) > 0 && len(rule.Resources) == 0 {
			g.unclassifiedf("%s%s", prefix, desc)
			continue
		}
		for _, ctx := range ctxs {
			hit := false
			for _, row := range g.t.RBAC {
				if !g.rowMatches(row, rule, context, ctx) {
					continue
				}
				hit = true
				g.add(prefix+row.ID, g.rbacClass(row, ctx), rbacScope(rule, ctx), prefix+desc+" ("+ctx.label+")")
			}
			if !hit {
				g.unclassifiedf("%s%s (%s)", prefix, desc, ctx.label)
			}
		}
	}
}

func (g *grader) rowMatches(row policy.RBACRow, rule adapter.Rule, context []adapter.Rule, ctx bindingCtx) bool {
	// a RoleBinding grants nothing on cluster-scoped resources
	if row.ClusterScoped && !ctx.clusterWide {
		return false
	}
	named := len(rule.ResourceNames) > 0
	switch row.Names {
	case "named":
		if !named {
			return false
		}
	case "unnamed":
		if named {
			return false
		}
	}
	switch {
	case row.WildcardAll:
		return has(rule.Verbs, "*") && has(rule.Resources, "*") && has(rule.APIGroups, "*")
	case len(row.AllOf) > 0:
		own := false
		for _, part := range row.AllOf {
			if allows([]adapter.Rule{rule}, part) {
				own = true
				continue
			}
			if !allows(context, part) {
				return false
			}
		}
		return own
	}
	return allows([]adapter.Rule{rule}, row.Requests)
}

func allows(rules []adapter.Rule, specs []policy.RequestSpec) bool {
	for _, r := range rules {
		for _, s := range specs {
			for _, v := range s.Verbs {
				for _, grp := range s.Groups {
					for _, res := range s.Resources {
						if candidate.RuleAllows(r, adapter.Request{Verb: v, APIGroup: grp, Resource: res}) {
							return true
						}
					}
				}
			}
		}
	}
	return false
}

// rbacClass: the namespace class at namespace scope, and workload
// creation where privileged Pods are not blocked is node control.
func (g *grader) rbacClass(row policy.RBACRow, ctx bindingCtx) string {
	class := row.Class
	if !ctx.clusterWide && row.NamespaceClass != "" {
		class = row.NamespaceClass
	}
	if row.PSAUnblockedClass != "" && !g.psaBlocked(ctx) && g.t.Score(row.PSAUnblockedClass) > g.t.Score(class) {
		class = row.PSAUnblockedClass
	}
	return class
}

// psaBlocked: the namespace (every namespace at cluster scope) enforces a
// Pod Security level that blocks privileged Pods. An unobserved namespace
// or a missing label is not blocked (the cluster's default admission
// configuration is not collected).
func (g *grader) psaBlocked(ctx bindingCtx) bool {
	blocked := func(ns string) bool {
		v, ok := g.ix.NamespaceLabel(ns, g.t.PSALabel)
		return ok && has(g.t.PSABlocking, v)
	}
	if !ctx.clusterWide {
		return blocked(ctx.namespace)
	}
	nss := g.ix.Namespaces()
	if len(nss) == 0 {
		return false
	}
	for _, ns := range nss {
		if !blocked(ns) {
			return false
		}
	}
	return true
}

func rbacScope(rule adapter.Rule, ctx bindingCtx) int {
	switch {
	case len(rule.ResourceNames) > 0:
		return ScopeNarrow
	case ctx.clusterWide:
		return ScopeCluster
	}
	return ScopeNamespace
}

func describeRule(r adapter.Rule) string {
	var res []string
	for _, x := range r.Resources {
		for _, grp := range r.APIGroups {
			if grp == "" {
				res = append(res, x)
			} else {
				res = append(res, grp+"/"+x)
			}
		}
	}
	if len(r.APIGroups) == 0 {
		res = append(res, r.Resources...)
	}
	res = append(res, r.NonResourceURLs...)
	s := strings.Join(r.Verbs, ",") + " " + strings.Join(res, ",")
	if len(r.ResourceNames) > 0 {
		s += " [" + strings.Join(r.ResourceNames, ",") + "]"
	}
	return s
}

// ---- host access settings ----

func (g *grader) workload(c *candidate.Candidate) {
	for _, ch := range c.Changes {
		var spec map[string]any
		scope := ScopeNamespace
		if res, ok := g.ix.Lookup(ch.Object); ok {
			spec = cluster.PodSpec(res)
		}
		if ch.Object.Kind == "Pod" {
			scope = ScopeNarrow
		} else {
			scope = g.nodeScope(ch.Object)
		}
		for _, s := range ch.Settings {
			g.hostSetting(s, spec, scope)
		}
	}
}

// nodeScope: a workload's Pods on every observed node, or on some.
func (g *grader) nodeScope(w adapter.Ref) int {
	total := g.ix.Nodes()
	nodes := map[string]bool{}
	for _, p := range g.ix.PodsOfWorkload(w) {
		if n := cluster.NodeOf(p); n != "" {
			nodes[n] = true
		}
	}
	if total > 0 && len(nodes) >= total {
		return ScopeCluster
	}
	return ScopeNamespace
}

// hostSetting classifies one setting as the engine names it.
func (g *grader) hostSetting(s string, spec map[string]any, scope int) {
	switch {
	case strings.HasPrefix(s, "capabilities.add "):
		for _, cp := range strings.Split(strings.TrimPrefix(s, "capabilities.add "), ",") {
			g.capability(strings.TrimPrefix(strings.TrimSpace(cp), "CAP_"), spec, scope)
		}
		return
	case s == "capabilities.drop without NET_RAW":
		// the runtime's default set keeps NET_RAW
		g.capabilityAs("NET_RAW", s, spec, scope)
		return
	}
	if path, readOnly, ok := parseMount(s); ok {
		g.mount(s, path, readOnly, scope)
		return
	}
	name := s
	if i := strings.IndexAny(s, "= "); i > 0 {
		name = s[:i]
	}
	for _, row := range g.t.Workload {
		if has(row.Settings, name) {
			g.add(row.ID, row.Class, scope, s)
			return
		}
	}
	g.unclassified(s)
}

func (g *grader) capability(cp string, spec map[string]any, scope int) {
	g.capabilityAs(cp, "capabilities.add "+cp, spec, scope)
}

// capabilityAs: ALL holds every capability; a row with with_pod needs that
// Pod setting; a capability no row scores falls to capabilities_other.
func (g *grader) capabilityAs(cp, desc string, spec map[string]any, scope int) {
	hit := false
	for _, row := range g.t.Workload {
		if len(row.Capabilities) == 0 {
			continue
		}
		if cp != "ALL" && !has(row.Capabilities, cp) {
			continue
		}
		if row.WithPod != "" && (spec == nil || spec[row.WithPod] != true) {
			continue
		}
		hit = true
		g.add(row.ID, row.Class, scope, desc)
	}
	if hit {
		return
	}
	for _, row := range g.t.Workload {
		if row.CapabilitiesOther {
			g.add(row.ID, row.Class, scope, desc)
			return
		}
	}
	g.unclassified(desc)
}

func (g *grader) mount(desc, path string, readOnly bool, scope int) {
	hit := false
	for _, row := range g.t.Workload {
		hp := row.HostPath
		if hp == nil {
			continue
		}
		if (hp.Mode == "write" && readOnly) || (hp.Mode == "read" && !readOnly) {
			continue
		}
		if len(hp.Paths) > 0 && !coversAny(path, hp.Paths) {
			continue
		}
		hit = true
		g.add(row.ID, row.Class, scope, desc)
	}
	if !hit {
		g.unclassified(desc)
	}
}

// parseMount reads "hostPath <path> (volume <v>[, read-only])" and
// "persistentVolumeClaim <claim> -> <path> (volume ...)".
func parseMount(s string) (path string, readOnly bool, ok bool) {
	var rest string
	switch {
	case strings.HasPrefix(s, "hostPath "):
		rest = strings.TrimPrefix(s, "hostPath ")
	case strings.HasPrefix(s, "persistentVolumeClaim "):
		_, after, found := strings.Cut(s, " -> ")
		if !found {
			return "", false, false
		}
		rest = after
	default:
		return "", false, false
	}
	path, tail, _ := strings.Cut(rest, " (volume ")
	return strings.TrimSpace(path), strings.HasSuffix(tail, ", read-only)"), path != ""
}

// coversAny: the mount exposes one of the paths (the path itself or a
// directory above it).
func coversAny(mount string, paths []string) bool {
	m := strings.TrimSuffix(mount, "/")
	for _, p := range paths {
		if m == "" || p == m || strings.HasPrefix(p, m+"/") {
			return true
		}
	}
	return false
}

// ---- node settings ----

func (g *grader) node(c *candidate.Candidate) {
	for _, ch := range c.Changes {
		for _, s := range ch.Settings {
			name, _, _ := strings.Cut(s, "=")
			hit := false
			for _, row := range g.t.Node {
				if has(row.Settings, name) {
					hit = true
					g.add(row.ID, row.Class, ScopeNarrow, s+" ("+ch.Object.Label()+")")
				}
			}
			if !hit {
				g.unclassified(s)
			}
		}
	}
}

// ---- cloud settings ----

// cloud: the cloud setting the change takes away (one role or one
// association: narrow scope). setting is the table's name for it: the
// trust policy condition that admits ServiceAccounts not naming the role,
// or the Pod Identity association whose ServiceAccount does not exist.
func (g *grader) cloud(c *candidate.Candidate, setting string) {
	for _, ch := range c.Changes {
		hit := false
		for _, row := range g.t.Cloud {
			if has(row.Settings, setting) {
				hit = true
				g.add(row.ID, row.Class, ScopeNarrow, setting+" ("+ch.Object.Label()+")")
			}
		}
		if !hit {
			g.unclassified(setting)
		}
	}
}

// ---- automounted token ----

// token: the RBAC permissions of the token's ServiceAccount (every binding
// whose subject covers it), graded by the RBAC rows.
func (g *grader) token(c *candidate.Candidate) { g.tokenOf(c.TokenSA()) }

func (g *grader) tokenOf(sa *adapter.Ref) {
	if sa == nil {
		g.unclassified("token: ServiceAccount not named")
		return
	}
	identity := "system:serviceaccount:" + sa.Namespace + ":" + sa.Name
	prefix := g.t.Token.ID + "/"
	found := false
	for _, b := range g.ix.Bindings() {
		match := false
		for _, s := range cluster.Subjects(b) {
			if cluster.SubjectMatches(s, identity) {
				match = true
				break
			}
		}
		if !match {
			continue
		}
		role, ok := g.ix.RoleOf(b)
		if !ok {
			g.unclassifiedf("%s%s %s/%s: role not observed", prefix, b.Ref.Kind, b.Ref.Namespace, b.Ref.Name)
			continue
		}
		found = true
		rules := cluster.Rules(role)
		g.rules(rules, rules, []bindingCtx{ctxOf(b.Ref.Kind, b.Ref.Namespace, b.Ref.Name)}, prefix)
	}
	if !found {
		g.unclassifiedf("%sServiceAccount %s/%s has no observed RBAC permission", prefix, sa.Namespace, sa.Name)
	}
}

func has(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}

func uniqSorted(in []string) []string {
	m := map[string]bool{}
	out := []string{}
	for _, s := range in {
		if !m[s] {
			m[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}
