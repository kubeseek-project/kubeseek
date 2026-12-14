// Package candidate turns fix point alternatives into remediation
// candidates: one candidate per alternative and variant, merged across
// paths by the alternative's key.
package candidate

import (
	"fmt"
	"sort"
	"strings"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/recommend/adapter"
	"github.com/kubeseek-project/kubeseek/recommend/cluster"
)

// Families.
const (
	FamilyBindingRemove    = "rbac.binding.remove"
	FamilyRuleNarrow       = "rbac.rule.narrow"
	FamilyWorkloadSecurity = "workload.security"
	FamilyNodeSetting      = "node.setting"
	FamilyAutomount        = "serviceaccount.automount"
	FamilyIAMTrust         = "cloud.iam_trust"
	FamilyPodIdentity      = "cloud.pod_identity"
)

// Limitations attached to candidates or path hits.
const (
	LimitObjectNotObserved   = "object_not_observed"
	LimitNarrowNotVerified   = "narrow_not_verified"
	LimitMarginalCovers      = "marginal_covers"
	LimitAggregatedRole      = "aggregated_role_rules_managed_by_controller"
	LimitBootstrapObject     = "bootstrap_object_reconciled_by_apiserver"
	LimitWildcardRewrite     = "wildcard_rule_rewrite"
	LimitWholeRule           = "narrow_applies_to_whole_rule"
	LimitRequestUnmatched    = "request_not_matched_to_rule"
	LimitSubjectNotMatched   = "subject_not_matched_binding_removed_whole"
	LimitUnsupportedFixKind  = "unsupported_fix_kind"
	LimitFieldNotVerified    = "field_revision_not_verified"
	LimitObservedWitnessOnly = "observed_witnesses_only"
	// workload.security, node.setting
	LimitWorkloadFunction    = "workload_function_not_evaluated"
	LimitControlPlane        = "control_plane_component"
	LimitStaticManifest      = "static_pod_manifest_on_node"
	LimitPodsNotReplaced     = "pods_not_replaced_automatically"
	LimitNextRunsOnly        = "applies_to_next_runs"
	LimitImmutableTemplate   = "pod_template_immutable_recreate"
	LimitNodeFile            = "node_file_change_outside_api"
	LimitCloudInstanceConfig = "cloud_instance_config_outside_k8s_api"
	LimitSettingAssumed      = "setting_assumed_not_observed"
	LimitStaticPodsStop      = "static_pods_on_node_stop"
	// LimitNodePodsLoseIMDS: after IMDSv2 + hop limit 1 the node's Pods
	// outside the host network cannot reach the instance metadata service
	// (node role credentials, region); none restarts.
	LimitNodePodsLoseIMDS = "node_pods_lose_instance_metadata"
	// LimitNodeInfrastructure: the setting belongs to a node infrastructure
	// DaemonSet (cluster.InfraDaemonSet); the component may not work without it.
	LimitNodeInfrastructure = "node_infrastructure_component"
	// serviceaccount.automount
	LimitExistingPodsKeepToken = "existing_pods_keep_token"
	// cloud.iam_trust: the trust policy is changed with the cloud API, and
	// the ServiceAccounts that use the role without naming it lose it
	// (whether any does is not observed); sessions already issued last
	// until they expire.
	LimitCloudIAMPolicy       = "cloud_iam_policy_outside_k8s_api"
	LimitUnnamedSubjectsLose  = "unnamed_serviceaccounts_lose_role"
	LimitIssuedSessionsRemain = "issued_role_sessions_remain_until_expiry"
	// cloud.pod_identity: the association is deleted with the EKS API; one
	// made ahead of a workload not deployed yet leaves that workload
	// without the role.
	LimitEKSAssociationAPI         = "eks_association_outside_k8s_api"
	LimitPreprovisionedAssociation = "preprovisioned_association_loses_role"
)

// PathHit is what a candidate does to one path.
type PathHit struct {
	PathID string `json:"path_id"`
	// Covers is the witnesses resting on the candidate's fix point: the ones
	// it removes alone (covers_total; the greedy covers of a legacy report).
	Covers    int64 `json:"covers"`
	Witnesses int64 `json:"witnesses"`
	Points    int   `json:"points"`
	// CutOrder is the fix point's place in the engine's greedy cut, nil
	// when the cut did not pick it.
	CutOrder *int `json:"cut_order,omitempty"`
	// Cut: this candidate alone removes every observed witness of the path
	// and the path has no witness outside the fix points.
	Cut bool `json:"cut"`
	// LowerBound lists why the observed figures may understate the path.
	LowerBound []string `json:"lower_bound,omitempty"`
	Marginal   bool     `json:"marginal_covers,omitempty"`
}

// Share is the fraction of the path's witnesses this candidate covers.
func (h PathHit) Share() float64 {
	if h.Witnesses == 0 {
		return 0
	}
	s := float64(h.Covers) / float64(h.Witnesses)
	if s > 1 {
		s = 1
	}
	return s
}

// RuleChange is the narrowing of one rule.
type RuleChange struct {
	Index        int          `json:"index"`
	Rule         adapter.Rule `json:"rule"`
	RemovedVerbs []string     `json:"removed_verbs"`
	RemoveRule   bool         `json:"remove_rule"`
	Wildcard     bool         `json:"wildcard,omitempty"`
	WholeRule    bool         `json:"whole_rule,omitempty"`
}

// Change is what happens to one target object.
type Change struct {
	Object   adapter.Ref `json:"object"`
	Mode     string      `json:"mode"` // procedure mode in procedures.yaml
	Observed bool        `json:"observed"`
	// binding removal
	RemovedSubjects   []cluster.Subject `json:"removed_subjects,omitempty"`
	RemainingSubjects int               `json:"remaining_subjects,omitempty"`
	// rule narrowing
	Rules []RuleChange `json:"rules,omitempty"`
	// workload.security: the container and its host access settings to
	// remove (all of them); node.setting: the kubelet settings to change.
	Container string   `json:"container,omitempty"`
	Settings  []string `json:"settings,omitempty"`
	// Node is the node whose file is edited: a mirror Pod's static manifest
	// or the kubelet configuration.
	Node string `json:"node,omitempty"`
	// Unsupported says why this change cannot be applied as written.
	Unsupported string   `json:"unsupported,omitempty"`
	Limitations []string `json:"limitations,omitempty"`
}

// Candidate is one remediation candidate.
type Candidate struct {
	Key         string        `json:"key"`
	Family      string        `json:"family"`
	FixKind     string        `json:"fix_kind"`
	Fix         string        `json:"fix"`
	Alternative []adapter.Ref `json:"alternative"` // the enabler objects (AND)
	Targets     []adapter.Ref `json:"targets"`     // the objects this variant changes
	Requests    []string      `json:"requests"`
	Identities  []string      `json:"identities"`
	Changes     []Change      `json:"changes"`
	Paths       []PathHit     `json:"paths"`
	Limitations []string      `json:"limitations,omitempty"`
	// Assumed names the model plan assumption the fix point rests on when
	// the setting was not observed (node.setting).
	Assumed string `json:"assumed,omitempty"`
	// Infrastructure says the setting belongs to a node infrastructure
	// component (cluster.InfraDaemonSet or cluster.InfraControlPlane):
	// shown with the candidate, not used in the ranking.
	Infrastructure string `json:"infrastructure,omitempty"`
	// NotObserved: a target object is missing from the snapshot.
	NotObserved bool `json:"-"`

	grants          []adapter.Grant
	container       string
	settings        []string
	staticPodOfNode string
	tokenSA         *adapter.Ref // serviceaccount.automount: the token's ServiceAccount
	// cloud.iam_trust: the trusted OIDC provider, the audience and the
	// subjects meant to use the role
	oidcProvider string
	audience     string
	intended     []string
	// cloud.pod_identity: the association and the ServiceAccount it names
	association *adapter.PodIdentityAssociation
}

// Set is the candidates of one report.
type Set struct {
	Candidates []*Candidate
	ByKey      map[string]*Candidate
	// PathCandidates lists the candidate keys of each path.
	PathCandidates map[string][]string
	// Unsupported counts alternatives of fix kinds without a variant.
	Unsupported map[string]int
}

// Build makes the candidates of the report's T paths.
func Build(rep *adapter.Report, ix *cluster.Index) *Set {
	set := &Set{ByKey: map[string]*Candidate{}, PathCandidates: map[string][]string{}, Unsupported: map[string]int{}}
	for _, p := range rep.Paths {
		residual := p.Residual()
		for pi, pt := range p.Points {
			for _, alt := range pt.Alternatives {
				fams := familiesOf(alt.Kind)
				if len(fams) == 0 {
					set.Unsupported[alt.Kind]++
					continue
				}
				for _, fam := range fams {
					key := keyOf(fam, alt)
					c, ok := set.ByKey[key]
					if !ok {
						c = &Candidate{Key: key, Family: fam, FixKind: alt.Kind, Fix: alt.Fix, Alternative: sortedRefs(alt.Objects),
							Assumed: alt.Assumed, container: alt.Container, settings: alt.Settings, staticPodOfNode: alt.StaticPodOfNode,
							oidcProvider: alt.OIDCProviderARN, audience: alt.Audience, intended: append([]string{}, alt.IntendedSubjects...),
							association: alt.Association}
						set.ByKey[key] = c
						set.Candidates = append(set.Candidates, c)
					}
					c.Requests = append(c.Requests, alt.Requests...)
					if alt.Subject != "" {
						c.Identities = append(c.Identities, alt.Subject)
					}
					if alt.ServiceAccount != nil && c.tokenSA == nil {
						sa := *alt.ServiceAccount
						c.tokenSA = &sa
					}
					c.grants = append(c.grants, alt.Grants...)
					// a legacy report's later points count only what the earlier
					// ones left (marginal); fix points v1 give each point's own
					hit := PathHit{PathID: p.ID, Covers: pt.CoversTotal, Witnesses: p.Witnesses, Points: len(p.Points),
						Marginal: p.Legacy && pi > 0, Cut: p.CutAlone(pt), LowerBound: residual}
					if pt.CutOrder > 0 {
						n := pt.CutOrder
						hit.CutOrder = &n
					}
					c.addHit(hit)
					set.PathCandidates[p.ID] = appendUnique(set.PathCandidates[p.ID], key)
				}
			}
		}
	}
	for _, c := range set.Candidates {
		c.Requests = uniqSorted(c.Requests)
		c.Identities = uniqSorted(c.Identities)
		sort.Slice(c.Paths, func(i, j int) bool { return c.Paths[i].PathID < c.Paths[j].PathID })
		for _, h := range c.Paths {
			if h.Marginal {
				c.addLimit(LimitMarginalCovers)
			}
		}
		c.addLimit(LimitObservedWitnessOnly)
		switch c.Family {
		case FamilyBindingRemove:
			c.planBindingRemoval(ix)
		case FamilyRuleNarrow:
			c.addLimit(LimitNarrowNotVerified)
			c.planRuleNarrowing(ix)
		case FamilyWorkloadSecurity:
			c.addLimit(LimitWorkloadFunction)
			c.planWorkloadSettings(ix)
		case FamilyNodeSetting:
			c.planNodeSetting(ix)
		case FamilyAutomount:
			c.addLimit(LimitWorkloadFunction)
			c.planAutomount(ix)
		case FamilyIAMTrust:
			c.planIAMTrust()
		case FamilyPodIdentity:
			c.planPodIdentity()
		}
		for _, ch := range c.Changes {
			if !ch.Observed {
				c.NotObserved = true
			}
			for _, l := range ch.Limitations {
				c.addLimit(l)
			}
		}
		if c.NotObserved {
			c.addLimit(LimitObjectNotObserved)
		}
		sort.Strings(c.Limitations)
	}
	sort.Slice(set.Candidates, func(i, j int) bool { return set.Candidates[i].Key < set.Candidates[j].Key })
	for k := range set.PathCandidates {
		sort.Strings(set.PathCandidates[k])
	}
	return set
}

func familiesOf(kind string) []string {
	switch kind {
	case "RBAC_GRANT":
		return []string{FamilyBindingRemove, FamilyRuleNarrow}
	case "WORKLOAD_SECURITY":
		return []string{FamilyWorkloadSecurity}
	case "NODE_SETTING":
		return []string{FamilyNodeSetting}
	case "TOKEN_EXPOSURE":
		return []string{FamilyAutomount}
	case "CLOUD_IAM_TRUST":
		return []string{FamilyIAMTrust}
	case "CLOUD_POD_IDENTITY_ASSOCIATION":
		return []string{FamilyPodIdentity}
	}
	return nil
}

// keyOf is the merge key: the engine's enabler key when the report has it,
// else the kind and the sorted objects. A setting fix point also
// names its container and settings: one workload can rest a result on
// different setting lists (each operator lists what refutes it), and those
// are different changes.
func keyOf(family string, alt adapter.Alternative) string {
	if alt.EngineKey != "" {
		return family + "|" + alt.EngineKey
	}
	parts := make([]string, 0, len(alt.Objects))
	for _, o := range sortedRefs(alt.Objects) {
		parts = append(parts, o.Kind+"/"+o.Namespace+"/"+o.Name)
	}
	key := family + "|" + alt.Kind + "|" + strings.Join(parts, ",")
	if len(alt.Settings) > 0 {
		key += "|" + alt.Container + "|" + strings.Join(alt.Settings, ",")
	}
	return key
}

func (c *Candidate) addHit(h PathHit) {
	for i := range c.Paths {
		if c.Paths[i].PathID == h.PathID {
			// one key belongs to one fix point of a path; a repeat adds its
			// witnesses and cannot be a single-point cut
			c.Paths[i].Covers += h.Covers
			c.Paths[i].Cut = false
			c.Paths[i].Marginal = c.Paths[i].Marginal || h.Marginal
			return
		}
	}
	c.Paths = append(c.Paths, h)
}

func (c *Candidate) addLimit(l string) {
	for _, x := range c.Limitations {
		if x == l {
			return
		}
	}
	c.Limitations = append(c.Limitations, l)
}

// ---- binding removal ----

func (c *Candidate) planBindingRemoval(ix *cluster.Index) {
	for _, o := range c.Alternative {
		c.Targets = append(c.Targets, o)
		ch := Change{Object: o}
		b, ok := ix.Lookup(o)
		if !ok {
			ch.Mode = "delete_binding"
			c.Changes = append(c.Changes, ch)
			continue
		}
		ch.Observed = true
		subs := cluster.Subjects(b)
		var removed []cluster.Subject
		remaining := 0
		for _, s := range subs {
			hit := false
			for _, id := range c.Identities {
				if cluster.SubjectMatches(s, id) {
					hit = true
					break
				}
			}
			if hit {
				removed = append(removed, s)
			} else {
				remaining++
			}
		}
		if len(removed) == 0 {
			// the identity reaches the binding through a subject the
			// snapshot cannot resolve (a group of an external user):
			// only removing the whole binding is sure to cut
			removed, remaining = subs, 0
			ch.Limitations = append(ch.Limitations, LimitSubjectNotMatched)
		}
		ch.RemovedSubjects, ch.RemainingSubjects = removed, remaining
		ch.Mode = "delete_binding"
		if remaining > 0 {
			ch.Mode = "remove_subject"
		}
		if cluster.Bootstrap(b) {
			ch.Limitations = append(ch.Limitations, LimitBootstrapObject)
		}
		c.Changes = append(c.Changes, ch)
	}
}

// ---- rule narrowing ----

func (c *Candidate) planRuleNarrowing(ix *cluster.Index) {
	reqs := make([]adapter.Request, 0, len(c.Requests))
	unparsed := false
	for _, s := range c.Requests {
		r, ok := adapter.ParseRequest(s)
		if !ok {
			unparsed = true
			continue
		}
		reqs = append(reqs, r)
	}
	type roleUse struct {
		ref      adapter.Ref
		res      *observation.Resource
		bindings []adapter.Ref
	}
	roles := map[string]*roleUse{}
	var order []string
	for _, o := range c.Alternative {
		var ref adapter.Ref
		var res *observation.Resource
		if b, ok := ix.Lookup(o); ok {
			if r, ok := ix.RoleOf(b); ok {
				ref, res = cluster.RefOf(r), r
			} else {
				kind, name := cluster.RoleRef(b)
				ns := ""
				if kind == "Role" {
					ns = b.Ref.Namespace
				}
				ref = adapter.Ref{Kind: kind, Namespace: ns, Name: name}
			}
		} else if g, ok := c.grantOf(o); ok {
			ref = g.Role
			if r, ok := ix.Lookup(g.Role); ok {
				res = r
			}
		} else {
			ref = adapter.Ref{Kind: "Role?", Namespace: o.Namespace, Name: "role-of-" + o.Name}
		}
		k := ref.Kind + "/" + ref.Namespace + "/" + ref.Name
		u, ok := roles[k]
		if !ok {
			u = &roleUse{ref: ref, res: res}
			roles[k] = u
			order = append(order, k)
		}
		u.bindings = append(u.bindings, o)
	}
	sort.Strings(order)
	for _, k := range order {
		u := roles[k]
		c.Targets = append(c.Targets, u.ref)
		ch := Change{Object: u.ref, Mode: "narrow_rule", Observed: u.res != nil}
		var rules []adapter.Rule
		if u.res != nil {
			rules = cluster.Rules(u.res)
			if cluster.Aggregated(u.res) {
				ch.Unsupported = LimitAggregatedRole
				ch.Limitations = append(ch.Limitations, LimitAggregatedRole)
			}
			if cluster.Bootstrap(u.res) {
				// a default role (cluster-admin, admin, edit, view, system:*)
				// is reconciled by the API server and shared by every
				// binding to it: narrowing it in place is not a remediation
				ch.Unsupported = LimitBootstrapObject
				ch.Limitations = append(ch.Limitations, LimitBootstrapObject)
			}
		} else {
			// the role is not observed: narrow the rules the engine reported
			for _, g := range c.grants {
				if g.Role.Name == u.ref.Name && g.Role.Kind == u.ref.Kind && g.Role.Namespace == u.ref.Namespace {
					rules = append(rules, g.Rule)
				}
			}
		}
		matched := false
		for i, rule := range rules {
			rc := RuleChange{Index: i, Rule: rule}
			removed := map[string]bool{}
			for _, r := range reqs {
				if !RuleAllows(rule, r) {
					continue
				}
				removed[r.Verb] = true
			}
			if len(removed) == 0 {
				continue
			}
			matched = true
			for v := range removed {
				rc.RemovedVerbs = append(rc.RemovedVerbs, v)
			}
			sort.Strings(rc.RemovedVerbs)
			if has(rule.Verbs, "*") {
				rc.Wildcard = true
				ch.Limitations = append(ch.Limitations, LimitWildcardRewrite)
			} else {
				left := 0
				for _, v := range rule.Verbs {
					if !removed[v] {
						left++
					}
				}
				rc.RemoveRule = left == 0
			}
			if broader(rule) {
				rc.WholeRule = true
				ch.Limitations = append(ch.Limitations, LimitWholeRule)
			}
			ch.Rules = append(ch.Rules, rc)
		}
		if !matched {
			ch.Unsupported = LimitRequestUnmatched
			ch.Limitations = append(ch.Limitations, LimitRequestUnmatched)
		}
		if unparsed {
			ch.Limitations = append(ch.Limitations, LimitRequestUnmatched)
		}
		ch.Limitations = uniqSorted(ch.Limitations)
		c.Changes = append(c.Changes, ch)
	}
}

func (c *Candidate) grantOf(binding adapter.Ref) (adapter.Grant, bool) {
	for _, g := range c.grants {
		if g.Binding.Kind == binding.Kind && g.Binding.Namespace == binding.Namespace && g.Binding.Name == binding.Name {
			return g, true
		}
	}
	return adapter.Grant{}, false
}

// RuleAllows reports whether an RBAC rule allows the request's verb on its
// resource (resourceNames are not compared: the request label has no name,
// and the rule is narrowed as a whole).
func RuleAllows(rule adapter.Rule, r adapter.Request) bool {
	if !has(rule.Verbs, r.Verb) && !has(rule.Verbs, "*") {
		return false
	}
	if r.NonResourcePath != "" {
		for _, u := range rule.NonResourceURLs {
			if u == "*" || u == r.NonResourcePath || (strings.HasSuffix(u, "*") && strings.HasPrefix(r.NonResourcePath, strings.TrimSuffix(u, "*"))) {
				return true
			}
		}
		return false
	}
	if !has(rule.APIGroups, r.APIGroup) && !has(rule.APIGroups, "*") {
		return false
	}
	if has(rule.Resources, r.Resource) || has(rule.Resources, "*") {
		return true
	}
	if base, sub, ok := strings.Cut(r.Resource, "/"); ok {
		return has(rule.Resources, "*/"+sub) || has(rule.Resources, base+"/*")
	}
	return false
}

// broader reports whether removing a verb from the rule also removes it
// from other resources, groups or names than the request's.
func broader(rule adapter.Rule) bool {
	return len(rule.Resources) > 1 || len(rule.APIGroups) > 1 || has(rule.Resources, "*") || has(rule.APIGroups, "*") ||
		len(rule.NonResourceURLs) > 1
}

func has(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}

func sortedRefs(in []adapter.Ref) []adapter.Ref {
	out := append([]adapter.Ref{}, in...)
	sort.Slice(out, func(i, j int) bool { return out[i].Key() < out[j].Key() })
	return out
}

func uniqSorted(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	m := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		if !m[s] {
			m[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

func appendUnique(xs []string, s string) []string {
	for _, x := range xs {
		if x == s {
			return xs
		}
	}
	return append(xs, s)
}

// Describe is a short Korean description of the candidate's change.
func (c *Candidate) Describe() string {
	names := make([]string, 0, len(c.Targets))
	for _, t := range c.Targets {
		names = append(names, t.Label())
	}
	switch c.Family {
	case FamilyBindingRemove:
		return fmt.Sprintf("바인딩 제거: %s", strings.Join(names, ", "))
	case FamilyRuleNarrow:
		return fmt.Sprintf("규칙 축소: %s", strings.Join(names, ", "))
	case FamilyWorkloadSecurity:
		return fmt.Sprintf("호스트 접근 설정 제거: %s 컨테이너 %s (%s)", strings.Join(names, ", "), c.container, describeSettings(c.settings))
	case FamilyNodeSetting:
		if c.Fix == "enforce_imdsv2_hop_limit_1" {
			return fmt.Sprintf("EC2 IMDSv2·hop limit 1 적용: %s (%s → http-tokens=required, hop-limit=1; 169.254.169.254 차단 병행 검토)", strings.Join(names, ", "), describeSettings(c.settings))
		}
		s := fmt.Sprintf("kubelet 설정 변경: %s (%s → 비움)", strings.Join(names, ", "), describeSettings(c.settings))
		if c.Assumed != "" {
			s += ", 설정 미수집·" + c.Assumed + " 가정"
		}
		return s
	case FamilyAutomount:
		where := "Pod 템플릿"
		if len(c.Targets) == 1 && c.Targets[0].Kind == "ServiceAccount" {
			where = "ServiceAccount, 이 계정으로 도는 Pod 다시 만들기"
		}
		return fmt.Sprintf("토큰 자동 마운트 끄기: %s (%s, automountServiceAccountToken: false)", strings.Join(names, ", "), where)
	case FamilyIAMTrust:
		return fmt.Sprintf("IAM 역할 신뢰 정책 좁히기: %s (%s)", strings.Join(names, ", "), describeSettings(c.iamTrustSettings()))
	case FamilyPodIdentity:
		return fmt.Sprintf("쓰이지 않는 Pod Identity 연결 삭제: %s (%s)", strings.Join(names, ", "), describeSettings(c.podIdentitySettings()))
	}
	return strings.Join(names, ", ")
}
