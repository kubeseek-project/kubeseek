package criteria

import (
	"sort"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/recommend/adapter"
	"github.com/kubeseek-project/kubeseek/recommend/candidate"
	"github.com/kubeseek-project/kubeseek/recommend/cluster"
	"github.com/kubeseek-project/kubeseek/recommend/rank"
)

// ServiceSpec is the service impact order (smaller first).
var ServiceSpec = []rank.Metric{
	{Name: "services", Dir: rank.Lower},
	{Name: "workloads", Dir: rank.Lower},
	// pods: the observed Pods the change reaches. It splits workloads of the
	// same count, such as a suspended CronJob (no Pods) and a running
	// Deployment. A setting change counts the Pods it restarts or stops.
	{Name: "pods", Dir: rank.Lower},
	{Name: "subjects", Dir: rank.Lower},
	{Name: "removed_verbs", Dir: rank.Lower},
	{Name: "restarted_pods", Dir: rank.Lower},
}

// ReasonControlPlane: the change stops or replaces a control plane component
// (a kubeadm static Pod). Its service impact is the cluster's API itself,
// which the observed Service relations do not measure.
const ReasonControlPlane = candidate.LimitControlPlane

// ReasonNodePodsNotObserved: the snapshot's Pod collection is not complete,
// so the Pods on the node that an instance metadata change reaches are not
// known (zero would be a guess).
const ReasonNodePodsNotObserved = "node_pods_not_observed"

// ReasonCloudRoleUseNotObserved: narrowing an IAM role's trust policy
// takes the role from the ServiceAccounts that use it without naming it;
// which workloads assume the role is in the cloud's logs, not the
// snapshot.
const ReasonCloudRoleUseNotObserved = "cloud_role_use_not_observed"

// ReasonAssociationPodsNotObserved: the Pod collection is not complete, so
// the Pods running as the ServiceAccount a deleted Pod Identity association
// names are not known.
const ReasonAssociationPodsNotObserved = "association_pods_not_observed"

// wildcardVerbs is how many verbs "*" stands for when counting removed
// verbs (the eight standard resource verbs).
const wildcardVerbs = 8

// ServiceImpactMin: the observed objects a change reaches through
// configuration: subjects that lose a permission, the Pods running as those
// ServiceAccounts, their owning workloads and the Services selecting them.
func ServiceImpactMin(set *candidate.Set, ix *cluster.Index) *Result {
	r := newResult(ServiceImpact, "OBSERVED_RELATION", ServiceSpec,
		"actual_traffic_not_evaluated", "business_importance_not_applied")
	for _, c := range set.Candidates {
		if c.NotObserved {
			r.unknown(c.Key, candidate.LimitObjectNotObserved, nil)
			continue
		}
		if c.Family == candidate.FamilyIAMTrust {
			r.unknown(c.Key, ReasonCloudRoleUseNotObserved, nil)
			continue
		}
		if c.Family == candidate.FamilyWorkloadSecurity || c.Family == candidate.FamilyNodeSetting || c.Family == candidate.FamilyAutomount ||
			c.Family == candidate.FamilyPodIdentity {
			settingImpact(r, c, ix)
			continue
		}
		subjects := map[string]cluster.Subject{}
		removedVerbs := 0
		reason := ""
		for _, ch := range c.Changes {
			if ch.Unsupported != "" {
				reason = ch.Unsupported
				break
			}
			switch c.Family {
			case candidate.FamilyBindingRemove:
				for _, s := range ch.RemovedSubjects {
					subjects[s.Identity()] = s
				}
				b, _ := ix.Lookup(ch.Object)
				role, ok := ix.RoleOf(b)
				if !ok {
					reason = "role_not_observed"
					continue
				}
				for _, rule := range cluster.Rules(role) {
					removedVerbs += verbCount(rule.Verbs)
				}
			case candidate.FamilyRuleNarrow:
				role, ok := ix.Lookup(ch.Object)
				if !ok {
					reason = "role_not_observed"
					continue
				}
				for _, b := range ix.BindingsOf(role) {
					for _, s := range cluster.Subjects(b) {
						subjects[s.Identity()] = s
					}
				}
				for _, rc := range ch.Rules {
					removedVerbs += len(rc.RemovedVerbs)
				}
			}
		}
		if reason != "" {
			r.unknown(c.Key, reason, nil)
			continue
		}
		reach := reachOf(ix, subjects)
		m := map[string]any{
			"services": len(reach.services), "workloads": len(reach.workloads), "pods": len(reach.pods),
			"subjects": len(subjects), "service_accounts": len(reach.sas), "removed_verbs": removedVerbs,
			"restarted_pods": 0, "removed_settings": 0,
			"service_names": sortedKeys(reach.services), "workload_names": sortedKeys(reach.workloads),
			"subject_names": sortedKeys(subjectNames(subjects)),
		}
		if reach.open {
			m["subjects_beyond_snapshot"] = true
		}
		r.set(c.Key, rank.Vector{float64(len(reach.services)), float64(len(reach.workloads)),
			float64(len(reach.pods)), float64(len(subjects)), float64(removedVerbs), 0}, m)
	}
	return r
}

// settingImpact is the service impact of a setting change: no identity
// loses a permission; the Pods of the changed workload restart (a CronJob's
// next runs only), and for a kubelet staticPodPath change the node's static
// Pods stop. A token automount change restarts the Pods of the changed
// template, or, on a ServiceAccount, the Pods running as it that leave the
// Pod field unset (they keep the token until made again). An EC2 instance
// metadata change (IMDSv2 required, hop limit 1) restarts nothing; its Pods
// are the node's Pods that lose IMDS and keep running: not ended, not on the
// host network, and without AWS credentials and region injected into every
// container (cluster.AWSCredentialsInjected). It is UNKNOWN when the Pod
// collection is not complete. Services are those selecting the affected
// Pods or template. A change that reaches a control plane static Pod is
// UNKNOWN.
func settingImpact(r *Result, c *candidate.Candidate, ix *cluster.Index) {
	pods := map[string]bool{}
	workloads := map[string]bool{}
	services := map[string]bool{}
	restarted, limited, settings, tokens := 0, 0, 0, 0
	addSvc := func(svcs []*observation.Resource) {
		for _, s := range svcs {
			services[s.Ref.Namespace+"/"+s.Ref.Name] = true
		}
	}
	for _, ch := range c.Changes {
		if ch.Unsupported != "" {
			r.unknown(c.Key, ch.Unsupported, nil)
			return
		}
		if has(ch.Limitations, candidate.LimitControlPlane) {
			r.unknown(c.Key, ReasonControlPlane, nil)
			return
		}
		settings += len(ch.Settings)
		var affected []*observation.Resource
		switch c.Family {
		case candidate.FamilyWorkloadSecurity:
			res, _ := ix.Lookup(ch.Object)
			workloads[label(ch.Object)] = true
			if ch.Object.Kind == "Pod" {
				affected = append(affected, res)
			} else {
				affected = ix.PodsOfWorkload(ch.Object)
				addSvc(ix.ServicesSelectingTemplate(res))
			}
			if ch.Object.Kind != "CronJob" {
				restarted += len(affected)
			}
		case candidate.FamilyNodeSetting:
			if ch.Mode == candidate.ModeEC2IMDSOptions {
				// the metadata options apply live (nothing restarts), but
				// the node's Pods outside the host network lose IMDS
				if !ix.PodsDecided() {
					r.unknown(c.Key, ReasonNodePodsNotObserved, nil)
					return
				}
				for _, p := range ix.PodsOnNode(ch.Node) {
					if cluster.PodFinished(p) || cluster.HostNetwork(p) || cluster.AWSCredentialsInjected(p) {
						continue
					}
					affected = append(affected, p)
					// a mirror Pod is its own workload (its owner is the Node)
					if _, mirror := cluster.MirrorNode(p); mirror {
						workloads[label(cluster.RefOf(p))] = true
					} else {
						workloads[label(ix.TopOwner(p))] = true
					}
					limited++
				}
				break
			}
			affected = ix.MirrorPodsOfNode(ch.Node)
			for _, p := range affected {
				workloads[label(cluster.RefOf(p))] = true
			}
			restarted += len(affected)
		case candidate.FamilyAutomount:
			if ch.Object.Kind != "ServiceAccount" {
				res, _ := ix.Lookup(ch.Object)
				workloads[label(ch.Object)] = true
				if ch.Object.Kind == "Pod" {
					affected = append(affected, res)
				} else {
					affected = ix.PodsOfWorkload(ch.Object)
					addSvc(ix.ServicesSelectingTemplate(res))
				}
				if ch.Object.Kind != "CronJob" {
					restarted += len(affected)
				}
				tokens++
				break
			}
			// the Pods and templates running as the ServiceAccount that leave
			// the field unset lose the token once they are made again
			sa := ch.Object.Namespace + "/" + ch.Object.Name
			for _, p := range ix.PodsOfSA(sa) {
				if cluster.PodAutomountSet(p) {
					continue
				}
				affected = append(affected, p)
				workloads[label(ix.TopOwner(p))] = true
			}
			for _, w := range ix.TemplatesOfSA(sa) {
				if cluster.TemplateAutomountSet(w) {
					continue
				}
				workloads[label(ix.TopOwner(w))] = true
				addSvc(ix.ServicesSelectingTemplate(w))
			}
			restarted += len(affected)
			tokens++
		case candidate.FamilyPodIdentity:
			// the association names a ServiceAccount the cluster does not
			// have; the Pods still running as that name (made before it was
			// deleted) and the templates naming it would lose the role
			a := c.PodIdentity()
			if a == nil {
				r.unknown(c.Key, candidate.LimitObjectNotObserved, nil)
				return
			}
			if !ix.PodsDecided() {
				r.unknown(c.Key, ReasonAssociationPodsNotObserved, nil)
				return
			}
			sa := a.Namespace + "/" + a.ServiceAccount
			for _, p := range ix.PodsOfSA(sa) {
				if cluster.PodFinished(p) {
					continue
				}
				affected = append(affected, p)
				workloads[label(ix.TopOwner(p))] = true
				limited++
			}
			for _, w := range ix.TemplatesOfSA(sa) {
				workloads[label(ix.TopOwner(w))] = true
				addSvc(ix.ServicesSelectingTemplate(w))
			}
		}
		for _, p := range affected {
			pods[p.Ref.Namespace+"/"+p.Ref.Name] = true
			addSvc(ix.ServicesSelecting(p))
		}
	}
	// service_accounts: whose token the change takes out of Pods (the
	// workloads may need it to call the API: workload_function_not_evaluated)
	m := map[string]any{
		"services": len(services), "workloads": len(workloads), "pods": len(pods),
		"subjects": 0, "service_accounts": tokens, "removed_verbs": 0,
		"restarted_pods": restarted, "removed_settings": settings,
		"service_names": sortedKeys(services), "workload_names": sortedKeys(workloads), "subject_names": []string{},
	}
	// the pods slot is the Pods the change restarts or stops (a CronJob's
	// existing Pods are not touched: next runs only), or that keep running
	// with a capability taken away (IMDS)
	r.set(c.Key, rank.Vector{float64(len(services)), float64(len(workloads)), float64(restarted + limited), 0, 0, float64(restarted)}, m)
}

func has(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}

type reach struct {
	sas, pods, workloads, services map[string]bool
	open                           bool
}

func reachOf(ix *cluster.Index, subjects map[string]cluster.Subject) reach {
	out := reach{sas: map[string]bool{}, pods: map[string]bool{}, workloads: map[string]bool{}, services: map[string]bool{}}
	for _, s := range subjects {
		sas, open := ix.SAsOf(s)
		out.open = out.open || open
		for _, sa := range sas {
			out.sas[sa] = true
		}
	}
	addSvc := func(svcs []*observation.Resource) {
		for _, s := range svcs {
			out.services[s.Ref.Namespace+"/"+s.Ref.Name] = true
		}
	}
	for sa := range out.sas {
		for _, p := range ix.PodsOfSA(sa) {
			out.pods[p.Ref.Namespace+"/"+p.Ref.Name] = true
			out.workloads[label(ix.TopOwner(p))] = true
			addSvc(ix.ServicesSelecting(p))
		}
		for _, w := range ix.TemplatesOfSA(sa) {
			out.workloads[label(ix.TopOwner(w))] = true
			addSvc(ix.ServicesSelectingTemplate(w))
		}
	}
	return out
}

func label(r adapter.Ref) string { return r.Label() }

func subjectNames(m map[string]cluster.Subject) map[string]bool {
	out := map[string]bool{}
	for k := range m {
		out[k] = true
	}
	return out
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func verbCount(verbs []string) int {
	for _, v := range verbs {
		if v == "*" {
			return wildcardVerbs
		}
	}
	return len(verbs)
}
