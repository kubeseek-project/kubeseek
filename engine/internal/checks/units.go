package checks

import (
	"fmt"
	"sort"
	"strings"

	ch "github.com/kubeseek-project/kubeseek/contracts/checks"
	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/workload"
)

// The targets of a check (docs/posture-checks-design.md 4.4):
//
//   - Pod checks judge the real Pods (a webhook may have changed them from
//     their template) and report one object per top-level owner, with the
//     number of Pods judged and failing. A Pod without an owner, or a
//     static Pod (its mirror Pod is owned by the Node), is its own object.
//   - A built-in workload with no Pod (zero replicas, a suspended or idle
//     CronJob) is judged from its Pod template.
//   - Other checks judge one object each: a Namespace, a Service, a Role.

// env is what the judges read besides the object they judge.
type env struct {
	snap *observation.Snapshot
	// posture: the collector keeps the posture-only fields
	posture bool
	// minor is the PSS version (1.minor), 0 when unknown or unsupported
	minor int
	// byKey are the inventory objects by collection key, sorted
	byKey map[string][]*observation.Resource
	// byName are the inventory objects by collection key, namespace and name
	byName map[string]*observation.Resource
}

// collectionKey is the inventory collection of an API version and kind
// (K8S::<group>::<Kind>, group "core" for the core API group).
func collectionKey(apiVersion, kind string) string {
	group := "core"
	if i := strings.Index(apiVersion, "/"); i >= 0 {
		group = apiVersion[:i]
	}
	return "K8S::" + group + "::" + kind
}

func newEnv(snap *observation.Snapshot, posture bool, minor int) *env {
	e := &env{snap: snap, posture: posture, minor: minor,
		byKey: map[string][]*observation.Resource{}, byName: map[string]*observation.Resource{}}
	for _, r := range snap.Resources {
		k := collectionKey(r.Ref.APIVersion, r.Ref.Kind)
		e.byKey[k] = append(e.byKey[k], r)
		e.byName[k+"\x00"+r.Ref.Namespace+"\x00"+r.Ref.Name] = r
	}
	for _, rs := range e.byKey {
		sort.Slice(rs, func(i, j int) bool { return lessRef(rs[i].Ref, rs[j].Ref) })
	}
	return e
}

func lessRef(a, b observation.ResourceRef) bool {
	if a.Namespace != b.Namespace {
		return a.Namespace < b.Namespace
	}
	if a.Kind != b.Kind {
		return a.Kind < b.Kind
	}
	if a.Name != b.Name {
		return a.Name < b.Name
	}
	return a.UID < b.UID
}

// complete reports whether the snapshot lists every object of a collection.
func (e *env) complete(key string) bool {
	col := e.snap.Collections[key]
	if col == nil {
		return false
	}
	ok, _ := col.Decided(func() int { return e.snap.ObjectsOf(key) })
	return ok
}

// find returns the object of a collection by namespace and name.
func (e *env) find(key, namespace, name string) *observation.Resource {
	return e.byName[key+"\x00"+namespace+"\x00"+name]
}

// inNamespace returns the objects of a collection in a namespace.
func (e *env) inNamespace(key, namespace string) []*observation.Resource {
	var out []*observation.Resource
	for _, r := range e.byKey[key] {
		if r.Ref.Namespace == namespace {
			out = append(out, r)
		}
	}
	return out
}

// Collections of the objects the checks judge or look up.
const (
	podCollection            = "K8S::core::Pod"
	namespaceCollection      = "K8S::core::Namespace"
	serviceCollection        = "K8S::core::Service"
	serviceAccountCollection = "K8S::core::ServiceAccount"
	quotaCollection          = "K8S::core::ResourceQuota"
	limitRangeCollection     = "K8S::core::LimitRange"
	netpolCollection         = "K8S::networking.k8s.io::NetworkPolicy"
	rbacGroup                = "rbac.authorization.k8s.io"
)

// targetCollections are the collections of the catalog's object targets.
var targetCollections = map[string]string{
	"Namespace":          namespaceCollection,
	"Service":            serviceCollection,
	"Role":               "K8S::" + rbacGroup + "::Role",
	"ClusterRole":        "K8S::" + rbacGroup + "::ClusterRole",
	"RoleBinding":        "K8S::" + rbacGroup + "::RoleBinding",
	"ClusterRoleBinding": "K8S::" + rbacGroup + "::ClusterRoleBinding",
}

// templateWorkloads are the built-in workload kinds judged from their Pod
// template when they have no Pod (keyed by collection). A custom resource
// with a Pod template is judged only through its Pods.
var templateWorkloads = []string{
	"K8S::apps::Deployment", "K8S::apps::StatefulSet", "K8S::apps::DaemonSet", "K8S::apps::ReplicaSet",
	"K8S::core::ReplicationController", "K8S::batch::Job", "K8S::batch::CronJob",
}

func isTemplateWorkload(apiVersion, kind string) bool {
	k := collectionKey(apiVersion, kind)
	for _, w := range templateWorkloads {
		if w == k {
			return true
		}
	}
	return false
}

// unit is one object of a Pod check.
type unit struct {
	obj ch.Object // identity and node infrastructure mark
	// pods are the Pods judged under the object; template is set instead
	// for a workload without Pods
	pods     []*podView
	template *podView
	// owned: the object is an owner of its Pods (pods are counted)
	owned bool
	// uids are the object and its Pods, for the path links
	uids []string
}

// podTargetsComplete reports whether the Pod check targets are all listed:
// the Pods, and the workloads that would be judged from their template.
func (e *env) podTargetsComplete() bool {
	if !e.complete(podCollection) {
		return false
	}
	for _, k := range templateWorkloads {
		if !e.complete(k) {
			return false
		}
	}
	return true
}

// podUnits groups the Pods by top-level owner and adds the workloads
// without Pods, sorted by namespace, kind and name.
func (e *env) podUnits() []*unit {
	byKey := map[string]*unit{}
	var units []*unit
	underOwner := map[string]bool{} // owners with at least one Pod
	for _, r := range e.byKey[podCollection] {
		if r.Ref.APIVersion != "v1" {
			continue
		}
		p := newPodView(r, e)
		chain := workload.OwnerChain(e.snap, r)
		for i, o := range chain[1:] {
			if o.Kind == "Node" {
				// a mirror Pod: the API copy of a static Pod on that node
				p.mirror = i == 0
				chain = chain[:i+1]
				break
			}
		}
		for _, o := range chain[1:] {
			underOwner[o.UID] = true
		}
		top := chain[len(chain)-1]
		key := top.UID
		if key == "" {
			key = top.Kind + "/" + top.Namespace + "/" + top.Name
		}
		u := byKey[key]
		if u == nil {
			u = &unit{obj: e.objectOf(top), owned: len(chain) > 1}
			u.uids = append(u.uids, u.obj.UID)
			byKey[key] = u
			units = append(units, u)
		}
		u.pods = append(u.pods, p)
		if r.Ref.UID != u.obj.UID {
			u.uids = append(u.uids, r.Ref.UID)
		}
		if u.obj.Infrastructure == nil {
			if kind, _, _ := workload.NodeInfrastructure(e.snap, r); kind != "" {
				u.obj.Infrastructure = strp(kind)
			}
		}
	}
	for _, key := range templateWorkloads {
		for _, w := range e.byKey[key] {
			if underOwner[w.Ref.UID] {
				continue
			}
			if o, ok := workload.ControllerOwner(w); ok && isTemplateWorkload(o.APIVersion, o.Kind) {
				continue // judged through its owner (a ReplicaSet of a Deployment, a Job of a CronJob)
			}
			u := &unit{obj: e.objectOf(workload.RefOf(w)), template: newTemplateView(w, e)}
			u.obj.FromTemplate = true
			u.uids = []string{u.obj.UID}
			if kind := workload.WorkloadNodeInfrastructure(w); kind != "" {
				u.obj.Infrastructure = strp(kind)
			}
			units = append(units, u)
		}
	}
	sort.SliceStable(units, func(i, j int) bool { return lessObject(units[i].obj, units[j].obj) })
	return units
}

func lessObject(a, b ch.Object) bool {
	na, nb := "", ""
	if a.Namespace != nil {
		na = *a.Namespace
	}
	if b.Namespace != nil {
		nb = *b.Namespace
	}
	return lessRef(observation.ResourceRef{Namespace: na, Kind: a.Kind, Name: a.Name, UID: a.UID},
		observation.ResourceRef{Namespace: nb, Kind: b.Kind, Name: b.Name, UID: b.UID})
}

// objectOf is the object of a reference: the inventory row when the
// snapshot has it, else what the owner reference says.
func (e *env) objectOf(ref workload.Ref) ch.Object {
	o := ch.Object{UID: ref.UID, Kind: ref.Kind, Name: ref.Name, Evidence: []ch.Evidence{}, Paths: []string{}}
	ns := ref.Namespace
	if r := e.snap.ByUID[ref.UID]; r != nil {
		o.Kind, o.Name, ns = r.Ref.Kind, r.Ref.Name, r.Ref.Namespace
		if r.Ref.NamespaceAbsent {
			ns = ""
		}
	}
	if o.UID == "" {
		o.UID = ref.Kind + "/" + ref.Namespace + "/" + ref.Name
	}
	if ns != "" {
		o.Namespace = strp(ns)
	}
	return o
}

// resourceObject is the object of an inventory row.
func resourceObject(r *observation.Resource) ch.Object {
	o := ch.Object{UID: r.Ref.UID, Kind: r.Ref.Kind, Name: r.Ref.Name, Evidence: []ch.Evidence{}, Paths: []string{}}
	if !r.Ref.NamespaceAbsent && r.Ref.Namespace != "" {
		o.Namespace = strp(r.Ref.Namespace)
	}
	return o
}

// judgeUnit judges one unit: every Pod (or the template), then the unit
// fails when a Pod fails, else is unknown when a Pod is unknown. The second
// return is false when every Pod (or the template) was skipped by a custom
// rule's match filter.
func judgeUnit(u *unit, j judge) (ch.Object, bool) {
	o := u.obj
	o.Evidence, o.Paths = []ch.Evidence{}, []string{}
	if u.template != nil {
		jd := judgePod(u.template, j)
		if jd.skip {
			return o, false
		}
		o.Result, o.Evidence = jd.result, jd.evidence
		if jd.result == ch.Unknown {
			o.Reason = strp(jd.reason)
		}
		return o, true
	}
	var fails, unknowns []judgement
	matched := 0
	for _, p := range u.pods {
		jd := judgePod(p, j)
		if jd.skip {
			continue
		}
		matched++
		switch jd.result {
		case ch.Fail:
			fails = append(fails, jd)
		case ch.Unknown:
			unknowns = append(unknowns, jd)
		}
	}
	if matched == 0 {
		return o, false
	}
	if u.owned {
		o.Pods = &ch.Pods{Total: matched, Fail: len(fails)}
	}
	switch {
	case len(fails) > 0:
		o.Result, o.Evidence = ch.Fail, mergeEvidence(fails)
	case len(unknowns) > 0:
		o.Result, o.Evidence = ch.Unknown, mergeEvidence(unknowns)
		reason := ""
		for _, jd := range unknowns {
			if reason == "" || reasonRank[jd.reason] < reasonRank[reason] {
				reason = jd.reason
			}
		}
		o.Reason = strp(reason)
	default:
		o.Result = ch.Pass
	}
	return o, true
}

// judgePod judges one Pod or template; a Pod whose spec was not read is
// unknown for every check.
func judgePod(p *podView, j judge) judgement {
	if p.blocked == "" {
		jd := j(p)
		if jd.evidence == nil {
			jd.evidence = []ch.Evidence{}
		}
		return jd
	}
	reason := reasonNotCollected
	if p.blockedState == ch.Withheld {
		reason = reasonWithheld
	}
	return judgement{result: ch.Unknown, reason: reason, evidence: []ch.Evidence{ev("", p.blocked, nil, p.blockedState)}}
}

// mergeEvidence is the evidence of several Pods without repeats, in order.
func mergeEvidence(js []judgement) []ch.Evidence {
	seen := map[string]bool{}
	out := []ch.Evidence{}
	for _, jd := range js {
		for _, e := range jd.evidence {
			k := evidenceKey(e)
			if !seen[k] {
				seen[k] = true
				out = append(out, e)
			}
		}
	}
	return out
}

func evidenceKey(e ch.Evidence) string {
	c := ""
	if e.Container != nil {
		c = *e.Container
	}
	// fmt prints map keys sorted, so equal values print the same
	return c + "\x00" + e.Field + "\x00" + e.ValueState + "\x00" + fmt.Sprintf("%T:%v", e.Observed, e.Observed)
}
