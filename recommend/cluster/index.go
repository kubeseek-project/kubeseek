// Package cluster indexes the observed snapshot for the relations the
// recommender follows: RBAC binding subjects and role references,
// ServiceAccount → Pod, Pod → owning workload, and Service selectors.
// Every relation is read from configuration only (OBSERVED_RELATION).
package cluster

import (
	"sort"
	"strings"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/recommend/adapter"
)

// Index is a read-only view of one snapshot.
type Index struct {
	Snap      *observation.Snapshot
	byName    map[string]*observation.Resource // kind\x00ns\x00name
	podsBySA  map[string][]*observation.Resource
	tmplBySA  map[string][]*observation.Resource // workloads whose pod template names the SA
	services  map[string][]*observation.Resource // by namespace
	ingresses map[string][]*observation.Resource // by namespace
	bindings  []*observation.Resource
	saByNS    map[string][]string // ns -> SA names
	allSAs    []string            // "ns/name"
	workloads map[string]bool
	podIx     podIndex
}

var workloadKinds = map[string]bool{
	"Deployment": true, "DaemonSet": true, "StatefulSet": true, "ReplicaSet": true,
	"Job": true, "CronJob": true, "ReplicationController": true,
}

// New builds the index.
func New(s *observation.Snapshot) *Index {
	ix := &Index{Snap: s, byName: map[string]*observation.Resource{}, podsBySA: map[string][]*observation.Resource{},
		tmplBySA: map[string][]*observation.Resource{}, services: map[string][]*observation.Resource{},
		ingresses: map[string][]*observation.Resource{}, saByNS: map[string][]string{}, workloads: workloadKinds}
	for _, r := range s.Resources {
		ix.byName[nameKey(r.Ref.Kind, r.Ref.Namespace, r.Ref.Name)] = r
		switch r.Ref.Kind {
		case "Pod":
			sa := podSA(r.Properties, "spec")
			k := r.Ref.Namespace + "/" + sa
			ix.podsBySA[k] = append(ix.podsBySA[k], r)
		case "Service":
			ix.services[r.Ref.Namespace] = append(ix.services[r.Ref.Namespace], r)
		case "Ingress":
			ix.ingresses[r.Ref.Namespace] = append(ix.ingresses[r.Ref.Namespace], r)
		case "RoleBinding", "ClusterRoleBinding":
			ix.bindings = append(ix.bindings, r)
		case "ServiceAccount":
			ix.saByNS[r.Ref.Namespace] = append(ix.saByNS[r.Ref.Namespace], r.Ref.Name)
			ix.allSAs = append(ix.allSAs, r.Ref.Namespace+"/"+r.Ref.Name)
		}
		if workloadKinds[r.Ref.Kind] {
			if sa, ok := templateSA(r.Properties); ok {
				k := r.Ref.Namespace + "/" + sa
				ix.tmplBySA[k] = append(ix.tmplBySA[k], r)
			}
		}
	}
	sort.Strings(ix.allSAs)
	for ns := range ix.saByNS {
		sort.Strings(ix.saByNS[ns])
	}
	return ix
}

func nameKey(kind, ns, name string) string { return kind + "\x00" + ns + "\x00" + name }

// Lookup finds the observed object of a reference, by UID when the
// reference has one and by name otherwise. A UID that the snapshot holds
// under another name is not the same object.
func (ix *Index) Lookup(r adapter.Ref) (*observation.Resource, bool) {
	if r.UID != "" {
		res, ok := ix.Snap.ByUID[r.UID]
		if !ok || res.Ref.Kind != r.Kind || res.Ref.Name != r.Name || res.Ref.Namespace != r.Namespace {
			return nil, false
		}
		return res, true
	}
	res, ok := ix.byName[nameKey(r.Kind, r.Namespace, r.Name)]
	return res, ok
}

// Find looks an object up by kind, namespace and name.
func (ix *Index) Find(kind, ns, name string) (*observation.Resource, bool) {
	r, ok := ix.byName[nameKey(kind, ns, name)]
	return r, ok
}

// RefOf converts an observed object to a report reference.
func RefOf(r *observation.Resource) adapter.Ref {
	return adapter.Ref{ClusterID: r.Ref.ClusterID, APIVersion: r.Ref.APIVersion, Kind: r.Ref.Kind,
		Namespace: r.Ref.Namespace, Name: r.Ref.Name, UID: r.Ref.UID}
}

// ---- RBAC ----

// Subject is one subject of a binding.
type Subject struct {
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	Namespace string `json:"namespace,omitempty"`
}

// Identity is the authenticated user name of the subject (for a
// ServiceAccount, system:serviceaccount:<ns>:<name>).
func (s Subject) Identity() string {
	if s.Kind == "ServiceAccount" {
		return "system:serviceaccount:" + s.Namespace + ":" + s.Name
	}
	return s.Kind + ":" + s.Name
}

// Subjects returns the subjects of a binding. A ServiceAccount subject
// without namespace takes the binding's namespace.
func Subjects(b *observation.Resource) []Subject {
	arr, _ := b.Properties["subjects"].([]any)
	out := make([]Subject, 0, len(arr))
	for _, v := range arr {
		m, _ := v.(map[string]any)
		s := Subject{Kind: str(m, "kind"), Name: str(m, "name"), Namespace: str(m, "namespace")}
		if s.Kind == "ServiceAccount" && s.Namespace == "" {
			s.Namespace = b.Ref.Namespace
		}
		out = append(out, s)
	}
	return out
}

// RoleRef returns the role a binding references.
func RoleRef(b *observation.Resource) (kind, name string) {
	m, _ := b.Properties["roleRef"].(map[string]any)
	return str(m, "kind"), str(m, "name")
}

// RoleOf finds the observed role of a binding.
func (ix *Index) RoleOf(b *observation.Resource) (*observation.Resource, bool) {
	kind, name := RoleRef(b)
	ns := ""
	if kind == "Role" {
		ns = b.Ref.Namespace
	}
	return ix.Find(kind, ns, name)
}

// BindingsOf returns the observed bindings that reference a role, sorted
// by key.
func (ix *Index) BindingsOf(role *observation.Resource) []*observation.Resource {
	var out []*observation.Resource
	for _, b := range ix.bindings {
		kind, name := RoleRef(b)
		if kind != role.Ref.Kind || name != role.Ref.Name {
			continue
		}
		if kind == "Role" && b.Ref.Namespace != role.Ref.Namespace {
			continue
		}
		out = append(out, b)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Ref.Kind+out[i].Ref.Namespace+out[i].Ref.Name < out[j].Ref.Kind+out[j].Ref.Namespace+out[j].Ref.Name
	})
	return out
}

// Rules returns the observed rules of a role.
func Rules(role *observation.Resource) []adapter.Rule {
	arr, _ := role.Properties["rules"].([]any)
	out := make([]adapter.Rule, 0, len(arr))
	for _, v := range arr {
		m, _ := v.(map[string]any)
		out = append(out, adapter.RuleOf(m))
	}
	return out
}

// Aggregated reports whether a ClusterRole's rules are filled by the
// aggregation controller (its rules are overwritten).
func Aggregated(role *observation.Resource) bool {
	_, ok := role.Properties["aggregationRule"].(map[string]any)
	return ok
}

// Bootstrap reports whether an RBAC object is a default object that the API
// server reconciles at start (label kubernetes.io/bootstrapping=rbac-defaults).
func Bootstrap(r *observation.Resource) bool {
	v, _ := r.Labels["kubernetes.io/bootstrapping"].(string)
	return v == "rbac-defaults"
}

// SubjectMatches reports whether a binding subject names the identity
// (a user name as the engine reports it). Group membership is the set
// Kubernetes assigns to ServiceAccounts and to every authenticated or
// anonymous request; other groups are not observable and do not match.
func SubjectMatches(s Subject, identity string) bool {
	saNS, saName, isSA := ParseSAIdentity(identity)
	switch s.Kind {
	case "ServiceAccount":
		return isSA && s.Namespace == saNS && s.Name == saName
	case "User":
		return s.Name == identity
	case "Group":
		switch {
		case s.Name == "system:authenticated":
			return identity != "system:anonymous"
		case s.Name == "system:unauthenticated":
			return identity == "system:anonymous"
		case s.Name == "system:serviceaccounts":
			return isSA
		case strings.HasPrefix(s.Name, "system:serviceaccounts:"):
			return isSA && strings.TrimPrefix(s.Name, "system:serviceaccounts:") == saNS
		}
	}
	return false
}

// ParseSAIdentity splits system:serviceaccount:<ns>:<name>.
func ParseSAIdentity(identity string) (ns, name string, ok bool) {
	rest, ok := strings.CutPrefix(identity, "system:serviceaccount:")
	if !ok {
		return "", "", false
	}
	ns, name, ok = strings.Cut(rest, ":")
	return ns, name, ok && ns != "" && name != ""
}

// SAsOf returns the observed ServiceAccounts ("ns/name") a subject covers.
// open is true when the subject may also cover identities the snapshot
// cannot list (users, other groups, ServiceAccounts not yet created).
func (ix *Index) SAsOf(s Subject) (sas []string, open bool) {
	switch s.Kind {
	case "ServiceAccount":
		return []string{s.Namespace + "/" + s.Name}, false
	case "Group":
		switch {
		case s.Name == "system:serviceaccounts", s.Name == "system:authenticated":
			return append([]string{}, ix.allSAs...), true
		case strings.HasPrefix(s.Name, "system:serviceaccounts:"):
			ns := strings.TrimPrefix(s.Name, "system:serviceaccounts:")
			for _, n := range ix.saByNS[ns] {
				sas = append(sas, ns+"/"+n)
			}
			return sas, true
		}
	}
	return nil, true
}

// ---- workloads and services ----

// PodsOfSA returns the observed Pods that run as the ServiceAccount.
func (ix *Index) PodsOfSA(sa string) []*observation.Resource { return ix.podsBySA[sa] }

// TemplatesOfSA returns the workloads whose pod template runs as the SA.
func (ix *Index) TemplatesOfSA(sa string) []*observation.Resource { return ix.tmplBySA[sa] }

// TopOwner follows controller owner references (Pod → ReplicaSet →
// Deployment, Pod → Job → CronJob) to the top observed workload. A Pod
// without an owner is its own workload. An owner missing from the snapshot
// ends the walk at its reference.
func (ix *Index) TopOwner(r *observation.Resource) adapter.Ref {
	cur := RefOf(r)
	res := r
	for i := 0; i < 8 && res != nil; i++ {
		owner, ok := controllerOwner(res)
		if !ok {
			break
		}
		cur = owner
		next, found := ix.Snap.ByUID[owner.UID]
		if !found {
			break
		}
		res = next
	}
	return cur
}

func controllerOwner(r *observation.Resource) (adapter.Ref, bool) {
	arr, _ := r.Row["owner_references"].([]any)
	for _, v := range arr {
		m, _ := v.(map[string]any)
		if c, _ := m["controller"].(bool); !c {
			continue
		}
		return adapter.Ref{APIVersion: str(m, "apiVersion"), Kind: str(m, "kind"), Namespace: r.Ref.Namespace,
			Name: str(m, "name"), UID: str(m, "uid")}, true
	}
	return adapter.Ref{}, false
}

// ServicesSelecting returns the Services of the Pod's namespace whose
// non-empty selector matches the Pod's labels.
func (ix *Index) ServicesSelecting(pod *observation.Resource) []*observation.Resource {
	var out []*observation.Resource
	for _, s := range ix.services[pod.Ref.Namespace] {
		spec, _ := s.Properties["spec"].(map[string]any)
		sel, _ := spec["selector"].(map[string]any)
		if len(sel) == 0 {
			continue
		}
		match := true
		for k, v := range sel {
			if pv, ok := pod.Labels[k]; !ok || pv != v {
				match = false
				break
			}
		}
		if match {
			out = append(out, s)
		}
	}
	return out
}

// ExternalExposure tells how a Pod is reachable from outside the cluster
// through Kubernetes objects: a selecting Service of type NodePort or
// LoadBalancer or with spec.externalIPs (engine facts.external_service_
// exposures), or a selecting Service an Ingress of its namespace routes to.
// It returns "" when none is observed. Firewalls outside the cluster and
// Gateway API routes are not seen.
func (ix *Index) ExternalExposure(pod *observation.Resource) string {
	var routed []string
	for _, s := range ix.ServicesSelecting(pod) {
		spec, _ := s.Properties["spec"].(map[string]any)
		typ := str(spec, "type")
		ips, _ := spec["externalIPs"].([]any)
		if typ == "NodePort" || typ == "LoadBalancer" || len(ips) > 0 {
			if typ == "" || typ == "ClusterIP" {
				typ = "externalIPs"
			}
			return "Service " + s.Ref.Namespace + "/" + s.Ref.Name + " " + typ
		}
		routed = append(routed, s.Ref.Name)
	}
	for _, name := range routed {
		for _, in := range ix.ingresses[pod.Ref.Namespace] {
			if ingressRoutesTo(in, name) {
				return "Ingress " + in.Ref.Namespace + "/" + in.Ref.Name + " -> Service " + name
			}
		}
	}
	return ""
}

// ingressRoutesTo reports whether an Ingress names the Service as a backend.
func ingressRoutesTo(in *observation.Resource, service string) bool {
	spec, _ := in.Properties["spec"].(map[string]any)
	backend := func(b any) bool {
		bm, _ := b.(map[string]any)
		sv, _ := bm["service"].(map[string]any)
		return str(sv, "name") == service
	}
	if backend(spec["defaultBackend"]) {
		return true
	}
	rules, _ := spec["rules"].([]any)
	for _, rv := range rules {
		r, _ := rv.(map[string]any)
		http, _ := r["http"].(map[string]any)
		paths, _ := http["paths"].([]any)
		for _, pv := range paths {
			p, _ := pv.(map[string]any)
			if backend(p["backend"]) {
				return true
			}
		}
	}
	return false
}

// ServicesSelectingTemplate returns the Services whose selector matches a
// workload's pod template labels.
func (ix *Index) ServicesSelectingTemplate(w *observation.Resource) []*observation.Resource {
	labels := templateLabels(w.Properties)
	if labels == nil {
		return nil
	}
	fake := &observation.Resource{Ref: w.Ref, Labels: labels}
	return ix.ServicesSelecting(fake)
}

// ---- property helpers ----

func podSA(props map[string]any, specKey string) string {
	spec, _ := props[specKey].(map[string]any)
	if sa, _ := spec["serviceAccountName"].(string); sa != "" {
		return sa
	}
	if sa, _ := spec["serviceAccount"].(string); sa != "" {
		return sa
	}
	return "default"
}

// templateCandidates are the places a pod template is written in a
// workload row (the collector keeps "template" at the top of properties;
// a raw object has it under spec, and CronJob nests a job template).
var templatePaths = [][]string{
	{"template"}, {"spec", "template"},
	{"jobTemplate", "spec", "template"}, {"spec", "jobTemplate", "spec", "template"},
}

func podTemplate(props map[string]any) map[string]any {
	for _, p := range templatePaths {
		var cur any = props
		for _, k := range p {
			m, _ := cur.(map[string]any)
			cur = m[k]
		}
		if m, ok := cur.(map[string]any); ok {
			return m
		}
	}
	return nil
}

func templateSA(props map[string]any) (string, bool) {
	t := podTemplate(props)
	if t == nil {
		return "", false
	}
	return podSA(t, "spec"), true
}

func templateLabels(props map[string]any) map[string]any {
	t := podTemplate(props)
	md, _ := t["metadata"].(map[string]any)
	l, _ := md["labels"].(map[string]any)
	return l
}

func str(m map[string]any, k string) string { s, _ := m[k].(string); return s }
