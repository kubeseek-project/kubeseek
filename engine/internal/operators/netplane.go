package operators

import (
	"sort"
	"strings"
	"sync"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
)

// Network policy plane.
//
// Kubernetes NetworkPolicy evaluation decides a flow only when nothing
// outside it can change the outcome:
//
//  1. Every served API that can add, deny or override pod traffic rules
//     (CNI policy CRDs, the upstream Admin/Baseline/Cluster network policy
//     API, cloud security-group policies, mesh authorization policies) is
//     collected completely and holds no object. An extension collected with
//     objects the engine does not model makes every flow verdict undecided
//     — in both directions, since admin-tier policies can allow what
//     NetworkPolicy denies. An extension that is served but not collected
//     leaves flow verdicts undecided unless the path's model plan approves
//     PlaneAssumption (it denies no flow; VULNERABLE): an allowed flow then
//     carries the assumption, while a flow NetworkPolicy denies stays
//     undecided (an admin-tier policy may allow it).
//     Calico namespaced NetworkPolicy objects are the exception: Calico
//     applies such a policy only to the workload endpoints of its own
//     namespace, and a flow is filtered by the policies of its two ends. So
//     only a flow with an end in a namespace that holds one (or an end of
//     unknown namespace) is undecided; other flows are decided as if they
//     were absent. Any other Calico policy kind with objects (global
//     policies, host endpoints) still leaves every flow undecided.
//  2. A denial by NetworkPolicy is decisive only when an enforcer is
//     evidenced: a CNI without NetworkPolicy support ignores the objects.
//
// Served APIs are read from the CustomResourceDefinition inventory, so an
// incomplete CRD collection makes the plane undecided as well.

// PlaneAssumption is the model-plan core default that a served but
// uncollected traffic-policy extension denies no flow (a VULNERABLE core
// kind counted toward the two per path). It
// bridges allowed flows only and is reported like the other assumptions.
const PlaneAssumption = "UNCOLLECTED_POLICY_EXTENSION_NO_DENY"

// policyPlane is the decided state of the network policy plane.
type policyPlane struct {
	open     verdict // Unknown when flows cannot be decided at all
	enforced bool    // a NetworkPolicy enforcer is evidenced
	gap      string  // uncollected extensions (group/Kind, comma separated)
	// calicoNS: namespaces holding Calico namespaced NetworkPolicy objects
	// (their workload endpoints' flows are not evaluated)
	calicoNS map[string]bool
}

// calicoSelects reports whether a flow end may be a workload endpoint that
// a collected Calico namespaced policy applies to: a Pod end (observed or
// attacker-defined) in a namespace holding one, or of unknown namespace. A
// host-network Pod is a host endpoint to Calico, which namespaced policies
// never select.
func (p policyPlane) calicoSelects(e flowEnd) bool {
	if len(p.calicoNS) == 0 || e.external || e.nodeTarget || e.hostNetwork {
		return false
	}
	return e.namespace == "" || p.calicoNS[e.namespace]
}

// calicoUndecided is the verdict of a flow a Calico policy may filter.
var calicoUndecided = verdict{v: evaluate.Unknown, reason: "calico_policy_evaluation_not_implemented"}

// assume attaches the plane assumption to a decided verdict when an
// uncollected extension is bridged.
func (p policyPlane) assume(v verdict) verdict {
	if p.gap != "" && v.v != evaluate.Unknown {
		v.assume = append(append([]string{}, v.assume...), PlaneAssumption)
		v.gap = p.gap
	}
	return v
}

// enforcerGroups are API groups served by CNIs that enforce NetworkPolicy.
var enforcerGroups = map[string]bool{
	"crd.projectcalico.org": true,
	"projectcalico.org":     true,
	"cilium.io":             true,
	"crd.antrea.io":         true,
	"k8s.ovn.org":           true,
	"kubeovn.io":            true,
	// not networking.k8s.aws: the Amazon VPC CNI serves the PolicyEndpoint
	// API while its NetworkPolicy enforcement is off, the default (turned on
	// by enableNetworkPolicy, which the snapshot does not hold)
}

// extraPolicyKinds are traffic-rule kinds whose name does not end in
// NetworkPolicy.
var extraPolicyKinds = map[string]bool{
	"crd.projectcalico.org/HostEndpoint":       true,
	"projectcalico.org/HostEndpoint":           true, // Calico 3.30+ serves its CRDs in projectcalico.org
	"k8s.ovn.org/EgressFirewall":               true,
	"vpcresources.k8s.aws/SecurityGroupPolicy": true,
	"security.istio.io/AuthorizationPolicy":    true,
	"policy.linkerd.io/AuthorizationPolicy":    true,
	"policy.linkerd.io/Server":                 true,
}

// isTrafficPolicyKind classifies a served custom kind.
func isTrafficPolicyKind(group, kind string) bool {
	if group == "networking.k8s.io" || strings.HasPrefix(kind, "Staged") {
		return false // core NetworkPolicy is evaluated; staged policies are not enforced
	}
	return strings.HasSuffix(kind, "NetworkPolicy") || extraPolicyKinds[group+"/"+kind]
}

var (
	planeMu    sync.Mutex
	planeCache = map[*observation.Context]policyPlane{}
)

// planeOf returns the policy plane state of the context.
func planeOf(oc *observation.Context) policyPlane {
	planeMu.Lock()
	defer planeMu.Unlock()
	if p, ok := planeCache[oc]; ok {
		return p
	}
	p := computePlane(oc)
	planeCache[oc] = p
	return p
}

func computePlane(oc *observation.Context) policyPlane {
	ix := facts.IndexOf(oc)
	if ok, why := ix.CollectionComplete("CustomResourceDefinition"); !ok {
		return policyPlane{open: verdict{v: evaluate.Unknown, reason: "served_policy_apis_unknown:" + why}}
	}
	p := policyPlane{open: verdict{v: evaluate.True, reason: "policy_plane_networkpolicy_only"}}
	if supplementProfile(oc, "calico-policy-set-v1") {
		p.enforced = true
	}
	type gk struct{ group, kind string }
	var kinds []gk
	for _, crd := range ix.Kind("CustomResourceDefinition") {
		group := str(get(crd.Properties, "spec", "group"))
		kind := str(get(crd.Properties, "spec", "names", "kind"))
		if group == "" || kind == "" || !anyVersionServed(crd.Properties) {
			continue
		}
		if enforcerGroups[group] {
			p.enforced = true
		}
		if isTrafficPolicyKind(group, kind) {
			kinds = append(kinds, gk{group, kind})
		}
	}
	var gaps []string
	for _, k := range kinds {
		n, collected := policyObjects(oc, k.group, k.kind)
		switch {
		case !collected:
			gaps = append(gaps, k.group+"/"+k.kind)
		case n > 0 && strings.HasSuffix(k.group, "projectcalico.org"):
			if k.kind == "NetworkPolicy" {
				if nss, ok := policyNamespaces(oc, k.group, k.kind); ok {
					if p.calicoNS == nil {
						p.calicoNS = map[string]bool{}
					}
					for _, ns := range nss {
						p.calicoNS[ns] = true
					}
					continue
				}
			}
			p.open = calicoUndecided
			return p
		case n > 0:
			p.open = verdict{v: evaluate.Unknown, reason: "network_policy_extension_not_modeled:" + k.group + "/" + k.kind}
			return p
		}
	}
	sort.Strings(gaps)
	p.gap = strings.Join(gaps, ",")
	return p
}

// anyVersionServed reports whether a CRD serves a version (a CRD without a
// versions list is treated as served).
func anyVersionServed(props map[string]any) bool {
	vs := asList(get(props, "spec", "versions"))
	if len(vs) == 0 {
		return true
	}
	for _, v := range vs {
		if vm, _ := v.(map[string]any); vm != nil {
			if s, ok := vm["served"].(bool); !ok || s {
				return true
			}
		}
	}
	return false
}

// policyObjects counts the collected objects of a group/kind: from a
// complete snapshot inventory collection, or a complete collection of a
// product policy set of the supplement. collected is false when neither
// holds the kind completely.
func policyObjects(oc *observation.Context, group, kind string) (int, bool) {
	// only served kinds are asked: API_NOT_SERVED here contradicts the CRD
	// inventory and counts as not collected
	if c := oc.Snapshot.Collections["K8S::"+group+"::"+kind]; c != nil && c.Status == observation.CollectionComplete {
		n := 0
		for _, r := range facts.IndexOf(oc).Kind(kind) {
			if apiGroup(r.Ref.APIVersion) == group {
				n++
			}
		}
		return n, true
	}
	if oc.Supplement == nil {
		return 0, false
	}
	for _, s := range asList(oc.Supplement.Doc["product_policy_sets"]) {
		cols, _ := get(s.(map[string]any), "collections").(map[string]any)
		for _, raw := range cols {
			col, _ := raw.(map[string]any)
			if str(col["kind"]) != kind || apiGroup(str(col["apiVersion"])) != group {
				continue
			}
			if str(col["state"]) != observation.CollectionComplete {
				return 0, false
			}
			return len(asList(col["items"])), true
		}
	}
	return 0, false
}

// policyNamespaces lists the namespaces of the collected objects of a
// namespaced group/kind (from the same collection policyObjects counts);
// ok is false when an object has no namespace.
func policyNamespaces(oc *observation.Context, group, kind string) ([]string, bool) {
	var out []string
	if c := oc.Snapshot.Collections["K8S::"+group+"::"+kind]; c != nil && c.Status == observation.CollectionComplete {
		for _, r := range facts.IndexOf(oc).Kind(kind) {
			if apiGroup(r.Ref.APIVersion) != group {
				continue
			}
			if r.Ref.Namespace == "" {
				return nil, false
			}
			out = append(out, r.Ref.Namespace)
		}
		return out, true
	}
	if oc.Supplement == nil {
		return nil, false
	}
	for _, s := range asList(oc.Supplement.Doc["product_policy_sets"]) {
		cols, _ := get(s.(map[string]any), "collections").(map[string]any)
		for _, raw := range cols {
			col, _ := raw.(map[string]any)
			if str(col["kind"]) != kind || apiGroup(str(col["apiVersion"])) != group {
				continue
			}
			for _, it := range asList(col["items"]) {
				im, _ := it.(map[string]any)
				ns := str(get(im, "metadata", "namespace"))
				if ns == "" {
					return nil, false
				}
				out = append(out, ns)
			}
			return out, true
		}
	}
	return nil, false
}

func supplementProfile(oc *observation.Context, profile string) bool {
	if oc.Supplement == nil {
		return false
	}
	for _, s := range asList(oc.Supplement.Doc["product_policy_sets"]) {
		if sm, _ := s.(map[string]any); sm != nil && str(sm["profile"]) == profile {
			return true
		}
	}
	return false
}

// apiGroup returns the group of an apiVersion ("" for the core group).
func apiGroup(apiVersion string) string {
	if i := strings.LastIndex(apiVersion, "/"); i >= 0 {
		return apiVersion[:i]
	}
	return ""
}

// isCoreNetworkPolicy reports whether an object is a networking.k8s.io
// NetworkPolicy (custom kinds of the same name are not).
func isCoreNetworkPolicy(r *observation.Resource) bool {
	g := apiGroup(r.Ref.APIVersion)
	return r.Ref.APIVersion == "" || g == "networking.k8s.io"
}
