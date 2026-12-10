package collect

import (
	"context"
	"sort"

	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

// Policy extension inventory. The engine decides network flows only when
// every served API that can add or override Pod traffic rules (CNI policy
// CRDs, admin network policies, mesh authorization policies) is collected
// and empty; it reads the number of objects, not their rules. So each
// served traffic-policy kind is listed metadata-only (the server never
// sends the rules) and reduced to object identities. Calico IPPool is
// listed whole for its CIDR (internal address ranges), the one spec field
// kept.
//
// The sets use their own profile name: the engine treats a
// calico-policy-set-v1 set as evidence of a NetworkPolicy enforcer, which
// a list of CRDs does not prove.
const policySetProfile = "traffic-policy-inventory-v1"

func collectPolicySets(ctx context.Context, g Getter, cols []*collected, pageSize int, stamp func() string, sources map[string]any) []any {
	sets := []any{}
	crds := find(cols, "apiextensions.k8s.io", "CustomResourceDefinition")
	if crds == nil || !crds.lr.Complete {
		return sets // the engine then leaves the policy plane undecided
	}
	byGroup := map[string]map[string]any{}
	for _, crd := range sortedByUID(crds.lr.Items) {
		spec, _ := crd["spec"].(map[string]any)
		group, kind, plural := str(spec["group"]), str(get(spec, "names", "kind")), str(get(spec, "names", "plural"))
		isPool := group == "crd.projectcalico.org" && kind == "IPPool"
		if group == "" || kind == "" || plural == "" || !(trafficPolicyKind(group, kind) || isPool) {
			continue
		}
		version := servedVersion(spec)
		if version == "" {
			continue
		}
		res := apiResource{GroupVersion: group + "/" + version, Resource: plural, Namespaced: str(spec["scope"]) == "Namespaced"}
		lr := list(ctx, g, listOptions{Path: res.path(), Kind: kind, Namespaced: res.Namespaced, PageSize: pageSize, Metadata: !isPool})
		col := map[string]any{"apiVersion": res.GroupVersion, "kind": kind, "namespaced": res.Namespaced,
			"observed_at": stamp(), "items": []any{}}
		src := map[string]any{"kind": "kubernetes-list", "path": res.path()}
		if lr.Complete {
			items := []any{}
			for _, obj := range sortedByUID(lr.Items) {
				md, _ := obj["metadata"].(map[string]any)
				m := map[string]any{"uid": md["uid"], "name": md["name"], "resourceVersion": md["resourceVersion"]}
				if res.Namespaced {
					m["namespace"] = md["namespace"]
				}
				item := map[string]any{"apiVersion": res.GroupVersion, "kind": kind, "metadata": m}
				if cidr, ok := get(obj, "spec", "cidr").(string); isPool && ok {
					item["spec"] = map[string]any{"cidr": cidr}
				}
				items = append(items, item)
			}
			col["state"], col["items"], col["resource_version"] = "COMPLETE", items, lr.ResourceVersion
			src["status"], src["sha256"] = "complete", wire.MustDigest(items)
		} else {
			col["state"], col["reason"] = "NOT_COLLECTED", lr.Reason
			src["status"], src["reason"] = "not_collected", lr.Reason
		}
		if byGroup[group] == nil {
			byGroup[group] = map[string]any{}
		}
		byGroup[group][plural] = col
		sources["policy:"+group+"/"+plural] = src
	}
	groups := make([]string, 0, len(byGroup))
	for g := range byGroup {
		groups = append(groups, g)
	}
	sort.Strings(groups)
	for _, grp := range groups {
		sets = append(sets, map[string]any{"profile": policySetProfile, "group": grp, "collections": byGroup[grp]})
	}
	return sets
}

// servedVersion picks the storage version when served, else the first
// served version in name order.
func servedVersion(spec map[string]any) string {
	var served []string
	for _, v := range asList(spec["versions"]) {
		vm, _ := v.(map[string]any)
		if vm["served"] != true {
			continue
		}
		if vm["storage"] == true {
			return str(vm["name"])
		}
		served = append(served, str(vm["name"]))
	}
	sort.Strings(served)
	if len(served) == 0 {
		return ""
	}
	return served[0]
}
