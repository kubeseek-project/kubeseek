package operators

import (
	"context"
	"math/big"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
	"github.com/kubeseek-project/kubeseek/engine/internal/native"
)

// Resource accounting: Kubernetes quantities, the
// requests and limits a Pod is charged with, LimitRange defaulting and
// validation, ResourceQuota admission and the scheduler's NodeResourcesFit.
// The Pod accounting rules implemented here are the same for 1.33–1.37
// (containers summed, init containers as their maximum, restartable init
// containers — native sidecars, GA in 1.33 — added to the running set, plus
// the RuntimeClass overhead). Pod-level resources (PodLevelResources, beta
// in 1.34) and in-place resized Pods (InPlacePodVerticalScaling) change the
// rules by version and feature gate: those Pods are version-dependent and
// stay undecided unless a metric helper decides them.

// observedField reads a field of an inventory object: the supplement field
// (dotted path) when captured, otherwise the inventory properties. known is
// false when neither carries it.
func observedField(r *observation.Resource, dotted string) (any, bool) {
	if r == nil {
		return nil, false
	}
	if r.Supplement != nil {
		if f, ok := r.Supplement.Fields[dotted].(map[string]any); ok {
			switch str(f["state"]) {
			case "PRESENT":
				return f["value"], true
			case "ABSENT_IN_API":
				return nil, true
			}
			return nil, false
		}
	}
	path := strings.Split(dotted, ".")
	parent, ok := get(r.Properties, path[:len(path)-1]...).(map[string]any)
	if !ok {
		return nil, false
	}
	return parent[path[len(path)-1]], true
}

var quantityRE = regexp.MustCompile(`^([+-]?[0-9]+(?:\.[0-9]*)?|[+-]?\.[0-9]+)(?:([eE][+-]?[0-9]+)|(Ki|Mi|Gi|Ti|Pi|Ei|n|u|m|k|M|G|T|P|E))?$`)

var quantitySuffix = map[string]*big.Rat{
	"n": big.NewRat(1, 1_000_000_000), "u": big.NewRat(1, 1_000_000), "m": big.NewRat(1, 1000), "": big.NewRat(1, 1),
	"k": big.NewRat(1000, 1), "M": big.NewRat(1_000_000, 1), "G": big.NewRat(1_000_000_000, 1),
	"T":  new(big.Rat).SetInt(new(big.Int).Exp(big.NewInt(10), big.NewInt(12), nil)),
	"P":  new(big.Rat).SetInt(new(big.Int).Exp(big.NewInt(10), big.NewInt(15), nil)),
	"E":  new(big.Rat).SetInt(new(big.Int).Exp(big.NewInt(10), big.NewInt(18), nil)),
	"Ki": big.NewRat(1<<10, 1), "Mi": big.NewRat(1<<20, 1), "Gi": big.NewRat(1<<30, 1),
	"Ti": new(big.Rat).SetInt(new(big.Int).Lsh(big.NewInt(1), 40)),
	"Pi": new(big.Rat).SetInt(new(big.Int).Lsh(big.NewInt(1), 50)),
	"Ei": new(big.Rat).SetInt(new(big.Int).Lsh(big.NewInt(1), 60)),
}

// parseQuantity parses a Kubernetes resource.Quantity (decimal and binary
// SI suffixes, decimal exponents).
func parseQuantity(v any) (*big.Rat, bool) {
	s := strings.TrimSpace(str(v))
	if s == "" {
		if n, ok := numberOf(v); ok {
			return big.NewRat(n, 1), true
		}
		return nil, false
	}
	m := quantityRE.FindStringSubmatch(s)
	if m == nil {
		return nil, false
	}
	num, ok := new(big.Rat).SetString(m[1])
	if !ok {
		return nil, false
	}
	if m[2] != "" {
		exp, ok := new(big.Rat).SetString("1" + m[2])
		if !ok {
			return nil, false
		}
		return num.Mul(num, exp), true
	}
	return num.Mul(num, quantitySuffix[m[3]]), true
}

// resList is a resource list in base units (cores, bytes, counts).
type resList map[string]*big.Rat

func (a resList) clone() resList {
	out := resList{}
	for k, v := range a {
		out[k] = new(big.Rat).Set(v)
	}
	return out
}

func (a resList) add(b resList) {
	for k, v := range b {
		if cur, ok := a[k]; ok {
			cur.Add(cur, v)
		} else {
			a[k] = new(big.Rat).Set(v)
		}
	}
}

func (a resList) max(b resList) {
	for k, v := range b {
		if cur, ok := a[k]; !ok || cur.Cmp(v) < 0 {
			a[k] = new(big.Rat).Set(v)
		}
	}
}

// resListOf decodes a map of quantities; ok is false for an unparsable one.
func resListOf(v any) (resList, bool) {
	out := resList{}
	m, isMap := v.(map[string]any)
	if v != nil && !isMap {
		return nil, false
	}
	for k, q := range m {
		r, ok := parseQuantity(q)
		if !ok {
			return nil, false
		}
		out[k] = r
	}
	return out, true
}

// podAccounting is what a Pod is charged with.
type podAccounting struct {
	requests, limits resList
	// containers lists each container's own requests and limits (quota
	// admission requires every container to state a constrained resource)
	containers []containerResources
	// versionDependent names a feature that changes the accounting by
	// version ("" when the version-independent rules hold)
	versionDependent string
}

type containerResources struct {
	name             string
	requests, limits resList
}

// podResources computes a Pod spec's requests and limits like the
// Kubernetes resource helper (PodRequests/PodLimits) for Pods without
// pod-level resources. known is false when a quantity is unparsable or the
// containers are not observed.
func podResources(spec map[string]any) (podAccounting, bool) {
	acc := podAccounting{requests: resList{}, limits: resList{}}
	if spec == nil || isUnknownMarker(spec) {
		return acc, false
	}
	if pr, ok := spec["resources"].(map[string]any); ok {
		if len(asMap(pr["requests"])) > 0 || len(asMap(pr["limits"])) > 0 {
			acc.versionDependent = "pod_level_resources"
		}
	}
	containers, ok := spec["containers"].([]any)
	if !ok {
		return acc, false
	}
	read := func(c any) (containerResources, bool) {
		cm, _ := c.(map[string]any)
		if isUnknownMarker(cm) || isUnknownMarker(cm["resources"]) {
			return containerResources{}, false
		}
		req, ok1 := resListOf(get(cm, "resources", "requests"))
		lim, ok2 := resListOf(get(cm, "resources", "limits"))
		// a limit without a request defaults the request to the limit
		for k, v := range lim {
			if _, has := req[k]; !has {
				req[k] = new(big.Rat).Set(v)
			}
		}
		return containerResources{name: str(cm["name"]), requests: req, limits: lim}, ok1 && ok2
	}
	for _, c := range containers {
		cr, ok := read(c)
		if !ok {
			return acc, false
		}
		acc.containers = append(acc.containers, cr)
		acc.requests.add(cr.requests)
		acc.limits.add(cr.limits)
	}
	initReq, initLim := resList{}, resList{}
	sidecarReq, sidecarLim := resList{}, resList{}
	for _, c := range asList(spec["initContainers"]) {
		cr, ok := read(c)
		if !ok {
			return acc, false
		}
		acc.containers = append(acc.containers, cr)
		cm, _ := c.(map[string]any)
		if str(cm["restartPolicy"]) == "Always" {
			// a native sidecar runs alongside the app containers
			acc.requests.add(cr.requests)
			acc.limits.add(cr.limits)
			sidecarReq.add(cr.requests)
			sidecarLim.add(cr.limits)
			initReq.max(sidecarReq)
			initLim.max(sidecarLim)
			continue
		}
		r, l := cr.requests.clone(), cr.limits.clone()
		r.add(sidecarReq)
		l.add(sidecarLim)
		initReq.max(r)
		initLim.max(l)
	}
	acc.requests.max(initReq)
	acc.limits.max(initLim)
	if oh, ok := resListOf(spec["overhead"]); ok {
		acc.requests.add(oh)
		if len(acc.limits) > 0 {
			for k, v := range oh {
				if _, has := acc.limits[k]; has {
					acc.limits[k].Add(acc.limits[k], v)
				}
			}
		}
	} else {
		return acc, false
	}
	return acc, true
}

// existingPod is the accounting state of an observed Pod.
type existingPod struct {
	acc      podAccounting
	terminal bool // Succeeded or Failed: no longer charged
	deleting bool
	known    bool
	// object is the Pod as the accounting sees it (for the metric helper)
	object map[string]any
}

// podAccountingCache memoizes existingPodAccounting per observed Pod: an
// observed resource never changes, and the callers do not modify the result
// in place (resList.add copies the values it takes, viaHelper replaces a
// field of its own copy, the quota helper deep-copies the object).
var podAccountingCache sync.Map // *observation.Resource -> existingPod

// existingPodAccounting reads an observed Pod's charge from the captured
// quota charge (scenarioQuotaComputeCharge), which carries the resource
// fields the inventory projection omits.
func existingPodAccounting(p *observation.Resource) existingPod {
	if v, ok := podAccountingCache.Load(p); ok {
		return v.(existingPod)
	}
	ep := computeExistingPodAccounting(p)
	podAccountingCache.Store(p, ep)
	return ep
}

func computeExistingPodAccounting(p *observation.Resource) existingPod {
	out := existingPod{}
	ch, ok := observedField(p, "scenarioQuotaComputeCharge")
	f, _ := get(asMap(ch), "fields").(map[string]any)
	if !ok || f == nil {
		// without a captured charge the inventory spec decides only when
		// every container states its resources field (the inventory
		// projection otherwise drops it)
		spec := facts.PodSpec(p)
		cs, listed := spec["containers"].([]any)
		if !listed {
			return out
		}
		// (a new array: cs is the observed object's own list)
		for _, c := range append(append([]any(nil), cs...), asList(spec["initContainers"])...) {
			if _, has := asMap(c)["resources"]; !has {
				return out
			}
		}
		acc, known := podResources(spec)
		phase := str(get(p.Properties, "status", "phase"))
		out.acc, out.known = acc, known
		out.terminal = phase == "Succeeded" || phase == "Failed"
		out.deleting = get(p.Properties, "metadata", "deletionTimestamp") != nil
		return out
	}
	phase := str(f["status.phase"])
	out.terminal = phase == "Succeeded" || phase == "Failed"
	out.deleting = f["metadata.deletionTimestamp"] != nil
	spec := map[string]any{"containers": f["spec.containers"], "initContainers": f["spec.initContainers"],
		"overhead": f["spec.overhead"], "resources": f["spec.resources"]}
	acc, known := podResources(spec)
	if !known {
		return out
	}
	objSpec := deepCopyMap(spec)
	objSpec["nodeName"] = get(facts.PodSpec(p), "nodeName")
	out.object = map[string]any{"apiVersion": "v1", "kind": "Pod",
		"metadata": map[string]any{"name": p.Ref.Name, "namespace": p.Ref.Namespace, "uid": p.Ref.UID},
		"spec":     objSpec,
		"status": map[string]any{"phase": f["status.phase"], "qosClass": f["status.qosClass"],
			"containerStatuses": f["status.containerStatuses"], "initContainerStatuses": f["status.initContainerStatuses"]}}
	// in-place resize: the allocated resources of a container differ from
	// its spec — which one is charged depends on the version's gates
	for _, s := range append(append([]any(nil), asList(f["status.containerStatuses"])...), asList(f["status.initContainerStatuses"])...) {
		sm, _ := s.(map[string]any)
		alloc, ok := resListOf(sm["allocatedResources"])
		if !ok || len(alloc) == 0 {
			continue
		}
		for _, c := range acc.containers {
			if c.name != str(sm["name"]) {
				continue
			}
			for k, v := range alloc {
				if cur, has := c.requests[k]; !has || cur.Cmp(v) != 0 {
					acc.versionDependent = "in_place_resize"
				}
			}
		}
	}
	if f["status.resizeInfeasible"] == true {
		acc.versionDependent = "in_place_resize"
	}
	out.acc, out.known = acc, true
	return out
}

// bestEffort: no container states a cpu or memory request or limit
// (the QoS class counts cpu and memory only, qos.GetPodQOS; other
// resources such as ephemeral-storage leave a Pod BestEffort).
func (a podAccounting) bestEffort() bool {
	for _, c := range a.containers {
		for _, k := range []string{"cpu", "memory"} {
			if _, has := c.requests[k]; has {
				return false
			}
			if _, has := c.limits[k]; has {
				return false
			}
		}
	}
	return true
}

// --- LimitRange ---

// applyLimitRanges runs the LimitRanger admission plugin on a Pod spec: for
// type Container it sets default limits and requests on containers that
// leave them out, then checks min, max and maxLimitRequestRatio per
// container; for type Pod it checks the Pod's sums. It returns the defaulted
// spec, a violation ("" when none) and known=false when a LimitRange cannot
// be read.
type limitItem struct {
	typ                          string
	min, max, def, defReq, ratio resList
}

// limitRangeItems reads the LimitRange items of a namespace; ok=false when
// one cannot be parsed.
func limitRangeItems(ix *facts.Index, ns string) ([]limitItem, bool) {
	var items []limitItem
	for _, lr := range ix.InNamespace("LimitRange", ns) {
		for _, l := range asList(get(lr.Properties, "spec", "limits")) {
			lm, _ := l.(map[string]any)
			it := limitItem{typ: str(lm["type"])}
			var ok [5]bool
			it.min, ok[0] = resListOf(lm["min"])
			it.max, ok[1] = resListOf(lm["max"])
			it.def, ok[2] = resListOf(lm["default"])
			it.defReq, ok[3] = resListOf(lm["defaultRequest"])
			it.ratio, ok[4] = resListOf(lm["maxLimitRequestRatio"])
			for _, b := range ok {
				if !b {
					return nil, false
				}
			}
			items = append(items, it)
		}
	}
	return items, true
}

// attackerResourceChoice: an attacker who writes the Pod body
// also chooses its compute resources. The least admissible choice states,
// for every container, request = limit = the LimitRange Container min (0
// when none) of cpu, memory, ephemeral-storage and every resource a
// LimitRange names; a Pod-type min is met on the first container. A zero
// request and limit is valid in the API, counts as stated for the
// ResourceQuota requirement and charges nothing.
func attackerResourceChoice(ix *facts.Index, ns string, spec map[string]any) (map[string]any, bool) {
	items, ok := limitRangeItems(ix, ns)
	if !ok || spec == nil {
		return spec, ok
	}
	names := map[string]bool{"cpu": true, "memory": true, "ephemeral-storage": true}
	ctrMin, podMin := resList{}, resList{}
	ratioed := map[string]bool{} // a ratio needs a non-zero request and limit
	for _, it := range items {
		for _, l := range []resList{it.min, it.max, it.def, it.defReq, it.ratio} {
			for k := range l {
				names[k] = true
			}
		}
		for k := range it.ratio {
			ratioed[k] = true
		}
		target := ctrMin
		switch it.typ {
		case "Pod":
			target = podMin
		case "Container":
		default:
			continue
		}
		for k, v := range it.min {
			if cur, has := target[k]; !has || v.Cmp(cur) > 0 {
				target[k] = v
			}
		}
	}
	out := deepCopyMap(spec)
	first := true
	for _, key := range []string{"containers", "initContainers"} {
		for _, c := range asList(out[key]) {
			cm, _ := c.(map[string]any)
			req, lim := map[string]any{}, map[string]any{}
			for k := range names {
				v := new(big.Rat)
				if m, has := ctrMin[k]; has {
					v.Set(m)
				}
				if key == "containers" && first {
					if m, has := podMin[k]; has && m.Cmp(v) > 0 {
						v.Set(m)
					}
				}
				if ratioed[k] && v.Sign() == 0 {
					// the least non-zero amount: 1m of cpu, one unit otherwise
					if k == "cpu" {
						v.SetFrac64(1, 1000)
					} else {
						v.SetInt64(1)
					}
				}
				req[k], lim[k] = v.FloatString(9), v.FloatString(9)
			}
			if key == "containers" {
				first = false
			}
			cm["resources"] = map[string]any{"requests": req, "limits": lim}
		}
	}
	return out, true
}

func applyLimitRanges(ix *facts.Index, ns string, spec map[string]any) (map[string]any, string, bool) {
	if spec == nil {
		return spec, "", true
	}
	// no observed LimitRange proves none only over a complete collection
	if ok, _ := ix.CollectionComplete("LimitRange"); !ok {
		return spec, "", false
	}
	if len(ix.InNamespace("LimitRange", ns)) == 0 {
		return spec, "", true
	}
	items, ok := limitRangeItems(ix, ns)
	if !ok {
		return spec, "", false
	}
	out := deepCopyMap(spec)
	type item = limitItem
	// defaults (Container type)
	for _, key := range []string{"containers", "initContainers"} {
		for _, c := range asList(out[key]) {
			cm, _ := c.(map[string]any)
			res, _ := cm["resources"].(map[string]any)
			if res == nil {
				res = map[string]any{}
				cm["resources"] = res
			}
			req, _ := res["requests"].(map[string]any)
			lim, _ := res["limits"].(map[string]any)
			if req == nil {
				req = map[string]any{}
			}
			if lim == nil {
				lim = map[string]any{}
			}
			for _, it := range items {
				if it.typ != "Container" {
					continue
				}
				for k, v := range it.def {
					if _, has := lim[k]; !has {
						lim[k] = v.FloatString(9)
					}
				}
				for k, v := range it.defReq {
					if _, has := req[k]; !has {
						req[k] = v.FloatString(9)
					}
				}
			}
			res["requests"], res["limits"] = req, lim
		}
	}
	acc, known := podResources(out)
	if !known {
		return out, "", false
	}
	check := func(scope string, req, lim resList, it item) string {
		for k, mn := range it.min {
			if v, has := req[k]; !has || v.Cmp(mn) < 0 {
				return "limitrange_below_min:" + scope + ":" + k
			}
		}
		for k, mx := range it.max {
			if v, has := lim[k]; !has || v.Cmp(mx) > 0 {
				return "limitrange_above_max:" + scope + ":" + k
			}
		}
		for k, ratio := range it.ratio {
			// LimitRanger limitRequestRatioConstraint: a ratio needs a
			// non-zero request and a non-zero limit
			l, hasL := lim[k]
			r, hasR := req[k]
			if !hasR || r.Sign() == 0 {
				return "limitrange_ratio_without_request:" + scope + ":" + k
			}
			if !hasL || l.Sign() == 0 {
				return "limitrange_ratio_without_limit:" + scope + ":" + k
			}
			if new(big.Rat).Quo(l, r).Cmp(ratio) > 0 {
				return "limitrange_ratio_exceeded:" + scope + ":" + k
			}
		}
		return ""
	}
	for _, it := range items {
		switch it.typ {
		case "Container":
			for _, c := range acc.containers {
				if v := check("container:"+c.name, c.requests, c.limits, it); v != "" {
					return out, v, true
				}
			}
		case "Pod":
			if v := check("pod", acc.requests, acc.limits, it); v != "" {
				return out, v, true
			}
		}
	}
	return out, "", true
}

func deepCopyMap(m map[string]any) map[string]any {
	var cp func(v any) any
	cp = func(v any) any {
		switch x := v.(type) {
		case map[string]any:
			o := make(map[string]any, len(x))
			for k, y := range x {
				o[k] = cp(y)
			}
			return o
		case []any:
			o := make([]any, len(x))
			for i, y := range x {
				o[i] = cp(y)
			}
			return o
		}
		return v
	}
	return cp(m).(map[string]any)
}

// --- ResourceQuota ---

// quotaKeyOf maps a quota hard key to the Pod resource it charges and
// whether it is a request or a limit ("" for keys a Pod does not charge).
func quotaKeyOf(key string) (resource string, limit bool) {
	switch {
	case key == "cpu" || key == "memory" || key == "ephemeral-storage":
		return key, false
	case key == "requests.storage" || strings.HasSuffix(key, ".storageclass.storage.k8s.io/requests.storage"):
		// a claim quota (PersistentVolumeClaim storage), never charged to
		// a Pod
		return "", false
	case strings.HasPrefix(key, "requests."):
		return strings.TrimPrefix(key, "requests."), false
	case strings.HasPrefix(key, "limits."):
		return strings.TrimPrefix(key, "limits."), true
	case strings.HasPrefix(key, "hugepages-"):
		return key, false
	}
	return "", false
}

// countKeys are the quota keys that count objects of a resource.
func countKeys(group, resource string) []string {
	keys := []string{"count/" + resource}
	if group != "" {
		keys = []string{"count/" + resource + "." + group}
	}
	if group == "" {
		switch resource {
		case "pods", "services", "secrets", "configmaps", "persistentvolumeclaims", "replicationcontrollers", "resourcequotas":
			keys = append(keys, resource)
		}
	}
	return keys
}

// quotaPodScopeMatch decides whether a quota's scopes select a Pod.
func quotaPodScopeMatch(ix *facts.Index, q *observation.Resource, spec map[string]any, acc podAccounting) (evaluate.Value, string) {
	scopes := strs(get(q.Properties, "spec", "scopes"))
	type expr struct {
		scope, op string
		values    []string
	}
	var exprs []expr
	for _, s := range scopes {
		exprs = append(exprs, expr{scope: s, op: "Exists"})
	}
	for _, e := range asList(get(q.Properties, "spec", "scopeSelector", "matchExpressions")) {
		em, _ := e.(map[string]any)
		exprs = append(exprs, expr{scope: str(em["scopeName"]), op: str(em["operator"]), values: strs(em["values"])})
	}
	for _, e := range exprs {
		var match bool
		switch e.scope {
		case "Terminating", "NotTerminating":
			_, set := numberOf(spec["activeDeadlineSeconds"])
			match = set == (e.scope == "Terminating")
		case "BestEffort", "NotBestEffort":
			match = acc.bestEffort() == (e.scope == "BestEffort")
		case "PriorityClass":
			pc, has := spec["priorityClassName"].(string)
			has = has && pc != ""
			if !has {
				// the Priority admission plugin (before ResourceQuota) gives
				// a Pod without a class the global default PriorityClass
				name, known := globalDefaultPriorityClass(ix)
				if !known {
					return evaluate.Unknown, "priorityclass_collection_incomplete"
				}
				pc, has = name, name != ""
			}
			switch e.op {
			case "Exists":
				match = has
			case "DoesNotExist":
				match = !has
			case "In":
				match = has && contains(e.values, pc)
			case "NotIn":
				match = !has || !contains(e.values, pc)
			default:
				return evaluate.Unknown, "quota_scope_operator_unsupported"
			}
		default:
			return evaluate.Unknown, "quota_scope_not_modelled:" + e.scope
		}
		if !match {
			return evaluate.False, ""
		}
	}
	return evaluate.True, ""
}

// globalDefaultPriorityClass is the name of the PriorityClass marked
// globalDefault ("" when none); known is false when the collection is
// incomplete. With several, the admission plugin takes the one of lowest
// value.
func globalDefaultPriorityClass(ix *facts.Index) (string, bool) {
	if ok, _ := ix.CollectionComplete("PriorityClass"); !ok {
		return "", false
	}
	name, best, found := "", int64(0), false
	for _, pc := range ix.Kind("PriorityClass") {
		if get(pc.Properties, "globalDefault") != true {
			continue
		}
		v, _ := numberOf(get(pc.Properties, "value"))
		if !found || v < best {
			name, best, found = pc.Ref.Name, v, true
		}
	}
	return name, true
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// quotaStatus returns the limits and usage the admission plugin compares:
// the quota's observed status.hard and status.used (maintained by the
// kube-controller-manager's quota controller). When the status is not
// captured, hard comes from spec.hard and used is nil (recomputed by the
// caller). A status captured as absent means the controller has not
// processed the quota yet: its usage is unknown.
func quotaStatus(q *observation.Resource) (hard, used resList, why string) {
	hv, hok := observedField(q, "status.hard")
	uv, uok := observedField(q, "status.used")
	if hok || uok {
		if hv == nil || uv == nil {
			return nil, nil, "quota_status_not_synced:" + q.Ref.Name
		}
		h, ok1 := resListOf(hv)
		u, ok2 := resListOf(uv)
		if !ok1 || !ok2 {
			return nil, nil, "resourcequota_status_unparsable:" + q.Ref.Name
		}
		return h, u, ""
	}
	h, ok := resListOf(get(q.Properties, "spec", "hard"))
	if !ok {
		return nil, nil, "resourcequota_hard_unparsable:" + q.Ref.Name
	}
	return h, nil, ""
}

// quotaAdmission follows the ResourceQuota admission plugin for a
// create request. The plugin adds the request's charge to the quota's
// status.used and compares with status.hard; both are used when captured
// (quotaStatus). Otherwise usage is recomputed from the observed objects
// the way the quota controller does: object counts from complete
// collections, Pod charges from every non-terminal Pod the quota's scopes
// select (version-dependent charges through the controller-manager
// helper). A key status.used does not list is unknown (the plugin
// rejects such a request until the controller syncs: transient, not
// decided F).
//   - count quotas (count/<resource>[.<group>] and the legacy names) of the
//     created object's resource: used + 1 must stay within hard;
//   - for a Pod (or the Pod a workload's controller creates, pod=true with
//     workload=true): pods/count/pods add one, and compute quotas add the
//     Pod's requests and limits. Every container must state each constrained
//     compute resource, otherwise the Pod is rejected — unless the attacker
//     chooses the body's resources (attacker=true): then it states zero,
//     which the API accepts and the quota charges nothing for (see
//     attackerResourceChoice).
func quotaAdmission(env Env, ix *facts.Index, req map[string]any, spec map[string]any, attacker bool) *evaluate.Result {
	ns := str(req["namespace"])
	quotas := ix.InNamespace("ResourceQuota", ns)
	if len(quotas) == 0 {
		if ok, why := ix.CollectionComplete("ResourceQuota"); !ok {
			return evaluate.Unresolved(evaluate.StatusInputMissing, "resourcequota_collection_incomplete:"+why, nil)
		}
		return evaluate.Decided(true, "no_resource_quota", nil)
	}
	group, resource := str(req["api_group"]), str(req["resource"])
	counts := map[string]bool{}
	for _, k := range countKeys(group, resource) {
		counts[k] = true
	}
	var acc podAccounting
	podCharged := spec != nil
	if podCharged {
		var known bool
		acc, known = podResources(spec)
		if !known {
			return evaluate.Unresolved(evaluate.StatusInputMissing, "pod_resources_not_observed", nil)
		}
		if acc.versionDependent != "" {
			return evaluate.Unresolved(evaluate.StatusEngineUnsupported, "pod_accounting_version_dependent:"+acc.versionDependent, nil)
		}
		for _, k := range countKeys("", "pods") {
			counts[k] = true
		}
	}
	basis := ""
	for _, q := range quotas {
		hard, statusUsed, why := quotaStatus(q)
		if why != "" {
			return evaluate.Unresolved(evaluate.StatusInputMissing, why, map[string]any{"quota": q.Ref.Wire()})
		}
		// usage of one quota key: the observed status.used the admission
		// plugin reads, else recomputed like the quota controller
		countUsed := func(key string, isPodCount bool) (*big.Rat, string) {
			if statusUsed != nil {
				if v, ok := statusUsed[key]; ok {
					return v, ""
				}
				return nil, "quota_status_used_missing:" + q.Ref.Name + ":" + key
			}
			n, why := quotaCountUsed(ix, ns, key, q, isPodCount)
			if why != "" {
				return nil, why
			}
			return big.NewRat(n, 1), ""
		}
		computeUsed := func(key, res string, isLimit bool) (*big.Rat, string) {
			if statusUsed != nil {
				if v, ok := statusUsed[key]; ok {
					return v, ""
				}
				return nil, "quota_status_used_missing:" + q.Ref.Name + ":" + key
			}
			return quotaComputeUsed(env, ix, ns, q, key, res, isLimit)
		}
		scoped := len(strs(get(q.Properties, "spec", "scopes"))) > 0 || get(q.Properties, "spec", "scopeSelector") != nil
		podScope := evaluate.True
		if podCharged && scoped {
			v, why := quotaPodScopeMatch(ix, q, spec, acc)
			if v == evaluate.Unknown {
				return evaluate.Unresolved(evaluate.StatusEngineUnsupported, why, nil)
			}
			podScope = v
		}
		keys := make([]string, 0, len(hard))
		for k := range hard {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, key := range keys {
			limit := hard[key]
			d := map[string]any{"quota": q.Ref.Wire(), "resource": key, "hard": limit.FloatString(3)}
			isPodCount := key == "pods" || key == "count/pods"
			// object counts of the created resource (scoped quotas count Pods only)
			if counts[key] && (!scoped || isPodCount) {
				if isPodCount && (!podCharged || podScope != evaluate.True) {
					continue
				}
				used, why := countUsed(key, isPodCount)
				if why != "" {
					return evaluate.Unresolved(evaluate.StatusInputMissing, why, d)
				}
				d["used"] = used.FloatString(3)
				if new(big.Rat).Add(used, big.NewRat(1, 1)).Cmp(limit) > 0 {
					return evaluate.Decided(false, "quota_exceeded:"+q.Ref.Name+":"+key, d)
				}
				continue
			}
			res, isLimit := quotaKeyOf(key)
			if res == "" || !podCharged || podScope != evaluate.True {
				continue
			}
			list := acc.requests
			if isLimit {
				list = acc.limits
			}
			delta, stated := list[res]
			// every container must state a constrained cpu or memory request
			// or limit (the pod evaluator's Constraints cover only these two;
			// other resources are charged when stated, never required)
			missing := []string{}
			for _, c := range acc.containers {
				if res != "cpu" && res != "memory" {
					break
				}
				cl := c.requests
				if isLimit {
					cl = c.limits
				}
				if _, has := cl[res]; !has {
					missing = append(missing, c.name)
				}
			}
			if len(missing) > 0 {
				if !attacker {
					d["containers"] = strList(missing)
					return evaluate.Decided(false, "quota_requires_resource:"+key, d)
				}
				// the attacker states zero for the containers it left open
				// (a stated zero satisfies the requirement and charges nothing)
				basis = "ATTACKER_STATES_RESOURCES"
			}
			if !stated || delta.Sign() == 0 {
				// the admission check drops zero deltas (RemoveZeros): a
				// zero charge passes even a quota already at or over hard
				continue
			}
			used, why := computeUsed(key, res, isLimit)
			if why != "" {
				return evaluate.Unresolved(evaluate.StatusInputMissing, why, d)
			}
			d["used"] = used.FloatString(3)
			if new(big.Rat).Add(used, delta).Cmp(limit) > 0 {
				return evaluate.Decided(false, "quota_exceeded:"+q.Ref.Name+":"+key, d)
			}
		}
	}
	r := evaluate.Decided(true, "within_resource_quota", nil)
	if basis != "" {
		r.Details = map[string]any{"basis": basis}
	}
	return r
}

func ratInt(r *big.Rat) int64 {
	f, _ := r.Float64()
	return int64(f)
}

// quotaCountUsed counts the objects a count quota tracks in the namespace.
func quotaCountUsed(ix *facts.Index, ns, key string, q *observation.Resource, pods bool) (int64, string) {
	if pods {
		var n int64
		for _, p := range ix.InNamespace("Pod", ns) {
			ep := existingPodAccounting(p)
			if !ep.known {
				return 0, "pod_charge_not_observed:" + p.Ref.Name
			}
			if ep.terminal {
				continue
			}
			if v, _ := quotaPodScopeMatch(ix, q, facts.PodSpec(p), ep.acc); v == evaluate.False {
				continue
			} else if v == evaluate.Unknown {
				return 0, "quota_scope_not_decidable"
			}
			n++
		}
		if ok, why := ix.CollectionComplete("Pod"); !ok {
			return 0, why
		}
		return n, ""
	}
	kind := kindOfCountKey(key)
	if kind == "" {
		return 0, "quota_count_resource_not_modelled:" + key
	}
	if ok, why := ix.CollectionComplete(kind); !ok {
		return 0, why
	}
	return int64(len(ix.InNamespace(kind, ns))), ""
}

// kindOfCountKey maps count/<resource>[.<group>] (or a legacy name) to a kind.
func kindOfCountKey(key string) string {
	r := strings.TrimPrefix(key, "count/")
	if i := strings.Index(r, "."); i >= 0 {
		r = r[:i]
	}
	for kind, res := range resourceOfBodyKind {
		if res == r {
			return kind
		}
	}
	return map[string]string{"services": "Service", "secrets": "Secret", "configmaps": "ConfigMap",
		"persistentvolumeclaims": "PersistentVolumeClaim", "resourcequotas": "ResourceQuota"}[r]
}

// quotaComputeUsed sums a compute resource over the non-terminal Pods the
// quota selects. When a Pod's charge depends on the version (Pod-level
// resources, in-place resize), the kube-controller-manager's own quota
// reconciliation decides it through the metric helper.
func quotaComputeUsed(env Env, ix *facts.Index, ns string, q *observation.Resource, key, res string, limit bool) (*big.Rat, string) {
	sum, why := quotaComputeUsedDirect(ix, ns, q, res, limit)
	if !strings.HasPrefix(why, "existing_pod_accounting_version_dependent:") {
		return sum, why
	}
	used, nwhy := nativeQuotaUsage(env, ix, ns, q)
	if used == nil {
		return nil, why + ";" + nwhy
	}
	v, ok := used[key]
	if !ok {
		return nil, why + ";native_quota_usage_without:" + key
	}
	return v, ""
}

func quotaComputeUsedDirect(ix *facts.Index, ns string, q *observation.Resource, res string, limit bool) (*big.Rat, string) {
	if ok, why := ix.CollectionComplete("Pod"); !ok {
		return nil, why
	}
	sum := new(big.Rat)
	for _, p := range ix.InNamespace("Pod", ns) {
		ep := existingPodAccounting(p)
		if !ep.known {
			return nil, "pod_charge_not_observed:" + p.Ref.Name
		}
		if ep.terminal {
			continue
		}
		if v, _ := quotaPodScopeMatch(ix, q, facts.PodSpec(p), ep.acc); v == evaluate.False {
			continue
		} else if v == evaluate.Unknown {
			return nil, "quota_scope_not_decidable"
		}
		if ep.acc.versionDependent != "" {
			return nil, "existing_pod_accounting_version_dependent:" + p.Ref.Name
		}
		list := ep.acc.requests
		if limit {
			list = ep.acc.limits
		}
		if v, ok := list[res]; ok {
			sum.Add(sum, v)
		}
	}
	return sum, ""
}

// --- version-dependent accounting through the metric helpers ---

// podAccountingOperation is the scheduler's Pod resource accounting
// capability of the metric helpers.
const podAccountingOperation = "revision/mode/pod-resource-accounting-metric-values"

// nativePodRequests asks the registered metric helper for the scheduler's
// requests of a Pod whose accounting depends on the version
// (PodLevelResources, InPlacePodVerticalScaling): phase "proposal" for a
// Pod being created (spec only), "admitted" for an observed Pod (its
// allocated resources). It needs the kube-scheduler's version and feature
// rows from its captured metrics; without them, or without a helper for
// that patch, it returns nil and the reason.
func nativePodRequests(env Env, pod map[string]any, ns, phase string) (resList, string) {
	ne, ok := env.(NativeEnv)
	if !ok || ne.Native() == nil {
		return nil, "native_evaluator_not_configured"
	}
	oc := ctxOf(env)
	cv := facts.VersionOf(oc, facts.Scheduler, "")
	if !cv.Observed {
		return nil, "scheduler_version_not_observed"
	}
	features, ok := facts.ComponentFeatures(oc, facts.Scheduler)
	if !ok {
		return nil, "scheduler_feature_rows_not_observed"
	}
	v, err := native.ParseVersion(cv.Binary.String())
	if err != nil {
		return nil, "scheduler_version_unparsed"
	}
	reg := ne.Native()
	sel, why := reg.Select(native.Query{Operation: podAccountingOperation, Component: "scheduler", Version: v,
		OS: runtime.GOOS, Arch: runtime.GOARCH, Phase: phase})
	if sel == nil {
		return nil, why
	}
	request := map[string]any{"mode": sel.Capability.Mode, "api_phase": phase, "component": "kube-scheduler",
		"scheduler_version": "v" + v.String(), "metric_environment": map[string]any{"features": features},
		"api_namespace": ns, "api_object": pod}
	key := reg.SHA256 + "\x00" + sel.Helper.ID + "\x00" + wire.MustDigest(request)
	if c, ok := nativeAccountingCache.Load(key); ok {
		e := c.(nativeAccounting)
		return e.requests, e.reason
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	out := nativeAccounting{}
	x, err := native.Call(ctx, sel.Helper, sel.Capability.Protocol, request)
	if err != nil {
		out.reason = "native_pod_accounting_failed"
	} else if a, err := native.CheckLegacyResponse(x, sel.Capability); err != nil {
		out.reason = "native_pod_accounting_response_invalid"
	} else if !a.Supported {
		out.reason = "native_pod_accounting_unsupported:" + a.Reason
	} else {
		usage, _ := a.Body["api_usage"].(map[string]any)
		reqs := resList{}
		for k, q := range usage {
			r, ok := parseQuantity(q)
			if !ok {
				out.reason = "native_pod_accounting_usage_unparsable"
				break
			}
			if k == "cpu" {
				r = r.Quo(r, big.NewRat(1000, 1)) // the helper reports milli-CPU
			}
			reqs[k] = r
		}
		if out.reason == "" {
			out.requests = reqs
		}
	}
	if err == nil {
		// a failed exchange (a timeout under load) is not the helper's answer:
		// it is not kept for later requests
		nativeAccountingCache.Store(key, out)
	}
	return out.requests, out.reason
}

type nativeAccounting struct {
	requests resList
	reason   string
}

// dropNulls removes null members (fields the capture did not carry) so a
// rebuilt object is a valid API object.
func dropNulls(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, e := range x {
			if e != nil {
				out[k] = dropNulls(e)
			}
		}
		return out
	case []any:
		out := make([]any, 0, len(x))
		for _, e := range x {
			if e != nil {
				out = append(out, dropNulls(e))
			}
		}
		return out
	}
	return v
}

// quotaReconcileOperation is the kube-controller-manager's ResourceQuota
// reconciliation capability of the metric helpers.
const quotaReconcileOperation = "revision/mode/quota-reconcile-metric-values"

// nativeQuotaUsage asks the registered metric helper for the usage
// the kube-controller-manager's quota controller computes for one quota
// over the namespace's observed Pods, with the controller-manager's version
// and feature rows from its captured metrics. The result is keyed by quota
// resource name (requests.cpu, limits.memory, pods, ...). Every Pod of the
// namespace must carry a captured quota charge, otherwise the helper would
// see an incomplete inventory and nil is returned.
func nativeQuotaUsage(env Env, ix *facts.Index, ns string, q *observation.Resource) (resList, string) {
	ne, ok := env.(NativeEnv)
	if !ok || ne.Native() == nil {
		return nil, "native_evaluator_not_configured"
	}
	oc := ctxOf(env)
	cv := facts.VersionOf(oc, facts.ControllerManager, "")
	if !cv.Observed {
		return nil, "controller_manager_version_not_observed"
	}
	features, ok := facts.ComponentFeatures(oc, facts.ControllerManager)
	if !ok {
		return nil, "controller_manager_feature_rows_not_observed"
	}
	v, err := native.ParseVersion(cv.Binary.String())
	if err != nil {
		return nil, "controller_manager_version_unparsed"
	}
	if ok, why := ix.CollectionComplete("Pod"); !ok {
		return nil, why
	}
	var items []any
	for _, p := range ix.InNamespace("Pod", ns) {
		ep := existingPodAccounting(p)
		if ep.object == nil {
			return nil, "pod_quota_charge_not_captured:" + p.Ref.Name
		}
		obj := deepCopyMap(ep.object)
		pmd := get(obj, "metadata").(map[string]any)
		if p.ResourceVersion != "" {
			pmd["resourceVersion"] = p.ResourceVersion
		}
		if ep.deleting {
			pmd["deletionTimestamp"] = str(oc.Snapshot.Doc["collected_at"])
		}
		items = append(items, dropNulls(obj))
	}
	spec, _ := q.Properties["spec"].(map[string]any)
	qmd := map[string]any{"namespace": ns, "name": q.Ref.Name, "uid": q.Ref.UID}
	if q.ResourceVersion != "" {
		qmd["resourceVersion"] = q.ResourceVersion
	}
	quota := map[string]any{"apiVersion": "v1", "kind": "ResourceQuota", "metadata": qmd, "spec": dropNulls(spec)}
	reg := ne.Native()
	sel, why := reg.Select(native.Query{Operation: quotaReconcileOperation, Component: "controller-manager", Version: v,
		OS: runtime.GOOS, Arch: runtime.GOARCH, Phase: "quota-reconcile"})
	if sel == nil {
		return nil, why
	}
	if items == nil {
		items = []any{}
	}
	request := map[string]any{"mode": sel.Capability.Mode, "api_phase": "quota-reconcile", "component": "kube-controller-manager",
		"controller_manager_version": "v" + v.String(), "metric_environment": map[string]any{"features": features},
		"kcm_quota": map[string]any{"namespace": ns, "clock": str(oc.Snapshot.Doc["collected_at"]),
			"resource_quotas":     []any{quota},
			"inventory":           []any{map[string]any{"group": "", "version": "v1", "resource": "pods", "items": items}},
			"monitored_resources": []any{}}}
	key := reg.SHA256 + "\x00" + sel.Helper.ID + "\x00" + wire.MustDigest(request)
	if c, ok := nativeAccountingCache.Load(key); ok {
		e := c.(nativeAccounting)
		return e.requests, e.reason
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	out := nativeAccounting{}
	x, err := native.Call(ctx, sel.Helper, sel.Capability.Protocol, request)
	if err != nil {
		out.reason = "native_quota_usage_failed"
	} else if a, err := native.CheckLegacyResponse(x, sel.Capability); err != nil {
		out.reason = "native_quota_usage_response_invalid"
	} else if !a.Supported {
		out.reason = "native_quota_usage_unsupported:" + a.Reason
	} else {
		out.reason = "native_quota_usage_missing:" + q.Ref.Name
		for _, u := range asList(a.Body["kcm_quota_usage"]) {
			um, _ := u.(map[string]any)
			if str(um["uid"]) != q.Ref.UID || str(um["namespace"]) != ns || str(um["name"]) != q.Ref.Name {
				continue
			}
			used, ok := resListOf(um["used"])
			if !ok {
				out.reason = "native_quota_usage_unparsable"
				break
			}
			out.requests, out.reason = used, ""
			break
		}
	}
	if err == nil {
		// a failed exchange (a timeout under load) is not the helper's answer:
		// it is not kept for later requests
		nativeAccountingCache.Store(key, out)
	}
	return out.requests, out.reason
}

var nativeAccountingCache sync.Map

// --- NodeResourcesFit ---

// nodeResourcesFit follows the scheduler's NodeResourcesFit filter (and the
// kubelet's admission for Pods pinned by nodeName): the node's allocatable
// pods count and every resource the Pod requests must cover the requests of
// the non-terminal Pods already bound to the node plus the new Pod. A Pod the
// attacker writes may request nothing, so only the Pod count limits it.
func nodeResourcesFit(env Env, ix *facts.Index, node *observation.Resource, spec map[string]any, attacker bool) *evaluate.Result {
	d := map[string]any{"node": node.Ref.Name}
	// version-dependent accounting goes to the metric helper
	viaHelper := func(acc *podAccounting, pod map[string]any, ns, phase string) *evaluate.Result {
		if acc.versionDependent == "" {
			return nil
		}
		reqs, why := nativePodRequests(env, pod, ns, phase)
		if reqs == nil {
			return evaluate.Unresolved(evaluate.StatusEngineUnsupported, "pod_accounting_version_dependent:"+acc.versionDependent+":"+why, d)
		}
		acc.requests, acc.versionDependent = reqs, ""
		return nil
	}
	av, ok := observedField(node, "status.allocatable")
	if !ok || av == nil {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "node_allocatable_not_observed", d)
	}
	alloc, ok := resListOf(av)
	if !ok {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "node_allocatable_unparsable", d)
	}
	var acc podAccounting
	newPod := map[string]any{"apiVersion": "v1", "kind": "Pod", "metadata": map[string]any{"namespace": "default"}, "spec": spec}
	if !attacker {
		var known bool
		if acc, known = podResources(spec); !known {
			return evaluate.Unresolved(evaluate.StatusInputMissing, "pod_resources_not_observed", d)
		}
		if r := viaHelper(&acc, newPod, "default", "proposal"); r != nil {
			return r
		}
	} else if a, known := podResources(spec); known {
		if a.versionDependent == "" || viaHelper(&a, newPod, "default", "proposal") == nil {
			acc = a // the requests the attacker's body states
		}
	}
	if ok, why := ix.CollectionComplete("Pod"); !ok {
		return evaluate.Unresolved(evaluate.StatusInputMissing, why, d)
	}
	used := resList{}
	var pods int64
	for _, p := range ix.Kind("Pod") {
		if str(get(facts.PodSpec(p), "nodeName")) != node.Ref.Name {
			continue
		}
		ep := existingPodAccounting(p)
		if !ep.known {
			return evaluate.Unresolved(evaluate.StatusInputMissing, "pod_charge_not_observed:"+p.Ref.Name, d)
		}
		if ep.terminal {
			continue
		}
		if r := viaHelper(&ep.acc, ep.object, p.Ref.Namespace, "admitted"); r != nil {
			r.Reason += ":" + p.Ref.Name
			return r
		}
		pods++
		used.add(ep.acc.requests)
	}
	if cap, ok := alloc["pods"]; ok && big.NewRat(pods+1, 1).Cmp(cap) > 0 {
		d["pods"] = pods
		return evaluate.Decided(false, "insufficient_pods", d)
	}
	keys := make([]string, 0, len(acc.requests))
	for k := range acc.requests {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		want := acc.requests[k]
		if want.Sign() == 0 {
			continue
		}
		have, ok := alloc[k]
		if !ok {
			return evaluate.Decided(false, "insufficient_"+k, d)
		}
		u := used[k]
		if u == nil {
			u = new(big.Rat)
		}
		if new(big.Rat).Add(u, want).Cmp(have) > 0 {
			d["requested"], d["used"], d["allocatable"] = want.FloatString(3), u.FloatString(3), have.FloatString(3)
			return evaluate.Decided(false, "insufficient_"+k, d)
		}
	}
	return evaluate.Decided(true, "node_resources_fit", d)
}
