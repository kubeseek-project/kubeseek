package operators

import (
	"math/big"
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
)

func TestParseQuantity(t *testing.T) {
	cases := map[string]string{"250m": "1/4", "2": "2", "1.5": "3/2", "128Mi": "134217728", "1Gi": "1073741824",
		"1k": "1000", "1e3": "1000", "500u": "1/2000", "0": "0", "73878040045": "73878040045", "3907440Ki": "4001218560"}
	for in, want := range cases {
		r, ok := parseQuantity(in)
		w, _ := new(big.Rat).SetString(want)
		if !ok || r.Cmp(w) != 0 {
			t.Errorf("%s: got %v %v, want %s", in, r, ok, want)
		}
	}
	for _, bad := range []string{"1x", "Mi", "1.2.3"} {
		if _, ok := parseQuantity(bad); ok {
			t.Errorf("%s accepted", bad)
		}
	}
}

func ctr(name string, req, lim map[string]any) map[string]any {
	return map[string]any{"name": name, "resources": map[string]any{"requests": req, "limits": lim}}
}

// Containers add up, init containers count as their maximum and
// native sidecars run alongside; a limit without a request sets the request.
func TestPodResources(t *testing.T) {
	spec := map[string]any{
		"containers": []any{ctr("a", map[string]any{"cpu": "100m"}, nil), ctr("b", nil, map[string]any{"cpu": "200m", "memory": "64Mi"})},
		"initContainers": []any{
			ctr("sidecar", map[string]any{"cpu": "50m"}, nil),
			map[string]any{"name": "init", "resources": map[string]any{"requests": map[string]any{"cpu": "1"}}},
		},
		"overhead": map[string]any{"cpu": "10m"},
	}
	spec["initContainers"].([]any)[0].(map[string]any)["restartPolicy"] = "Always"
	acc, ok := podResources(spec)
	if !ok || acc.versionDependent != "" {
		t.Fatalf("known=%v %s", ok, acc.versionDependent)
	}
	// running: 100m + 200m (request from limit) + 50m sidecar = 350m; init: 1 + 50m sidecar = 1050m ??max 1050m, + 10m overhead
	if got, want := acc.requests["cpu"], big.NewRat(1060, 1000); got.Cmp(want) != 0 {
		t.Errorf("cpu requests %s, want %s", got.FloatString(3), want.FloatString(3))
	}
	if got := acc.requests["memory"]; got.Cmp(big.NewRat(64<<20, 1)) != 0 {
		t.Errorf("memory requests %s", got.FloatString(0))
	}
	pl := map[string]any{"resources": map[string]any{"requests": map[string]any{"cpu": "1"}}, "containers": []any{ctr("a", nil, nil)}}
	if a, _ := podResources(pl); a.versionDependent != "pod_level_resources" {
		t.Errorf("pod-level resources must be version-dependent: %q", a.versionDependent)
	}
}

func resourcesContext(t *testing.T, extra ...any) *observation.Context {
	pod := func(name, node string, req map[string]any) map[string]any {
		r := row("Pod", "lab", name, map[string]any{"spec": map[string]any{"nodeName": node,
			"containers": []any{ctr("c", req, nil)}}, "status": map[string]any{"phase": "Running"}})
		return r
	}
	rows := append([]any{
		row("Node", "", "n1", map[string]any{"status": map[string]any{"allocatable": map[string]any{"cpu": "2", "memory": "4Gi", "pods": "3"}}}),
		pod("p1", "n1", map[string]any{"cpu": "1500m", "memory": "1Gi"}),
		pod("p2", "n1", map[string]any{"cpu": "250m"}),
	}, extra...)
	cols := map[string]any{}
	for _, k := range []string{"Pod", "Node", "ResourceQuota", "LimitRange", "Deployment", "PriorityClass"} {
		cols["K8S::x::"+k] = map[string]any{"status": "COMPLETE", "count": wire.NewInt(0), "reason": nil}
	}
	doc := map[string]any{"format": "kubeseek.snapshot.v1", "snapshot_id": "s", "cluster_id": "c", "collected_at": "x",
		"sources": map[string]any{}, "resources": map[string]any{}, "datasets": map[string]any{},
		"inventory": map[string]any{"collections": cols, "resources": rows}}
	if _, err := wire.Seal(doc); err != nil {
		t.Fatal(err)
	}
	snap, err := observation.ParseSnapshot(doc)
	if err != nil {
		t.Fatal(err)
	}
	return &observation.Context{Snapshot: snap, SnapshotSHA: snap.SHA256, ContextSHA: snap.SHA256}
}

// The BestEffort scope follows the QoS class (cpu and memory only); a
// Pod without a PriorityClass gets the global default before quota.
func TestQuotaScopesQoSAndDefaultPriority(t *testing.T) {
	be := row("ResourceQuota", "lab", "be", map[string]any{"spec": map[string]any{"scopes": []any{"BestEffort"}}})
	pcq := row("ResourceQuota", "lab", "pc", map[string]any{"spec": map[string]any{"scopeSelector": map[string]any{
		"matchExpressions": []any{map[string]any{"scopeName": "PriorityClass", "operator": "In", "values": []any{"high"}}}}}})
	def := row("PriorityClass", "", "high", map[string]any{"value": wire.NewInt(1000), "globalDefault": true})
	def["api_version"] = "scheduling.k8s.io/v1"
	ix := facts.IndexOf(resourcesContext(t, be, pcq, def))
	storageOnly := map[string]any{"containers": []any{ctr("c", map[string]any{"ephemeral-storage": "1Gi"}, nil)}}
	acc, _ := podResources(storageOnly)
	if v, _ := quotaPodScopeMatch(ix, ix.Find("ResourceQuota", "lab", "be"), storageOnly, acc); v != evaluate.True {
		t.Errorf("ephemeral-storage only is BestEffort: %s", v.Letter())
	}
	cpu := map[string]any{"containers": []any{ctr("c", map[string]any{"cpu": "100m"}, nil)}}
	cacc, _ := podResources(cpu)
	if v, _ := quotaPodScopeMatch(ix, ix.Find("ResourceQuota", "lab", "be"), cpu, cacc); v != evaluate.False {
		t.Errorf("a cpu request is not BestEffort: %s", v.Letter())
	}
	if v, _ := quotaPodScopeMatch(ix, ix.Find("ResourceQuota", "lab", "pc"), storageOnly, acc); v != evaluate.True {
		t.Errorf("no class: the global default high applies: %s", v.Letter())
	}
}

// Allocatable minus the non-terminal Pods on the node.
func TestNodeResourcesFit(t *testing.T) {
	oc := resourcesContext(t)
	ix := facts.IndexOf(oc)
	node := ix.Find("Node", "", "n1")
	want := func(cpu string) map[string]any {
		return map[string]any{"containers": []any{ctr("c", map[string]any{"cpu": cpu}, nil)}}
	}
	cases := []struct {
		name     string
		spec     map[string]any
		attacker bool
		want     string
	}{
		{"fits", want("200m"), false, "T:node_resources_fit"},
		{"too much cpu", want("300m"), false, "F:insufficient_cpu"},
		{"attacker requests nothing", map[string]any{"containers": []any{map[string]any{"name": "c"}}}, true, "T:node_resources_fit"},
	}
	for _, c := range cases {
		r := nodeResourcesFit(testEnv{oc}, ix, node, c.spec, c.attacker)
		if got := r.Value.Letter() + ":" + r.Reason; got != c.want {
			t.Errorf("%s: got %s, want %s", c.name, got, c.want)
		}
	}
	// a third Pod fills the Pod count
	full := resourcesContext(t, row("Pod", "lab", "p3", map[string]any{"spec": map[string]any{"nodeName": "n1",
		"containers": []any{ctr("c", nil, nil)}}, "status": map[string]any{"phase": "Running"}}))
	fix := facts.IndexOf(full)
	if r := nodeResourcesFit(testEnv{full}, fix, fix.Find("Node", "", "n1"), want("1m"), true); r.Value != evaluate.False || r.Reason != "insufficient_pods" {
		t.Errorf("pod count: %s %s", r.Value.Letter(), r.Reason)
	}
}

// LimitRange defaults and bounds; quota counts and compute.
func TestQuotaAndLimitRange(t *testing.T) {
	quota := row("ResourceQuota", "lab", "budget", map[string]any{"spec": map[string]any{"hard": map[string]any{
		"pods": "3", "requests.cpu": "2", "limits.memory": "2Gi", "count/deployments.apps": "1"}}})
	dep := row("Deployment", "lab", "web", map[string]any{})
	dep["api_version"] = "apps/v1"
	oc := resourcesContext(t, quota, dep)
	ix := facts.IndexOf(oc)
	podReq := map[string]any{"verb": "create", "api_group": "", "resource": "pods", "namespace": "lab"}
	full := map[string]any{"containers": []any{ctr("c", map[string]any{"cpu": "200m"}, map[string]any{"memory": "128Mi"})}}
	bare := map[string]any{"containers": []any{map[string]any{"name": "c"}}}
	large := map[string]any{"containers": []any{ctr("c", map[string]any{"cpu": "300m"}, map[string]any{"memory": "128Mi"})}}
	check := func(name string, req, spec map[string]any, attacker bool, want string) {
		r := quotaAdmission(testEnv{oc}, ix, req, spec, attacker)
		if got := r.Value.Letter() + ":" + r.Reason; got != want {
			t.Errorf("%s: got %s, want %s (%v)", name, got, want, r.Details)
		}
	}
	// used: 2 Pods, requests.cpu 1750m, limits.memory 0
	check("within quota", podReq, full, false, "T:within_resource_quota")
	check("cpu exceeded", podReq, large, false, "F:quota_exceeded:budget:requests.cpu")
	check("victim must state resources", podReq, bare, false, "F:quota_requires_resource:limits.memory")
	check("attacker states the smallest amounts", podReq, bare, true, "T:within_resource_quota")
	check("deployment count exceeded", map[string]any{"verb": "create", "api_group": "apps", "resource": "deployments", "namespace": "lab"}, nil, true,
		"F:quota_exceeded:budget:count/deployments.apps")
	check("no quota elsewhere", map[string]any{"verb": "create", "api_group": "", "resource": "pods", "namespace": "other"}, full, false, "T:no_resource_quota")

	// only cpu and memory must be stated by every container; a claim
	// storage quota is never charged to a Pod
	other := row("ResourceQuota", "lab", "other", map[string]any{"spec": map[string]any{"hard": map[string]any{
		"requests.ephemeral-storage": "1Gi", "requests.storage": "1Gi", "requests.nvidia.com/gpu": "1"}}})
	ooc := resourcesContext(t, other)
	if r := quotaAdmission(testEnv{ooc}, facts.IndexOf(ooc), podReq, bare, false); r.Value != evaluate.True {
		t.Errorf("non cpu/memory quota keys require nothing: %s %s", r.Value.Letter(), r.Reason)
	}

	lr := row("LimitRange", "lab", "defaults", map[string]any{"spec": map[string]any{"limits": []any{map[string]any{"type": "Container",
		"default": map[string]any{"memory": "256Mi"}, "defaultRequest": map[string]any{"cpu": "100m"}, "max": map[string]any{"memory": "512Mi"}}}}})
	lix := facts.IndexOf(resourcesContext(t, lr))
	out, violation, known := applyLimitRanges(lix, "lab", bare)
	acc, _ := podResources(out)
	if !known || violation != "" || acc.requests["cpu"].Cmp(big.NewRat(1, 10)) != 0 || acc.limits["memory"].Cmp(big.NewRat(256<<20, 1)) != 0 {
		t.Errorf("defaults: %v %q %v %v", known, violation, acc.requests, acc.limits)
	}
	tooBig := map[string]any{"containers": []any{ctr("c", nil, map[string]any{"memory": "1Gi"})}}
	if _, v, _ := applyLimitRanges(lix, "lab", tooBig); v != "limitrange_above_max:container:c:memory" {
		t.Errorf("max: %q", v)
	}

	// a maxLimitRequestRatio needs a non-zero request and limit
	// (LimitRanger); the attacker's least choice states a non-zero amount
	ratio := row("LimitRange", "lab", "ratio", map[string]any{"spec": map[string]any{"limits": []any{map[string]any{"type": "Container",
		"maxLimitRequestRatio": map[string]any{"cpu": "2"}}}}})
	rix := facts.IndexOf(resourcesContext(t, ratio))
	// a limit alone defaults the request to it (API defaulting): valid; a
	// request without a limit is not
	limitOnly := map[string]any{"containers": []any{ctr("c", nil, map[string]any{"cpu": "100m"})}}
	if _, v, _ := applyLimitRanges(rix, "lab", limitOnly); v != "" {
		t.Errorf("limit only: %q", v)
	}
	requestOnly := map[string]any{"containers": []any{ctr("c", map[string]any{"cpu": "100m"}, nil)}}
	if _, v, _ := applyLimitRanges(rix, "lab", requestOnly); v != "limitrange_ratio_without_limit:container:c:cpu" {
		t.Errorf("ratio without limit: %q", v)
	}
	zero := map[string]any{"containers": []any{ctr("c", map[string]any{"cpu": "0"}, map[string]any{"cpu": "100m"})}}
	if _, v, _ := applyLimitRanges(rix, "lab", zero); v != "limitrange_ratio_without_request:container:c:cpu" {
		t.Errorf("ratio with a zero request: %q", v)
	}
	chosen, ok := attackerResourceChoice(rix, "lab", bare)
	if _, v, _ := applyLimitRanges(rix, "lab", chosen); !ok || v != "" {
		t.Errorf("attacker's least choice under a ratio: %q", v)
	}
}

// The admission plugin compares status.used + charge with
// status.hard; captured status wins over spec.hard and recomputation.
func TestQuotaStatusUsed(t *testing.T) {
	quota := row("ResourceQuota", "lab", "budget", map[string]any{"spec": map[string]any{"hard": map[string]any{
		"limits.memory": "1Gi", "requests.cpu": "2", "pods": "10"}}})
	oc := resourcesContext(t, quota)
	ix := facts.IndexOf(oc)
	q := ix.Find("ResourceQuota", "lab", "budget")
	podReq := map[string]any{"verb": "create", "api_group": "", "resource": "pods", "namespace": "lab"}
	pod := map[string]any{"containers": []any{ctr("c", map[string]any{"cpu": "100m"}, map[string]any{"memory": "64Mi"})}}
	set := func(hard, used any, state string) {
		f := map[string]any{}
		if state == "PRESENT" {
			f["status.hard"] = map[string]any{"state": "PRESENT", "value": hard}
			f["status.used"] = map[string]any{"state": "PRESENT", "value": used}
		} else {
			f["status.hard"] = map[string]any{"state": state}
			f["status.used"] = map[string]any{"state": state}
		}
		q.Supplement = &observation.SupplementItem{Ref: q.Ref, Fields: f}
	}
	check := func(name, want string) {
		r := quotaAdmission(testEnv{oc}, ix, podReq, pod, false)
		if got := r.Value.Letter() + ":" + r.Reason; got != want {
			t.Errorf("%s: got %s, want %s (%v)", name, got, want, r.Details)
		}
	}
	check("recomputed from Pods against spec.hard", "T:within_resource_quota")
	// status.hard is smaller than spec.hard and status.used is full
	set(map[string]any{"limits.memory": "288Mi", "requests.cpu": "2", "pods": "10"},
		map[string]any{"limits.memory": "288Mi", "requests.cpu": "100m", "pods": "4"}, "PRESENT")
	check("status.used + charge over status.hard", "F:quota_exceeded:budget:limits.memory")
	set(map[string]any{"limits.memory": "1Gi", "requests.cpu": "2", "pods": "10"},
		map[string]any{"limits.memory": "288Mi", "requests.cpu": "100m", "pods": "10"}, "PRESENT")
	check("pod count from status.used", "F:quota_exceeded:budget:pods")
	set(map[string]any{"limits.memory": "1Gi", "requests.cpu": "2", "pods": "10"},
		map[string]any{"limits.memory": "288Mi", "pods": "4"}, "PRESENT")
	check("status.used without a charged key", "U:quota_status_used_missing:budget:requests.cpu")
	set(nil, nil, "ABSENT_IN_API")
	check("quota not processed by the controller", "U:quota_status_not_synced:budget")
}

// An attacker who writes the Pod body chooses its resources: the least
// admissible choice (LimitRange min, else zero) passes a quota whose compute
// usage is already at hard; a LimitRange min is still charged.
func TestAttackerResourceChoice(t *testing.T) {
	quota := row("ResourceQuota", "lab", "budget", map[string]any{"spec": map[string]any{"hard": map[string]any{
		"limits.memory": "288Mi", "requests.cpu": "1"}}})
	used := row("Pod", "lab", "p", map[string]any{"spec": map[string]any{"nodeName": "n1",
		"containers": []any{ctr("c", map[string]any{"cpu": "100m"}, map[string]any{"memory": "288Mi"})}}, "status": map[string]any{"phase": "Running"}})
	podReq := map[string]any{"verb": "create", "api_group": "", "resource": "pods", "namespace": "lab"}
	asked := map[string]any{"containers": []any{ctr("c", map[string]any{"cpu": "250m"}, map[string]any{"memory": "128Mi"})},
		"initContainers": []any{map[string]any{"name": "init"}}}

	ix := facts.IndexOf(resourcesContext(t, quota, used))
	if r := quotaAdmission(testEnv{}, ix, podReq, asked, false); r.Value != evaluate.False {
		t.Errorf("stated body over a full quota: %s %s", r.Value.Letter(), r.Reason)
	}
	chosen, ok := attackerResourceChoice(ix, "lab", asked)
	if !ok {
		t.Fatal("choice not evaluable")
	}
	if r := quotaAdmission(testEnv{}, ix, podReq, chosen, true); r.Value != evaluate.True {
		t.Errorf("zero choice: %s %s %v", r.Value.Letter(), r.Reason, r.Details)
	}

	lr := row("LimitRange", "lab", "floor", map[string]any{"spec": map[string]any{"limits": []any{
		map[string]any{"type": "Container", "min": map[string]any{"memory": "16Mi"}}}}})
	lix := facts.IndexOf(resourcesContext(t, quota, used, lr))
	chosen, _ = attackerResourceChoice(lix, "lab", asked)
	out, violation, known := applyLimitRanges(lix, "lab", chosen)
	if !known || violation != "" {
		t.Fatalf("chosen body must satisfy the LimitRange: %v %q", known, violation)
	}
	if r := quotaAdmission(testEnv{}, lix, podReq, out, true); r.Value != evaluate.False || r.Reason != "quota_exceeded:budget:limits.memory" {
		t.Errorf("LimitRange min over a full quota: %s %s", r.Value.Letter(), r.Reason)
	}
}
