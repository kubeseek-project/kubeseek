package operators

import (
	"encoding/json"
	"math/big"
	"os"
	"strings"
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
	"github.com/kubeseek-project/kubeseek/engine/internal/native"
)

type helperEnv struct {
	testEnv
	reg *native.Registry
}

func (e helperEnv) Native() *native.Registry { return e.reg }

// Version-dependent Pod accounting against a real metric helper. Runs only when
// KUBESEEK_HELPER_REGISTRY names a helper registry.json and
// KUBESEEK_HELPER_EXAMPLES its verification/examples.json: the engine sends
// the bundle's 1.37.2 scheduler accounting example through its own request
// path and must read back the example's usage.
func TestNativePodRequestsWithHelper(t *testing.T) {
	regPath, exPath := os.Getenv("KUBESEEK_HELPER_REGISTRY"), os.Getenv("KUBESEEK_HELPER_EXAMPLES")
	if regPath == "" || exPath == "" {
		t.Skip("metric helper registry not configured")
	}
	reg, err := native.LoadRegistry(regPath)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(exPath)
	if err != nil {
		t.Fatal(err)
	}
	var examples []map[string]any
	if err := json.Unmarshal(raw, &examples); err != nil {
		t.Fatal(err)
	}
	var ex map[string]any
	for _, e := range examples {
		r := e["request"].(map[string]any)
		if r["mode"] == "pod-resource-accounting-metric-values" && r["api_phase"] == "proposal" && r["scheduler_version"] == "v1.37.2" {
			ex = e
		}
	}
	if ex == nil {
		t.Skip("no 1.37.2 proposal example")
	}
	req := ex["request"].(map[string]any)
	features := req["metric_environment"].(map[string]any)["features"]
	sched := row("Pod", "kube-system", "kube-scheduler-n1", map[string]any{"spec": map[string]any{"nodeName": "n1"}})
	doc := map[string]any{"format": "kubeseek.snapshot.v1", "snapshot_id": "s", "cluster_id": "c", "collected_at": "x",
		"sources": map[string]any{}, "resources": map[string]any{}, "datasets": map[string]any{},
		"inventory": map[string]any{"collections": map[string]any{}, "resources": []any{sched}}}
	if _, err := wire.Seal(doc); err != nil {
		t.Fatal(err)
	}
	snap, err := observation.ParseSnapshot(doc)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range snap.Resources {
		r.Supplement = &observation.SupplementItem{Ref: r.Ref, Fields: map[string]any{"scenarioCapturedComponentMetricObservation": map[string]any{
			"state": "PRESENT", "value": map[string]any{"component": "kube-scheduler", "profile": "component-feature-observation/v2",
				"metrics": map[string]any{"build": map[string]any{"state": "PRESENT", "value": map[string]any{"git_version": "v1.37.2"}},
					"features": map[string]any{"state": "PRESENT", "value": features}}}}}}
	}
	oc := &observation.Context{Snapshot: snap, SnapshotSHA: snap.SHA256, ContextSHA: snap.SHA256}
	reqs, why := nativePodRequests(helperEnv{testEnv{oc}, reg}, req["api_object"].(map[string]any), str(req["api_namespace"]), "proposal")
	if reqs == nil {
		t.Fatalf("helper not used: %s", why)
	}
	want, _ := parseQuantity(get(ex["response"].(map[string]any), "api_usage", "cpu"))
	want.Quo(want, big.NewRat(1000, 1))
	if reqs["cpu"].Cmp(want) != 0 {
		t.Fatalf("cpu %s, want %s", reqs["cpu"].FloatString(3), want.FloatString(3))
	}
}

// schedulerMetricsContext: one kube-scheduler Pod whose captured metrics
// report the given build version and feature rows.
func schedulerMetricsContext(t *testing.T, version string, features any) *observation.Context {
	sched := row("Pod", "kube-system", "kube-scheduler-n1", map[string]any{"spec": map[string]any{"nodeName": "n1"}})
	doc := map[string]any{"format": "kubeseek.snapshot.v1", "snapshot_id": "s", "cluster_id": "c", "collected_at": "x",
		"sources": map[string]any{}, "resources": map[string]any{}, "datasets": map[string]any{},
		"inventory": map[string]any{"collections": map[string]any{}, "resources": []any{sched}}}
	if _, err := wire.Seal(doc); err != nil {
		t.Fatal(err)
	}
	snap, err := observation.ParseSnapshot(doc)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range snap.Resources {
		r.Supplement = &observation.SupplementItem{Ref: r.Ref, Fields: map[string]any{"scenarioCapturedComponentMetricObservation": map[string]any{
			"state": "PRESENT", "value": map[string]any{"component": "kube-scheduler", "profile": "component-feature-observation/v2",
				"metrics": map[string]any{"build": map[string]any{"state": "PRESENT", "value": map[string]any{"git_version": version}},
					"features": map[string]any{"state": "PRESENT", "value": features}}}}}}
	}
	return &observation.Context{Snapshot: snap, SnapshotSHA: snap.SHA256, ContextSHA: snap.SHA256}
}

// Evaluator selection: a 1.35.x scheduler is served by the
// registry's 1.35.10 helper through the engine's request path, and the
// response decides the accounting. The bundle has no 1.35 example, so the
// scheduler's feature rows come from testdata/scheduler-features-v1.35.10.json
// (see its provenance) and the expected value from the Kubernetes resource
// rules: with PodLevelResources (beta, on in 1.35) a Pod's pod-level request
// replaces the containers' sum, and the overhead is added — 600m + 25m.
// Feature rows of another version are refused (partial support, undecided).
func TestNativeRegistry135WithHelper(t *testing.T) {
	regPath := os.Getenv("KUBESEEK_HELPER_REGISTRY")
	if regPath == "" {
		t.Skip("metric helper registry not configured")
	}
	reg, err := native.LoadRegistry(regPath)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile("testdata/scheduler-features-v1.35.10.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture map[string]any
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	pod := map[string]any{"apiVersion": "v1", "kind": "Pod", "metadata": map[string]any{"name": "app", "namespace": "lab"},
		"spec": map[string]any{"resources": map[string]any{"requests": map[string]any{"cpu": "600m"}},
			"containers": []any{
				map[string]any{"name": "a", "resources": map[string]any{"requests": map[string]any{"cpu": "100m"}}},
				map[string]any{"name": "b", "resources": map[string]any{"requests": map[string]any{"cpu": "100m"}}}},
			"overhead": map[string]any{"cpu": "25m"}}}
	oc := schedulerMetricsContext(t, "v1.35.10", fixture["features"])
	reqs, why := nativePodRequests(helperEnv{testEnv{oc}, reg}, pod, "lab", "proposal")
	if reqs == nil {
		t.Fatalf("1.35.10 helper not used: %s", why)
	}
	if want := big.NewRat(625, 1000); reqs["cpu"].Cmp(want) != 0 {
		t.Fatalf("1.35.10 cpu %s, want 0.625", reqs["cpu"].FloatString(3))
	}
	// the 1.35.10 rows do not prove a 1.37.2 scheduler's environment
	other := schedulerMetricsContext(t, "v1.37.2", fixture["features"])
	if reqs, why := nativePodRequests(helperEnv{testEnv{other}, reg}, pod, "lab", "proposal"); reqs != nil || why == "" {
		t.Fatalf("rows of another version must be refused, got %v %q", reqs, why)
	} else {
		t.Logf("1.37.2 scheduler with 1.35.10 rows: %s", why)
	}
}

// Quota usage reconciliation against a real metric helper: each supported quota-reconcile example
// of the bundle is rebuilt as engine input (the controller-manager's
// captured metrics, the quota, the Pods' captured quota charges) and the
// engine's quota usage must equal the example's kcm_quota_usage.
func TestNativeQuotaUsageWithHelper(t *testing.T) {
	regPath, exPath := os.Getenv("KUBESEEK_HELPER_REGISTRY"), os.Getenv("KUBESEEK_HELPER_EXAMPLES")
	if regPath == "" || exPath == "" {
		t.Skip("metric helper registry not configured")
	}
	reg, err := native.LoadRegistry(regPath)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(exPath)
	if err != nil {
		t.Fatal(err)
	}
	var examples []map[string]any
	if err := json.Unmarshal(raw, &examples); err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, ex := range examples {
		req := ex["request"].(map[string]any)
		resp, _ := ex["response"].(map[string]any)
		if req["mode"] != "quota-reconcile-metric-values" || req["api_phase"] != "quota-reconcile" || resp["supported"] != true {
			continue
		}
		kq := req["kcm_quota"].(map[string]any)
		ns := str(kq["namespace"])
		quotaObj := asList(kq["resource_quotas"])[0].(map[string]any)
		md := quotaObj["metadata"].(map[string]any)
		quota := row("ResourceQuota", ns, str(md["name"]), map[string]any{"spec": quotaObj["spec"]})
		quota["api_version"], quota["uid"] = "v1", md["uid"]
		kcm := row("Pod", "kube-system", "kube-controller-manager-n1", map[string]any{"spec": map[string]any{"nodeName": "n1"}})
		rows := []any{quota, kcm}
		charges := map[string]map[string]any{}
		for _, inv := range asList(kq["inventory"]) {
			for _, it := range asList(inv.(map[string]any)["items"]) {
				pod := it.(map[string]any)
				pm := pod["metadata"].(map[string]any)
				spec, _ := pod["spec"].(map[string]any)
				r := row("Pod", ns, str(pm["name"]), map[string]any{"spec": map[string]any{"containers": []any{}}})
				r["uid"] = pm["uid"]
				rows = append(rows, r)
				res := spec["resources"]
				if res == nil {
					res = map[string]any{"requests": map[string]any{}, "limits": map[string]any{}}
				}
				charges[str(pm["name"])] = map[string]any{"state": "PRESENT", "value": map[string]any{"fields": map[string]any{
					"spec.containers": spec["containers"], "spec.initContainers": []any{}, "spec.overhead": map[string]any{},
					"spec.resources": res, "status.phase": "Running", "status.containerStatuses": []any{}}}}
			}
		}
		cols := map[string]any{"K8S::x::Pod": map[string]any{"status": "COMPLETE", "count": wire.NewInt(0), "reason": nil},
			"K8S::x::ResourceQuota": map[string]any{"status": "COMPLETE", "count": wire.NewInt(0), "reason": nil}}
		doc := map[string]any{"format": "kubeseek.snapshot.v1", "snapshot_id": "s", "cluster_id": "c", "collected_at": kq["clock"],
			"sources": map[string]any{}, "resources": map[string]any{}, "datasets": map[string]any{},
			"inventory": map[string]any{"collections": cols, "resources": rows}}
		if _, err := wire.Seal(doc); err != nil {
			t.Fatal(err)
		}
		snap, err := observation.ParseSnapshot(doc)
		if err != nil {
			t.Fatal(err)
		}
		features := req["metric_environment"].(map[string]any)["features"]
		for _, r := range snap.Resources {
			switch {
			case r.Ref.Name == "kube-controller-manager-n1":
				r.Supplement = &observation.SupplementItem{Ref: r.Ref, Fields: map[string]any{"scenarioCapturedComponentMetricObservation": map[string]any{
					"state": "PRESENT", "value": map[string]any{"component": "kube-controller-manager", "profile": "component-feature-observation/v2",
						"metrics": map[string]any{"build": map[string]any{"state": "PRESENT", "value": map[string]any{"git_version": req["controller_manager_version"]}},
							"features": map[string]any{"state": "PRESENT", "value": features}}}}}}
			case charges[r.Ref.Name] != nil:
				r.Supplement = &observation.SupplementItem{Ref: r.Ref, Fields: map[string]any{"scenarioQuotaComputeCharge": charges[r.Ref.Name]}}
			}
		}
		oc := &observation.Context{Snapshot: snap, SnapshotSHA: snap.SHA256, ContextSHA: snap.SHA256}
		ix := facts.IndexOf(oc)
		q := ix.Find("ResourceQuota", ns, str(md["name"]))
		used, why := nativeQuotaUsage(helperEnv{testEnv{oc}, reg}, ix, ns, q)
		if used == nil {
			t.Fatalf("%s: helper not used: %s", req["controller_manager_version"], why)
		}
		want, _ := resListOf(asList(resp["kcm_quota_usage"])[0].(map[string]any)["used"])
		for k, v := range want {
			if used[k] == nil || used[k].Cmp(v) != 0 {
				t.Errorf("%s: %s = %v, want %s", req["controller_manager_version"], k, used[k], v.FloatString(3))
			}
		}
		// the engine's own usage path defers to the helper for the
		// version-dependent Pod
		if _, why := quotaComputeUsedDirect(ix, ns, q, "cpu", false); !strings.HasPrefix(why, "existing_pod_accounting_version_dependent:") {
			t.Fatalf("%s: the example Pod must be version dependent, got %q", req["controller_manager_version"], why)
		}
		if v, why := quotaComputeUsed(helperEnv{testEnv{oc}, reg}, ix, ns, q, "requests.cpu", "cpu", false); v == nil || v.Cmp(want["requests.cpu"]) != 0 {
			t.Errorf("%s: quotaComputeUsed %v %s", req["controller_manager_version"], v, why)
		}
		checked++
	}
	if checked == 0 {
		t.Skip("no supported quota-reconcile example")
	}
	t.Logf("%d quota-reconcile examples matched", checked)
}
