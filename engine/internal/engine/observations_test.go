package engine

import (
	"reflect"
	"testing"
)

// Runtime observations (network connections and process executions seen on
// a node, dataset runtime.observations) are an optional evidence slot. They are not read for any verdict yet: carrying
// them changes no path or step result.
func TestRuntimeObservationsDoNotDecide(t *testing.T) {
	base := runPathAll(t, exposureCluster(t, exposedService("web", "NodePort", nil)), "KubeSeek-065", "p001")
	oc := exposureCluster(t, exposedService("web", "NodePort", nil))
	ds, _ := oc.Snapshot.Doc["datasets"].(map[string]any)
	ds["runtime.observations"] = map[string]any{
		"collection": map[string]any{"status": "complete", "source": "NODE_AGENT_EBPF",
			"window": map[string]any{"from": "2026-01-01T00:00:00Z", "to": "2026-01-01T01:00:00Z"}},
		"items": []any{map[string]any{
			"metadata": map[string]any{"name": "obs-1", "uid": "obs-1"}, "observation_kind": "NETWORK_CONNECTION",
			"node_uid": "uid-node-n1", "pod_ref": map[string]any{"namespace": "app", "name": "web"}, "container": "main",
			"observed_at": "2026-01-01T00:10:00Z", "source": "NODE_AGENT_EBPF",
			"network": map[string]any{"direction": "INBOUND", "protocol": "TCP",
				"source": map[string]any{"ip": "203.0.113.9"}, "destination": map[string]any{"ip": "10.244.1.70", "port": 8080}}}}}
	got := runPathAll(t, oc, "KubeSeek-065", "p001")
	if got.Result.Value != base.Result.Value || !reflect.DeepEqual(stepOutcomes(got), stepOutcomes(base)) {
		t.Fatalf("observations changed the verdict: %s %v, without %s %v", got.Result.Value.Letter(), stepOutcomes(got),
			base.Result.Value.Letter(), stepOutcomes(base))
	}
}
