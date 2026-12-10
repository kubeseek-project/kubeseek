package engine

import (
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
)

// A collected cluster carries the Pod status in the supplement's CEL input
// object, not in the inventory properties (facts.PodStatus reads both). The
// network flow ends (Pod IP, phase, Ready) must read that observed status:
// reading only the inventory left every Pod flow undecided with
// backend_pod_status_not_observed.
func TestNetworkFlowReadsSupplementPodStatus(t *testing.T) {
	oc := exposureCluster(t, exposedService("web", "NodePort", nil))
	for _, r := range oc.Snapshot.Resources {
		if r.Ref.Kind != "Pod" || r.Ref.Name != "web" {
			continue
		}
		st := r.Properties["status"]
		delete(r.Properties, "status")
		r.Supplement = &observation.SupplementItem{Ref: r.Ref, Fields: map[string]any{"scenarioCELInput": map[string]any{
			"state": "PRESENT", "value": map[string]any{"object": map[string]any{"status": st}}}}}
	}
	pr := runPathAll(t, oc, "KubeSeek-065", "p001")
	if pr.Result.Value != evaluate.True {
		t.Fatalf("supplement status: path %s, %v", pr.Result.Value.Letter(), stepOutcomes(pr))
	}
}
