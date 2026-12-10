package operators

import (
	"testing"

	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
)

// A node whose Ready condition is Unknown (it stopped reporting) does
// not prove the kubelet acts on an image change; False refutes it.
func TestImageExecutionNodeReady(t *testing.T) {
	run := func(ready string) *evaluate.Result {
		node := row("Node", "", "n1", map[string]any{"status": map[string]any{"conditions": []any{
			map[string]any{"type": "Ready", "status": ready}}}})
		pod := row("Pod", "app", "web", map[string]any{"spec": map[string]any{"nodeName": "n1",
			"containers": []any{map[string]any{"name": "c"}}},
			"status": map[string]any{"phase": "Running", "containerStatuses": []any{map[string]any{"name": "c",
				"state": map[string]any{"running": map[string]any{}}}}}})
		oc := objectsContext(t, []string{"Pod", "Node"}, node, pod)
		return sameUIDImageExecution(testEnv{oc}, map[string]any{"proposal": map[string]any{
			"targets": map[string]any{"pod": map[string]any{"namespace": "app", "name": "web"}}, "container": "c"}})
	}
	if r := run("True"); r.Value != evaluate.True {
		t.Fatalf("ready: %s %s", r.Value.Letter(), r.Reason)
	}
	if r := run("Unknown"); r.Value != evaluate.Unknown || r.Reason != "node_ready_unknown" {
		t.Fatalf("Ready=Unknown: %s %s", r.Value.Letter(), r.Reason)
	}
	if r := run("False"); r.Value != evaluate.False {
		t.Fatalf("not ready: %s %s", r.Value.Letter(), r.Reason)
	}
}
