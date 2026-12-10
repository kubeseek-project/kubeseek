package facts

import (
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

// The kubelet endpoint port is the one the Node status reports; the
// default 10250 only when nothing is observed (port_basis says which).
func TestKubeletEndpointPort(t *testing.T) {
	reported := obj("Node", "", "n1", map[string]any{"status": map[string]any{
		"daemonEndpoints": map[string]any{"kubeletEndpoint": map[string]any{"Port": wire.NewInt(10255)}}}})
	plain := obj("Node", "", "n2", map[string]any{})
	env := roleContext(t, reported, plain)
	ep := KubeletEndpoint(env, env.Index.Find("Node", "", "n1"), map[string]any{"name": "n1"})
	if p, _ := ep["port"].(int64); p != 10255 || ep["port_basis"] != "node_status" {
		t.Fatalf("reported port: %v", ep)
	}
	ep = KubeletEndpoint(env, env.Index.Find("Node", "", "n2"), map[string]any{"name": "n2"})
	if p, _ := ep["port"].(int64); p != 10250 || ep["port_basis"] != "kubelet_default" {
		t.Fatalf("default port: %v", ep)
	}
}
