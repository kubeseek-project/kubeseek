package engine

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
	"github.com/kubeseek-project/kubeseek/engine/internal/catalog"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
)

// runPathAll evaluates one built-in path under both
// configuration models, keeping every candidate trace.
func runPathAll(t *testing.T, oc *observation.Context, def, path string) *PathRun {
	t.Helper()
	cat, err := catalog.Load(nil)
	if err != nil {
		t.Fatal(err)
	}
	sp := filepath.Join(t.TempDir(), "sel.json")
	_ = os.WriteFile(sp, []byte(`{"mode":"KEYS","keys":[{"definition_ref":"builtin:`+def+`","path_id":"`+path+`"}]}`), 0o600)
	sel, err := cat.ResolveSelection(sp)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := LoadModelPlan()
	if err != nil {
		t.Fatal(err)
	}
	models, _ := ResolveModels("AUTO", plan)
	r, err := Execute(context.Background(), oc, cat, sel, Options{Models: models, Started: time.Now(), ModelPlan: plan, RetainAll: true, MaxCandidates: 256})
	if err != nil {
		t.Fatal(err)
	}
	return r.Definitions[0].Paths[0]
}

// hostEscapeCluster: one Linux node on containerd and one running Pod with
// the given container security context and pod-level fields.
func hostEscapeCluster(t *testing.T, sc map[string]any, pod map[string]any) *observation.Context {
	node := synObj("v1", "Node", "", "n1", map[string]any{"status": map[string]any{
		"nodeInfo":   map[string]any{"containerRuntimeVersion": "containerd://1.7.0", "operatingSystem": "linux"},
		"conditions": []any{map[string]any{"type": "Ready", "status": "True"}}}},
		map[string]any{"kubernetes.io/os": "linux"})
	spec := map[string]any{"nodeName": "n1", "serviceAccountName": "default", "automountServiceAccountToken": false,
		"containers": []any{map[string]any{"name": "main", "image": "registry.example/app:1", "securityContext": sc}}}
	for k, v := range pod {
		spec[k] = v
	}
	p := synObj("v1", "Pod", "app", "web", map[string]any{"spec": spec, "status": map[string]any{"phase": "Running", "podIP": "10.0.0.5",
		"containerStatuses": []any{map[string]any{"name": "main", "ready": true, "state": map[string]any{"running": map[string]any{}}}},
		"conditions":        []any{map[string]any{"type": "Ready", "status": "True"}}}}, map[string]any{"app": "web"})
	return synSnapshot(t, []string{"K8S::Node", "K8S::Pod", "K8S::ServiceAccount", "K8S::Namespace"},
		node, p, synObj("v1", "Namespace", "", "app", map[string]any{}, nil), synObj("v1", "ServiceAccount", "app", "default", map[string]any{}, nil))
}

// KubeSeek-064: from an existing container to node root.
// p001 privileged: an observed root decides without an assumption, an
// unconfirmed user only under the path's HOST_ROOT_CAPABILITY (vulnerable),
// no host-control feature is F. p002 host PID entry needs host PID and
// CAP_SYS_ADMIN. p003 ptrace needs host PID and CAP_SYS_PTRACE as root and
// the path's PTRACE_* assumptions.
func TestKubeSeek064HostRootPaths(t *testing.T) {
	root := wire.NewInt(0)
	models := func(pr *PathRun) string {
		out := ""
		for _, m := range pr.Models {
			out += m.Result.Value.Letter()
		}
		return out
	}
	cases := []struct {
		name, path string
		sc, pod    map[string]any
		want       string // general, vulnerable
	}{
		{"privileged root", "p001", map[string]any{"privileged": true, "runAsUser": root}, nil, "TT"},
		{"privileged, user unconfirmed", "p001", map[string]any{"privileged": true}, nil, "UT"},
		{"no host feature", "p001", map[string]any{"runAsUser": root}, nil, "FF"},
		{"privileged root with host PID", "p002", map[string]any{"privileged": true, "runAsUser": root}, map[string]any{"hostPID": true}, "TT"},
		{"privileged without host PID", "p002", map[string]any{"privileged": true, "runAsUser": root}, nil, "FF"},
		{"host PID, CAP_SYS_ADMIN only", "p002", map[string]any{"runAsUser": root, "capabilities": map[string]any{"add": []any{"SYS_ADMIN"}}},
			map[string]any{"hostPID": true}, "UT"},
		{"host PID and SYS_PTRACE as root", "p003", map[string]any{"runAsUser": root, "capabilities": map[string]any{"add": []any{"SYS_PTRACE"}}},
			map[string]any{"hostPID": true}, "UT"},
		{"SYS_PTRACE without host PID", "p003", map[string]any{"runAsUser": root, "capabilities": map[string]any{"add": []any{"SYS_PTRACE"}}}, nil, "FF"},
	}
	for _, c := range cases {
		pr := runPathAll(t, hostEscapeCluster(t, c.sc, c.pod), "KubeSeek-064", c.path)
		if got := models(pr); got != c.want {
			t.Errorf("%s (%s): models %s, want %s; steps %v", c.name, c.path, got, c.want, stepOutcomes(pr))
		}
		if v := pr.Result.Value; (c.want[1] == 'T') != (v == evaluate.True) {
			t.Errorf("%s: path %s", c.name, v.Letter())
		}
	}
}
