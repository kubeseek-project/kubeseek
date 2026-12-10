package operators

import (
	"testing"

	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
)

// A row test (static T-impossibility) must agree with the
// operation: host.file_exists is true exactly for the rows its test passes,
// whatever the other arguments are.
func TestHostFileExistsRowTest(t *testing.T) {
	rt, ok := RowTestOf("host.file_exists")
	if !ok || rt.Arg != "target" {
		t.Fatalf("host.file_exists row test: %v %+v", ok, rt)
	}
	rows := map[string]map[string]any{
		"observed":     {"host_path": "/etc/kubernetes/admin.conf", "exists": true},
		"absent":       {"host_path": "/etc/kubernetes/admin.conf", "exists": false},
		"unobserved":   {"path_collected": false, "purpose": "kubelet_service_unit"},
		"path_no_flag": {"host_path": "/etc/kubernetes/admin.conf"},
	}
	for name, row := range rows {
		for _, approve := range []bool{false, true} {
			env := coreTestEnv{approved: map[string]bool{"HOST_FILE_EXISTS": approve}}
			got := Call(env, "host.file_exists", map[string]any{"target": row,
				"execution": map[string]any{"node_ref": map[string]any{"name": "n1"}}, "state": map[string]any{}})
			possible := rt.Possible(row, func(k string) bool { return env.CoreDefault(k) })
			if (got.Value == evaluate.True) != possible {
				t.Fatalf("%s approved=%v: operation %s, row test %v", name, approve, got.Value.Letter(), possible)
			}
		}
	}
}
