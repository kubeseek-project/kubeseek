package engine

import (
	"testing"

	"github.com/kubeseek-project/kubeseek/engine/internal/catalog"
)

// An attacker workload gets a hostPath variant only when a later
// host-file step may act on an execution of that workload. The reader acts
// on its execution input; the trace follows it back:
//   - 047/p007: s09 reads the execution s08 runs from s07's CronJob, so the
//     Pod of s01 and the DaemonSet of s04 never reach it;
//   - 051/p008: s09 reads the execution of s08's DaemonSet;
//   - 049/p017: s07 execs into any execution before it, which may be the
//     Pod of s01 or a DaemonSet Pod of s04;
//   - 014/p001: s02 reads the execution of s01's Pod.
func TestHostPathVariantFollowsTheReadersExecution(t *testing.T) {
	cat, err := catalog.Load(nil)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		def, path string
		want      map[string]bool
	}{
		{"KubeSeek-047", "p007", map[string]bool{"s01": false, "s04": false, "s07": true, "s08": true}},
		{"KubeSeek-051", "p008", map[string]bool{"s01": false, "s04": false, "s05": false, "s08": true}},
		{"KubeSeek-049", "p017", map[string]bool{"s01": true, "s04": true, "s07": true}},
		{"KubeSeek-014", "p001", map[string]bool{"s01": true, "s02": false}},
	}
	for _, c := range cases {
		d := cat.ByRef["builtin:"+c.def]
		p, ok := d.Path(c.path)
		if !ok {
			t.Fatalf("no path %s/%s", c.def, c.path)
		}
		e := &pathEval{def: d, path: p}
		for step, want := range c.want {
			if got := e.laterReadsHostFiles(step); got != want {
				t.Errorf("%s/%s %s: hostPath variant %v, want %v", c.def, c.path, step, got, want)
			}
		}
	}
}
