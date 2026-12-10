package facts

import (
	"strings"
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

// A kind collected in several collections that are not complete gives the
// same reason in every run (the first collection in key order), whatever
// the map order of the snapshot's collections.
func TestCollectionReasonIsOrdered(t *testing.T) {
	reasons := map[string]bool{}
	for i := 0; i < 20; i++ {
		cols := map[string]any{
			"K8S::b.example::Pod": map[string]any{"status": "PARTIAL_SELECTOR", "count": wire.NewInt(0), "reason": nil},
			"K8S::a.example::Pod": map[string]any{"status": "NOT_OBSERVABLE", "count": wire.NewInt(0), "reason": nil},
			"K8S::core::Pod":      map[string]any{"status": "COMPLETE", "count": wire.NewInt(0), "reason": nil},
		}
		doc := map[string]any{"format": "kubeseek.snapshot.v1", "snapshot_id": "s", "cluster_id": "c", "collected_at": "x",
			"sources": map[string]any{}, "resources": map[string]any{}, "datasets": map[string]any{},
			"inventory": map[string]any{"collections": cols, "resources": []any{}}}
		if _, err := wire.Seal(doc); err != nil {
			t.Fatal(err)
		}
		snap, err := observation.ParseSnapshot(doc)
		if err != nil {
			t.Fatal(err)
		}
		oc := &observation.Context{Snapshot: snap, SnapshotSHA: snap.SHA256, ContextSHA: snap.SHA256}
		ok, why := IndexOf(oc).CollectionComplete("Pod")
		if ok {
			t.Fatal("incomplete collections")
		}
		reasons[why] = true
	}
	if len(reasons) != 1 {
		t.Fatalf("reasons vary: %v", reasons)
	}
	for r := range reasons {
		if !strings.Contains(r, "not_observable") {
			t.Errorf("reason %q: want the first collection in key order (a.example, NOT_OBSERVABLE)", r)
		}
	}
}
