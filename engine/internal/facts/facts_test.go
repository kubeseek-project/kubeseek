package facts

import (
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

func emptyContext(t *testing.T) *observation.Context {
	cols := map[string]any{"K8S::core::Node": map[string]any{"status": "COMPLETE", "count": wire.NewInt(0), "reason": nil}}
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
	return &observation.Context{Snapshot: snap, SnapshotSHA: snap.SHA256, ContextSHA: snap.SHA256}
}

// A hypothetical state built from an unresolved or unmodeled request must
// never yield a complete (possibly empty) domain.
func TestHypotheticalDomainsStayIncomplete(t *testing.T) {
	oc := emptyContext(t)
	base := Observed(oc)
	cases := map[string]map[string]any{
		"unresolved":                   {"verb": "create", "resource": "pods", "body": map[string]any{"$unresolved": "$bindings.s01.proposal.body"}},
		"patch-of-unobserved-workload": {"verb": "patch", "resource": "deployments", "namespace": "a", "name": "w", "body": map[string]any{}},
	}
	for name, req := range cases {
		st := base.Derive("t", []map[string]any{req})
		env := &Env{Ctx: oc, Index: IndexOf(oc), State: st}
		if r := Produce(env, "facts.execution_candidates"); r.Complete {
			t.Errorf("%s: execution candidates claimed complete", name)
		}
	}
	// a fully modeled create on an empty node set is a complete empty domain
	st := base.Derive("t", []map[string]any{{"verb": "create", "resource": "pods", "namespace": "a", "name": "p",
		"body": map[string]any{"spec": map[string]any{"containers": []any{}}}}})
	if r := Produce(&Env{Ctx: oc, Index: IndexOf(oc), State: st}, "facts.execution_candidates"); !r.Complete || len(r.Rows) != 0 {
		t.Errorf("modeled create without nodes: complete=%v rows=%d", r.Complete, len(r.Rows))
	}
}
