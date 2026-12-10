package facts

import (
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

// The scheduler's placement fields of a recreating controller's
// template come from the supplement's field records; the inventory
// projection leaves them out, so a template known only from it has them
// unknown instead of unconstrained.
func TestOwnerTemplatePlacementFields(t *testing.T) {
	rs := func(name string) map[string]any {
		return map[string]any{"api_version": "apps/v1", "kind": "ReplicaSet", "namespace": "app", "name": name, "uid": "rs-" + name,
			"resource_version": "1", "id": "x", "type": "K8S::ReplicaSet", "source_refs": []any{"x"}, "snapshot_id": "s",
			"execution_verified": false, "labels": map[string]any{}, "owner_references": []any{}, "observation_status": "KNOWN",
			// the inventory projection: template at top level, no placement fields
			"properties": map[string]any{"template": map[string]any{"spec": map[string]any{
				"containers": []any{map[string]any{"name": "c", "image": "x"}}}}}}
	}
	doc := map[string]any{"format": "kubeseek.snapshot.v1", "snapshot_id": "s", "cluster_id": "c", "collected_at": "x",
		"sources": map[string]any{}, "resources": map[string]any{}, "datasets": map[string]any{},
		"inventory": map[string]any{"collections": map[string]any{}, "resources": []any{rs("recorded"), rs("projection"), rs("partial"), rs("cel")}}}
	if _, err := wire.Seal(doc); err != nil {
		t.Fatal(err)
	}
	snap, err := observation.ParseSnapshot(doc)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range snap.Resources {
		switch r.Ref.Name {
		case "recorded":
			r.Supplement = &observation.SupplementItem{Ref: r.Ref, Fields: map[string]any{
				"spec.template.spec.nodeSelector": map[string]any{"state": "PRESENT", "value": map[string]any{"disk": "ssd"}},
				"spec.template.spec.tolerations":  map[string]any{"state": "PRESENT", "value": []any{map[string]any{"key": "k", "operator": "Exists"}}},
				"spec.template.spec.affinity":     map[string]any{"state": "ABSENT_IN_API"}}}
		case "partial":
			r.Supplement = &observation.SupplementItem{Ref: r.Ref, Fields: map[string]any{
				"spec.template.spec.nodeSelector": map[string]any{"state": "NOT_COLLECTED"},
				"spec.template.spec.tolerations":  map[string]any{"state": "ABSENT_IN_API"},
				"spec.template.spec.affinity":     map[string]any{"state": "ABSENT_IN_API"}}}
		case "cel":
			// the public CEL input object is whole: a field it lacks is absent,
			// one it carries in part is unknown
			r.Supplement = &observation.SupplementItem{Ref: r.Ref, Fields: map[string]any{"scenarioCELInput": map[string]any{"state": "PRESENT",
				"value": map[string]any{"object": map[string]any{"spec": map[string]any{"template": map[string]any{"spec": map[string]any{
					"containers":   []any{},
					"nodeSelector": map[string]any{"kubernetes.io/os": "linux"},
					"affinity":     map[string]any{"nodeAffinity": map[string]any{"$kubeseek_unknown": true}}}}}}}}}}
		}
	}
	oc := &observation.Context{Snapshot: snap, SnapshotSHA: snap.SHA256, ContextSHA: snap.SHA256}
	env := &Env{Ctx: oc, Index: IndexOf(oc)}
	unknown := func(v any) bool { return isUnknown(v) }

	rec := OwnerTemplate(env, "app", "ReplicaSet", "recorded")
	if sel, _ := rec["nodeSelector"].(map[string]any); sel["disk"] != "ssd" {
		t.Errorf("recorded nodeSelector: %v", rec["nodeSelector"])
	}
	if tols, _ := rec["tolerations"].([]any); len(tols) != 1 || rec["affinity"] != nil {
		t.Errorf("recorded tolerations/affinity: %v", rec)
	}
	proj := OwnerTemplate(env, "app", "ReplicaSet", "projection")
	for _, f := range []string{"nodeSelector", "tolerations", "affinity"} {
		if !unknown(proj[f]) {
			t.Errorf("projection %s: want unknown, got %v", f, proj[f])
		}
	}
	part := OwnerTemplate(env, "app", "ReplicaSet", "partial")
	if !unknown(part["nodeSelector"]) || part["tolerations"] != nil || part["affinity"] != nil {
		t.Errorf("partial: %v", part)
	}
	cel := OwnerTemplate(env, "app", "ReplicaSet", "cel")
	if cel["tolerations"] != nil || unknown(cel["nodeSelector"]) || !unknown(cel["affinity"]) {
		t.Errorf("cel: %v", cel)
	}
}
