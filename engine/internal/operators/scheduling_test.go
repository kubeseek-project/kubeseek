package operators

import (
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
)

func schedulingContext(t *testing.T) *observation.Context {
	node := func(name string, labels map[string]any, spec map[string]any, ready string) map[string]any {
		r := row("Node", "", name, map[string]any{"spec": spec, "status": map[string]any{
			"conditions":  []any{map[string]any{"type": "Ready", "status": ready}},
			"allocatable": map[string]any{"cpu": "2", "memory": "4Gi", "pods": "110"}}})
		r["labels"] = labels
		return r
	}
	rows := []any{
		node("plain", map[string]any{"zone": "a", "tier": "5"}, map[string]any{}, "True"),
		node("tainted", map[string]any{"zone": "a"}, map[string]any{"taints": []any{
			map[string]any{"key": "dedicated", "value": "gpu", "effect": "NoSchedule"}}}, "True"),
		node("evicting", map[string]any{"zone": "a"}, map[string]any{"taints": []any{
			map[string]any{"key": "maintenance", "effect": "NoExecute"}}}, "True"),
		node("cordoned", map[string]any{"zone": "a"}, map[string]any{"unschedulable": true}, "True"),
		node("down", map[string]any{"zone": "a"}, map[string]any{}, "False"),
	}
	cols := map[string]any{"K8S::x::Node": map[string]any{"status": "COMPLETE", "count": wire.NewInt(0), "reason": nil},
		"K8S::x::Pod": map[string]any{"status": "COMPLETE", "count": wire.NewInt(0), "reason": nil}}
	doc := map[string]any{"format": "kubeseek.snapshot.v1", "snapshot_id": "s", "cluster_id": "c", "collected_at": "x",
		"sources": map[string]any{}, "resources": map[string]any{}, "datasets": map[string]any{},
		"inventory": map[string]any{"collections": cols, "resources": rows}}
	if _, err := wire.Seal(doc); err != nil {
		t.Fatal(err)
	}
	snap, err := observation.ParseSnapshot(doc)
	if err != nil {
		t.Fatal(err)
	}
	return &observation.Context{Snapshot: snap, SnapshotSHA: snap.SHA256, ContextSHA: snap.SHA256}
}

// Taints, cordon, node affinity and readiness by the
// scheduler's and kubelet's filters; an observed template keeps its own
// tolerations, an attacker-defined pod may add any.
func TestSchedulingPlacement(t *testing.T) {
	oc := schedulingContext(t)
	fenv := &facts.Env{Ctx: oc, Index: facts.IndexOf(oc)}
	place := func(spec map[string]any, node string, template bool) string {
		r := placementOnNode(testEnv{oc}, oc, fenv, spec, node, !template)
		return r.Value.Letter() + ":" + r.Reason
	}
	// the operation passes template_observed through to the node check
	args := map[string]any{"proposal": map[string]any{"resource": "pods",
		"body": map[string]any{"apiVersion": "v1", "kind": "Pod", "spec": map[string]any{"containers": []any{}}}},
		"nodes": []any{map[string]any{"kind": "Node", "name": "tainted"}}, "template_observed": true}
	if r := schedulingAllowed(testEnv{oc}, args); r.Value.Letter() != "F" {
		t.Errorf("operation with an observed template: %s %s", r.Value.Letter(), r.Reason)
	}
	plain := map[string]any{"containers": []any{map[string]any{"name": "c", "image": "x"}}}
	with := func(extra map[string]any) map[string]any {
		s := map[string]any{"containers": plain["containers"]}
		for k, v := range extra {
			s[k] = v
		}
		return s
	}
	tol := func(key, op, value, effect string) map[string]any {
		return with(map[string]any{"tolerations": []any{map[string]any{"key": key, "operator": op, "value": value, "effect": effect}}})
	}
	affinity := func(op string, values ...any) map[string]any {
		return with(map[string]any{"affinity": map[string]any{"nodeAffinity": map[string]any{"requiredDuringSchedulingIgnoredDuringExecution": map[string]any{
			"nodeSelectorTerms": []any{map[string]any{"matchExpressions": []any{map[string]any{"key": "tier", "operator": op, "values": values}}}}}}}})
	}
	cases := []struct {
		name     string
		spec     map[string]any
		node     string
		template bool
		want     string
	}{
		{"plain node", plain, "plain", true, "T:node_schedulable"},
		{"template without toleration", plain, "tainted", true, "F:node_taints_not_tolerated"},
		{"template tolerates (Equal)", tol("dedicated", "Equal", "gpu", "NoSchedule"), "tainted", true, "T:node_schedulable"},
		{"template wrong value", tol("dedicated", "Equal", "cpu", "NoSchedule"), "tainted", true, "F:node_taints_not_tolerated"},
		{"template tolerates everything", tol("", "Exists", "", ""), "tainted", true, "T:node_schedulable"},
		{"attacker adds tolerations", plain, "tainted", false, "T:node_schedulable"},
		{"cordoned, template", plain, "cordoned", true, "F:node_taints_not_tolerated"},
		{"cordoned, pinned by nodeName", with(map[string]any{"nodeName": "cordoned"}), "cordoned", true, "T:node_schedulable"},
		{"pinned still checks NoExecute", with(map[string]any{"nodeName": "evicting"}), "evicting", true, "F:node_taints_not_tolerated"},
		{"pinned skips NoSchedule", with(map[string]any{"nodeName": "tainted"}), "tainted", true, "T:node_schedulable"},
		{"pinned elsewhere", with(map[string]any{"nodeName": "plain"}), "tainted", false, "F:node_name_pinned_elsewhere"},
		{"affinity In", affinity("In", "5"), "plain", true, "T:node_schedulable"},
		{"affinity Gt", affinity("Gt", "7"), "plain", true, "F:required_node_affinity_mismatch"},
		{"affinity on missing label", affinity("In", "5"), "tainted", false, "F:required_node_affinity_mismatch"},
		{"pod anti-affinity", with(map[string]any{"affinity": map[string]any{"podAntiAffinity": map[string]any{
			"requiredDuringSchedulingIgnoredDuringExecution": []any{map[string]any{"topologyKey": "zone"}}}}}), "plain", true,
			"U:inter_pod_placement_constraints_not_evaluated"},
		{"node not ready", plain, "down", false, "U:node_not_ready"},
		// a placement field captured only in part constrains nothing known
		{"nodeSelector not observed", with(map[string]any{"nodeSelector": map[string]any{"$kubeseek_unknown": true}}), "plain", true,
			"U:pod_placement_field_not_observed:nodeSelector"},
		{"affinity not observed", with(map[string]any{"affinity": map[string]any{"nodeAffinity": map[string]any{"$kubeseek_unknown": true}}}), "plain", true,
			"U:pod_placement_field_not_observed:affinity"},
	}
	for _, c := range cases {
		if got := place(c.spec, c.node, c.template); got != c.want {
			t.Errorf("%s: got %s, want %s", c.name, got, c.want)
		}
	}
	// taints and cordon captured only in the supplement (the inventory
	// Node has no spec) still apply; a Node with neither is undecided for a
	// template
	for _, r := range oc.Snapshot.Resources {
		if r.Ref.Name == "plain" {
			delete(r.Properties, "spec")
			r.Supplement = &observation.SupplementItem{Ref: r.Ref, Fields: map[string]any{
				"spec.taints":        map[string]any{"state": "PRESENT", "value": []any{map[string]any{"key": "node-role.kubernetes.io/control-plane", "effect": "NoSchedule"}}},
				"spec.unschedulable": map[string]any{"state": "ABSENT_IN_API"}}}
		}
		if r.Ref.Name == "evicting" {
			delete(r.Properties, "spec")
		}
	}
	if got := place(plain, "plain", true); got != "F:node_taints_not_tolerated" {
		t.Errorf("supplement taint: got %s", got)
	}
	if got := place(plain, "evicting", true); got != "U:node_taints_not_observed" {
		t.Errorf("taints not observed: got %s", got)
	}
}
