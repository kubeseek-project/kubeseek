package operators

import (
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
)

// relocateContext: nodes n1 (the foothold's, controlled), n2 (the victim's)
// and n3, all Ready; extra node properties per name. The ReplicaSet app/web
// recreates the victim app/web-abc (template spec tmpl). The ServiceAccount
// app/ops may delete Pods and patch the nodes named in cordon (all nodes
// when cordon is nil). The API server runs Node,RBAC authorization with the
// NodeRestriction admission plugin.
func relocateContext(t *testing.T, tmpl map[string]any, nodeSpec map[string]map[string]any, cordon []any) *observation.Context {
	node := func(name string, labels map[string]any) map[string]any {
		spec := nodeSpec[name]
		if spec == nil {
			spec = map[string]any{}
		}
		r := row("Node", "", name, map[string]any{"spec": spec, "status": map[string]any{
			"conditions":  []any{map[string]any{"type": "Ready", "status": "True"}},
			"allocatable": map[string]any{"cpu": "4", "memory": "8Gi", "pods": "110"}}})
		r["labels"] = labels
		return r
	}
	pod := func(name, nodeName string, owners []any) map[string]any {
		r := row("Pod", "app", name, map[string]any{"spec": map[string]any{"nodeName": nodeName, "serviceAccountName": "default",
			"containers": []any{map[string]any{"name": "c", "image": "x", "resources": map[string]any{}}}}, "status": map[string]any{"phase": "Running"}})
		r["owner_references"] = owners
		return r
	}
	rule := map[string]any{"apiGroups": []any{""}, "resources": []any{"nodes"}, "verbs": []any{"patch"}}
	if cordon != nil {
		rule["resourceNames"] = cordon
	}
	rows := []any{
		row("Namespace", "", "app", map[string]any{}),
		node("n1", map[string]any{"kubernetes.io/hostname": "n1", "disk": "ssd"}),
		node("n2", map[string]any{"kubernetes.io/hostname": "n2"}),
		node("n3", map[string]any{"kubernetes.io/hostname": "n3"}),
		row("ServiceAccount", "app", "ops", map[string]any{}),
		row("ServiceAccount", "app", "default", map[string]any{}),
		pod("foot", "n1", []any{}),
		row("Pod", "kube-system", "kube-apiserver-n1", map[string]any{"spec": map[string]any{"nodeName": "n1",
			"containers": []any{map[string]any{"name": "kube-apiserver", "image": "x", "resources": map[string]any{}}}}, "status": map[string]any{"phase": "Running"}}),
		pod("web-abc", "n2", []any{map[string]any{"apiVersion": "apps/v1", "kind": "ReplicaSet", "name": "web", "uid": "rs-web", "controller": true}}),
		objRow("apps/v1", "ReplicaSet", "app", "web", map[string]any{"spec": map[string]any{"replicas": wire.NewInt(1),
			"template": map[string]any{"spec": tmpl}}}),
		row("ClusterRole", "", "relocator", map[string]any{"rules": []any{
			map[string]any{"apiGroups": []any{""}, "resources": []any{"pods"}, "verbs": []any{"delete"}}, rule}}),
		row("ClusterRoleBinding", "", "relocator", map[string]any{
			"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "relocator"},
			"subjects": []any{map[string]any{"kind": "ServiceAccount", "name": "ops", "namespace": "app"}}}),
	}
	cols := map[string]any{}
	for _, k := range []string{"Namespace", "Node", "Pod", "ReplicaSet", "ServiceAccount", "Role", "ClusterRole", "RoleBinding", "ClusterRoleBinding",
		"ValidatingAdmissionPolicy", "ValidatingAdmissionPolicyBinding", "MutatingAdmissionPolicy", "MutatingAdmissionPolicyBinding",
		"ValidatingWebhookConfiguration", "MutatingWebhookConfiguration"} {
		cols["K8S::x::"+k] = map[string]any{"status": "COMPLETE", "count": wire.NewInt(0), "reason": nil}
	}
	doc := map[string]any{"format": "kubeseek.snapshot.v1", "snapshot_id": "s", "cluster_id": "c", "collected_at": "x",
		"sources": map[string]any{}, "resources": map[string]any{}, "datasets": authModes(),
		"inventory": map[string]any{"collections": cols, "resources": rows}}
	if _, err := wire.Seal(doc); err != nil {
		t.Fatal(err)
	}
	snap, err := observation.ParseSnapshot(doc)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range snap.Resources {
		if r.Ref.Name == "kube-apiserver-n1" {
			r.Supplement = &observation.SupplementItem{Ref: r.Ref, Fields: map[string]any{"scenarioCapturedComponentOptions": map[string]any{
				"state": "PRESENT", "value": map[string]any{"component": "kube-apiserver",
					"option_states": map[string]any{"enable-admission-plugins": "PRESENT", "disable-admission-plugins": "ABSENT_IN_API", "admission-control": "ABSENT_IN_API"},
					"options":       map[string]any{"enable-admission-plugins": []any{"NodeRestriction"}}}}}}
		}
	}
	return &observation.Context{Snapshot: snap, SnapshotSHA: snap.SHA256, ContextSHA: snap.SHA256}
}

func relocateArgs(oc *observation.Context, operator any) map[string]any {
	ref := func(kind, ns, name string) map[string]any {
		return map[string]any{"cluster_id": "c", "kind": kind, "namespace": ns, "name": name, "uid": kind + "-" + ns + "-" + name}
	}
	victim := ref("Pod", "app", "web-abc")
	return map[string]any{
		"operator": operator, "before_state": facts.Observed(oc),
		"proposal": map[string]any{"group_id": "relocate", "removal_verb": "delete", "removal_subresource": "",
			"targets":           map[string]any{"victim_pod": victim, "placement_node": ref("Node", "", "n2"), "controlled_node": ref("Node", "", "n1")},
			"optional_requests": []any{map[string]any{"verb": "patch", "api_group": "", "resource": "nodes", "name": "n2"}}},
		"requests": []any{
			map[string]any{"transport": "KUBERNETES_API", "api_group": "", "resource": "pods", "subresource": "", "verb": "delete",
				"subject": operator, "namespace": "app", "name": "web-abc"},
			map[string]any{"transport": "KUBERNETES_API", "api_group": "", "resource": "nodes", "subresource": "", "verb": "patch",
				"subject": operator, "namespace": "", "name": "n2"},
			map[string]any{"transport": "LOCAL_OR_MODELLED_INTERFACE", "operation": "scheduler_places_recreated_pod"},
		},
	}
}

// Removing the victim is the chain's authorization (g02); the cordon
// is the placement's means (g03), which holds only when no node other than
// the controlled one stays a candidate for the recreated Pod.
func TestRelocationPlacement(t *testing.T) {
	ops := "system:serviceaccount:app:ops"
	node := map[string]any{"username": "system:node:n1", "groups": []any{"system:nodes", "system:authenticated"}}
	plain := map[string]any{"containers": []any{map[string]any{"name": "c", "image": "x", "resources": map[string]any{}}}}
	with := func(k string, v any) map[string]any {
		return map[string]any{"containers": plain["containers"], k: v}
	}
	dedicated := map[string]map[string]any{"n3": {"taints": []any{map[string]any{"key": "dedicated", "effect": "NoSchedule"}}}}
	cases := []struct {
		name     string
		tmpl     map[string]any
		nodes    map[string]map[string]any
		cordon   []any
		operator any
		want     string
	}{
		{"cordons every other node", plain, nil, nil, ops, "T:controlled_node_only_placement"},
		{"one other node stays", plain, nil, []any{"n2"}, ops, "U:scheduler_may_choose_other_node"},
		{"other node tainted", plain, dedicated, []any{"n2"}, ops, "T:controlled_node_only_placement"},
		{"nodeSelector picks the controlled node", with("nodeSelector", map[string]any{"disk": "ssd"}), nil, []any{"none"}, ops, "T:controlled_node_only_placement"},
		{"controlled node infeasible", with("nodeSelector", map[string]any{"disk": "hdd"}), nil, nil, ops, "F:node_selector_mismatch"},
		{"template tolerates the cordon", with("tolerations", []any{map[string]any{"operator": "Exists"}}), nil, nil, ops, "U:scheduler_may_choose_other_node"},
		{"node identity cordons only itself", plain, nil, []any{"none"}, node, "U:scheduler_may_choose_other_node"},
	}
	for _, c := range cases {
		oc := relocateContext(t, c.tmpl, c.nodes, c.cordon)
		if got := call(t, testEnv{oc}, "scheduler.controlled_node_placement", relocateArgs(oc, c.operator)); got != c.want {
			t.Errorf("%s: got %s, want %s", c.name, got, c.want)
		}
	}
	// g02 authorizes the removal; the cordon the proposal lists as optional
	// does not fail it
	oc := relocateContext(t, plain, nil, []any{"none"})
	if got := call(t, testEnv{oc}, "rbac.request_chain_allowed", relocateArgs(oc, ops)); got != "T:request_chain_rbac_granted" {
		t.Errorf("chain without cordon rights: %s", got)
	}
	args := relocateArgs(oc, ops)
	delete(args["proposal"].(map[string]any), "optional_requests")
	if r := Call(testEnv{oc}, "rbac.request_chain_allowed", args); r.Value != evaluate.False {
		t.Errorf("a required cordon still counts: %s %s", r.Value.Letter(), r.Reason)
	}
}
