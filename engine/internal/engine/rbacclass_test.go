package engine

import (
	"fmt"
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

// The namespace- and name-independent RBAC refutation classes change
// only the attempt count. Each case runs a built-in chain with the widening
// off and on and requires identical GENERAL, VULNERABLE and path values.

// noDaemonsetCluster: n footholds of one ServiceAccount (deployer) that is
// bound to nothing that may create DaemonSets; extra rows are added.
func noDaemonsetCluster(t *testing.T, footholds int, datasets map[string]any, extra ...any) *observation.Context {
	oc := daemonsetCluster(t, "n1", "n2")
	var rows []any
	for _, r := range oc.Snapshot.Doc["inventory"].(map[string]any)["resources"].([]any) {
		if m := r.(map[string]any); m["kind"] == "RoleBinding" {
			continue
		}
		rows = append(rows, wire.Clone(r))
	}
	for i := 2; i <= footholds; i++ {
		rows = append(rows, synPod("app", fmt.Sprintf("foothold-%d", i), "n1", "deployer", fmt.Sprintf("10.244.1.%d", 10+i)))
	}
	rows = append(rows, extra...)
	return synSnapshotWith(t, synKinds, datasets, rows...)
}

type widenResult struct {
	values   map[string]string // model id -> value letter, "path" -> path value
	attempts map[string]int
}

func runWiden(t *testing.T, oc *observation.Context, def, path string, off bool) widenResult {
	t.Helper()
	pr := runBuiltinOpt(t, oc, def, path, Options{NoRBACClassWidening: off})
	out := widenResult{values: map[string]string{"path": pr.Result.Value.Letter()}, attempts: map[string]int{}}
	for _, mr := range pr.Models {
		out.values[mr.Profile.ID] = mr.Result.Value.Letter()
		out.attempts[mr.Profile.ID] = mr.Attempts
	}
	return out
}

func compareWiden(t *testing.T, name string, oc *observation.Context, def, path string) (off, on widenResult) {
	t.Helper()
	off, on = runWiden(t, oc, def, path, true), runWiden(t, oc, def, path, false)
	for k, v := range off.values {
		if on.values[k] != v {
			t.Errorf("%s: %s value changed by the widening: off %s, on %s", name, k, v, on.values[k])
		}
	}
	for k, a := range on.attempts {
		if a > off.attempts[k] {
			t.Errorf("%s: %s attempts grew with the widening: off %d, on %d", name, k, off.attempts[k], a)
		}
	}
	return off, on
}

func roleRow(kind, ns, name string, rules ...any) map[string]any {
	return synObj("rbac.authorization.k8s.io/v1", kind, ns, name, map[string]any{"rules": rules}, nil)
}

func bindingRow(kind, ns, name, roleKind, role string) map[string]any {
	return synObj("rbac.authorization.k8s.io/v1", kind, ns, name, map[string]any{
		"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": roleKind, "name": role},
		"subjects": []any{map[string]any{"kind": "ServiceAccount", "name": "deployer", "namespace": "app"}}}, nil)
}

// (f) denied in every namespace: the footholds' identical denials form one
// class, so the attempts drop; the path stays F.
func TestRBACClassDeniedEverywhere(t *testing.T) {
	oc := noDaemonsetCluster(t, 6, nil)
	off, on := compareWiden(t, "denied everywhere", oc, "KubeSeek-053", "p003")
	if off.values["path"] != "F" {
		t.Fatalf("no DaemonSet permission must be F, got %s", off.values["path"])
	}
	for m, a := range on.attempts {
		if a >= off.attempts[m] {
			t.Errorf("%s: the widening must reduce attempts: off %d, on %d", m, off.attempts[m], a)
		}
	}
}

// A ServiceAccount that may create DaemonSets but whose token no
// observed workload carries is a start candidate with unresolved
// usability: KubeSeek-053/p031 (create_workload by the operator) is U, not F;
// a kube-system controller ServiceAccount
// with the same permission is not a start candidate.
func TestCarrierlessServiceAccountStart(t *testing.T) {
	builderRole := roleRow("Role", "app", "builder", map[string]any{"apiGroups": []any{"apps"}, "resources": []any{"daemonsets"}, "verbs": []any{"create"}})
	builderSA := synObj("v1", "ServiceAccount", "app", "builder", map[string]any{}, nil)
	rb := synObj("rbac.authorization.k8s.io/v1", "RoleBinding", "app", "builder", map[string]any{
		"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "builder"},
		"subjects": []any{map[string]any{"kind": "ServiceAccount", "name": "builder", "namespace": "app"}}}, nil)
	if base := runBuiltin(t, noDaemonsetCluster(t, 1, nil), "KubeSeek-053", "p031"); base.Result.Value.Letter() != "F" {
		t.Fatalf("without the builder: got %s %v", base.Result.Value.Letter(), stepOutcomes(base))
	}
	pr := runBuiltin(t, noDaemonsetCluster(t, 1, nil, builderRole, builderSA, rb), "KubeSeek-053", "p031")
	if pr.Result.Value.Letter() != "U" {
		t.Fatalf("carrierless builder: got %s %s %v", pr.Result.Value.Letter(), pr.Result.Reason, stepOutcomes(pr))
	}
	ctrlSA := synObj("v1", "ServiceAccount", "kube-system", "daemon-set-controller", map[string]any{}, nil)
	ctrlRole := roleRow("ClusterRole", "", "system:controller:daemon-set-controller",
		map[string]any{"apiGroups": []any{"apps"}, "resources": []any{"daemonsets"}, "verbs": []any{"create"}})
	ctrlCRB := synObj("rbac.authorization.k8s.io/v1", "ClusterRoleBinding", "", "system:controller:daemon-set-controller", map[string]any{
		"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "system:controller:daemon-set-controller"},
		"subjects": []any{map[string]any{"kind": "ServiceAccount", "name": "daemon-set-controller", "namespace": "kube-system"}}}, nil)
	ksys := synObj("v1", "Namespace", "", "kube-system", map[string]any{}, map[string]any{"kubernetes.io/metadata.name": "kube-system"})
	pr = runBuiltin(t, noDaemonsetCluster(t, 1, nil, ctrlSA, ctrlRole, ctrlCRB, ksys), "KubeSeek-053", "p031")
	if pr.Result.Value.Letter() != "F" {
		t.Fatalf("controller ServiceAccount only: got %s %s %v", pr.Result.Value.Letter(), pr.Result.Reason, stepOutcomes(pr))
	}
}

// (b) authorization modes not observed: no RBAC denial is decisive, nothing
// is widened.
func TestRBACClassModesUnobserved(t *testing.T) {
	oc := noDaemonsetCluster(t, 6, map[string]any{"components.process_arguments": nil})
	off, on := compareWiden(t, "modes unobserved", oc, "KubeSeek-053", "p003")
	for m, a := range on.attempts {
		if a != off.attempts[m] {
			t.Errorf("%s: no class may form: off %d, on %d", m, off.attempts[m], a)
		}
	}
}

// (d) a resourceNames-restricted grant in another namespace: the shape is
// not denied everywhere, so the per-namespace denials stay separate.
func TestRBACClassNameRestrictedGrant(t *testing.T) {
	other := synObj("v1", "Namespace", "", "ops", map[string]any{}, map[string]any{"kubernetes.io/metadata.name": "ops"})
	role := roleRow("Role", "ops", "one-ds", map[string]any{"apiGroups": []any{"apps"}, "resources": []any{"daemonsets"},
		"verbs": []any{"create"}, "resourceNames": []any{"agent"}})
	rb := bindingRow("RoleBinding", "ops", "one-ds", "Role", "one-ds")
	oc := noDaemonsetCluster(t, 6, nil, other, role, rb)
	compareWiden(t, "name-restricted grant", oc, "KubeSeek-053", "p003")
}

// (e) ClusterRoles not collected: the RBAC view is incomplete, the denial is
// not decisive and the path stays U whatever the widening.
func TestRBACClassIncompleteView(t *testing.T) {
	var kinds []string
	for _, k := range synKinds {
		if k != "K8S::rbac.authorization.k8s.io::ClusterRole" {
			kinds = append(kinds, k)
		}
	}
	base := noDaemonsetCluster(t, 6, nil)
	rows := base.Snapshot.Doc["inventory"].(map[string]any)["resources"].([]any)
	var cloned []any
	for _, r := range rows {
		cloned = append(cloned, wire.Clone(r))
	}
	oc := synSnapshotWith(t, kinds, map[string]any{}, cloned...)
	off, on := compareWiden(t, "incomplete view", oc, "KubeSeek-053", "p003")
	if off.values["path"] != "U" {
		t.Fatalf("an incomplete RBAC view must leave the path U, got %s", off.values["path"])
	}
	for m, a := range on.attempts {
		if a != off.attempts[m] {
			t.Errorf("%s: no class may form: off %d, on %d", m, off.attempts[m], a)
		}
	}
}
