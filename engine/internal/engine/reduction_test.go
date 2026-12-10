package engine

import (
	"fmt"
	"sort"
	"strings"
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
)

// Every reduction that rests on a value not being read by a decision is
// compared with itself turned off on small inputs: the path and per-model
// values, statuses and reasons must not change. Field reads, shape-only
// proposals, row sharing and the permission query gate act on
// KubeSeek-004, 006, 011 and 012; the clusters below vary what the operator
// may do so that the paths end T, F or U at different steps. Storing cover
// values as digests changes only how they are stored
// (TestCoverPatternValuesAreDigests).

var reductionSwitches = map[string]Options{
	"field-reads":          {NoFieldReads: true},
	"shape-only-proposals": {NoShapeOnly: true},
	"row-sharing":          {NoRowSharing: true},
	"query-gate":           {NoQueryGate: true},
	"early-abandon":        {NoEarlyAbandon: true},
	"all":                  {NoFieldReads: true, NoShapeOnly: true, NoRowSharing: true, NoQueryGate: true},
}

func rbacRule(group, resource string, verbs ...string) map[string]any {
	vs := make([]any, len(verbs))
	for i, v := range verbs {
		vs[i] = v
	}
	return map[string]any{"apiGroups": []any{group}, "resources": []any{resource}, "verbs": vs}
}

func saBinding(kind, ns, name, roleKind, role, saNS, sa string) map[string]any {
	return synObj("rbac.authorization.k8s.io/v1", kind, ns, name, map[string]any{
		"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": roleKind, "name": role},
		"subjects": []any{map[string]any{"kind": "ServiceAccount", "name": sa, "namespace": saNS}}}, nil)
}

// roleEditCluster: an operator ServiceAccount (editor, token in a running
// Pod) whose own permissions are the given rules, bound in namespace app;
// a reader role bound to it and to a second ServiceAccount; Secrets in app
// and ops.
func roleEditCluster(t *testing.T, editorRules ...any) *observation.Context {
	return roleEditClusterWith(t, synKinds, nil, editorRules...)
}

// roleEditClusterWith also takes the collected kinds and extra rows.
func roleEditClusterWith(t *testing.T, kinds []string, extra []any, editorRules ...any) *observation.Context {
	ns := synObj("v1", "Namespace", "", "app", map[string]any{}, map[string]any{"kubernetes.io/metadata.name": "app"})
	ops := synObj("v1", "Namespace", "", "ops", map[string]any{}, map[string]any{"kubernetes.io/metadata.name": "ops"})
	n1 := synObj("v1", "Node", "", "n1", synNodeProps("10.0.0.11"), map[string]any{"kubernetes.io/hostname": "n1"})
	rows := []any{ns, ops, n1,
		synObj("v1", "ServiceAccount", "app", "editor", map[string]any{}, nil),
		synObj("v1", "ServiceAccount", "app", "worker", map[string]any{}, nil),
		synObj("v1", "ServiceAccount", "app", "default", map[string]any{}, nil),
		synPod("app", "web", "n1", "editor", "10.244.1.10"),
		synPod("app", "job", "n1", "worker", "10.244.1.11"),
		synObj("v1", "Secret", "app", "db", map[string]any{"type": "Opaque"}, nil),
		synObj("v1", "Secret", "ops", "root", map[string]any{"type": "Opaque"}, nil),
		roleRow("Role", "app", "reader", rbacRule("", "configmaps", "get")),
		saBinding("RoleBinding", "app", "reader-editor", "Role", "reader", "app", "editor"),
		saBinding("RoleBinding", "app", "reader-worker", "Role", "reader", "app", "worker"),
		synObj("rbac.authorization.k8s.io/v1", "Role", "app", "editor-own", map[string]any{"rules": editorRules}, nil),
		saBinding("RoleBinding", "app", "editor-own", "Role", "editor-own", "app", "editor"),
	}
	rows = append(rows, apiServerObjects()...)
	rows = append(rows, extra...)
	return synSnapshot(t, kinds, rows...)
}

type pathOutcome struct {
	values   map[string]string
	attempts int
}

func outcomeOf(pr *PathRun) pathOutcome {
	out := pathOutcome{values: map[string]string{"path": verdictKey(pr.Result.Value.Letter(), string(pr.Result.Status), pr.Result.Reason)}, attempts: pr.Attempts}
	for _, mr := range pr.Models {
		out.values[mr.Profile.ID] = verdictKey(mr.Result.Value.Letter(), string(mr.Result.Status), mr.Result.Reason)
	}
	return out
}

func verdictKey(v, status, reason string) string { return v + "/" + status + "/" + reason }

func TestReductionsKeepVerdicts(t *testing.T) {
	if testing.Short() {
		t.Skip("runs 4 paths x 8 clusters x 6 switch settings")
	}
	type cluster struct {
		kinds []string
		extra []any
		rules []any
	}
	var noClusterRoles []string
	for _, k := range synKinds {
		if k != "K8S::rbac.authorization.k8s.io::ClusterRole" {
			noClusterRoles = append(noClusterRoles, k)
		}
	}
	// a ClusterRole bound to the second ServiceAccount that the operator may
	// not change, and a user the operator may impersonate by name only
	workerCR := []any{roleRow("ClusterRole", "", "worker-view", rbacRule("", "pods", "get")),
		saBinding("ClusterRoleBinding", "", "worker-view", "ClusterRole", "worker-view", "app", "worker")}
	editRules := []any{rbacRule("rbac.authorization.k8s.io", "rolebindings", "list"),
		rbacRule("rbac.authorization.k8s.io", "roles", "patch", "update", "escalate")}
	impersonateAlice := map[string]any{"apiGroups": []any{""}, "resources": []any{"users"}, "verbs": []any{"impersonate"}, "resourceNames": []any{"alice"}}
	special := map[string]cluster{
		"unchangeable cluster role": {synKinds, workerCR, editRules},
		"impersonate alice only":    {synKinds, nil, []any{impersonateAlice}},
		"cluster roles not seen":    {noClusterRoles, nil, editRules},
	}
	clusters := map[string][]any{
		"no permission": nil,
		"list only":     {rbacRule("rbac.authorization.k8s.io", "rolebindings", "list")},
		"list and patch": {rbacRule("rbac.authorization.k8s.io", "rolebindings", "list"),
			rbacRule("rbac.authorization.k8s.io", "roles", "patch", "update")},
		"edit and escalate": {rbacRule("rbac.authorization.k8s.io", "rolebindings", "list"),
			rbacRule("rbac.authorization.k8s.io", "roles", "patch", "update", "escalate"),
			rbacRule("", "secrets", "get")},
		"impersonate": {rbacRule("", "serviceaccounts", "impersonate"), rbacRule("", "users", "impersonate"),
			rbacRule("rbac.authorization.k8s.io", "roles", "patch")},
	}
	paths := []string{"KubeSeek-004/p001", "KubeSeek-006/p001", "KubeSeek-011/p001", "KubeSeek-012/p001"}
	for n, c := range special {
		clusters[n] = c.rules
	}
	names := make([]string, 0, len(clusters))
	for n := range clusters {
		names = append(names, n)
	}
	sort.Strings(names)
	reduced := map[string]bool{}
	seen := map[string]bool{}
	for _, cn := range names {
		oc := roleEditCluster(t, clusters[cn]...)
		if c, ok := special[cn]; ok {
			oc = roleEditClusterWith(t, c.kinds, c.extra, c.rules...)
		}
		for _, p := range paths {
			def, path, _ := strings.Cut(p, "/")
			on := outcomeOf(runBuiltinOpt(t, oc, def, path, Options{}))
			seen[on.values["path"][:1]] = true
			for sw, opt := range reductionSwitches {
				off := outcomeOf(runBuiltinOpt(t, oc, def, path, opt))
				for k, v := range off.values {
					if on.values[k] != v {
						t.Errorf("%s %s: %s changed by %s: off %s, on %s", cn, p, k, sw, v, on.values[k])
					}
				}
				if off.attempts != on.attempts {
					reduced[sw] = true
				}
				if testing.Verbose() && off.attempts != on.attempts || testing.Verbose() && sw == "all" {
					fmt.Printf("%-18s %-14s %-21s on %-40s %5d  off %5d\n", cn, p, sw, on.values["path"], on.attempts, off.attempts)
				}
			}
		}
	}
	t.Logf("verdicts seen: %v; reductions that changed attempts: %v", seen, reduced)
	// the cases must reach every verdict and engage the reductions that
	// change the search (row sharing changes what is cached only; shape-only
	// proposals act at a scale these clusters do not reach: the full-input
	// comparisons cover them)
	for _, v := range []string{"T", "F", "U"} {
		if !seen[v] {
			t.Errorf("no case ends %s", v)
		}
	}
	for _, sw := range []string{"field-reads", "query-gate"} {
		if !reduced[sw] {
			t.Errorf("no case engages %s", sw)
		}
	}
}
