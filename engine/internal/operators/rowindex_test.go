package operators

import (
	"sort"
	"testing"

	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
)

// The principal-to-row index matches rules like Authorize: a
// RoleBinding only in its namespace, a ClusterRoleBinding everywhere,
// resourceNames restricting names.
func TestRowGrantIndex(t *testing.T) {
	sa := row("ServiceAccount", "app", "web", map[string]any{})
	editor := row("Role", "app", "editor", map[string]any{"rules": []any{rule([]any{"apps"}, []any{"deployments"}, []any{"patch"})}})
	rb := row("RoleBinding", "app", "editor", map[string]any{
		"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "editor"},
		"subjects": []any{map[string]any{"kind": "ServiceAccount", "name": "web", "namespace": "app"}}})
	named := row("ClusterRole", "", "one", map[string]any{"rules": []any{rule([]any{"apps"}, []any{"deployments"}, []any{"patch"}, "keep")}})
	crb := row("ClusterRoleBinding", "", "one", map[string]any{
		"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "one"},
		"subjects": []any{map[string]any{"kind": "Group", "name": "ops"}}})
	oc := classContext(t, true, nil, sa, editor, rb, named, crb)
	req := func(ns, name string) Request {
		return Request{Verb: "patch", APIGroup: "apps", Resource: "deployments", Namespace: ns, Name: name}
	}
	rows := [][]Request{{req("app", "a")}, {req("other", "b")}, {req("other", "keep")}}
	idx, ok := RowGrantIndex(oc, facts.Observed(oc), rows)
	if !ok {
		t.Fatal("complete view must give an index")
	}
	got := func(p string) []int { s := append([]int(nil), idx[p]...); sort.Ints(s); return s }
	if g := got("SA:app/web"); len(g) != 1 || g[0] != 0 {
		t.Errorf("RoleBinding in app grants row 0 only: %v", g)
	}
	if g := got("G:ops"); len(g) != 1 || g[0] != 2 {
		t.Errorf("resourceNames keep grants row 2 only: %v", g)
	}
	web := Subject{User: "system:serviceaccount:app:web", SANS: "app", SAName: "web"}
	for j, r := range rows {
		allowed := ViewOf(oc, facts.Observed(oc)).Authorize(web, r[0]) != nil
		inIdx := false
		for _, p := range SubjectPrincipals(web) {
			for _, k := range idx[p] {
				if k == j {
					inIdx = true
				}
			}
		}
		if allowed != inIdx {
			t.Errorf("row %d: Authorize %v, index %v", j, allowed, inIdx)
		}
	}
	// a row's principals do not depend on the other rows, so the
	// engine may index rows one set at a time and reuse each row's part
	for j := range rows {
		one, ok := RowGrantIndex(oc, facts.Observed(oc), rows[j:j+1])
		if !ok {
			t.Fatal("complete view must give an index")
		}
		for _, p := range []string{"SA:app/web", "G:ops"} {
			inAll := false
			for _, k := range idx[p] {
				inAll = inAll || k == j
			}
			if inOne := len(one[p]) == 1 && one[p][0] == 0; inOne != inAll {
				t.Errorf("row %d principal %s: alone %v, in the set %v", j, p, inOne, inAll)
			}
		}
	}
}
