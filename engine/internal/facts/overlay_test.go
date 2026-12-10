package facts

import (
	"fmt"
	"slices"
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

// roleInventory is a context whose Role and ClusterRole collections are
// complete (rbac_roles rows are then complete unless a change is not known).
func roleInventory(t *testing.T, items ...any) *observation.Context {
	t.Helper()
	counts := map[string]int64{}
	for _, it := range items {
		counts[it.(map[string]any)["kind"].(string)]++
	}
	cols := map[string]any{}
	for _, k := range []string{"Role", "ClusterRole", "RoleBinding", "ClusterRoleBinding"} {
		cols["K8S::rbac.authorization.k8s.io::"+k] = map[string]any{"status": "COMPLETE", "count": wire.NewInt(counts[k]), "reason": nil}
	}
	doc := map[string]any{"format": "kubeseek.snapshot.v1", "snapshot_id": "s", "cluster_id": "c", "collected_at": "x",
		"sources": map[string]any{}, "resources": map[string]any{}, "datasets": map[string]any{},
		"inventory": map[string]any{"collections": cols, "resources": items}}
	if _, err := wire.Seal(doc); err != nil {
		t.Fatal(err)
	}
	snap, err := observation.ParseSnapshot(doc)
	if err != nil {
		t.Fatal(err)
	}
	return &observation.Context{Snapshot: snap, SnapshotSHA: snap.SHA256, ContextSHA: snap.SHA256}
}

// facts.rbac_roles over a hypothetical state is the observed rows
// with the state's overlay applied: the same rows, in the same order, with
// the same completeness as building the state's rows anew, for every kind
// of role change and for changes that cannot be applied.
func TestRBACRolesOverlayMatchesFullRows(t *testing.T) {
	rule := func(res string) []any {
		return []any{map[string]any{"apiGroups": []any{""}, "resources": []any{res}, "verbs": []any{"get"}}}
	}
	var items []any
	for i := 0; i < 4; i++ {
		items = append(items, rbacObj("Role", "app", fmt.Sprintf("r%d", i), map[string]any{"rules": rule("configmaps")}),
			rbacObj("ClusterRole", "", fmt.Sprintf("c%d", i), map[string]any{"rules": rule("pods")}),
			rbacObj("RoleBinding", "app", fmt.Sprintf("b%d", i), map[string]any{"roleRef": map[string]any{"kind": "Role", "name": fmt.Sprintf("r%d", i)},
				"subjects": []any{map[string]any{"kind": "ServiceAccount", "name": fmt.Sprintf("sa%d", i)}}}))
	}
	oc := roleInventory(t, items...)
	ix := IndexOf(oc)
	observed := Observed(oc)
	req := func(verb, res, ns, name string, body map[string]any) map[string]any {
		r := map[string]any{"verb": verb, "api_group": "rbac.authorization.k8s.io", "resource": res, "namespace": ns, "name": name}
		if body != nil {
			r["body"] = body
		}
		return r
	}
	newRole := func(ns, name string) map[string]any {
		return map[string]any{"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role",
			"metadata": map[string]any{"name": name, "namespace": ns}, "rules": rule("secrets")}
	}
	cases := []struct {
		name string
		reqs [][]map[string]any // one Derive per element (a chain of states)
	}{
		{"patch observed", [][]map[string]any{{req("patch", "roles", "app", "r1", map[string]any{"rules": rule("secrets")})}}},
		{"update observed cluster role", [][]map[string]any{{req("update", "clusterroles", "", "c2",
			map[string]any{"kind": "ClusterRole", "metadata": map[string]any{"name": "c2", "labels": map[string]any{"a": "b"}}, "rules": rule("nodes")})}}},
		{"create new", [][]map[string]any{{req("create", "roles", "app", "zz", newRole("app", "zz")), req("create", "roles", "app", "aa", newRole("app", "aa"))}}},
		{"delete observed", [][]map[string]any{{req("delete", "clusterroles", "", "c0", nil)}}},
		{"delete then create observed", [][]map[string]any{{req("delete", "roles", "app", "r2", nil)}, {req("create", "roles", "app", "r2", newRole("app", "r2"))}}},
		{"patch then patch", [][]map[string]any{{req("patch", "roles", "app", "r0", map[string]any{"rules": rule("secrets")})},
			{req("patch", "roles", "app", "r0", map[string]any{"metadata": map[string]any{"labels": map[string]any{"x": "y"}}})}}},
		{"patch of an absent role", [][]map[string]any{{req("patch", "roles", "app", "missing", map[string]any{"rules": rule("secrets")})}}},
		{"unresolved request", [][]map[string]any{{req("patch", "roles", "app", "r1", map[string]any{"rules": map[string]any{"$unresolved": "x"}})}}},
		{"unresolved other request", [][]map[string]any{{{"verb": "create", "resource": "pods", "namespace": "app", "body": map[string]any{"$unresolved": "x"}}}}},
		{"other resources only", [][]map[string]any{{{"verb": "create", "resource": "pods", "namespace": "app", "name": "p"}}}},
		{"create binding", [][]map[string]any{{req("create", "rolebindings", "app", "nb", map[string]any{"metadata": map[string]any{"name": "nb", "namespace": "app"},
			"roleRef": map[string]any{"kind": "Role", "name": "r0"}, "subjects": []any{map[string]any{"kind": "ServiceAccount", "name": "x"}}})}}},
	}
	// every source that offers an overlay is checked here: a producer that
	// starts reading the state must change its overlay with it
	sources := []string{"facts.rbac_memberships", "facts.rbac_roles"}
	for name := range overlays {
		if !slices.Contains(sources, name) {
			t.Fatalf("overlay of %s is not checked against its producer", name)
		}
	}
	// a hint-free producer gives the same rows whatever the hints
	hinted := map[string]any{"subject.resource_ref": map[string]any{"kind": "ServiceAccount", "namespace": "app", "name": "sa1"},
		"resource_ref": map[string]any{"kind": "Role", "namespace": "app", "name": "r1"}, "$inputs.changed_subject": map[string]any{"name": "sa1"}}
	for name := range hintFree {
		a := Produce(&Env{Ctx: oc, Index: ix, State: observed, Hints: map[string]any{}}, name)
		b := Produce(&Env{Ctx: oc, Index: ix, State: observed, Hints: hinted}, name)
		if !wire.Equal(rowsAny(a.Rows), rowsAny(b.Rows)) || a.Complete != b.Complete {
			t.Fatalf("%s reads its hints", name)
		}
	}
	for _, src := range sources {
		obsRows := Produce(&Env{Ctx: oc, Index: ix, State: observed}, src)
		if !obsRows.Complete || len(obsRows.Rows) != 8 && len(obsRows.Rows) != 4 {
			t.Fatalf("%s observed rows: %+v", src, obsRows)
		}
		for _, tc := range cases {
			st := observed
			for i, r := range tc.reqs {
				st = st.Derive(fmt.Sprintf("s%d", i), r)
			}
			env := &Env{Ctx: oc, Index: ix, State: st}
			full := Produce(env, src)
			ov, ok := ProduceOverlay(env, src)
			if !ok {
				t.Fatalf("%s %s: no overlay", src, tc.name)
			}
			got := ov.Merge(obsRows.Rows)
			if !wire.Equal(rowsAny(got), rowsAny(full.Rows)) {
				t.Fatalf("%s %s: rows differ\n got  %v\n full %v", src, tc.name, got, full.Rows)
			}
			if ov.Complete != full.Complete || ov.Status != full.Status || ov.Reason != full.Reason {
				t.Fatalf("%s %s: completeness %v %q %q, full %v %q %q", src, tc.name, ov.Complete, ov.Status, ov.Reason, full.Complete, full.Status, full.Reason)
			}
		}
		if _, ok := ProduceOverlay(&Env{Ctx: oc, Index: ix, State: observed}, src); ok {
			t.Fatalf("%s: the observed state has no overlay", src)
		}
	}
}

func rowsAny(rows []map[string]any) []any {
	out := make([]any, len(rows))
	for i, r := range rows {
		out[i] = r
	}
	return out
}
