package facts

import (
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

func secretContext(t *testing.T, secret map[string]any) *observation.Context {
	cols := map[string]any{}
	for _, k := range []string{"K8S::core::Pod", "K8S::core::ServiceAccount", "K8S::core::Secret"} {
		cols[k] = map[string]any{"status": "COMPLETE", "count": wire.NewInt(0), "reason": nil}
	}
	pod := obj("Pod", "app", "web-pod", map[string]any{"spec": map[string]any{"serviceAccountName": "web", "automountServiceAccountToken": false,
		"volumes":    []any{map[string]any{"name": "certs", "secret": map[string]any{"secretName": "certs"}}},
		"containers": []any{map[string]any{"name": "c", "volumeMounts": []any{map[string]any{"name": "certs", "mountPath": "/certs"}}}}}})
	rows := []any{pod, obj("ServiceAccount", "app", "web", map[string]any{}), obj("ServiceAccount", "app", "deployer", map[string]any{}),
		obj("ServiceAccount", "other", "admin", map[string]any{})}
	if secret != nil {
		rows = append(rows, obj("Secret", "app", "certs", secret))
	}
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

// Every observed ServiceAccount is a start candidate; one without
// an observed carrier enters from outside with unresolved usability; the
// controller-manager's controller ServiceAccounts are left out.
func TestCarrierlessServiceAccounts(t *testing.T) {
	oc := secretContext(t, map[string]any{"type": "kubernetes.io/tls"})
	env := &Env{Ctx: oc, Index: IndexOf(oc), State: Observed(oc)}
	feet, _, _ := Footholds(env)
	got := map[string]string{}
	for _, f := range CarrierlessServiceAccounts(env, feet) {
		ref := f.Operator["resource_ref"].(map[string]any)
		got[strOf(ref["namespace"])+"/"+strOf(ref["name"])] = strOf(get(f.Operator, "authentication", "state")) + "@" + strOf(f.Source["kind"])
	}
	// web-pod has automount disabled and mounts no token: web is carrierless too
	want := map[string]string{"app/web": "UNRESOLVED@EXTERNAL", "app/deployer": "UNRESOLVED@EXTERNAL", "other/admin": "UNRESOLVED@EXTERNAL"}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: got %q want %q", k, got[k], v)
		}
	}
}

// The observed Pods' rows are computed once per index and shared: a
// hypothetical state gets the same rows plus its own, and adding them does
// not change what the next state receives.
func TestObservedCredentialsShared(t *testing.T) {
	oc := secretContext(t, map[string]any{"projection": "metadata-only"})
	ix := IndexOf(oc)
	observedCredentialsCache.Delete(ix)
	base := credentials(&Env{Ctx: oc, Index: ix, State: Observed(oc)})
	hyp := Observed(oc).Derive("a", []map[string]any{{"verb": "create", "resource": "pods", "namespace": "app", "name": "x",
		"body": map[string]any{"metadata": map[string]any{"name": "x", "namespace": "app"},
			"spec": map[string]any{"serviceAccountName": "web", "containers": []any{map[string]any{"name": "c"}}}}}})
	h := credentials(&Env{Ctx: oc, Index: ix, State: hyp})
	if len(h.Rows) < len(base.Rows) || !wire.Equal(toWireRows(h.Rows[:len(base.Rows)]), toWireRows(base.Rows)) {
		t.Fatalf("a hypothetical state must start with the observed rows")
	}
	again := credentials(&Env{Ctx: oc, Index: ix, State: Observed(oc)})
	if len(again.Rows) != len(base.Rows) {
		t.Fatalf("rows of a hypothetical state leaked into the shared part: %d then %d", len(base.Rows), len(again.Rows))
	}
}

func toWireRows(rows []map[string]any) []any {
	out := make([]any, len(rows))
	for i, r := range rows {
		out[i] = r
	}
	return out
}

// A mounted Secret may be a ServiceAccount token Secret.
func TestSecretVolumeTokens(t *testing.T) {
	rows := func(secret map[string]any) map[string]string {
		oc := secretContext(t, secret)
		r := credentials(&Env{Ctx: oc, Index: IndexOf(oc), State: Observed(oc)})
		if !r.Complete {
			t.Fatalf("domain must stay complete: %s", r.Reason)
		}
		out := map[string]string{}
		for _, row := range r.Rows {
			auth := row["authentication"].(map[string]any)
			out[strOf(get(row, "subject_ref", "name"))] = strOf(auth["state"])
		}
		return out
	}
	// type not collected: every ServiceAccount of the Secret's namespace may
	// hold it, each undecided
	got := rows(map[string]any{"projection": "metadata-only"})
	if len(got) != 2 || got["web"] != "UNRESOLVED" || got["deployer"] != "UNRESOLVED" {
		t.Errorf("unknown type: %v", got)
	}
	// an observed non-token type carries no token
	if got := rows(map[string]any{"type": "kubernetes.io/tls"}); len(got) != 0 {
		t.Errorf("tls Secret: %v", got)
	}
	// a token Secret with its ServiceAccount annotation
	got = rows(map[string]any{"type": "kubernetes.io/service-account-token",
		"metadata": map[string]any{"annotations": map[string]any{"kubernetes.io/service-account.name": "deployer"}}})
	if len(got) != 1 || got["deployer"] != "OBSERVED" {
		t.Errorf("token Secret: %v", got)
	}
	// the volume's Secret does not exist: no token
	if got := rows(nil); len(got) != 0 {
		t.Errorf("missing Secret: %v", got)
	}
}
