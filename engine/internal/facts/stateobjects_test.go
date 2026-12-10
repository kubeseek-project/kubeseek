package facts

import (
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

// stateContext: one node, one namespace and no Pods, every kind collected.
func stateContext(t *testing.T) *observation.Context {
	t.Helper()
	cols := map[string]any{}
	for _, k := range []string{"Node", "Namespace", "Pod", "ServiceAccount", "Role", "ClusterRole", "RoleBinding", "ClusterRoleBinding"} {
		cols["K8S::core::"+k] = map[string]any{"status": "COMPLETE", "count": wire.NewInt(0), "reason": nil}
	}
	row := func(kind, ns, name string) map[string]any {
		return map[string]any{"api_version": "v1", "kind": kind, "namespace": ns, "name": name, "uid": "uid-" + name,
			"resource_version": "1", "id": "id-" + name, "type": "K8S::" + kind, "properties": map[string]any{},
			"source_refs": []any{"x"}, "snapshot_id": "s", "execution_verified": false, "labels": map[string]any{},
			"owner_references": []any{}, "observation_status": "KNOWN"}
	}
	doc := map[string]any{"format": "kubeseek.snapshot.v1", "snapshot_id": "s", "cluster_id": "c", "collected_at": "x",
		"sources": map[string]any{}, "resources": map[string]any{}, "datasets": map[string]any{},
		"inventory": map[string]any{"collections": cols, "resources": []any{row("Node", "", "n1"), row("Namespace", "", "app"), row("ServiceAccount", "app", "sa1")}}}
	if _, err := wire.Seal(doc); err != nil {
		t.Fatal(err)
	}
	snap, err := observation.ParseSnapshot(doc)
	if err != nil {
		t.Fatal(err)
	}
	return &observation.Context{Snapshot: snap, SnapshotSHA: snap.SHA256, ContextSHA: snap.SHA256}
}

// The Pod a created Deployment runs is an execution of the state, and
// exec proposals target it; looking its reference up in the observed
// inventory only would leave the proposal domain empty and complete (a
// false F for chains that act on what they created).
func TestCreatedPodIsExecTarget(t *testing.T) {
	oc := stateContext(t)
	tmpl := map[string]any{"spec": map[string]any{"serviceAccountName": "sa1", "containers": []any{
		map[string]any{"name": "c1", "image": "i"}, map[string]any{"name": "c2", "image": "i"}}}}
	req := map[string]any{"verb": "create", "api_group": "apps", "resource": "deployments", "namespace": "app", "name": "w",
		"body": map[string]any{"apiVersion": "apps/v1", "kind": "Deployment", "metadata": map[string]any{"name": "w", "namespace": "app"},
			"spec": map[string]any{"template": tmpl}}}
	req["fingerprint"] = wire.MustDigest(req)
	st := Observed(oc).Derive("t", []map[string]any{req})
	env := &Env{Ctx: oc, Index: IndexOf(oc), State: st}

	ex := Produce(env, "facts.executions")
	if !ex.Complete || len(ex.Rows) != 2 {
		t.Fatalf("created Pod's containers must be executions of the state: complete=%v rows=%d", ex.Complete, len(ex.Rows))
	}
	target, _ := ex.Rows[0]["pod_ref"].(map[string]any)
	if ex.Rows[0]["attacker_defined"] != true || ex.Rows[0]["hypothetical"] != true {
		t.Fatal("a created execution is attacker-defined and hypothetical")
	}
	r := execInPod(env, target)
	if !r.Complete || len(r.Rows) != 2 {
		t.Fatalf("exec proposals for the created Pod: complete=%v rows=%d", r.Complete, len(r.Rows))
	}
	// the observed state has no such Pod: empty and complete (Pods collected)
	obs := &Env{Ctx: oc, Index: IndexOf(oc), State: Observed(oc)}
	if r := execInPod(obs, target); !r.Complete || len(r.Rows) != 0 {
		t.Fatal("observed state: no target")
	}
	if r := Produce(obs, "facts.executions"); len(r.Rows) != 0 {
		t.Fatal("observed state: no executions")
	}
	// an unmodeled request leaves the domain incomplete instead of empty
	bad := Observed(oc).Derive("t", []map[string]any{{"verb": "patch", "resource": "deployments", "namespace": "app", "name": "nope", "body": map[string]any{}}})
	if r := execInPod(&Env{Ctx: oc, Index: IndexOf(oc), State: bad}, map[string]any{"kind": "Pod", "namespace": "app", "name": "x"}); r.Complete {
		t.Fatal("unmodeled state: unknown target domain")
	}
}

// A template change may also switch the template to another
// ServiceAccount of the namespace; the Pods it starts then run as that one.
func TestTemplateChangeSwitchesServiceAccount(t *testing.T) {
	dep := obj("Deployment", "app", "web", map[string]any{"spec": map[string]any{"replicas": wire.NewInt(1),
		"template": map[string]any{"spec": map[string]any{"serviceAccountName": "sa1", "containers": []any{map[string]any{"name": "c"}}}}}})
	dep["api_version"] = "apps/v1"
	oc := clusterContext(t, map[string]any{}, obj("Node", "", "n1", map[string]any{}), dep,
		obj("ServiceAccount", "app", "sa1", map[string]any{}), obj("ServiceAccount", "app", "sa2", map[string]any{}))
	env := &Env{Ctx: oc, Index: IndexOf(oc), State: Observed(oc)}
	res := modifyWorkloadTemplate(env, map[string]any{"kind": "Deployment", "namespace": "app", "name": "web", "uid": "uid-web"})
	if !res.Complete || len(res.Rows) != 4 {
		t.Fatalf("keep sa1 (patch, update) and switch to sa2 (patch, update): %d rows", len(res.Rows))
	}
	var sw map[string]any
	for _, r := range res.Rows {
		if get(r, "serviceaccount_ref", "name") == "sa2" && r["verb"] == "patch" {
			sw = r
		}
	}
	if sw == nil {
		t.Fatal("no switch to sa2")
	}
	req := map[string]any{"verb": "patch", "api_group": "apps", "resource": "deployments", "namespace": "app", "name": "web",
		"patch_type": sw["patch_type"], "body": sw["body"]}
	req["fingerprint"] = wire.MustDigest(req)
	st := Observed(oc).Derive("t", []map[string]any{req})
	rows := executionCandidates(&Env{Ctx: oc, Index: IndexOf(oc), State: st}).Rows
	if len(rows) != 1 || get(rows[0], "serviceaccount_ref", "name") != "sa2" {
		t.Fatalf("the replaced Pods run as sa2: %v", rows)
	}
}

// KubeSeek-010: a template change may mount an existing Secret of the
// namespace. Secrets whose type is not observed give one variant (they may
// hold any ServiceAccount's token alike), an observed non-token Secret none;
// the changed Pods then hold every possible holder's token, UNRESOLVED.
func TestTemplateChangeMountsSecret(t *testing.T) {
	dep := obj("Deployment", "app", "web", map[string]any{"spec": map[string]any{"replicas": wire.NewInt(1),
		"template": map[string]any{"spec": map[string]any{"serviceAccountName": "sa1", "containers": []any{map[string]any{"name": "c"}}}}}})
	dep["api_version"] = "apps/v1"
	oc := clusterContext(t, map[string]any{}, obj("Node", "", "n1", map[string]any{}), dep,
		obj("ServiceAccount", "app", "sa1", map[string]any{}), obj("ServiceAccount", "app", "sa2", map[string]any{}),
		obj("Secret", "app", "a-unknown", map[string]any{}), obj("Secret", "app", "b-unknown", map[string]any{}),
		obj("Secret", "app", "tls", map[string]any{"type": "kubernetes.io/tls"}))
	env := &Env{Ctx: oc, Index: IndexOf(oc), State: Observed(oc)}
	if got := tokenSecretVariants(env, "app"); len(got) != 1 || got[0] != "a-unknown" {
		t.Fatalf("one variant for the unobserved-type Secrets: %v", got)
	}
	res := modifyWorkloadTemplate(env, map[string]any{"kind": "Deployment", "namespace": "app", "name": "web", "uid": "uid-web"})
	var mounted map[string]any
	for _, r := range res.Rows {
		if r["mounted_secret"] == "a-unknown" && r["verb"] == "patch" {
			mounted = r
		}
	}
	if !res.Complete || len(res.Rows) != 6 || mounted == nil {
		t.Fatalf("keep sa1, switch to sa2, mount a-unknown (patch and update each): %d rows", len(res.Rows))
	}
	req := map[string]any{"verb": "patch", "api_group": "apps", "resource": "deployments", "namespace": "app", "name": "web",
		"patch_type": mounted["patch_type"], "body": mounted["body"]}
	req["fingerprint"] = wire.MustDigest(req)
	after := &Env{Ctx: oc, Index: IndexOf(oc), State: Observed(oc).Derive("t", []map[string]any{req})}
	holders := map[string]string{}
	for _, r := range Produce(after, "facts.credentials").Rows {
		if get(r, "authentication", "evidence") == "secret_volume_serviceaccount_token" {
			holders[strOf(get(r, "subject_ref", "name"))] = strOf(get(r, "authentication", "state"))
		}
	}
	if len(holders) != 2 || holders["sa1"] != "UNRESOLVED" || holders["sa2"] != "UNRESOLVED" {
		t.Fatalf("the mounted Secret's possible holders: %v", holders)
	}
}

// A Role and a ServiceAccount created earlier in the lineage are found
// by the generators that take them as targets.
func TestCreatedObjectsAreTargets(t *testing.T) {
	oc := stateContext(t)
	role := map[string]any{"verb": "create", "api_group": "rbac.authorization.k8s.io", "resource": "roles", "namespace": "app", "name": "r",
		"body": map[string]any{"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role", "metadata": map[string]any{"name": "r", "namespace": "app"},
			"rules": []any{map[string]any{"apiGroups": []any{""}, "resources": []any{"secrets"}, "verbs": []any{"get"}}}}}
	sa := map[string]any{"verb": "create", "api_group": "", "resource": "serviceaccounts", "namespace": "app", "name": "sa2",
		"body": map[string]any{"apiVersion": "v1", "kind": "ServiceAccount", "metadata": map[string]any{"name": "sa2", "namespace": "app"}}}
	st := Observed(oc).Derive("t", []map[string]any{role, sa})
	env := &Env{Ctx: oc, Index: IndexOf(oc), State: st}
	if o, _ := findInState(env, map[string]any{"kind": "Role", "namespace": "app", "name": "r"}); o == nil || o.Row["hypothetical"] != true {
		t.Fatal("created Role")
	}
	if r := issueSAToken(env, map[string]any{"kind": "ServiceAccount", "namespace": "app", "name": "sa2"}); !r.Complete || len(r.Rows) != 1 {
		t.Fatal("TokenRequest for a created ServiceAccount")
	}
	// a reference with a UID names an observed object only
	if o, known := findInState(env, map[string]any{"kind": "Role", "namespace": "app", "name": "r", "uid": "other"}); o != nil || !known {
		t.Fatal("a UID reference does not match a created object")
	}
}
