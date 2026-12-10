package operators

import (
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
)

// tokenVolume is a projected volume with a ServiceAccount token source.
func tokenVolume(name string) map[string]any {
	return map[string]any{"name": name, "projected": map[string]any{"sources": []any{
		map[string]any{"serviceAccountToken": map[string]any{"expirationSeconds": wire.NewInt(3607), "path": "token"}},
		map[string]any{"configMap": map[string]any{"name": "kube-root-ca.crt"}}}}}
}

// tokenContext: Deployment web (ReplicaSet web-1) runs Pod web-1-a with
// the admission plugin's token volume; the bare Pods differ in how
// automount is set and which token volumes they carry.
func tokenContext(t *testing.T) *observation.Context {
	t.Helper()
	owned := func(r map[string]any, kind, name string) map[string]any {
		r["owner_references"] = []any{map[string]any{"apiVersion": "apps/v1", "kind": kind, "name": name,
			"uid": kind + "-app-" + name, "controller": true}}
		return r
	}
	apps := func(r map[string]any) map[string]any {
		r["api_version"] = "apps/v1"
		return r
	}
	pod := func(name, sa string, spec map[string]any) map[string]any {
		spec["nodeName"], spec["serviceAccountName"] = "n1", sa
		spec["containers"] = []any{map[string]any{"name": "c"}}
		return row("Pod", "app", name, map[string]any{"spec": spec})
	}
	auto := tokenVolume("kube-api-access-x7k2p")
	return objectsContext(t, []string{"Pod", "ServiceAccount", "Deployment", "ReplicaSet"},
		row("ServiceAccount", "app", "web", map[string]any{}),
		row("ServiceAccount", "app", "explicit", map[string]any{"automountServiceAccountToken": true}),
		apps(row("Deployment", "app", "web", map[string]any{})),
		owned(apps(row("ReplicaSet", "app", "web-1", map[string]any{})), "Deployment", "web"),
		owned(pod("web-1-a", "web", map[string]any{"volumes": []any{auto}}), "ReplicaSet", "web-1"),
		pod("pinned", "web", map[string]any{"automountServiceAccountToken": true, "volumes": []any{auto}}),
		pod("by-sa", "explicit", map[string]any{"volumes": []any{auto}}),
		pod("declared", "web", map[string]any{"automountServiceAccountToken": false, "volumes": []any{tokenVolume("my-token")}}),
		pod("both", "web", map[string]any{"volumes": []any{auto, tokenVolume("extra-token")}}),
	)
}

// podIdentity is the entry identity of a Pod's ServiceAccount token.
func podIdentity(oc *observation.Context, pod, sa, evidence, state string, obtained bool) map[string]any {
	ix := facts.IndexOf(oc)
	auth := map[string]any{"kind": "SERVICEACCOUNT_TOKEN", "evidence": evidence, "state": state,
		"source_pod_ref": ix.Find("Pod", "app", pod).Ref.Wire()}
	if obtained {
		auth["obtained"] = true
	}
	return facts.ServiceAccountIdentity("c", "app", sa, ix.Find("ServiceAccount", "app", sa), auth)
}

// Fix points, TOKEN_EXPOSURE: a usable identity whose token the
// admission plugin mounted into a Pod rests on automount. Turning it off in
// the Pod template owner cuts it; so does turning it off in the
// ServiceAccount while the Pod spec leaves the field unset.
func TestTokenExposureFixPoints(t *testing.T) {
	oc := tokenContext(t)
	env := testEnv{oc}
	usable := func(pod, sa string) *evaluate.Result {
		id := podIdentity(oc, pod, sa, "projected_serviceaccount_token_volume", "OBSERVED", false)
		return Call(env, "identity.usable", map[string]any{"actor": id, "subject": id})
	}
	byKey := func(r *evaluate.Result) map[string]*evaluate.Enabler {
		out := map[string]*evaluate.Enabler{}
		for _, e := range r.EnablerList() {
			out[e.Key] = e
		}
		return out
	}

	r := usable("web-1-a", "web")
	ens := byKey(r)
	if r.Value != evaluate.True || len(ens) != 2 {
		t.Fatalf("automounted: %s %s %v", r.Value.Letter(), r.Reason, enablerKeys(r))
	}
	own, sa := ens["TOKEN_EXPOSURE|Deployment/app/web"], ens["TOKEN_EXPOSURE|ServiceAccount/app/web"]
	if own == nil || sa == nil {
		t.Fatalf("keys: %v", enablerKeys(r))
	}
	if own.Kind != "TOKEN_EXPOSURE" || own.Fix != "disable_automount" || str(own.Objects[0]["kind"]) != "Deployment" ||
		str(sa.Objects[0]["kind"]) != "ServiceAccount" || sa.Fix != "disable_automount" {
		t.Fatalf("enablers: %+v / %+v", own, sa)
	}
	d := own.Detail
	if d["volume"] != "kube-api-access-x7k2p" || d["governed_by"] != "default" || d["pod_spec_value"] != nil ||
		d["service_account_value"] != nil || str(refOf(d["pod"])["name"]) != "web-1-a" || str(refOf(d["service_account"])["name"]) != "web" {
		t.Fatalf("detail: %v", d)
	}
	if own.Request != "token of Pod app/web-1-a (volume kube-api-access-x7k2p)" {
		t.Fatalf("request: %q", own.Request)
	}

	// the Pod spec sets true: only the template change works
	r = usable("pinned", "web")
	if ens := byKey(r); len(ens) != 1 || ens["TOKEN_EXPOSURE|Pod/app/pinned"] == nil ||
		ens["TOKEN_EXPOSURE|Pod/app/pinned"].Detail["governed_by"] != "pod_spec" || ens["TOKEN_EXPOSURE|Pod/app/pinned"].Detail["pod_spec_value"] != true {
		t.Fatalf("pod spec true: %v", enablerKeys(r))
	}
	// the ServiceAccount sets true: both changes work, the ServiceAccount governs
	r = usable("by-sa", "explicit")
	if ens := byKey(r); len(ens) != 2 || ens["TOKEN_EXPOSURE|ServiceAccount/app/explicit"].Detail["governed_by"] != "service_account" ||
		ens["TOKEN_EXPOSURE|ServiceAccount/app/explicit"].Detail["service_account_value"] != true {
		t.Fatalf("service account true: %v", enablerKeys(r))
	}
	// a token volume the Pod declares stays with automount off: no enabler
	for _, p := range []string{"declared", "both"} {
		if r := usable(p, "web"); r.Value != evaluate.True || len(r.EnablerList()) != 0 {
			t.Fatalf("%s: %s %v", p, r.Value.Letter(), enablerKeys(r))
		}
	}
	// a token Secret volume, an unresolved token and a credential captured
	// from another Pod are not the Pod's automounted entry token
	for name, id := range map[string]map[string]any{
		"secret volume": podIdentity(oc, "web-1-a", "web", "secret_volume_serviceaccount_token", "OBSERVED", false),
		"unresolved":    podIdentity(oc, "web-1-a", "web", "projected_serviceaccount_token_volume", "UNRESOLVED", false),
		"obtained":      podIdentity(oc, "web-1-a", "web", "projected_serviceaccount_token_volume", "OBSERVED", true),
	} {
		if e := tokenExposureEnablers(env, id["authentication"].(map[string]any)); e != nil {
			t.Errorf("%s: %v", name, e.List)
		}
	}
	// the graph node does not see enablers
	r = usable("web-1-a", "web")
	plain := r.Clone()
	plain.Enablers = nil
	if evaluate.NewGraph(false).Intern(r) != evaluate.NewGraph(false).Intern(plain) {
		t.Fatal("enablers changed the result node id")
	}
}
