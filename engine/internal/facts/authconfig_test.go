package facts

import (
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
)

// The AuthenticationConfiguration's anonymous
// section decides the API server's anonymous state; enabled only for health
// paths admits no API resource request.
func TestAuthenticationConfigurationAnonymous(t *testing.T) {
	state := func(anon map[string]any) (string, string) {
		ds := map[string]any{"cluster.authentication_configuration": map[string]any{"items": []any{map[string]any{
			"resolution": map[string]any{"status": "resolved"},
			"content":    map[string]any{"state": "PRESENT", "value": map[string]any{"kind": "AuthenticationConfiguration", "anonymous": anon}}}}}}
		oc := clusterContext(t, ds)
		return AnonymousState(&Env{Ctx: oc, Index: IndexOf(oc)})
	}
	if s, _ := state(map[string]any{"enabled": false}); s != "DISABLED" {
		t.Errorf("disabled: %s", s)
	}
	if s, _ := state(map[string]any{"enabled": true}); s != "ENABLED" {
		t.Errorf("enabled: %s", s)
	}
	if s, ev := state(map[string]any{"enabled": true, "conditions": []any{map[string]any{"path": "/livez"}, map[string]any{"path": "/readyz"}}}); s != "DISABLED" ||
		ev != "authentication_configuration_anonymous_health_paths_only" {
		t.Errorf("health paths only: %s %s", s, ev)
	}
	if s, _ := state(map[string]any{"enabled": true, "conditions": []any{map[string]any{"path": "/api/v1/namespaces"}}}); s != "UNRESOLVED" {
		t.Errorf("a resource path condition: %s", s)
	}
	oc := clusterContext(t, map[string]any{})
	if s, _ := AnonymousState(&Env{Ctx: oc, Index: IndexOf(oc)}); s != "UNRESOLVED" {
		t.Errorf("nothing collected: %s", s)
	}
}

// KubeSeek-014/p003: the collector leaves the anonymous flag unresolved,
// but the captured kube-apiserver options observe that neither --anonymous-auth
// nor an --authentication-config reference is on the command line: the
// flag's default (true) applies. An observed flag value decides; an
// authentication config reference leaves it to that file.
func TestAnonymousFromAPIServerOptions(t *testing.T) {
	state := func(states map[string]any, opts map[string]any, authRef string) (string, string) {
		ds := map[string]any{"cluster.anonymous_authentication": map[string]any{"items": []any{map[string]any{
			"resolution": map[string]any{"status": "unresolved"}}}}}
		api := map[string]any{"api_version": "v1", "kind": "Pod", "namespace": "kube-system", "name": "kube-apiserver-cp", "uid": "uid-api",
			"resource_version": "1", "id": "x", "type": "K8S::Pod", "properties": map[string]any{"spec": map[string]any{"nodeName": "cp"}},
			"source_refs": []any{"x"}, "snapshot_id": "s", "execution_verified": false, "labels": map[string]any{}, "owner_references": []any{},
			"observation_status": "KNOWN"}
		oc := clusterContext(t, ds, api)
		for _, r := range oc.Snapshot.Resources {
			f := apiserverOptions(states, opts)
			f["scenarioCapturedComponentOptions"].(map[string]any)["value"].(map[string]any)["authentication_config_reference_state"] = authRef
			r.Supplement = &observation.SupplementItem{Ref: r.Ref, Fields: f}
		}
		return AnonymousState(&Env{Ctx: oc, Index: IndexOf(oc)})
	}
	absent := map[string]any{"anonymous-auth": "ABSENT_IN_API"}
	if s, ev := state(absent, nil, "ABSENT_IN_API"); s != "ENABLED" || ev != "apiserver_anonymous_auth_default_true" {
		t.Errorf("flag and config absent: %s %s", s, ev)
	}
	if s, _ := state(absent, nil, "PRESENT"); s != "UNRESOLVED" {
		t.Errorf("an authentication config reference governs: %s", s)
	}
	if s, _ := state(map[string]any{"anonymous-auth": "PRESENT"}, map[string]any{"anonymous-auth": "false"}, "ABSENT_IN_API"); s != "DISABLED" {
		t.Errorf("--anonymous-auth=false: %s", s)
	}
}
