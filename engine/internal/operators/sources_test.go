package operators

import (
	"testing"

	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
)

// Observed conflict (block_on_observed_conflict): a setting observed in
// the running process (process arguments) and in the mirror Pod spec it was
// started from is used only when both agree; a sourced value is used only in
// state PRESENT.
func TestSettingSourcesMustAgree(t *testing.T) {
	withArgs := func(captured map[string]any, mode any, enabled any) *facts.Env {
		oc := apiserverOptionsContext(t, captured)
		vals := map[string]any{}
		if mode != nil {
			vals["authorization-mode"] = mode
		}
		oc.Snapshot.Doc["datasets"] = map[string]any{
			"components.process_arguments": map[string]any{"items": []any{map[string]any{
				"labels": map[string]any{"component": "kube-apiserver"}, "resolution": map[string]any{"status": "resolved"}, "values": vals}}},
			"cluster.anonymous_authentication": map[string]any{"items": []any{map[string]any{
				"labels": map[string]any{"component": "kube-apiserver"}, "resolution": map[string]any{"status": "resolved"}, "enabled": enabled}}},
		}
		return &facts.Env{Ctx: oc, Index: facts.IndexOf(oc)}
	}
	captured := func(anon string) map[string]any {
		v := apiserverValue("ABSENT_IN_API", map[string]any{"anonymous-auth": anon}, map[string]any{"anonymous-auth": false})
		v["authentication_config_reference_state"] = "ABSENT_IN_API"
		return v
	}
	cmdline := func(v any) map[string]any {
		return map[string]any{"state": "PRESENT", "value": v, "source": "PROCESS_CMDLINE"}
	}

	// agreeing sources: Node,RBAC and anonymous disabled
	env := withArgs(captured("PRESENT"), cmdline("Node,RBAC"), cmdline(false))
	if m, ok := computeAuthorizationModes(env.Ctx); !ok || len(m) != 2 {
		t.Fatalf("agreeing modes: %v %v", m, ok)
	}
	if s, ev := facts.AnonymousState(env); s != "DISABLED" {
		t.Fatalf("agreeing anonymous: %s %s", s, ev)
	}
	// the legacy bare value is the same setting
	env = withArgs(captured("PRESENT"), "Node,RBAC", false)
	if _, ok := computeAuthorizationModes(env.Ctx); !ok {
		t.Fatal("legacy bare value must be read")
	}
	// the process runs another chain than its manifest declares
	env = withArgs(captured("PRESENT"), cmdline("AlwaysAllow"), cmdline(false))
	if m, ok := computeAuthorizationModes(env.Ctx); ok {
		t.Fatalf("conflicting modes decided: %v", m)
	}
	// the process disables anonymous access; the spec leaves the default
	// (enabled, no authentication configuration)
	env = withArgs(captured("ABSENT_IN_API"), cmdline("Node,RBAC"), cmdline(false))
	if s, ev := facts.AnonymousState(env); s != "UNRESOLVED" || ev != "anonymous_auth_sources_conflict" {
		t.Fatalf("conflicting anonymous: %s %s", s, ev)
	}
	// a value the collector marks CONFLICT or NOT_OBSERVED is not used
	conflict := map[string]any{"state": "CONFLICT", "source": "PROCESS_CMDLINE"}
	env = withArgs(nil, conflict, conflict)
	if _, ok := computeAuthorizationModes(env.Ctx); ok {
		t.Fatal("CONFLICT mode decided")
	}
	if s, _ := facts.AnonymousState(env); s != "UNRESOLVED" {
		t.Fatalf("CONFLICT anonymous: %s", s)
	}
}
