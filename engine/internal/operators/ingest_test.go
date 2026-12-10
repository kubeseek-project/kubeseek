package operators

import (
	"os"
	"reflect"
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
)

// ingestExample is written by the collector's ingest package
// (collector/pkg/ingest, TestEngineInputsExample) from the same
// inputs this test names; the engine does not import the collector.
const ingestExample = "../../../contracts/examples/ingest/engine-inputs.json"

// nodeInputs holds node-derived inputs in the shapes the engine reads
// (components.process_arguments, cluster.anonymous_authentication and a
// Node's scenarioCapturedKubeletConfiguration). No collector produces them
// yet; the fixture fixes their meaning for the engine.
const nodeInputs = "testdata/node-inputs.json"

func readExample(t *testing.T, path string) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	v, err := wire.Decode(raw, wire.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	ex, _ := v.(map[string]any)
	return ex
}

// The collector's captured kube-apiserver options (mirror Pod spec) carry
// the intended meaning to the engine: the authorizer chain, an explicit
// --anonymous-auth, its default when no authentication configuration is
// referenced, and no decision when one is.
func TestEngineReadsIngestOutputs(t *testing.T) {
	cases, _ := readExample(t, ingestExample)["apiserver"].(map[string]any)
	envOf := func(key string) *facts.Env {
		c, ok := cases[key].(map[string]any)
		if !ok {
			t.Fatalf("example has no apiserver case %s", key)
		}
		value, _ := wire.Clone(c["component_options"]).(map[string]any)
		oc := apiserverOptionsContext(t, value)
		return &facts.Env{Ctx: oc, Index: facts.IndexOf(oc)}
	}
	env := envOf("authorization_mode")
	if m, ok := computeAuthorizationModes(env.Ctx); !ok || !reflect.DeepEqual(m, []string{"Node", "RBAC"}) {
		t.Fatalf("modes: %v %v", m, ok)
	}
	if s, ev := facts.AnonymousState(env); s != "ENABLED" {
		t.Fatalf("flag absent, no authentication configuration: default enabled, got %s %s", s, ev)
	}
	if s, _ := facts.AnonymousState(envOf("anonymous_auth_false")); s != "DISABLED" {
		t.Fatalf("explicit flag: %s", s)
	}
	if s, _ := facts.AnonymousState(envOf("authentication_config")); s != "UNRESOLVED" {
		t.Fatalf("unread authentication configuration: %s", s)
	}
}

// Node-derived inputs: the API server's authorizer chain and anonymous
// authentication from the running process command line (PROCESS_CMDLINE),
// and a node's kubelet settings from its config file and flags.
func TestEngineReadsNodeInputs(t *testing.T) {
	ex := readExample(t, nodeInputs)
	cases, _ := ex["apiserver"].(map[string]any)
	envOf := func(key string) *facts.Env {
		c, ok := cases[key].(map[string]any)
		if !ok {
			t.Fatalf("fixture has no apiserver case %s", key)
		}
		oc := apiserverOptionsContext(t, nil)
		oc.Snapshot.Doc["datasets"] = map[string]any{
			"components.process_arguments":     c["process_arguments"],
			"cluster.anonymous_authentication": c["anonymous_authentication"],
		}
		return &facts.Env{Ctx: oc, Index: facts.IndexOf(oc)}
	}
	env := envOf("authorization_mode")
	if m, ok := computeAuthorizationModes(env.Ctx); !ok || !reflect.DeepEqual(m, []string{"Node", "RBAC"}) {
		t.Fatalf("modes: %v %v", m, ok)
	}
	if s, ev := facts.AnonymousState(env); s != "ENABLED" {
		t.Fatalf("flag absent, no authentication configuration: default enabled, got %s %s", s, ev)
	}
	if s, _ := facts.AnonymousState(envOf("anonymous_auth_false")); s != "DISABLED" {
		t.Fatalf("explicit flag: %s", s)
	}
	if s, _ := facts.AnonymousState(envOf("authentication_config")); s != "UNRESOLVED" {
		t.Fatalf("unread authentication configuration: %s", s)
	}

	kc, _ := ex["kubelet_configuration"].(map[string]any)
	r := &observation.Resource{Supplement: &observation.SupplementItem{Fields: map[string]any{
		"scenarioCapturedKubeletConfiguration": kc}}}
	if v := kubeletConfigSetting(r, "authentication.anonymous.enabled"); v != false {
		t.Fatalf("kubelet anonymous: %v", v)
	}
	if v := kubeletConfigSetting(r, "staticPodPath"); v != "" {
		t.Fatalf("kubelet staticPodPath: %v", v)
	}
	if v := kubeletConfigSetting(r, "enableDebuggingHandlers"); v != nil {
		t.Fatalf("an absent key is not a value: %v", v)
	}
}
