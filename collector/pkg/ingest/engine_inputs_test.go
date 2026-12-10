package ingest

import (
	"bytes"
	"os"
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

// engineInputsExample is the contract example the engine's
// TestEngineReadsIngestOutputs (engine/internal/operators) reads. Rewrite it
// after an intended change with KUBESEEK_UPDATE_EXAMPLES=1.
const engineInputsExample = "../../../contracts/examples/ingest/engine-inputs.json"

func engineInputs() map[string]any {
	apiserver := map[string]any{}
	for key, cmd := range map[string]string{
		"authorization_mode":    "kube-apiserver --authorization-mode=Node,RBAC --secure-port=6443",
		"anonymous_auth_false":  "kube-apiserver --anonymous-auth=false",
		"authentication_config": "kube-apiserver --authentication-config=/etc/k/authn.yaml",
	} {
		_, args := SplitCmdline(cmd)
		apiserver[key] = map[string]any{
			"command":           cmd,
			"component_options": ComponentOptions(APIServer, "kube-apiserver", args, SourceMirrorPodSpec),
		}
	}
	return map[string]any{
		"format":    "kubeseek.example.ingest-engine-inputs.v2",
		"apiserver": apiserver,
	}
}

// TestEngineInputsExample keeps the shared example equal to what this
// package produces for the inputs named in engineInputs.
func TestEngineInputsExample(t *testing.T) {
	got, err := wire.Indented(wire.Clone(engineInputs()))
	if err != nil {
		t.Fatal(err)
	}
	got = append(got, '\n')
	if os.Getenv("KUBESEEK_UPDATE_EXAMPLES") == "1" {
		if err := os.WriteFile(engineInputsExample, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(engineInputsExample)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("%s differs from the ingest output; rerun with KUBESEEK_UPDATE_EXAMPLES=1 after an intended change", engineInputsExample)
	}
}
