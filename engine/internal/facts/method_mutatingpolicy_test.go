package facts

import (
	"strings"
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
)

// The attacker's MutatingAdmissionPolicy uses the group version the API
// server serves and injects every field of the container and volume.
func TestMutatingPolicyBody(t *testing.T) {
	expr := get(mutatingPolicyObject("p", "app", "admissionregistration.k8s.io/v1beta1"), "spec", "mutations").([]any)[0].(map[string]any)
	e := strOf(get(expr, "applyConfiguration", "expression"))
	for _, want := range []string{
		`Object.spec.containers{`, `image: "`, `name: "` + InjectedContainer + `"`,
		`securityContext: Object.spec.containers.securityContext{`, `drop: ["ALL"]`, `runAsUser: 65534`,
		`volumeMounts: [Object.spec.containers.volumeMounts{`,
		`Object.spec.volumes{`, `projected: Object.spec.volumes.projected{`,
	} {
		if !strings.Contains(e, want) {
			t.Errorf("expression lacks %q:\n%s", want, e)
		}
	}
	version := func(git, emu string) string {
		v := map[string]any{"gitVersion": git}
		if emu != "" {
			v["emulationMajor"], v["emulationMinor"] = "1", emu
		}
		oc := &observation.Context{Supplement: &observation.Supplement{Doc: map[string]any{"api_metadata": map[string]any{
			"kubernetes_version": map[string]any{"state": "PRESENT", "value": v}}}}}
		return mutatingPolicyAPIVersion(oc)
	}
	for _, c := range []struct{ git, emu, want string }{
		{"v1.33.4", "", "admissionregistration.k8s.io/v1alpha1"},
		{"v1.34.2", "", "admissionregistration.k8s.io/v1beta1"},
		{"v1.35.0", "", "admissionregistration.k8s.io/v1beta1"},
		{"v1.36.6", "", "admissionregistration.k8s.io/v1"},
		{"v1.36.6", "35", "admissionregistration.k8s.io/v1beta1"},
	} {
		if got := version(c.git, c.emu); got != c.want {
			t.Errorf("%s/%s: got %s, want %s", c.git, c.emu, got, c.want)
		}
	}
}
