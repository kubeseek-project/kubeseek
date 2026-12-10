package operators

import (
	"strings"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
)

// The API server's object validation accepts a
// privileged container (securityContext.privileged: true in a Pod or a Pod
// template) only when kube-apiserver runs with --allow-privileged; the
// flag defaults to false (k8s.io/kubernetes pkg/apis/core/validation:
// "disallowed by cluster policy"). It is validation, not admission: no
// policy or webhook changes it.

// privilegedContainer: a container of the spec asks for privileged mode.
func privilegedContainer(spec map[string]any) bool {
	for _, c := range containersOf(spec) {
		if get(c, "securityContext", "privileged") == true {
			return true
		}
	}
	return false
}

// allowPrivilegedCheck decides --allow-privileged from the captured
// kube-apiserver options: an observed value decides, a flag absent from
// the command line takes its default (false), options not captured leave
// the request undecided.
func allowPrivilegedCheck(oc *observation.Context) *evaluate.Result {
	opts, ok, why := facts.OptionsOf(oc, facts.APIServer)
	if !ok {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "apiserver_allow_privileged_not_observed", map[string]any{"reason": why})
	}
	d := map[string]any{"option": "allow-privileged"}
	switch opts.State("allow-privileged") {
	case "PRESENT":
		v := opts.Options["allow-privileged"]
		if s, isStr := v.(string); isStr {
			switch strings.ToLower(strings.TrimSpace(s)) {
			case "true", "":
				v = true
			case "false":
				v = false
			}
		}
		switch v {
		case true:
			return evaluate.Decided(true, "apiserver_allows_privileged", d)
		case false:
			d["value"] = false
			return evaluate.Decided(false, "apiserver_disallows_privileged", d)
		}
	case "ABSENT_IN_API":
		d["basis"] = "flag_default_false"
		return evaluate.Decided(false, "apiserver_disallows_privileged", d)
	}
	return evaluate.Unresolved(evaluate.StatusInputMissing, "apiserver_allow_privileged_not_observed", d)
}
