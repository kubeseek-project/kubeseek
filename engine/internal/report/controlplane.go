package report

import (
	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
	"github.com/kubeseek-project/kubeseek/engine/internal/operators"
)

// controlPlaneSection states how the control plane is hosted, which
// control-plane inputs were not collected and why, and what would observe
// them: a managed control plane cannot expose its components' options, so the
// gap is structural rather than a collection failure.
func controlPlaneSection(oc *observation.Context) map[string]any {
	p := facts.ControlPlaneProfileOf(oc)
	reason := "NOT_COLLECTED"
	switch p.Hosting {
	case facts.HostingManaged:
		reason = "MANAGED_CONTROL_PLANE_NOT_COLLECTABLE:" + p.Provider
	case facts.HostingUnknown:
		reason = "NOT_COLLECTED_HOSTING_UNKNOWN"
	}
	gaps := []any{}
	gap := func(item, why string) {
		gaps = append(gaps, map[string]any{"item": item, "reason": why})
	}
	if !operators.AuthorizationModesObserved(oc) {
		gap("kube-apiserver authorizer chain (--authorization-mode / --authorization-config)", reason)
	}
	psa := operators.PodSecurityConfigurationState(oc)
	switch {
	case psa == "CONFIGURATION_FILE_NOT_COLLECTED":
		gap("PodSecurity admission configuration (default level, exemptions)", "CONFIGURATION_FILE_CONTENT_NOT_COLLECTED")
	case !operators.PodSecurityConfigurationDecisive(oc):
		gap("PodSecurity admission configuration (default level, exemptions)", reason)
	}
	if _, ok, _ := facts.OptionsOf(oc, facts.ControllerManager); !ok {
		gap("kube-controller-manager options (--use-service-account-credentials, --controllers)", reason)
	}
	recs := []any{}
	if !operators.PodSecurityConfigurationDecisive(oc) && oc.AdmissionProbes == nil {
		recs = append(recs, map[string]any{"command": "probe-admission",
			"reason": "Pod Security exemptions are decided by model assumptions; server-side dry-run probes observe them (run --admission-probes)"})
	}
	out := p.Wire()
	out["collection_gaps"] = gaps
	out["recommendations"] = recs
	out["admission_probes_attached"] = oc.AdmissionProbes != nil
	return out
}
