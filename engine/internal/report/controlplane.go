package report

import (
	"sort"
	"strings"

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
	awsAuth, awsAuthGap := eksAwsAuthSection(oc)
	if awsAuthGap != nil {
		gaps = append(gaps, awsAuthGap)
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
	if awsAuth != nil {
		out["eks_aws_auth"] = awsAuth
	}
	if irsa := eksIRSAServiceAccounts(oc); len(irsa) > 0 {
		out["eks_irsa_service_accounts"] = irsa
	}
	return out
}

// eksAwsAuthSection reports observed IAM-to-Kubernetes group mappings parsed
// from kube-system/aws-auth (facts only; authorization verdicts use them in
// a later stage). A parse failure is recorded as a collection gap.
func eksAwsAuthSection(oc *observation.Context) (map[string]any, map[string]any) {
	ix := facts.IndexOf(oc)
	cm := ix.Find("ConfigMap", "kube-system", "aws-auth")
	if cm == nil || cm.Supplement == nil {
		return nil, nil
	}
	f, _ := cm.Supplement.Fields["scenarioCapturedAwsAuth"].(map[string]any)
	if f == nil {
		return nil, nil
	}
	state := strOr(f["state"])
	if state != "PRESENT" {
		why := strOr(f["reason"])
		if why == "" {
			why = "aws_auth_parse_failed"
		}
		return map[string]any{"status": state, "reason": why},
			map[string]any{"item": "kube-system/aws-auth IAM mappings", "reason": why}
	}
	val, _ := f["value"].(map[string]any)
	mappings := []any{}
	add := func(kind, arnKey string, rows any) {
		list, _ := rows.([]any)
		for _, r := range list {
			m, _ := r.(map[string]any)
			arn := strOr(m[arnKey])
			if arn == "" {
				continue
			}
			groups := []any{}
			if gs, ok := m["groups"].([]any); ok {
				for _, g := range gs {
					if s, ok := g.(string); ok {
						groups = append(groups, s)
					}
				}
			}
			mappings = append(mappings, map[string]any{
				"kind":     kind,
				"arn":      arn,
				"username": strOr(m["username"]),
				"groups":   groups,
			})
		}
	}
	add("role", "rolearn", val["map_roles"])
	add("user", "userarn", val["map_users"])
	return map[string]any{"status": "PRESENT", "mappings": mappings}, nil
}

// eksIRSAServiceAccounts reports ServiceAccounts annotated with
// eks.amazonaws.com/role-arn (facts only).
func eksIRSAServiceAccounts(oc *observation.Context) []any {
	ix := facts.IndexOf(oc)
	type row struct{ ns, name, arn string }
	var rows []row
	for _, sa := range ix.Kind("ServiceAccount") {
		md, _ := sa.Properties["metadata"].(map[string]any)
		ann, _ := md["annotations"].(map[string]any)
		arn := strings.TrimSpace(strOr(ann["eks.amazonaws.com/role-arn"]))
		if arn == "" {
			continue
		}
		rows = append(rows, row{ns: sa.Ref.Namespace, name: sa.Ref.Name, arn: arn})
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].ns != rows[j].ns {
			return rows[i].ns < rows[j].ns
		}
		return rows[i].name < rows[j].name
	})
	out := make([]any, 0, len(rows))
	for _, r := range rows {
		out = append(out, map[string]any{"namespace": r.ns, "name": r.name, "role_arn": r.arn})
	}
	return out
}
