package report

import (
	"sort"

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
	awsSup, awsSupGaps := awsSupplementSection(oc)
	for _, g := range awsSupGaps {
		gaps = append(gaps, g)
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
	out["aws_supplement_attached"] = oc.AWSSupplement != nil
	if awsAuth != nil {
		out["eks_aws_auth"] = awsAuth
	}
	if awsSup != nil {
		out["aws_supplement"] = awsSup
	}
	if principals, sysMasters := eksIAMPrincipalsSection(oc); len(principals) > 0 {
		out["eks_iam_principals"] = principals
		if len(sysMasters) > 0 {
			out["eks_system_masters"] = sysMasters
		}
	}
	if irsa := eksIRSAServiceAccounts(oc); len(irsa) > 0 {
		out["eks_irsa_service_accounts"] = irsa
	}
	if pi := eksPodIdentityAssociations(oc); len(pi) > 0 {
		out["eks_pod_identity_associations"] = pi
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
	type row struct{ ns, name, arn, aud string }
	var rows []row
	for _, sa := range ix.Kind("ServiceAccount") {
		b, ok := facts.CloudIdentityBindingOf(sa)
		if !ok || b.Mechanism != "eks_irsa" {
			continue
		}
		rows = append(rows, row{ns: sa.Ref.Namespace, name: sa.Ref.Name, arn: b.Identity, aud: b.Audience})
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].ns != rows[j].ns {
			return rows[i].ns < rows[j].ns
		}
		return rows[i].name < rows[j].name
	})
	out := make([]any, 0, len(rows))
	for _, r := range rows {
		item := map[string]any{"namespace": r.ns, "name": r.name, "role_arn": r.arn}
		if oc.AWSSupplement != nil {
			verdict, _ := operators.EvaluateIRSATrustPolicy(oc, r.ns, r.name, r.arn, r.aud)
			item["trust_policy"] = string(verdict)
		}
		out = append(out, item)
	}
	return out
}

// eksPodIdentityAssociations reports EKS Pod Identity associations from an
// attached aws-supplement.json along with their evaluated IAM trust policy verdict.
func eksPodIdentityAssociations(oc *observation.Context) []any {
	if oc == nil || oc.AWSSupplement == nil || len(oc.AWSSupplement.PodIdentityAssociations) == 0 {
		return nil
	}
	assocs := append([]observation.AWSPodIdentityAssociation(nil), oc.AWSSupplement.PodIdentityAssociations...)
	sort.Slice(assocs, func(i, j int) bool {
		if assocs[i].Namespace != assocs[j].Namespace {
			return assocs[i].Namespace < assocs[j].Namespace
		}
		if assocs[i].ServiceAccount != assocs[j].ServiceAccount {
			return assocs[i].ServiceAccount < assocs[j].ServiceAccount
		}
		return assocs[i].AssociationID < assocs[j].AssociationID
	})
	out := make([]any, 0, len(assocs))
	for _, a := range assocs {
		verdict, _ := operators.EvaluatePodIdentityTrustPolicy(oc, a.Namespace, a.ServiceAccount, a.RoleARN)
		row := map[string]any{
			"association_id":  a.AssociationID,
			"namespace":       a.Namespace,
			"service_account": a.ServiceAccount,
			"role_arn":        a.RoleARN,
			"trust_policy":    string(verdict),
		}
		if a.TargetRoleARN != "" {
			// the Pod gets the target role's credentials, assumed with the
			// association role's
			tags := a.DisableSessionTags != nil && *a.DisableSessionTags && oc.AWSSupplement.PodIdentityOptionsCollected()
			tv, _ := operators.EvaluatePodIdentityTargetRoleTrust(oc, a.RoleARN, a.TargetRoleARN, tags)
			row["target_role_arn"] = a.TargetRoleARN
			row["target_role_trust_policy"] = string(tv)
		}
		if a.DisableSessionTags != nil && oc.AWSSupplement.PodIdentityOptionsCollected() {
			row["session_tags_disabled"] = *a.DisableSessionTags
		}
		out = append(out, row)
	}
	return out
}

// eksIAMPrincipalsSection reports the merged IAM-to-Kubernetes identity mappings
// from aws-auth and EKS Access Entries, highlighting system:masters and
// cluster-wide AmazonEKSClusterAdminPolicy principals separately.
func eksIAMPrincipalsSection(oc *observation.Context) ([]any, []any) {
	ps := operators.EKSIAMPrincipalsOf(oc)
	if len(ps) == 0 {
		return nil, nil
	}
	out := make([]any, 0, len(ps))
	var sysMasters []any
	for _, p := range ps {
		groups := make([]any, len(p.Groups))
		for i, g := range p.Groups {
			groups[i] = g
		}
		sources := make([]any, len(p.Sources))
		for i, s := range p.Sources {
			sources[i] = s
		}
		pols := make([]any, 0, len(p.AssociatedPolicies))
		for _, ap := range p.AssociatedPolicies {
			ns := make([]any, len(ap.Namespaces))
			for i, n := range ap.Namespaces {
				ns[i] = n
			}
			pols = append(pols, map[string]any{
				"policy_arn": ap.PolicyARN,
				"scope_type": ap.ScopeType,
				"namespaces": ns,
			})
		}
		out = append(out, map[string]any{
			"principal_arn":        p.PrincipalARN,
			"username":             p.Username,
			"groups":               groups,
			"sources":              sources,
			"access_entry_type":    p.AccessEntryType,
			"associated_policies":  pols,
			"system_masters":       p.SystemMasters,
			"cluster_admin_policy": p.ClusterAdminPolicy,
		})
		if p.SystemMasters || p.ClusterAdminPolicy {
			basis := "system:masters"
			if !p.SystemMasters && p.ClusterAdminPolicy {
				basis = "AmazonEKSClusterAdminPolicy"
			} else if p.SystemMasters && p.ClusterAdminPolicy {
				basis = "system:masters+AmazonEKSClusterAdminPolicy"
			}
			sysMasters = append(sysMasters, map[string]any{
				"principal_arn": p.PrincipalARN,
				"username":      p.Username,
				"basis":         basis,
				"sources":       sources,
			})
		}
	}
	return out, sysMasters
}

// awsSupplementSection summarizes an attached kubeseek.aws-supplement.v1
// document and turns any non-COMPLETE AWS section into a collection gap.
func awsSupplementSection(oc *observation.Context) (map[string]any, []map[string]any) {
	a := oc.AWSSupplement
	if a == nil {
		return nil, nil
	}
	cols := map[string]any{}
	var gaps []map[string]any
	for _, name := range a.SortedCollectionNames() {
		st := a.Collections[name]
		cm := map[string]any{"status": st.Status}
		if st.Reason != "" {
			cm["reason"] = st.Reason
		}
		cols[name] = cm
		if st.Status != observation.AWSStatusComplete {
			reason := st.Status
			if st.Reason != "" {
				reason += ":" + st.Reason
			}
			gaps = append(gaps, map[string]any{
				"item":   "AWS EKS supplement (" + name + ")",
				"reason": reason,
			})
		}
	}
	out := map[string]any{
		"source":                          a.CollectionSource,
		"cluster_name":                    a.ClusterName,
		"region":                          a.Region,
		"account_id":                      a.AccountID,
		"unverified_on_live_eks":          a.UnverifiedOnLiveEKS,
		"collections":                     cols,
		"access_entries_count":            len(a.AccessEntries),
		"iam_roles_count":                 len(a.IAMRoles),
		"pod_identity_associations_count": len(a.PodIdentityAssociations),
		"ec2_instances_count":             len(a.EC2Instances),
		"iam_instance_profiles_count":     len(a.IAMInstanceProfiles),
		"oidc_providers_count":            len(a.OIDCProviders),
	}
	if a.Cluster != nil {
		// the cluster fields the engine reads; an older supplement's version,
		// platform version and endpoint access fields are not reported
		out["cluster"] = map[string]any{
			"name":                a.Cluster.Name,
			"arn":                 a.Cluster.ARN,
			"endpoint":            a.Cluster.Endpoint,
			"authentication_mode": a.Cluster.AuthenticationMode,
			"oidc_issuer":         a.Cluster.OIDCIssuer,
		}
	}
	return out, gaps
}
