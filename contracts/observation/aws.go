package observation

import (
	"sort"
	"strings"

	contract "github.com/kubeseek-project/kubeseek/contracts/schema"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

// AWSSupplementFormat identifies the read-only AWS EKS supplement document.
const AWSSupplementFormat = "kubeseek.aws-supplement.v1"

// AWS supplement collection states.
const (
	AWSStatusComplete     = "COMPLETE"
	AWSStatusPartial      = "PARTIAL"
	AWSStatusNotCollected = "NOT_COLLECTED"
	AWSStatusForbidden    = "FORBIDDEN"
	AWSStatusError        = "ERROR"
)

// AWS supplement source modes.
const (
	AWSSourceCLI        = "aws_cli"
	AWSSourceSavedFiles = "saved_files"
)

// AWS supplement section names.
const (
	AWSSectionCluster                 = "cluster"
	AWSSectionAccessEntries           = "access_entries"
	AWSSectionIAMRoles                = "iam_roles"
	AWSSectionPodIdentityAssociations = "pod_identity_associations"
	AWSSectionEC2Instances            = "ec2_instances"
	AWSSectionIAMInstanceProfiles     = "iam_instance_profiles"
)

// AWSCollectionStatus records whether an AWS API section was collected completely.
type AWSCollectionStatus struct {
	Status string `json:"status"`
	Reason string `json:"reason,omitempty"`
}

// AWSClusterInfo holds the minimal EKS cluster metadata needed for verification,
// authorization mode selection, and IRSA OIDC issuer matching.
type AWSClusterInfo struct {
	Name                  string
	ARN                   string
	Endpoint              string
	Version               string
	PlatformVersion       string
	AuthenticationMode    string
	OIDCIssuer            string
	EndpointPublicAccess  *bool
	EndpointPrivateAccess *bool
	PublicAccessCIDRs     []string
}

// AWSAssociatedAccessPolicy is one EKS access policy associated with an access entry.
type AWSAssociatedAccessPolicy struct {
	PolicyARN  string
	ScopeType  string
	Namespaces []string
}

// AWSAccessEntry holds one EKS access entry and its associated access policies.
type AWSAccessEntry struct {
	PrincipalARN       string
	Username           string
	KubernetesGroups   []string
	Type               string
	AssociatedPolicies []AWSAssociatedAccessPolicy
}

// AWSIAMRole holds the minimal trust policy metadata for an IRSA or Pod Identity IAM role.
type AWSIAMRole struct {
	RoleName                 string
	ARN                      string
	AssumeRolePolicyDocument map[string]any
}

// AWSPodIdentityAssociation binds one Kubernetes ServiceAccount to an IAM role via EKS Pod Identity.
type AWSPodIdentityAssociation struct {
	AssociationID  string
	Namespace      string
	ServiceAccount string
	RoleARN        string
}

// AWSEC2MetadataOptions holds the IMDS configuration fields relevant to Pod reachability.
type AWSEC2MetadataOptions struct {
	HttpEndpoint            string // "enabled" | "disabled" | ""
	HttpTokens              string // "optional" | "required" | ""
	HttpPutResponseHopLimit *int64
}

// AWSEC2Instance holds the minimal EC2 node metadata needed for IMDS reachability evaluation.
type AWSEC2Instance struct {
	InstanceID            string
	IAMInstanceProfileARN string
	MetadataOptions       AWSEC2MetadataOptions
}

// AWSIAMInstanceProfile maps an EC2 instance profile ARN to its attached IAM role ARNs.
type AWSIAMInstanceProfile struct {
	InstanceProfileName string
	ARN                 string
	RoleARNs            []string
}

// AWSSupplement is a validated kubeseek.aws-supplement.v1 document.
type AWSSupplement struct {
	FileSHA256              string
	SHA256                  string
	ClusterID               string
	CollectedAt             string
	CollectionSource        string
	UnverifiedOnLiveEKS     bool
	ClusterName             string
	Region                  string
	AccountID               string
	Collections             map[string]AWSCollectionStatus
	Cluster                 *AWSClusterInfo
	AccessEntries           []AWSAccessEntry
	IAMRoles                []AWSIAMRole
	PodIdentityAssociations []AWSPodIdentityAssociation
	EC2Instances            []AWSEC2Instance
	IAMInstanceProfiles     []AWSIAMInstanceProfile
}

// LoadAWSSupplement reads and validates an aws-supplement.json file and verifies
// its cluster_id matches snap when snap is provided.
func LoadAWSSupplement(path string, snap *Snapshot) (*AWSSupplement, error) {
	v, raw, err := wire.ReadFile(path, InputLimits)
	if err != nil {
		return nil, inputErr("aws_supplement_invalid: %v", err)
	}
	doc, ok := v.(map[string]any)
	if !ok {
		return nil, inputErr("aws_supplement_invalid: document is not an object")
	}
	out, err := ParseAWSSupplement(doc)
	if err != nil {
		return nil, err
	}
	if snap != nil && out.ClusterID != snap.ClusterID {
		return nil, inputErr("aws_supplement_cluster_mismatch: aws supplement for %q, snapshot of %q", out.ClusterID, snap.ClusterID)
	}
	out.FileSHA256 = wire.SHA256Hex(raw)
	return out, nil
}

// ParseAWSSupplement validates schema, seal, and typed fields of an AWS supplement document.
func ParseAWSSupplement(doc map[string]any) (*AWSSupplement, error) {
	s := func(m map[string]any, k string) string { x, _ := m[k].(string); return x }
	if s(doc, "format") != AWSSupplementFormat {
		return nil, inputErr("aws_supplement_invalid: format must be %s", AWSSupplementFormat)
	}
	if err := contract.Validate(contract.SchemaAWSSupplementV1, doc); err != nil {
		return nil, inputErr("aws_supplement_invalid: %v", err)
	}
	if err := wire.VerifySeal(doc); err != nil {
		return nil, inputErr("aws_supplement_invalid: %v", err)
	}
	unverified, _ := doc["unverified_on_live_eks"].(bool)
	out := &AWSSupplement{
		SHA256:              wire.MustDigest(doc),
		ClusterID:           s(doc, "cluster_id"),
		CollectedAt:         s(doc, "collected_at"),
		CollectionSource:    s(doc, "source"),
		UnverifiedOnLiveEKS: unverified,
		ClusterName:         s(doc, "cluster_name"),
		Region:              s(doc, "region"),
		AccountID:           s(doc, "account_id"),
		Collections:         map[string]AWSCollectionStatus{},
	}
	if cols, ok := doc["collections"].(map[string]any); ok {
		for k, raw := range cols {
			if cm, ok := raw.(map[string]any); ok {
				out.Collections[k] = AWSCollectionStatus{
					Status: s(cm, "status"),
					Reason: s(cm, "reason"),
				}
			}
		}
	}
	if cl, ok := doc["cluster"].(map[string]any); ok {
		info := &AWSClusterInfo{
			Name:               s(cl, "name"),
			ARN:                s(cl, "arn"),
			Endpoint:           s(cl, "endpoint"),
			Version:            s(cl, "version"),
			PlatformVersion:    s(cl, "platform_version"),
			AuthenticationMode: s(cl, "authentication_mode"),
			OIDCIssuer:         s(cl, "oidc_issuer"),
			PublicAccessCIDRs:  stringSlice(cl["public_access_cidrs"]),
		}
		if b, ok := cl["endpoint_public_access"].(bool); ok {
			v := b
			info.EndpointPublicAccess = &v
		}
		if b, ok := cl["endpoint_private_access"].(bool); ok {
			v := b
			info.EndpointPrivateAccess = &v
		}
		out.Cluster = info
	}
	if entries, ok := doc["access_entries"].([]any); ok {
		for _, it := range entries {
			m, ok := it.(map[string]any)
			if !ok {
				continue
			}
			ae := AWSAccessEntry{
				PrincipalARN:     s(m, "principal_arn"),
				Username:         s(m, "username"),
				KubernetesGroups: stringSlice(m["kubernetes_groups"]),
				Type:             s(m, "type"),
			}
			if pols, ok := m["associated_policies"].([]any); ok {
				for _, pit := range pols {
					pm, ok := pit.(map[string]any)
					if !ok {
						continue
					}
					ap := AWSAssociatedAccessPolicy{
						PolicyARN: s(pm, "policy_arn"),
					}
					if sc, ok := pm["access_scope"].(map[string]any); ok {
						ap.ScopeType = s(sc, "type")
						ap.Namespaces = stringSlice(sc["namespaces"])
					}
					ae.AssociatedPolicies = append(ae.AssociatedPolicies, ap)
				}
			}
			out.AccessEntries = append(out.AccessEntries, ae)
		}
	}
	if roles, ok := doc["iam_roles"].([]any); ok {
		for _, it := range roles {
			m, ok := it.(map[string]any)
			if !ok {
				continue
			}
			pol, _ := m["assume_role_policy_document"].(map[string]any)
			out.IAMRoles = append(out.IAMRoles, AWSIAMRole{
				RoleName:                 s(m, "role_name"),
				ARN:                      s(m, "arn"),
				AssumeRolePolicyDocument: pol,
			})
		}
	}
	if assocs, ok := doc["pod_identity_associations"].([]any); ok {
		for _, it := range assocs {
			m, ok := it.(map[string]any)
			if !ok {
				continue
			}
			out.PodIdentityAssociations = append(out.PodIdentityAssociations, AWSPodIdentityAssociation{
				AssociationID:  s(m, "association_id"),
				Namespace:      s(m, "namespace"),
				ServiceAccount: s(m, "service_account"),
				RoleARN:        s(m, "role_arn"),
			})
		}
	}
	if insts, ok := doc["ec2_instances"].([]any); ok {
		for _, it := range insts {
			m, ok := it.(map[string]any)
			if !ok {
				continue
			}
			inst := AWSEC2Instance{
				InstanceID:            s(m, "instance_id"),
				IAMInstanceProfileARN: s(m, "iam_instance_profile_arn"),
			}
			if mo, ok := m["metadata_options"].(map[string]any); ok {
				inst.MetadataOptions.HttpEndpoint = s(mo, "http_endpoint")
				inst.MetadataOptions.HttpTokens = s(mo, "http_tokens")
				if hop, ok := wire.AsInt64(mo["http_put_response_hop_limit"]); ok {
					v := hop
					inst.MetadataOptions.HttpPutResponseHopLimit = &v
				}
			}
			out.EC2Instances = append(out.EC2Instances, inst)
		}
	}
	if profs, ok := doc["iam_instance_profiles"].([]any); ok {
		for _, it := range profs {
			m, ok := it.(map[string]any)
			if !ok {
				continue
			}
			out.IAMInstanceProfiles = append(out.IAMInstanceProfiles, AWSIAMInstanceProfile{
				InstanceProfileName: s(m, "instance_profile_name"),
				ARN:                 s(m, "arn"),
				RoleARNs:            stringSlice(m["role_arns"]),
			})
		}
	}
	if err := validateAWSSupplementConsistency(out); err != nil {
		return nil, err
	}
	return out, nil
}

func validateAWSSupplementConsistency(a *AWSSupplement) error {
	clSt := a.SectionStatus(AWSSectionCluster).Status
	if clSt == AWSStatusComplete && a.Cluster == nil {
		return inputErr("aws_supplement_invalid: collections.cluster is COMPLETE but cluster is absent")
	}
	if (clSt == AWSStatusForbidden || clSt == AWSStatusNotCollected) && a.Cluster != nil {
		return inputErr("aws_supplement_invalid: collections.cluster is %s but cluster is present", clSt)
	}
	aeSt := a.SectionStatus(AWSSectionAccessEntries).Status
	if (aeSt == AWSStatusForbidden || aeSt == AWSStatusNotCollected) && len(a.AccessEntries) > 0 {
		return inputErr("aws_supplement_invalid: collections.access_entries is %s but access_entries is non-empty", aeSt)
	}
	irSt := a.SectionStatus(AWSSectionIAMRoles).Status
	if (irSt == AWSStatusForbidden || irSt == AWSStatusNotCollected) && len(a.IAMRoles) > 0 {
		return inputErr("aws_supplement_invalid: collections.iam_roles is %s but iam_roles is non-empty", irSt)
	}
	piSt := a.SectionStatus(AWSSectionPodIdentityAssociations).Status
	if (piSt == AWSStatusForbidden || piSt == AWSStatusNotCollected) && len(a.PodIdentityAssociations) > 0 {
		return inputErr("aws_supplement_invalid: collections.pod_identity_associations is %s but pod_identity_associations is non-empty", piSt)
	}
	ec2St := a.SectionStatus(AWSSectionEC2Instances).Status
	if (ec2St == AWSStatusForbidden || ec2St == AWSStatusNotCollected) && len(a.EC2Instances) > 0 {
		return inputErr("aws_supplement_invalid: collections.ec2_instances is %s but ec2_instances is non-empty", ec2St)
	}
	ipSt := a.SectionStatus(AWSSectionIAMInstanceProfiles).Status
	if (ipSt == AWSStatusForbidden || ipSt == AWSStatusNotCollected) && len(a.IAMInstanceProfiles) > 0 {
		return inputErr("aws_supplement_invalid: collections.iam_instance_profiles is %s but iam_instance_profiles is non-empty", ipSt)
	}
	if cl := a.Cluster; cl != nil {
		if cl.Name != "" && a.ClusterName != "" && a.ClusterName != cl.Name {
			return inputErr("aws_supplement_invalid: cluster_name %q does not match cluster.name %q", a.ClusterName, cl.Name)
		}
		if region, account, ok := eksClusterARNParts(cl.ARN); ok {
			if a.Region != "" && a.Region != region {
				return inputErr("aws_supplement_invalid: region %q does not match cluster.arn region %q", a.Region, region)
			}
			if a.AccountID != "" && a.AccountID != account {
				return inputErr("aws_supplement_invalid: account_id %q does not match cluster.arn account %q", a.AccountID, account)
			}
		}
	}
	// Lookups return the first match, so a duplicate would silently hide the
	// other copy. IAM names are case-insensitive, so role ARNs are compared
	// that way.
	seen := map[string]bool{}
	for _, r := range a.IAMRoles {
		k := strings.ToLower(r.ARN)
		if seen[k] {
			return inputErr("aws_supplement_invalid: duplicate iam_roles arn %q", r.ARN)
		}
		seen[k] = true
	}
	seen = map[string]bool{}
	for _, inst := range a.EC2Instances {
		if seen[inst.InstanceID] {
			return inputErr("aws_supplement_invalid: duplicate ec2_instances instance_id %q", inst.InstanceID)
		}
		seen[inst.InstanceID] = true
	}
	seen = map[string]bool{}
	for _, assoc := range a.PodIdentityAssociations {
		if seen[assoc.AssociationID] {
			return inputErr("aws_supplement_invalid: duplicate pod_identity_associations association_id %q", assoc.AssociationID)
		}
		seen[assoc.AssociationID] = true
	}
	seen = map[string]bool{}
	for _, prof := range a.IAMInstanceProfiles {
		k := strings.ToLower(prof.ARN)
		if seen[k] {
			return inputErr("aws_supplement_invalid: duplicate iam_instance_profiles arn %q", prof.ARN)
		}
		seen[k] = true
	}
	return nil
}

// eksClusterARNParts returns the region and account of an EKS cluster ARN
// (arn:<partition>:eks:<region>:<account>:cluster/<name>).
func eksClusterARNParts(arn string) (region, account string, ok bool) {
	parts := strings.SplitN(arn, ":", 6)
	if len(parts) != 6 || parts[0] != "arn" || parts[2] != "eks" || parts[3] == "" || parts[4] == "" {
		return "", "", false
	}
	return parts[3], parts[4], true
}

func stringSlice(v any) []string {
	list, ok := v.([]any)
	if !ok || len(list) == 0 {
		return nil
	}
	out := make([]string, 0, len(list))
	for _, it := range list {
		if s, ok := it.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// AttachAWSSupplement binds a validated AWS supplement to the evaluation context
// and mixes its digest into ContextSHA.
func (c *Context) AttachAWSSupplement(a *AWSSupplement) {
	c.AWSSupplement = a
	c.ContextSHA = wire.MustDigest(map[string]any{"context": c.ContextSHA, "aws_supplement": a.SHA256})
}

// SectionStatus returns the collection status for name, or NOT_COLLECTED if absent.
func (a *AWSSupplement) SectionStatus(name string) AWSCollectionStatus {
	if a == nil {
		return AWSCollectionStatus{Status: AWSStatusNotCollected, Reason: "aws_supplement_not_attached"}
	}
	if s, ok := a.Collections[name]; ok {
		return s
	}
	return AWSCollectionStatus{Status: AWSStatusNotCollected, Reason: "section_missing"}
}

// HasCompleteSection reports whether the named AWS section was collected completely.
func (a *AWSSupplement) HasCompleteSection(name string) bool {
	return a.SectionStatus(name).Status == AWSStatusComplete
}

// FindIAMRoleByARN returns the collected IAM role matching arn.
func (a *AWSSupplement) FindIAMRoleByARN(arn string) (AWSIAMRole, bool) {
	if a == nil || arn == "" {
		return AWSIAMRole{}, false
	}
	for _, r := range a.IAMRoles {
		if r.ARN == arn {
			return r, true
		}
	}
	return AWSIAMRole{}, false
}

// FindPodIdentityAssociations returns all collected EKS Pod Identity
// associations targeting namespace/serviceAccount.
func (a *AWSSupplement) FindPodIdentityAssociations(namespace, serviceAccount string) []AWSPodIdentityAssociation {
	if a == nil || namespace == "" || serviceAccount == "" {
		return nil
	}
	var out []AWSPodIdentityAssociation
	for _, assoc := range a.PodIdentityAssociations {
		if assoc.Namespace == namespace && assoc.ServiceAccount == serviceAccount {
			out = append(out, assoc)
		}
	}
	return out
}

// FindEC2InstanceByID returns the collected EC2 instance matching id.
func (a *AWSSupplement) FindEC2InstanceByID(id string) (AWSEC2Instance, bool) {
	if a == nil || id == "" {
		return AWSEC2Instance{}, false
	}
	for _, inst := range a.EC2Instances {
		if inst.InstanceID == id {
			return inst, true
		}
	}
	return AWSEC2Instance{}, false
}

// FindIAMInstanceProfileByARN returns the collected IAM instance profile matching arn.
func (a *AWSSupplement) FindIAMInstanceProfileByARN(arn string) (AWSIAMInstanceProfile, bool) {
	if a == nil || arn == "" {
		return AWSIAMInstanceProfile{}, false
	}
	for _, prof := range a.IAMInstanceProfiles {
		if prof.ARN == arn {
			return prof, true
		}
	}
	return AWSIAMInstanceProfile{}, false
}

// ExtractEC2InstanceIDFromProviderID extracts an EC2 instance ID ("i-...")
// from a Kubernetes Node spec.providerID such as "aws:///ap-northeast-2a/i-0123456789abcdef0".
func ExtractEC2InstanceIDFromProviderID(providerID string) (string, bool) {
	s := strings.TrimSpace(providerID)
	if !strings.HasPrefix(s, "aws://") {
		return "", false
	}
	idx := strings.LastIndex(s, "/")
	if idx < 0 || idx+1 >= len(s) {
		return "", false
	}
	id := s[idx+1:]
	if !strings.HasPrefix(id, "i-") || len(id) < 10 {
		return "", false
	}
	for _, r := range id[2:] {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F')) {
			return "", false
		}
	}
	return id, true
}

// SortedCollectionNames returns the section names sorted deterministically.
func (a *AWSSupplement) SortedCollectionNames() []string {
	if a == nil {
		return nil
	}
	names := make([]string, 0, len(a.Collections))
	for k := range a.Collections {
		names = append(names, k)
	}
	sort.Strings(names)
	return names
}
