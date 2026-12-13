package observation

import (
	"sort"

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
	AWSSectionCluster       = "cluster"
	AWSSectionAccessEntries = "access_entries"
	AWSSectionIAMRoles      = "iam_roles"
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

// AWSIAMRole holds the minimal trust policy metadata for an IRSA-referenced IAM role.
type AWSIAMRole struct {
	RoleName                 string
	ARN                      string
	AssumeRolePolicyDocument map[string]any
}

// AWSSupplement is a validated kubeseek.aws-supplement.v1 document.
type AWSSupplement struct {
	FileSHA256          string
	SHA256              string
	ClusterID           string
	CollectedAt         string
	CollectionSource    string
	UnverifiedOnLiveEKS bool
	ClusterName         string
	Region              string
	AccountID           string
	Collections         map[string]AWSCollectionStatus
	Cluster             *AWSClusterInfo
	AccessEntries       []AWSAccessEntry
	IAMRoles            []AWSIAMRole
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
	return nil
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
