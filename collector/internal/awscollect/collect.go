// Package awscollect collects read-only AWS EKS supplement data outside the
// cluster (agentless only) via the AWS CLI or saved AWS CLI JSON outputs.
package awscollect

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

const irsaRoleAnnotation = "eks.amazonaws.com/role-arn"

// Options configure one AWS supplement collection run.
type Options struct {
	Snapshot *observation.Snapshot

	ClusterName string
	Region      string
	Profile     string

	// ExpectedEndpoint is the Kubernetes API server the snapshot was read
	// from (--expected-endpoint, the snapshot's collector.api_server or the
	// kubeconfig server). When it is an EKS endpoint host, describe-cluster's
	// cluster.endpoint must match it after normalization, preventing AWS data
	// from cluster B from being attached to cluster A's snapshot. When it is
	// empty or not an EKS endpoint host (a tunnel, a proxy), nothing can be
	// matched: only the cluster section is kept and every section that
	// depends on the match is NOT_COLLECTED (cluster_endpoint_unverified).
	ExpectedEndpoint string

	// InputDir enables offline saved-files mode: reads saved AWS CLI JSON outputs
	// from InputDir instead of invoking the external `aws` binary.
	InputDir string

	// Runner overrides the external `aws` CLI runner (used by tests).
	Runner Runner

	// Now overrides the collected_at clock (used by tests).
	Now func() time.Time
}

// Result is the sealed, schema-validated aws-supplement.json document.
type Result struct {
	Doc        map[string]any
	Supplement *observation.AWSSupplement
	// EndpointCheck is how describe-cluster's endpoint was matched against
	// Options.ExpectedEndpoint (Endpoint* constants).
	EndpointCheck string
}

// Endpoint check outcomes (Result.EndpointCheck).
const (
	// EndpointVerified: describe-cluster's endpoint equals the expected one.
	EndpointVerified = "verified"
	// EndpointAbsent: no expected endpoint (a snapshot from before
	// collector.api_server, saved files without kubeconfig).
	EndpointAbsent = "absent"
	// EndpointNotEKS: the expected endpoint is not an EKS endpoint host
	// (a tunnel such as https://127.0.0.1:6443, or a proxy).
	EndpointNotEKS = "not_eks_host"
	// EndpointClusterNotCollected: describe-cluster failed or its saved
	// file is absent, so there was nothing to match.
	EndpointClusterNotCollected = "cluster_not_collected"
)

// reasonEndpointUnverified marks sections left out because the cluster the
// AWS data describes could not be matched to the snapshot's API server.
const reasonEndpointUnverified = "cluster_endpoint_unverified"

// endpointDependentSections are the sections collected only once the AWS
// cluster is matched to the snapshot's API server.
var endpointDependentSections = []string{
	observation.AWSSectionAccessEntries,
	observation.AWSSectionPodIdentityAssociations,
	observation.AWSSectionIAMRoles,
	observation.AWSSectionEC2Instances,
	observation.AWSSectionIAMInstanceProfiles,
	observation.AWSSectionOIDCProviders,
}

// precheckEndpoint classifies the expected endpoint before describe-cluster:
// EndpointAbsent, EndpointNotEKS, or "" when it is an EKS endpoint host that
// describe-cluster's endpoint must match.
func precheckEndpoint(expected string) (string, error) {
	if strings.TrimSpace(expected) == "" {
		return EndpointAbsent, nil
	}
	if _, err := NormalizeEndpoint(expected); err != nil {
		return "", fmt.Errorf("aws_expected_endpoint_invalid: %w", err)
	}
	if !IsEKSEndpoint(expected) {
		return EndpointNotEKS, nil
	}
	return "", nil
}

// Collect builds a sealed kubeseek.aws-supplement.v1 document from either saved
// AWS CLI JSON files (when Options.InputDir != "") or live read-only AWS CLI calls.
func Collect(ctx context.Context, o Options) (*Result, error) {
	if o.Snapshot == nil {
		return nil, errors.New("aws collect: snapshot is required")
	}
	if o.Snapshot.ClusterID == "" {
		return nil, errors.New("aws collect: snapshot cluster_id is empty")
	}
	nowFn := o.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	var (
		source      string
		sec         *collectedBundle
		clusterName = strings.TrimSpace(o.ClusterName)
		region      = strings.TrimSpace(o.Region)
		accountID   string
		err         error
	)

	irsaRoles := extractSnapshotIRSARoles(o.Snapshot)
	saIncomplete := snapshotServiceAccountsIncomplete(o.Snapshot)
	ec2InstanceIDs := extractSnapshotEC2InstanceIDs(o.Snapshot)
	nodeIncomplete := snapshotNodesIncomplete(o.Snapshot)

	if o.InputDir != "" {
		source = observation.AWSSourceSavedFiles
		sec, err = collectSavedFiles(o.InputDir, o.ExpectedEndpoint, irsaRoles, saIncomplete, ec2InstanceIDs, nodeIncomplete)
		if err != nil {
			return nil, err
		}
	} else {
		source = observation.AWSSourceCLI
		if clusterName == "" {
			return nil, errors.New("aws collect: cluster name is required (auto-detected from EKS kubeconfig exec or pass --aws-cluster)")
		}
		runner := o.Runner
		if runner == nil {
			runner = &CLIRunner{Region: region, Profile: strings.TrimSpace(o.Profile)}
		}
		sec, err = collectLive(ctx, runner, clusterName, o.ExpectedEndpoint, irsaRoles, saIncomplete, ec2InstanceIDs, nodeIncomplete)
		if err != nil {
			return nil, err
		}
	}

	if sec.clusterObj != nil {
		// The requested cluster name and region (flags or kubeconfig hints) must
		// agree with describe-cluster; saved files from another cluster or region
		// are refused instead of being attached under the requested name.
		n, _ := sec.clusterObj["name"].(string)
		arn, _ := sec.clusterObj["arn"].(string)
		if clusterName != "" && n != "" && clusterName != n && clusterName != arn {
			return nil, fmt.Errorf("aws_cluster_name_mismatch: requested EKS cluster %q (--aws-cluster or kubeconfig) does not match describe-cluster name %q", clusterName, n)
		}
		if n != "" {
			clusterName = n
		}
		if arn != "" {
			if acct := accountFromEKSARN(arn); acct != "" {
				accountID = acct
			}
			if reg := regionFromEKSARN(arn); reg != "" {
				if region != "" && !strings.EqualFold(region, reg) {
					return nil, fmt.Errorf("aws_region_mismatch: requested AWS region %q (--aws-region or kubeconfig) does not match describe-cluster ARN region %q", region, reg)
				}
				region = reg
			}
		}
	}

	doc := map[string]any{
		"format":                 observation.AWSSupplementFormat,
		"cluster_id":             o.Snapshot.ClusterID,
		"collected_at":           nowFn().UTC().Format(time.RFC3339),
		"source":                 source,
		"unverified_on_live_eks": true,
		"fields":                 observation.AWSFieldsV2,
		"collections":            sec.cols,
	}
	if clusterName != "" {
		doc["cluster_name"] = clusterName
	}
	if region != "" {
		doc["region"] = region
	}
	if accountID != "" {
		doc["account_id"] = accountID
	}
	if sec.clusterObj != nil {
		doc["cluster"] = sec.clusterObj
	}
	if len(sec.accessEntries) > 0 {
		doc["access_entries"] = sec.accessEntries
	}
	if len(sec.iamRoles) > 0 {
		doc["iam_roles"] = sec.iamRoles
	}
	if len(sec.podIdentityAssociations) > 0 {
		doc["pod_identity_associations"] = sec.podIdentityAssociations
	}
	if len(sec.ec2Instances) > 0 {
		doc["ec2_instances"] = sec.ec2Instances
	}
	if len(sec.iamInstanceProfiles) > 0 {
		doc["iam_instance_profiles"] = sec.iamInstanceProfiles
	}
	if len(sec.oidcProviders) > 0 {
		doc["oidc_providers"] = sec.oidcProviders
	}
	if _, err := wire.Seal(doc); err != nil {
		return nil, fmt.Errorf("aws collect: seal: %w", err)
	}
	// Re-decode through canonical JSON so all wire types match schema validation.
	raw, err := wire.Canonical(doc)
	if err != nil {
		return nil, fmt.Errorf("aws collect: canonicalize: %w", err)
	}
	v, err := wire.Decode(raw, wire.Limits{})
	if err != nil {
		return nil, fmt.Errorf("aws collect: decode canonical: %w", err)
	}
	canonDoc, ok := v.(map[string]any)
	if !ok {
		return nil, errors.New("aws collect: canonical document is not an object")
	}
	parsed, err := observation.ParseAWSSupplement(canonDoc)
	if err != nil {
		return nil, fmt.Errorf("aws collect: validate: %w", err)
	}
	return &Result{Doc: canonDoc, Supplement: parsed, EndpointCheck: sec.endpointCheck}, nil
}

// savedListTruncated reports whether a saved list output is one page of
// more: the API's nextToken (written with --no-paginate) or the CLI's own
// NextToken (written with --max-items or --page-size limits).
func savedListTruncated(raw map[string]any) bool {
	for _, k := range []string{"nextToken", "NextToken"} {
		if next, _ := raw[k].(string); next != "" {
			return true
		}
	}
	return false
}

func verifyEndpointMatch(expected, actual, clusterName string) error {
	if strings.TrimSpace(expected) == "" {
		return nil
	}
	normExp, err := NormalizeEndpoint(expected)
	if err != nil {
		return fmt.Errorf("aws_expected_endpoint_invalid: %w", err)
	}
	normAct, err := NormalizeEndpoint(actual)
	if err != nil {
		return fmt.Errorf("aws_cluster_endpoint_invalid: cluster %q returned invalid endpoint: %w", clusterName, err)
	}
	if normExp != normAct {
		return fmt.Errorf("aws_cluster_endpoint_mismatch: kubeconfig server %s does not match EKS cluster %q endpoint %s", normExp, clusterName, normAct)
	}
	return nil
}

func statusEntry(status, reason string) map[string]any {
	m := map[string]any{"status": status}
	if reason != "" {
		m["reason"] = reason
	}
	return m
}

type collectedBundle struct {
	cols                    map[string]any
	clusterObj              map[string]any
	accessEntries           []any
	iamRoles                []any
	podIdentityAssociations []any
	ec2Instances            []any
	iamInstanceProfiles     []any
	oidcProviders           []any
	endpointCheck           string
}

func newBundle(reason string) *collectedBundle {
	b := &collectedBundle{cols: map[string]any{
		observation.AWSSectionCluster: statusEntry(observation.AWSStatusNotCollected, reason),
	}}
	for _, sec := range endpointDependentSections {
		b.cols[sec] = statusEntry(observation.AWSStatusNotCollected, reason)
	}
	return b
}

// settleEndpoint records the endpoint check once the cluster section is
// read (check is "" when describe-cluster's endpoint was to be matched but
// there was none) and reports whether the dependent sections are skipped
// altogether: the expected endpoint was absent or not an EKS host.
func (b *collectedBundle) settleEndpoint(check string) bool {
	if check == "" {
		check = EndpointClusterNotCollected
	}
	b.endpointCheck = check
	if check != EndpointAbsent && check != EndpointNotEKS {
		return false
	}
	for _, sec := range endpointDependentSections {
		b.cols[sec] = statusEntry(observation.AWSStatusNotCollected, reasonEndpointUnverified)
	}
	return true
}

func collectLive(ctx context.Context, runner Runner, clusterName, expectedEndpoint string, irsaRoles []string, saIncomplete bool, ec2InstanceIDs []string, nodeIncomplete bool) (*collectedBundle, error) {
	b := newBundle("")
	check, err := precheckEndpoint(expectedEndpoint)
	if err != nil {
		return nil, err
	}

	// 1. eks describe-cluster (also verifies cluster endpoint against the
	// snapshot's API server when that is an EKS endpoint host)
	rawCluster, cerr := runJSONObject(ctx, runner, []string{"eks", "describe-cluster", "--name", clusterName})
	if cerr != nil {
		if errors.Is(cerr, ErrCLINotFound) {
			return nil, fmt.Errorf("aws CLI not found in PATH (%w)", cerr)
		}
		b.cols[observation.AWSSectionCluster] = classifySectionError(cerr, "eks_describe_cluster")
	} else {
		proj, perr := projectCluster(rawCluster)
		if perr != nil {
			b.cols[observation.AWSSectionCluster] = statusEntry(observation.AWSStatusError, "eks_describe_cluster_parse_failed")
		} else {
			if check == "" {
				ep, _ := proj["endpoint"].(string)
				if verr := verifyEndpointMatch(expectedEndpoint, ep, clusterName); verr != nil {
					return nil, verr
				}
				check = EndpointVerified
			}
			b.clusterObj = proj
			b.cols[observation.AWSSectionCluster] = statusEntry(observation.AWSStatusComplete, "")
		}
	}
	if b.settleEndpoint(check) {
		return b, nil
	}
	endpointVerified := b.endpointCheck == EndpointVerified

	// 2. eks access entries + associated policies (only after cluster endpoint is verified)
	if !endpointVerified {
		b.cols[observation.AWSSectionAccessEntries] = statusEntry(observation.AWSStatusNotCollected, "cluster_endpoint_unverified")
	} else if b.clusterObj != nil && b.clusterObj["authentication_mode"] == "CONFIG_MAP" {
		// CONFIG_MAP-only EKS clusters do not support Access Entries API; IAM mappings live in aws-auth.
		b.cols[observation.AWSSectionAccessEntries] = statusEntry(observation.AWSStatusComplete, "authentication_mode_config_map")
	} else {
		aeList, aeStatus, aerr := collectLiveAccessEntries(ctx, runner, clusterName)
		if aerr != nil {
			return nil, aerr
		}
		b.accessEntries = aeList
		b.cols[observation.AWSSectionAccessEntries] = aeStatus
	}

	// 3. eks pod identity associations (only after cluster endpoint is verified)
	if !endpointVerified {
		b.cols[observation.AWSSectionPodIdentityAssociations] = statusEntry(observation.AWSStatusNotCollected, "cluster_endpoint_unverified")
	} else {
		piList, piStatus, perr := collectLivePodIdentityAssociations(ctx, runner, clusterName)
		if perr != nil {
			return nil, perr
		}
		b.podIdentityAssociations = piList
		b.cols[observation.AWSSectionPodIdentityAssociations] = piStatus
	}

	// 4. iam get-role for snapshot IRSA roles + Pod Identity association roles
	allTargetRoles := mergeRoleARNs(irsaRoles, b.podIdentityAssociations)
	roleList, roleStatus, rerr := collectLiveIAMRoles(ctx, runner, allTargetRoles, roleTargetGaps(saIncomplete, b.cols))
	if rerr != nil {
		return nil, rerr
	}
	b.iamRoles = roleList
	b.cols[observation.AWSSectionIAMRoles] = roleStatus

	// 5. ec2 describe-instances for non-Fargate snapshot Node instance IDs
	ec2List, ec2Status, eerr := collectLiveEC2Instances(ctx, runner, ec2InstanceIDs, nodeIncomplete)
	if eerr != nil {
		return nil, eerr
	}
	b.ec2Instances = ec2List
	b.cols[observation.AWSSectionEC2Instances] = ec2Status

	// 6. iam get-instance-profile for EC2 node instance profile ARNs
	profileARNs := extractInstanceProfileARNs(b.ec2Instances)
	ec2Incomplete := nodeIncomplete || ec2Status["status"] != observation.AWSStatusComplete
	profList, profStatus, ierr := collectLiveIAMInstanceProfiles(ctx, runner, profileARNs, ec2Incomplete)
	if ierr != nil {
		return nil, ierr
	}
	b.iamInstanceProfiles = profList
	b.cols[observation.AWSSectionIAMInstanceProfiles] = profStatus

	// 7. iam get-open-id-connect-provider for the cluster's OIDC issuer (IRSA)
	oidcList, oidcStatus, oerr := collectLiveOIDCProviders(ctx, runner, b.clusterObj)
	if oerr != nil {
		return nil, oerr
	}
	b.oidcProviders = oidcList
	b.cols[observation.AWSSectionOIDCProviders] = oidcStatus

	return b, nil
}

func collectLiveAccessEntries(ctx context.Context, runner Runner, clusterName string) ([]any, map[string]any, error) {
	principals, lerr := listAccessEntriesPaged(ctx, runner, clusterName)
	if lerr != nil {
		if errors.Is(lerr, ErrCLINotFound) {
			return nil, nil, fmt.Errorf("aws CLI not found in PATH (%w)", lerr)
		}
		return nil, classifySectionError(lerr, "eks_list_access_entries"), nil
	}
	sort.Strings(principals)
	if len(principals) == 0 {
		return nil, statusEntry(observation.AWSStatusComplete, ""), nil
	}
	var (
		out         []any
		partialNote []string
	)
	for _, arn := range principals {
		descRaw, derr := runJSONObject(ctx, runner, []string{"eks", "describe-access-entry", "--cluster-name", clusterName, "--principal-arn", arn})
		if derr != nil {
			if errors.Is(derr, ErrCLINotFound) {
				return nil, nil, fmt.Errorf("aws CLI not found in PATH (%w)", derr)
			}
			partialNote = append(partialNote, "describe_access_entry:"+shortErrTag(derr))
			continue
		}
		if got := returnedPrincipalARN(descRaw); got != "" && !strings.EqualFold(got, arn) {
			// The entry returned is not the one asked for; never attach it.
			partialNote = append(partialNote, "access_entry_principal_mismatch")
			continue
		}
		pols, perr := listAssociatedPoliciesPaged(ctx, runner, clusterName, arn)
		if perr != nil {
			if errors.Is(perr, ErrCLINotFound) {
				return nil, nil, fmt.Errorf("aws CLI not found in PATH (%w)", perr)
			}
			partialNote = append(partialNote, "list_associated_access_policies:"+shortErrTag(perr))
		}
		proj, xerr := projectAccessEntry(descRaw, pols)
		if xerr != nil {
			partialNote = append(partialNote, "access_entry_parse_failed")
			continue
		}
		out = append(out, proj)
	}
	if len(partialNote) > 0 {
		sort.Strings(partialNote)
		return out, statusEntry(observation.AWSStatusPartial, uniqueJoin(partialNote)), nil
	}
	return out, statusEntry(observation.AWSStatusComplete, ""), nil
}

func listAccessEntriesPaged(ctx context.Context, runner Runner, clusterName string) ([]string, error) {
	var (
		out   []string
		seen  = map[string]bool{}
		token string
	)
	for page := 0; page < 100; page++ {
		args := []string{"eks", "list-access-entries", "--cluster-name", clusterName}
		if token != "" {
			args = append(args, "--starting-token", token)
		}
		raw, err := runJSONObject(ctx, runner, args)
		if err != nil {
			return nil, err
		}
		page, err := accessEntryPrincipals(raw)
		if err != nil {
			return nil, err
		}
		for _, s := range page {
			if !seen[s] {
				seen[s] = true
				out = append(out, s)
			}
		}
		next, _ := raw["nextToken"].(string)
		if next == "" {
			return out, nil
		}
		if next == token {
			return nil, errors.New("aws_pagination_stuck")
		}
		token = next
	}
	return nil, errors.New("aws_pagination_truncated")
}

func listAssociatedPoliciesPaged(ctx context.Context, runner Runner, clusterName, principalARN string) ([]map[string]any, error) {
	var (
		out   []map[string]any
		token string
	)
	for page := 0; page < 100; page++ {
		args := []string{"eks", "list-associated-access-policies", "--cluster-name", clusterName, "--principal-arn", principalARN}
		if token != "" {
			args = append(args, "--starting-token", token)
		}
		raw, err := runJSONObject(ctx, runner, args)
		if err != nil {
			return nil, err
		}
		items, ok := raw["associatedAccessPolicies"].([]any)
		if !ok {
			return nil, errMalformed
		}
		for _, it := range items {
			if m, ok := it.(map[string]any); ok {
				out = append(out, m)
			}
		}
		next, _ := raw["nextToken"].(string)
		if next == "" {
			return out, nil
		}
		if next == token {
			return nil, errors.New("aws_pagination_stuck")
		}
		token = next
	}
	return nil, errors.New("aws_pagination_truncated")
}

// roleTargetGaps names the reasons the IAM role target list may be
// incomplete: ServiceAccounts missing from the snapshot, or a Pod Identity
// association section that is not COMPLETE (its role ARNs are targets too).
func roleTargetGaps(saIncomplete bool, cols map[string]any) []string {
	var gaps []string
	if saIncomplete {
		gaps = append(gaps, "snapshot_serviceaccounts_incomplete")
	}
	if pi, _ := cols[observation.AWSSectionPodIdentityAssociations].(map[string]any); pi["status"] != observation.AWSStatusComplete {
		gaps = append(gaps, "pod_identity_associations_incomplete")
	}
	return gaps
}

func collectLiveIAMRoles(ctx context.Context, runner Runner, irsaRoles []string, targetGaps []string) ([]any, map[string]any, error) {
	if len(irsaRoles) == 0 {
		if len(targetGaps) > 0 {
			return nil, statusEntry(observation.AWSStatusPartial, uniqueJoin(targetGaps)), nil
		}
		return nil, statusEntry(observation.AWSStatusComplete, ""), nil
	}
	var (
		out       []any
		forbidden int
		failures  []string
	)
	failures = append(failures, targetGaps...)
	for _, wantARN := range irsaRoles {
		_, roleName, ok := ParseIAMRoleARN(wantARN)
		if !ok {
			failures = append(failures, "invalid_role_arn")
			continue
		}
		raw, err := runJSONObject(ctx, runner, []string{"iam", "get-role", "--role-name", roleName})
		if err != nil {
			if errors.Is(err, ErrCLINotFound) {
				return nil, nil, fmt.Errorf("aws CLI not found in PATH (%w)", err)
			}
			if errors.Is(err, ErrForbidden) {
				forbidden++
			}
			failures = append(failures, "iam_get_role:"+shortErrTag(err))
			continue
		}
		proj, perr := projectIAMRole(raw)
		if perr != nil {
			failures = append(failures, "iam_role_parse_failed")
			continue
		}
		gotARN, _ := proj["arn"].(string)
		if gotARN != wantARN {
			// Guard against querying a same-named role in a different AWS account or path.
			failures = append(failures, "role_arn_mismatch")
			continue
		}
		out = append(out, proj)
	}
	sort.Slice(out, func(i, j int) bool {
		ai, _ := out[i].(map[string]any)["arn"].(string)
		aj, _ := out[j].(map[string]any)["arn"].(string)
		return ai < aj
	})
	if len(failures) == 0 {
		return out, statusEntry(observation.AWSStatusComplete, ""), nil
	}
	if len(out) == 0 && forbidden == len(irsaRoles) {
		return nil, statusEntry(observation.AWSStatusForbidden, "iam_get_role_forbidden"), nil
	}
	return out, statusEntry(observation.AWSStatusPartial, uniqueJoin(failures)), nil
}

func collectSavedFiles(dir, expectedEndpoint string, irsaRoles []string, saIncomplete bool, ec2InstanceIDs []string, nodeIncomplete bool) (*collectedBundle, error) {
	st, serr := os.Stat(dir)
	if serr != nil || !st.IsDir() {
		return nil, fmt.Errorf("aws input directory %q not found or not a directory", dir)
	}
	b := newBundle("saved_file_not_present")
	check, err := precheckEndpoint(expectedEndpoint)
	if err != nil {
		return nil, err
	}

	// 1. describe-cluster.json
	clusterPath := filepath.Join(dir, "describe-cluster.json")
	if raw, ok, rerr := readOptionalJSONObject(clusterPath); rerr != nil {
		return nil, fmt.Errorf("aws input %s: %w", clusterPath, rerr)
	} else if ok {
		proj, perr := projectCluster(raw)
		if perr != nil {
			return nil, fmt.Errorf("aws input %s: %w", clusterPath, perr)
		}
		if check == "" {
			ep, _ := proj["endpoint"].(string)
			cn, _ := proj["name"].(string)
			if verr := verifyEndpointMatch(expectedEndpoint, ep, cn); verr != nil {
				return nil, verr
			}
			check = EndpointVerified
		}
		b.clusterObj = proj
		b.cols[observation.AWSSectionCluster] = statusEntry(observation.AWSStatusComplete, "")
	}
	if b.settleEndpoint(check) {
		return b, nil
	}
	endpointVerified := b.endpointCheck == EndpointVerified

	// 2. access entries (only if endpoint verified when expectedEndpoint is set)
	if !endpointVerified {
		b.cols[observation.AWSSectionAccessEntries] = statusEntry(observation.AWSStatusNotCollected, "cluster_endpoint_unverified")
	} else if b.clusterObj != nil && b.clusterObj["authentication_mode"] == "CONFIG_MAP" {
		b.cols[observation.AWSSectionAccessEntries] = statusEntry(observation.AWSStatusComplete, "authentication_mode_config_map")
	} else {
		aeList, aeStatus, aerr := loadSavedAccessEntries(dir)
		if aerr != nil {
			return nil, aerr
		}
		b.accessEntries = aeList
		b.cols[observation.AWSSectionAccessEntries] = aeStatus
	}

	// 3. pod identity associations (only if endpoint verified when expectedEndpoint is set)
	if !endpointVerified {
		b.cols[observation.AWSSectionPodIdentityAssociations] = statusEntry(observation.AWSStatusNotCollected, "cluster_endpoint_unverified")
	} else {
		piList, piStatus, perr := loadSavedPodIdentityAssociations(dir)
		if perr != nil {
			return nil, perr
		}
		b.podIdentityAssociations = piList
		b.cols[observation.AWSSectionPodIdentityAssociations] = piStatus
	}

	// 4. iam roles (filtered strictly to snapshot IRSA + Pod Identity role ARNs)
	allTargetRoles := mergeRoleARNs(irsaRoles, b.podIdentityAssociations)
	roleList, roleStatus, rerr := loadSavedIAMRoles(dir, allTargetRoles, roleTargetGaps(saIncomplete, b.cols))
	if rerr != nil {
		return nil, rerr
	}
	b.iamRoles = roleList
	b.cols[observation.AWSSectionIAMRoles] = roleStatus

	// 5. ec2 instances (filtered strictly to snapshot non-Fargate Node instance IDs)
	ec2List, ec2Status, eerr := loadSavedEC2Instances(dir, ec2InstanceIDs, nodeIncomplete)
	if eerr != nil {
		return nil, eerr
	}
	b.ec2Instances = ec2List
	b.cols[observation.AWSSectionEC2Instances] = ec2Status

	// 6. iam instance profiles (filtered strictly to collected EC2 instance profile ARNs)
	profileARNs := extractInstanceProfileARNs(b.ec2Instances)
	ec2Incomplete := nodeIncomplete || ec2Status["status"] != observation.AWSStatusComplete
	profList, profStatus, ierr := loadSavedIAMInstanceProfiles(dir, profileARNs, ec2Incomplete)
	if ierr != nil {
		return nil, ierr
	}
	b.iamInstanceProfiles = profList
	b.cols[observation.AWSSectionIAMInstanceProfiles] = profStatus

	// 7. oidc-provider.json / list-open-id-connect-providers.json for the
	// cluster's OIDC issuer
	oidcList, oidcStatus, oerr := loadSavedOIDCProviders(dir, b.clusterObj)
	if oerr != nil {
		return nil, oerr
	}
	b.oidcProviders = oidcList
	b.cols[observation.AWSSectionOIDCProviders] = oidcStatus

	return b, nil
}

func loadSavedAccessEntries(dir string) ([]any, map[string]any, error) {
	listRaw, hasList, err := readOptionalJSONObject(filepath.Join(dir, "list-access-entries.json"))
	if errors.Is(err, errMalformed) {
		return nil, statusEntry(observation.AWSStatusError, "list_access_entries_malformed"), nil
	}
	if err != nil {
		return nil, nil, fmt.Errorf("aws input list-access-entries.json: %w", err)
	}
	entryPayloads, hasEntries, err := readOptionalJSONPayloads(filepath.Join(dir, "access-entries.json"), filepath.Join(dir, "access-entries"))
	if err != nil {
		return nil, nil, fmt.Errorf("aws input access-entries: %w", err)
	}
	policyPayloads, hasPolicies, err := readOptionalJSONPayloads(filepath.Join(dir, "associated-access-policies.json"), filepath.Join(dir, "associated-access-policies"))
	if err != nil {
		return nil, nil, fmt.Errorf("aws input associated-access-policies: %w", err)
	}
	if !hasList && !hasEntries && !hasPolicies {
		return nil, statusEntry(observation.AWSStatusNotCollected, "saved_file_not_present"), nil
	}

	var (
		listedARNs    []string
		listTruncated bool
	)
	listedSet := map[string]bool{}
	if hasList {
		if savedListTruncated(listRaw) {
			listTruncated = true
		}
		page, perr := accessEntryPrincipals(listRaw)
		if perr != nil {
			return nil, statusEntry(observation.AWSStatusError, "list_access_entries_malformed"), nil
		}
		for _, s := range page {
			if !listedSet[s] {
				listedSet[s] = true
				listedARNs = append(listedARNs, s)
			}
		}
		sort.Strings(listedARNs)
		if len(listedARNs) == 0 && !listTruncated {
			return nil, statusEntry(observation.AWSStatusComplete, ""), nil
		}
	}

	byPrincipal := map[string]map[string]any{}
	for _, m := range entryPayloads {
		ae := m
		if inner, ok := m["accessEntry"].(map[string]any); ok {
			ae = inner
		}
		if arn, _ := ae["principalArn"].(string); arn != "" {
			byPrincipal[arn] = ae
		}
	}
	polsByPrincipal := map[string][]map[string]any{}
	hasPolFor := map[string]bool{}
	malformedPolFor := map[string]bool{}
	for _, m := range policyPayloads {
		arn, _ := m["principalArn"].(string)
		if arn == "" {
			continue
		}
		items, ok := m["associatedAccessPolicies"].([]any)
		if !ok {
			// The API always returns the list; without it the policies are unknown.
			malformedPolFor[arn] = true
			continue
		}
		hasPolFor[arn] = true
		for _, it := range items {
			if pm, ok := it.(map[string]any); ok {
				polsByPrincipal[arn] = append(polsByPrincipal[arn], pm)
			}
		}
	}

	// Determine target principals
	principals := listedARNs
	if len(principals) == 0 && !hasList {
		for arn := range byPrincipal {
			principals = append(principals, arn)
		}
		sort.Strings(principals)
	}

	var (
		out      []any
		failures []string
	)
	if listTruncated {
		failures = append(failures, "list_access_entries_truncated")
	}
	for _, arn := range principals {
		ae, ok := byPrincipal[arn]
		if !ok {
			failures = append(failures, "missing_describe_access_entry")
			continue
		}
		if !hasPolFor[arn] {
			if malformedPolFor[arn] {
				failures = append(failures, "associated_access_policies_malformed")
			} else {
				failures = append(failures, "missing_associated_access_policies")
			}
		}
		proj, perr := projectAccessEntry(ae, polsByPrincipal[arn])
		if perr != nil {
			failures = append(failures, "access_entry_parse_failed")
			continue
		}
		out = append(out, proj)
	}
	if !hasList {
		// Without list-access-entries.json we cannot prove no other entries exist.
		failures = append(failures, "list_access_entries_file_missing")
	}
	if len(failures) > 0 {
		return out, statusEntry(observation.AWSStatusPartial, uniqueJoin(failures)), nil
	}
	return out, statusEntry(observation.AWSStatusComplete, ""), nil
}

func loadSavedIAMRoles(dir string, irsaRoles []string, targetGaps []string) ([]any, map[string]any, error) {
	if len(irsaRoles) == 0 {
		if len(targetGaps) > 0 {
			return nil, statusEntry(observation.AWSStatusPartial, uniqueJoin(targetGaps)), nil
		}
		return nil, statusEntry(observation.AWSStatusComplete, ""), nil
	}
	payloads, hasFiles, err := readOptionalJSONPayloads(filepath.Join(dir, "iam-roles.json"), filepath.Join(dir, "iam-roles"))
	if err != nil {
		return nil, nil, fmt.Errorf("aws input iam-roles: %w", err)
	}
	if !hasFiles {
		return nil, statusEntry(observation.AWSStatusNotCollected, "saved_file_not_present"), nil
	}
	targets := map[string]bool{}
	for _, arn := range irsaRoles {
		targets[arn] = true
	}
	byARN := map[string]map[string]any{}
	badTarget := map[string]bool{}
	// `aws iam list-roles` output ({"Roles":[...]}) is accepted besides get-role output.
	for _, m := range expandListPayloads(payloads, "Roles") {
		proj, perr := projectIAMRole(m)
		if perr != nil {
			// Roles nobody references are skipped; a referenced role that
			// cannot be read leaves the section PARTIAL, as in live mode.
			if arn := rawIAMARN(m, "Role"); targets[arn] {
				badTarget[arn] = true
			}
			continue
		}
		arn, _ := proj["arn"].(string)
		byARN[arn] = proj
	}
	var (
		out      []any
		missing  int
		failures []string
		emitted  = map[string]bool{}
	)
	for _, wantARN := range irsaRoles {
		proj, ok := byARN[wantARN]
		switch {
		case ok:
			if key := strings.ToLower(wantARN); !emitted[key] {
				emitted[key] = true
				out = append(out, proj)
			}
		case badTarget[wantARN]:
			failures = append(failures, "iam_role_parse_failed")
		default:
			missing++
		}
	}
	if missing == len(irsaRoles) {
		return nil, statusEntry(observation.AWSStatusNotCollected, "saved_irsa_roles_missing"), nil
	}
	if missing > 0 {
		failures = append(failures, "saved_irsa_roles_incomplete")
	}
	failures = append(failures, targetGaps...)
	if len(failures) > 0 {
		return out, statusEntry(observation.AWSStatusPartial, uniqueJoin(failures)), nil
	}
	return out, statusEntry(observation.AWSStatusComplete, ""), nil
}

// expandListPayloads flattens saved list outputs ({"<key>":[...]}) into
// their items; other payloads pass through unchanged.
func expandListPayloads(payloads []map[string]any, key string) []map[string]any {
	var out []map[string]any
	for _, m := range payloads {
		items, ok := m[key].([]any)
		if !ok {
			out = append(out, m)
			continue
		}
		for _, it := range items {
			if im, ok := it.(map[string]any); ok {
				out = append(out, im)
			}
		}
	}
	return out
}

// rawIAMARN returns the Arn of a raw IAM payload, unwrapping the get-* key.
func rawIAMARN(m map[string]any, wrapper string) string {
	if inner, ok := m[wrapper].(map[string]any); ok {
		m = inner
	}
	arn, _ := m["Arn"].(string)
	return arn
}

func snapshotServiceAccountsIncomplete(snap *observation.Snapshot) bool {
	if snap == nil || len(snap.Collections) == 0 {
		return false
	}
	for _, key := range []string{"K8S::core::ServiceAccount", "K8S::ServiceAccount"} {
		if col, ok := snap.Collections[key]; ok {
			return col == nil || col.Status != observation.CollectionComplete
		}
	}
	return true
}

func extractSnapshotIRSARoles(snap *observation.Snapshot) []string {
	seen := map[string]bool{}
	var out []string
	for _, r := range snap.Resources {
		if r.Ref.Kind != "ServiceAccount" {
			continue
		}
		meta, _ := r.Properties["metadata"].(map[string]any)
		ann, _ := meta["annotations"].(map[string]any)
		roleARN, _ := ann[irsaRoleAnnotation].(string)
		roleARN = strings.TrimSpace(roleARN)
		if roleARN != "" && !seen[roleARN] {
			seen[roleARN] = true
			out = append(out, roleARN)
		}
	}
	sort.Strings(out)
	return out
}

// errMalformed marks AWS output that is valid JSON but not the shape the API
// always returns (null or a non-object document, a missing or non-array list
// key). Section reasons carry it as "<op>_malformed".
var errMalformed = errors.New("malformed")

func runJSONObject(ctx context.Context, runner Runner, args []string) (map[string]any, error) {
	b, err := runner.Run(ctx, args)
	if err != nil {
		return nil, err
	}
	var v any
	if err := json.Unmarshal(b, &v); err != nil {
		return nil, errors.New("aws_cli_invalid_json")
	}
	m, ok := v.(map[string]any)
	if !ok || m == nil {
		return nil, errMalformed
	}
	return m, nil
}

// accessEntryPrincipals reads one list-access-entries page. The API always
// returns accessEntries as an array of principal ARNs.
func accessEntryPrincipals(raw map[string]any) ([]string, error) {
	items, ok := raw["accessEntries"].([]any)
	if !ok {
		return nil, errMalformed
	}
	out := make([]string, 0, len(items))
	for _, it := range items {
		s, ok := it.(string)
		if !ok || s == "" {
			return nil, errMalformed
		}
		out = append(out, s)
	}
	return out, nil
}

// returnedPrincipalARN is the principalArn of a describe-access-entry payload.
func returnedPrincipalARN(raw map[string]any) string {
	ae := raw
	if inner, ok := raw["accessEntry"].(map[string]any); ok {
		ae = inner
	}
	s, _ := ae["principalArn"].(string)
	return s
}

func readOptionalJSONObject(path string) (map[string]any, bool, error) {
	b, err := readSavedFile(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, err
	}
	var v any
	if err := json.Unmarshal(b, &v); err != nil {
		return nil, true, err
	}
	m, ok := v.(map[string]any)
	if !ok || m == nil {
		return nil, true, fmt.Errorf("expected a JSON object: %w", errMalformed)
	}
	return m, true, nil
}

// readSavedFile reads a saved AWS CLI output and returns it as UTF-8. Files
// written by Windows PowerShell (`>` writes UTF-16LE with a BOM in 5.1, and
// Out-File/Set-Content may add a UTF-8 BOM) are accepted: a UTF-8 BOM is
// stripped and UTF-16 with a BOM is decoded.
func readSavedFile(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return decodeSavedText(b)
}

func decodeSavedText(b []byte) ([]byte, error) {
	switch {
	case bytes.HasPrefix(b, []byte{0xEF, 0xBB, 0xBF}):
		return b[3:], nil
	case bytes.HasPrefix(b, []byte{0xFF, 0xFE}):
		return decodeUTF16(b[2:], binary.LittleEndian)
	case bytes.HasPrefix(b, []byte{0xFE, 0xFF}):
		return decodeUTF16(b[2:], binary.BigEndian)
	}
	return b, nil
}

func decodeUTF16(b []byte, order binary.ByteOrder) ([]byte, error) {
	if len(b)%2 != 0 {
		return nil, errors.New("invalid UTF-16 file: odd number of bytes")
	}
	units := make([]uint16, len(b)/2)
	for i := range units {
		units[i] = order.Uint16(b[2*i:])
	}
	return []byte(string(utf16.Decode(units))), nil
}

func readOptionalJSONPayloads(filePath, dirPath string) ([]map[string]any, bool, error) {
	var out []map[string]any
	found := false

	if b, err := readSavedFile(filePath); err == nil {
		found = true
		items, perr := decodeObjectOrArray(b)
		if perr != nil {
			return nil, true, perr
		}
		out = append(out, items...)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, false, err
	}

	entries, err := os.ReadDir(dirPath)
	if err == nil {
		var names []string
		for _, e := range entries {
			if !e.IsDir() && strings.HasSuffix(strings.ToLower(e.Name()), ".json") {
				names = append(names, e.Name())
			}
		}
		sort.Strings(names)
		if len(names) > 0 {
			found = true
		}
		for _, n := range names {
			b, rerr := readSavedFile(filepath.Join(dirPath, n))
			if rerr != nil {
				return nil, true, rerr
			}
			items, perr := decodeObjectOrArray(b)
			if perr != nil {
				return nil, true, fmt.Errorf("%s: %w", n, perr)
			}
			out = append(out, items...)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, false, err
	}
	return out, found, nil
}

func decodeObjectOrArray(b []byte) ([]map[string]any, error) {
	var v any
	if err := json.Unmarshal(b, &v); err != nil {
		return nil, err
	}
	switch x := v.(type) {
	case map[string]any:
		return []map[string]any{x}, nil
	case []any:
		out := make([]map[string]any, 0, len(x))
		for i, it := range x {
			m, ok := it.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("element %d is not a JSON object", i)
			}
			out = append(out, m)
		}
		return out, nil
	default:
		return nil, errors.New("expected JSON object or array of objects")
	}
}

func classifySectionError(err error, op string) map[string]any {
	if errors.Is(err, ErrForbidden) {
		return statusEntry(observation.AWSStatusForbidden, op+"_forbidden")
	}
	if errors.Is(err, ErrNotFound) {
		return statusEntry(observation.AWSStatusError, op+"_not_found")
	}
	if errors.Is(err, ErrCLINotFound) {
		return statusEntry(observation.AWSStatusError, "aws_cli_not_found")
	}
	return statusEntry(observation.AWSStatusError, op+"_"+shortErrTag(err))
}

func shortErrTag(err error) string {
	switch {
	case errors.Is(err, ErrForbidden):
		return "forbidden"
	case errors.Is(err, ErrNotFound):
		return "not_found"
	case errors.Is(err, ErrCLINotFound):
		return "cli_not_found"
	default:
		return err.Error()
	}
}

func uniqueJoin(items []string) string {
	seen := map[string]bool{}
	var uniq []string
	for _, s := range items {
		if !seen[s] {
			seen[s] = true
			uniq = append(uniq, s)
		}
	}
	sort.Strings(uniq)
	return strings.Join(uniq, ";")
}
