// Package awscollect collects read-only AWS EKS supplement data outside the
// cluster (agentless only) via the AWS CLI or saved AWS CLI JSON outputs.
package awscollect

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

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

	// ExpectedEndpoint is the kubeconfig server URL. When set, describe-cluster's
	// cluster.endpoint must match it after normalization, preventing AWS data from
	// cluster B from being attached to cluster A's snapshot.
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

	type collectedSections struct {
		cols                    map[string]any
		clusterObj              map[string]any
		accessEntries           []any
		iamRoles                []any
		podIdentityAssociations []any
		ec2Instances            []any
		iamInstanceProfiles     []any
	}
	var (
		source      string
		sec         collectedSections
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
		var saved *collectedBundle
		saved, err = collectSavedFiles(o.InputDir, o.ExpectedEndpoint, irsaRoles, saIncomplete, ec2InstanceIDs, nodeIncomplete)
		if err != nil {
			return nil, err
		}
		sec = collectedSections{
			cols:                    saved.cols,
			clusterObj:              saved.clusterObj,
			accessEntries:           saved.accessEntries,
			iamRoles:                saved.iamRoles,
			podIdentityAssociations: saved.podIdentityAssociations,
			ec2Instances:            saved.ec2Instances,
			iamInstanceProfiles:     saved.iamInstanceProfiles,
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
		var live *collectedBundle
		live, err = collectLive(ctx, runner, clusterName, o.ExpectedEndpoint, irsaRoles, saIncomplete, ec2InstanceIDs, nodeIncomplete)
		if err != nil {
			return nil, err
		}
		sec = collectedSections{
			cols:                    live.cols,
			clusterObj:              live.clusterObj,
			accessEntries:           live.accessEntries,
			iamRoles:                live.iamRoles,
			podIdentityAssociations: live.podIdentityAssociations,
			ec2Instances:            live.ec2Instances,
			iamInstanceProfiles:     live.iamInstanceProfiles,
		}
	}

	if sec.clusterObj != nil {
		if n, _ := sec.clusterObj["name"].(string); n != "" && clusterName == "" {
			clusterName = n
		}
		if arn, _ := sec.clusterObj["arn"].(string); arn != "" {
			if acct := accountFromEKSARN(arn); acct != "" {
				accountID = acct
			}
			if reg := regionFromEKSARN(arn); reg != "" && region == "" {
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
	return &Result{Doc: canonDoc, Supplement: parsed}, nil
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
}

func collectLive(ctx context.Context, runner Runner, clusterName, expectedEndpoint string, irsaRoles []string, saIncomplete bool, ec2InstanceIDs []string, nodeIncomplete bool) (*collectedBundle, error) {
	b := &collectedBundle{
		cols: map[string]any{
			observation.AWSSectionCluster:                 statusEntry(observation.AWSStatusNotCollected, ""),
			observation.AWSSectionAccessEntries:           statusEntry(observation.AWSStatusNotCollected, ""),
			observation.AWSSectionIAMRoles:                statusEntry(observation.AWSStatusNotCollected, ""),
			observation.AWSSectionPodIdentityAssociations: statusEntry(observation.AWSStatusNotCollected, ""),
			observation.AWSSectionEC2Instances:            statusEntry(observation.AWSStatusNotCollected, ""),
			observation.AWSSectionIAMInstanceProfiles:     statusEntry(observation.AWSStatusNotCollected, ""),
		},
	}

	// 1. eks describe-cluster (also verifies cluster endpoint against kubeconfig server)
	endpointVerified := expectedEndpoint == ""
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
			ep, _ := proj["endpoint"].(string)
			if verr := verifyEndpointMatch(expectedEndpoint, ep, clusterName); verr != nil {
				return nil, verr
			}
			endpointVerified = true
			b.clusterObj = proj
			b.cols[observation.AWSSectionCluster] = statusEntry(observation.AWSStatusComplete, "")
		}
	}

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
	piStatusMap, _ := b.cols[observation.AWSSectionPodIdentityAssociations].(map[string]any)
	rolesIncomplete := saIncomplete || piStatusMap["status"] != observation.AWSStatusComplete
	roleList, roleStatus, rerr := collectLiveIAMRoles(ctx, runner, allTargetRoles, rolesIncomplete)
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
		if items, ok := raw["accessEntries"].([]any); ok {
			for _, it := range items {
				if s, ok := it.(string); ok && s != "" && !seen[s] {
					seen[s] = true
					out = append(out, s)
				}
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
		if items, ok := raw["associatedAccessPolicies"].([]any); ok {
			for _, it := range items {
				if m, ok := it.(map[string]any); ok {
					out = append(out, m)
				}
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

func collectLiveIAMRoles(ctx context.Context, runner Runner, irsaRoles []string, saIncomplete bool) ([]any, map[string]any, error) {
	if len(irsaRoles) == 0 {
		if saIncomplete {
			return nil, statusEntry(observation.AWSStatusPartial, "snapshot_serviceaccounts_incomplete"), nil
		}
		return nil, statusEntry(observation.AWSStatusComplete, ""), nil
	}
	var (
		out       []any
		forbidden int
		failures  []string
	)
	if saIncomplete {
		failures = append(failures, "snapshot_serviceaccounts_incomplete")
	}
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
	b := &collectedBundle{
		cols: map[string]any{
			observation.AWSSectionCluster:                 statusEntry(observation.AWSStatusNotCollected, "saved_file_not_present"),
			observation.AWSSectionAccessEntries:           statusEntry(observation.AWSStatusNotCollected, "saved_file_not_present"),
			observation.AWSSectionIAMRoles:                statusEntry(observation.AWSStatusNotCollected, "saved_file_not_present"),
			observation.AWSSectionPodIdentityAssociations: statusEntry(observation.AWSStatusNotCollected, "saved_file_not_present"),
			observation.AWSSectionEC2Instances:            statusEntry(observation.AWSStatusNotCollected, "saved_file_not_present"),
			observation.AWSSectionIAMInstanceProfiles:     statusEntry(observation.AWSStatusNotCollected, "saved_file_not_present"),
		},
	}

	// 1. describe-cluster.json
	endpointVerified := expectedEndpoint == ""
	clusterPath := filepath.Join(dir, "describe-cluster.json")
	if raw, ok, rerr := readOptionalJSONObject(clusterPath); rerr != nil {
		return nil, fmt.Errorf("aws input %s: %w", clusterPath, rerr)
	} else if ok {
		proj, perr := projectCluster(raw)
		if perr != nil {
			return nil, fmt.Errorf("aws input %s: %w", clusterPath, perr)
		}
		ep, _ := proj["endpoint"].(string)
		cn, _ := proj["name"].(string)
		if verr := verifyEndpointMatch(expectedEndpoint, ep, cn); verr != nil {
			return nil, verr
		}
		endpointVerified = true
		b.clusterObj = proj
		b.cols[observation.AWSSectionCluster] = statusEntry(observation.AWSStatusComplete, "")
	}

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
	piStatusMap, _ := b.cols[observation.AWSSectionPodIdentityAssociations].(map[string]any)
	rolesIncomplete := saIncomplete || piStatusMap["status"] == observation.AWSStatusPartial
	roleList, roleStatus, rerr := loadSavedIAMRoles(dir, allTargetRoles, rolesIncomplete)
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

	return b, nil
}

func loadSavedAccessEntries(dir string) ([]any, map[string]any, error) {
	listRaw, hasList, err := readOptionalJSONObject(filepath.Join(dir, "list-access-entries.json"))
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
		if items, ok := listRaw["accessEntries"].([]any); ok {
			for _, it := range items {
				if s, ok := it.(string); ok && s != "" && !listedSet[s] {
					listedSet[s] = true
					listedARNs = append(listedARNs, s)
				}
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
	for _, m := range policyPayloads {
		arn, _ := m["principalArn"].(string)
		if arn == "" {
			continue
		}
		hasPolFor[arn] = true
		if items, ok := m["associatedAccessPolicies"].([]any); ok {
			for _, it := range items {
				if pm, ok := it.(map[string]any); ok {
					polsByPrincipal[arn] = append(polsByPrincipal[arn], pm)
				}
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
			failures = append(failures, "missing_associated_access_policies")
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

func loadSavedIAMRoles(dir string, irsaRoles []string, saIncomplete bool) ([]any, map[string]any, error) {
	if len(irsaRoles) == 0 {
		if saIncomplete {
			return nil, statusEntry(observation.AWSStatusPartial, "snapshot_serviceaccounts_incomplete"), nil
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
	byARN := map[string]map[string]any{}
	for _, m := range payloads {
		proj, perr := projectIAMRole(m)
		if perr != nil {
			return nil, nil, fmt.Errorf("aws input iam-roles: %w", perr)
		}
		arn, _ := proj["arn"].(string)
		byARN[arn] = proj
	}
	var (
		out     []any
		missing int
	)
	for _, wantARN := range irsaRoles {
		if proj, ok := byARN[wantARN]; ok {
			out = append(out, proj)
		} else {
			missing++
		}
	}
	if missing > 0 {
		if len(out) == 0 {
			return nil, statusEntry(observation.AWSStatusNotCollected, "saved_irsa_roles_missing"), nil
		}
		if saIncomplete {
			return out, statusEntry(observation.AWSStatusPartial, "saved_irsa_roles_incomplete;snapshot_serviceaccounts_incomplete"), nil
		}
		return out, statusEntry(observation.AWSStatusPartial, "saved_irsa_roles_incomplete"), nil
	}
	if saIncomplete {
		return out, statusEntry(observation.AWSStatusPartial, "snapshot_serviceaccounts_incomplete"), nil
	}
	return out, statusEntry(observation.AWSStatusComplete, ""), nil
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

func runJSONObject(ctx context.Context, runner Runner, args []string) (map[string]any, error) {
	b, err := runner.Run(ctx, args)
	if err != nil {
		return nil, err
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, errors.New("aws_cli_invalid_json")
	}
	return m, nil
}

func readOptionalJSONObject(path string) (map[string]any, bool, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, err
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, true, err
	}
	return m, true, nil
}

func readOptionalJSONPayloads(filePath, dirPath string) ([]map[string]any, bool, error) {
	var out []map[string]any
	found := false

	if b, err := os.ReadFile(filePath); err == nil {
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
			b, rerr := os.ReadFile(filepath.Join(dirPath, n))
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
