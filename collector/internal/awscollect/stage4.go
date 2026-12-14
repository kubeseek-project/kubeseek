package awscollect

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
)

func collectLivePodIdentityAssociations(ctx context.Context, runner Runner, clusterName string) ([]any, map[string]any, error) {
	ids, lerr := listPodIdentityAssociationsPaged(ctx, runner, clusterName)
	if lerr != nil {
		if errors.Is(lerr, ErrCLINotFound) {
			return nil, nil, fmt.Errorf("aws CLI not found in PATH (%w)", lerr)
		}
		return nil, classifySectionError(lerr, "eks_list_pod_identity_associations"), nil
	}
	sort.Strings(ids)
	if len(ids) == 0 {
		return nil, statusEntry(observation.AWSStatusComplete, ""), nil
	}
	var (
		out         []any
		partialNote []string
	)
	for _, id := range ids {
		raw, derr := runJSONObject(ctx, runner, []string{"eks", "describe-pod-identity-association", "--cluster-name", clusterName, "--association-id", id})
		if derr != nil {
			if errors.Is(derr, ErrCLINotFound) {
				return nil, nil, fmt.Errorf("aws CLI not found in PATH (%w)", derr)
			}
			partialNote = append(partialNote, "describe_pod_identity_association:"+shortErrTag(derr))
			continue
		}
		proj, perr := projectPodIdentityAssociation(raw)
		if perr != nil {
			partialNote = append(partialNote, "pod_identity_association_parse_failed")
			continue
		}
		if got, _ := proj["association_id"].(string); got != id {
			partialNote = append(partialNote, "pod_identity_association_id_mismatch")
			continue
		}
		out = append(out, proj)
	}
	sortPodIdentityAssociations(out)
	if len(partialNote) > 0 {
		return out, statusEntry(observation.AWSStatusPartial, uniqueJoin(partialNote)), nil
	}
	return out, statusEntry(observation.AWSStatusComplete, ""), nil
}

func listPodIdentityAssociationsPaged(ctx context.Context, runner Runner, clusterName string) ([]string, error) {
	var (
		out   []string
		seen  = map[string]bool{}
		token string
	)
	for page := 0; page < 100; page++ {
		args := []string{"eks", "list-pod-identity-associations", "--cluster-name", clusterName}
		if token != "" {
			args = append(args, "--starting-token", token)
		}
		raw, err := runJSONObject(ctx, runner, args)
		if err != nil {
			return nil, err
		}
		page, err := podIdentityAssociationIDs(raw)
		if err != nil {
			return nil, err
		}
		for _, id := range page {
			if !seen[id] {
				seen[id] = true
				out = append(out, id)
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

// podIdentityAssociationIDs reads one list-pod-identity-associations page.
// The API always returns associations as an array of summaries with an
// associationId.
func podIdentityAssociationIDs(raw map[string]any) ([]string, error) {
	items, ok := raw["associations"].([]any)
	if !ok {
		return nil, errMalformed
	}
	out := make([]string, 0, len(items))
	for _, it := range items {
		m, ok := it.(map[string]any)
		if !ok {
			return nil, errMalformed
		}
		id, _ := m["associationId"].(string)
		if id == "" {
			return nil, errMalformed
		}
		out = append(out, id)
	}
	return out, nil
}

func loadSavedPodIdentityAssociations(dir string) ([]any, map[string]any, error) {
	listRaw, hasList, err := readOptionalJSONObject(filepath.Join(dir, "list-pod-identity-associations.json"))
	if errors.Is(err, errMalformed) {
		return nil, statusEntry(observation.AWSStatusError, "list_pod_identity_associations_malformed"), nil
	}
	if err != nil {
		return nil, nil, fmt.Errorf("aws input list-pod-identity-associations.json: %w", err)
	}
	payloads, hasDesc, err := readOptionalJSONPayloads(filepath.Join(dir, "pod-identity-associations.json"), filepath.Join(dir, "pod-identity-associations"))
	if err != nil {
		return nil, nil, fmt.Errorf("aws input pod-identity-associations: %w", err)
	}
	if !hasList && !hasDesc {
		return nil, statusEntry(observation.AWSStatusNotCollected, "saved_file_not_present"), nil
	}

	var (
		listedIDs     []string
		listTruncated bool
	)
	seen := map[string]bool{}
	if hasList {
		if savedListTruncated(listRaw) {
			listTruncated = true
		}
		page, perr := podIdentityAssociationIDs(listRaw)
		if perr != nil {
			return nil, statusEntry(observation.AWSStatusError, "list_pod_identity_associations_malformed"), nil
		}
		for _, id := range page {
			if !seen[id] {
				seen[id] = true
				listedIDs = append(listedIDs, id)
			}
		}
		sort.Strings(listedIDs)
		if len(listedIDs) == 0 && !listTruncated {
			return nil, statusEntry(observation.AWSStatusComplete, ""), nil
		}
	}

	byID := map[string]map[string]any{}
	badID := map[string]bool{}
	for _, m := range payloads {
		proj, perr := projectPodIdentityAssociation(m)
		if perr != nil {
			// An unreadable association is a gap only when it is a target
			// (listed, or any saved one when no list file exists).
			assoc := m
			if inner, ok := m["association"].(map[string]any); ok {
				assoc = inner
			}
			if id, _ := assoc["associationId"].(string); id != "" {
				badID[id] = true
			}
			continue
		}
		id, _ := proj["association_id"].(string)
		byID[id] = proj
	}

	targets := listedIDs
	if len(targets) == 0 && !hasList {
		for id := range byID {
			targets = append(targets, id)
		}
		for id := range badID {
			if _, ok := byID[id]; !ok {
				targets = append(targets, id)
			}
		}
		sort.Strings(targets)
	}

	var (
		out      []any
		failures []string
	)
	if listTruncated {
		failures = append(failures, "list_pod_identity_associations_truncated")
	}
	for _, id := range targets {
		proj, ok := byID[id]
		if !ok {
			if badID[id] {
				failures = append(failures, "pod_identity_association_parse_failed")
			} else {
				failures = append(failures, "missing_describe_pod_identity_association")
			}
			continue
		}
		out = append(out, proj)
	}
	if !hasList {
		failures = append(failures, "list_pod_identity_associations_file_missing")
	}
	sortPodIdentityAssociations(out)
	if len(failures) > 0 {
		return out, statusEntry(observation.AWSStatusPartial, uniqueJoin(failures)), nil
	}
	return out, statusEntry(observation.AWSStatusComplete, ""), nil
}

func collectLiveEC2Instances(ctx context.Context, runner Runner, instanceIDs []string, nodeIncomplete bool) ([]any, map[string]any, error) {
	if len(instanceIDs) == 0 {
		if nodeIncomplete {
			return nil, statusEntry(observation.AWSStatusPartial, "snapshot_nodes_incomplete"), nil
		}
		return nil, statusEntry(observation.AWSStatusComplete, ""), nil
	}
	wantSet := map[string]bool{}
	for _, id := range instanceIDs {
		wantSet[id] = true
	}
	byID := map[string]map[string]any{}
	var (
		failures  []string
		forbidden int
		batches   int
	)
	if nodeIncomplete {
		failures = append(failures, "snapshot_nodes_incomplete")
	}
	const batchSize = 100
	for start := 0; start < len(instanceIDs); start += batchSize {
		end := start + batchSize
		if end > len(instanceIDs) {
			end = len(instanceIDs)
		}
		batch := instanceIDs[start:end]
		batches++
		token := ""
		for page := 0; page < 100; page++ {
			// A filter, unlike --instance-ids, does not fail the whole batch
			// when one instance no longer exists (a node removed by scaling).
			args := []string{"ec2", "describe-instances", "--filters", "Name=instance-id,Values=" + strings.Join(batch, ",")}
			if token != "" {
				args = append(args, "--starting-token", token)
			}
			raw, err := runJSONObject(ctx, runner, args)
			if err != nil {
				if errors.Is(err, ErrCLINotFound) {
					return nil, nil, fmt.Errorf("aws CLI not found in PATH (%w)", err)
				}
				if errors.Is(err, ErrForbidden) {
					forbidden++
				}
				failures = append(failures, "ec2_describe_instances:"+shortErrTag(err))
				break
			}
			for _, inst := range extractRawEC2Instances(raw) {
				proj, perr := projectEC2Instance(inst)
				if perr != nil {
					failures = append(failures, "ec2_instance_parse_failed")
					continue
				}
				id, _ := proj["instance_id"].(string)
				if wantSet[id] {
					byID[id] = proj
				}
			}
			next, _ := raw["NextToken"].(string)
			if next == "" {
				break
			}
			if next == token {
				failures = append(failures, "ec2_describe_instances:aws_pagination_stuck")
				break
			}
			if page == 99 {
				failures = append(failures, "ec2_describe_instances:aws_pagination_truncated")
				break
			}
			token = next
		}
	}

	var out []any
	missing := 0
	for _, id := range instanceIDs {
		if proj, ok := byID[id]; ok {
			out = append(out, proj)
		} else {
			missing++
		}
	}
	if missing > 0 && len(failures) == 0 {
		failures = append(failures, "ec2_instances_missing")
	}
	if len(failures) == 0 {
		return out, statusEntry(observation.AWSStatusComplete, ""), nil
	}
	if len(out) == 0 && forbidden == batches {
		return nil, statusEntry(observation.AWSStatusForbidden, "ec2_describe_instances_forbidden"), nil
	}
	return out, statusEntry(observation.AWSStatusPartial, uniqueJoin(failures)), nil
}

func loadSavedEC2Instances(dir string, instanceIDs []string, nodeIncomplete bool) ([]any, map[string]any, error) {
	if len(instanceIDs) == 0 {
		if nodeIncomplete {
			return nil, statusEntry(observation.AWSStatusPartial, "snapshot_nodes_incomplete"), nil
		}
		return nil, statusEntry(observation.AWSStatusComplete, ""), nil
	}
	payloads, hasFiles, err := readOptionalJSONPayloads(filepath.Join(dir, "ec2-instances.json"), filepath.Join(dir, "ec2-instances"))
	if err != nil {
		return nil, nil, fmt.Errorf("aws input ec2-instances: %w", err)
	}
	if !hasFiles {
		return nil, statusEntry(observation.AWSStatusNotCollected, "saved_file_not_present"), nil
	}
	byID := map[string]map[string]any{}
	for _, m := range payloads {
		for _, inst := range extractRawEC2Instances(m) {
			proj, perr := projectEC2Instance(inst)
			if perr != nil {
				// Only a missing InstanceId fails projection: such an item
				// cannot be a snapshot node, so it is skipped.
				continue
			}
			id, _ := proj["instance_id"].(string)
			byID[id] = proj
		}
	}
	var (
		out     []any
		missing int
	)
	for _, id := range instanceIDs {
		if proj, ok := byID[id]; ok {
			out = append(out, proj)
		} else {
			missing++
		}
	}
	if missing > 0 {
		if len(out) == 0 {
			return nil, statusEntry(observation.AWSStatusNotCollected, "saved_ec2_instances_missing"), nil
		}
		if nodeIncomplete {
			return out, statusEntry(observation.AWSStatusPartial, "saved_ec2_instances_incomplete;snapshot_nodes_incomplete"), nil
		}
		return out, statusEntry(observation.AWSStatusPartial, "saved_ec2_instances_incomplete"), nil
	}
	if nodeIncomplete {
		return out, statusEntry(observation.AWSStatusPartial, "snapshot_nodes_incomplete"), nil
	}
	return out, statusEntry(observation.AWSStatusComplete, ""), nil
}

func collectLiveIAMInstanceProfiles(ctx context.Context, runner Runner, profileARNs []string, ec2Incomplete bool) ([]any, map[string]any, error) {
	if len(profileARNs) == 0 {
		if ec2Incomplete {
			return nil, statusEntry(observation.AWSStatusPartial, "ec2_instances_incomplete"), nil
		}
		return nil, statusEntry(observation.AWSStatusComplete, ""), nil
	}
	var (
		out       []any
		forbidden int
		failures  []string
	)
	if ec2Incomplete {
		failures = append(failures, "ec2_instances_incomplete")
	}
	for _, wantARN := range profileARNs {
		_, name, ok := ParseIAMInstanceProfileARN(wantARN)
		if !ok {
			failures = append(failures, "invalid_instance_profile_arn")
			continue
		}
		raw, err := runJSONObject(ctx, runner, []string{"iam", "get-instance-profile", "--instance-profile-name", name})
		if err != nil {
			if errors.Is(err, ErrCLINotFound) {
				return nil, nil, fmt.Errorf("aws CLI not found in PATH (%w)", err)
			}
			if errors.Is(err, ErrForbidden) {
				forbidden++
			}
			failures = append(failures, "iam_get_instance_profile:"+shortErrTag(err))
			continue
		}
		proj, perr := projectIAMInstanceProfile(raw)
		if perr != nil {
			failures = append(failures, "iam_instance_profile_parse_failed")
			continue
		}
		gotARN, _ := proj["arn"].(string)
		if gotARN != wantARN {
			failures = append(failures, "instance_profile_arn_mismatch")
			continue
		}
		out = append(out, proj)
	}
	sortByARN(out)
	if len(failures) == 0 {
		return out, statusEntry(observation.AWSStatusComplete, ""), nil
	}
	if len(out) == 0 && forbidden == len(profileARNs) {
		return nil, statusEntry(observation.AWSStatusForbidden, "iam_get_instance_profile_forbidden"), nil
	}
	return out, statusEntry(observation.AWSStatusPartial, uniqueJoin(failures)), nil
}

func loadSavedIAMInstanceProfiles(dir string, profileARNs []string, ec2Incomplete bool) ([]any, map[string]any, error) {
	if len(profileARNs) == 0 {
		if ec2Incomplete {
			return nil, statusEntry(observation.AWSStatusPartial, "ec2_instances_incomplete"), nil
		}
		return nil, statusEntry(observation.AWSStatusComplete, ""), nil
	}
	payloads, hasFiles, err := readOptionalJSONPayloads(filepath.Join(dir, "iam-instance-profiles.json"), filepath.Join(dir, "iam-instance-profiles"))
	if err != nil {
		return nil, nil, fmt.Errorf("aws input iam-instance-profiles: %w", err)
	}
	if !hasFiles {
		return nil, statusEntry(observation.AWSStatusNotCollected, "saved_file_not_present"), nil
	}
	targets := map[string]bool{}
	for _, arn := range profileARNs {
		targets[arn] = true
	}
	byARN := map[string]map[string]any{}
	badTarget := map[string]bool{}
	// `aws iam list-instance-profiles` output ({"InstanceProfiles":[...]}) is
	// accepted besides get-instance-profile output.
	for _, m := range expandListPayloads(payloads, "InstanceProfiles") {
		proj, perr := projectIAMInstanceProfile(m)
		if perr != nil {
			// Unreferenced profiles are skipped; a referenced one that cannot
			// be read leaves the section PARTIAL, as in live mode.
			if arn := rawIAMARN(m, "InstanceProfile"); targets[arn] {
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
	)
	for _, wantARN := range profileARNs {
		proj, ok := byARN[wantARN]
		switch {
		case ok:
			out = append(out, proj)
		case badTarget[wantARN]:
			failures = append(failures, "iam_instance_profile_parse_failed")
		default:
			missing++
		}
	}
	sortByARN(out)
	if missing == len(profileARNs) {
		return nil, statusEntry(observation.AWSStatusNotCollected, "saved_iam_instance_profiles_missing"), nil
	}
	if missing > 0 {
		failures = append(failures, "saved_iam_instance_profiles_incomplete")
	}
	if ec2Incomplete {
		failures = append(failures, "ec2_instances_incomplete")
	}
	if len(failures) > 0 {
		return out, statusEntry(observation.AWSStatusPartial, uniqueJoin(failures)), nil
	}
	return out, statusEntry(observation.AWSStatusComplete, ""), nil
}

func extractRawEC2Instances(raw map[string]any) []map[string]any {
	var out []map[string]any
	if resList, ok := raw["Reservations"].([]any); ok {
		for _, r := range resList {
			rm, ok := r.(map[string]any)
			if !ok {
				continue
			}
			if insts, ok := rm["Instances"].([]any); ok {
				for _, it := range insts {
					if im, ok := it.(map[string]any); ok {
						out = append(out, im)
					}
				}
			}
		}
		return out
	}
	if insts, ok := raw["Instances"].([]any); ok {
		for _, it := range insts {
			if im, ok := it.(map[string]any); ok {
				out = append(out, im)
			}
		}
		return out
	}
	if _, hasID := raw["InstanceId"]; hasID {
		return []map[string]any{raw}
	}
	return nil
}

func extractSnapshotEC2InstanceIDs(snap *observation.Snapshot) []string {
	seen := map[string]bool{}
	var out []string
	for _, r := range snap.Resources {
		if r.Ref.Kind != "Node" {
			continue
		}
		if r.Labels != nil && r.Labels["eks.amazonaws.com/compute-type"] == "fargate" {
			continue
		}
		spec, _ := r.Properties["spec"].(map[string]any)
		pid, _ := spec["providerID"].(string)
		if id, ok := observation.ExtractEC2InstanceIDFromProviderID(pid); ok && !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out
}

func snapshotNodesIncomplete(snap *observation.Snapshot) bool {
	if snap == nil || len(snap.Collections) == 0 {
		return false
	}
	for _, key := range []string{"K8S::core::Node", "K8S::Node"} {
		if col, ok := snap.Collections[key]; ok {
			return col == nil || col.Status != observation.CollectionComplete
		}
	}
	return true
}

func mergeRoleARNs(irsaRoles []string, podIdentityAssocs []any) []string {
	seen := map[string]bool{}
	var out []string
	for _, arn := range irsaRoles {
		if arn != "" && !seen[arn] {
			seen[arn] = true
			out = append(out, arn)
		}
	}
	// an association's target role (role chaining, often in another account:
	// get-role then fails for it and the section is PARTIAL) is a target too
	for _, it := range podIdentityAssocs {
		m, _ := it.(map[string]any)
		for _, k := range []string{"role_arn", "target_role_arn"} {
			if arn, _ := m[k].(string); arn != "" && !seen[arn] {
				seen[arn] = true
				out = append(out, arn)
			}
		}
	}
	sort.Strings(out)
	return out
}

func extractInstanceProfileARNs(ec2Instances []any) []string {
	seen := map[string]bool{}
	var out []string
	for _, it := range ec2Instances {
		m, _ := it.(map[string]any)
		if arn, _ := m["iam_instance_profile_arn"].(string); arn != "" && !seen[arn] {
			seen[arn] = true
			out = append(out, arn)
		}
	}
	sort.Strings(out)
	return out
}

func sortPodIdentityAssociations(items []any) {
	sort.Slice(items, func(i, j int) bool {
		mi, _ := items[i].(map[string]any)
		mj, _ := items[j].(map[string]any)
		ai, _ := mi["association_id"].(string)
		aj, _ := mj["association_id"].(string)
		return ai < aj
	})
}

func sortByARN(items []any) {
	sort.Slice(items, func(i, j int) bool {
		mi, _ := items[i].(map[string]any)
		mj, _ := items[j].(map[string]any)
		ai, _ := mi["arn"].(string)
		aj, _ := mj["arn"].(string)
		return ai < aj
	})
}
