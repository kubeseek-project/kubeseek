package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/kubeseek-project/kubeseek/collector/internal/awscollect"
	"github.com/kubeseek-project/kubeseek/collector/internal/kubeapi"
	"github.com/kubeseek-project/kubeseek/contracts/observation"
)

// snapshotAPIServer is the Kubernetes API server URL the snapshot was
// collected from (collector.api_server), or "" for a snapshot from before
// it was recorded. Only collect-aws reads it; the engine does not.
func snapshotAPIServer(snap *observation.Snapshot) string {
	if snap == nil {
		return ""
	}
	c, _ := snap.Doc["collector"].(map[string]any)
	v, _ := c["api_server"].(string)
	return v
}

func runCollectAWS(ctx context.Context, args []string, stdout, stderr io.Writer, runner awscollect.Runner) int {
	fs := flag.NewFlagSet("collect-aws", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var (
		snapshotPath     string
		outPath          string
		clusterName      string
		region           string
		profile          string
		inputDir         string
		expectedEndpoint string
		kubeconfigPath   string
		kubeContext      string
		timeout          time.Duration
	)
	fs.StringVar(&snapshotPath, "snapshot", "", "snapshot.json to bind cluster_id and IRSA ServiceAccounts")
	fs.StringVar(&outPath, "out", "", "aws-supplement.json output file")
	fs.StringVar(&clusterName, "aws-cluster", "", "EKS cluster name (default: inferred from kubeconfig exec)")
	fs.StringVar(&region, "aws-region", "", "AWS region (default: inferred from kubeconfig exec or server URL)")
	fs.StringVar(&profile, "aws-profile", "", "AWS CLI profile (default: inferred from kubeconfig exec AWS_PROFILE)")
	fs.StringVar(&inputDir, "aws-input-dir", "", "directory of saved AWS CLI JSON files (offline mode; does not invoke aws CLI)")
	fs.StringVar(&expectedEndpoint, "expected-endpoint", "", "expected Kubernetes API server endpoint for cluster verification")
	fs.StringVar(&kubeconfigPath, "kubeconfig", "", "kubeconfig file for EKS hint extraction and endpoint verification")
	fs.StringVar(&kubeContext, "context", "", "kubeconfig context")
	fs.DurationVar(&timeout, "timeout", 30*time.Second, "per AWS CLI command timeout")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 || snapshotPath == "" || outPath == "" {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	if timeout < time.Second {
		fmt.Fprintln(stderr, "kubeseek-collector: --timeout must be at least 1s")
		return 2
	}
	if same(snapshotPath, outPath) {
		fmt.Fprintln(stderr, "kubeseek-collector: --snapshot and --out must differ")
		return 2
	}

	snap, err := observation.LoadSnapshot(snapshotPath)
	if err != nil {
		fmt.Fprintf(stderr, "kubeseek-collector: %v\n", err)
		return 1
	}

	// Resolve kubeconfig hints in live mode (required for endpoint verification
	// unless --expected-endpoint was supplied) or when kubeconfig/context was
	// explicitly passed.
	var hint kubeapi.EKSHint
	if inputDir == "" || kubeconfigPath != "" || kubeContext != "" {
		h, herr := kubeapi.ResolveEKSHint(kubeapi.Options{Kubeconfig: kubeconfigPath, Context: kubeContext})
		if herr == nil {
			hint = h
		} else if kubeconfigPath != "" || kubeContext != "" || (inputDir == "" && expectedEndpoint == "" && os.Getenv(envSelfServiceAccount) == "") {
			fmt.Fprintf(stderr, "kubeseek-collector: %v (or pass --expected-endpoint)\n", herr)
			return 1
		}
	}

	// Live AWS CLI collection is agentless-only; skip cleanly when in-cluster.
	if inputDir == "" && (hint.InCluster || (kubeconfigPath == "" && os.Getenv(envSelfServiceAccount) != "")) {
		summary, merr := json.Marshal(map[string]any{
			"skipped": true,
			"reason":  "in_cluster_aws_cli_disabled",
		})
		if merr != nil {
			fmt.Fprintf(stderr, "kubeseek-collector: marshal summary: %v\n", merr)
			return 1
		}
		fmt.Fprintln(stdout, string(summary))
		return 0
	}

	// The role kubeconfig assumes to sign in to Kubernetes is never
	// assumed for AWS collection; without --aws-profile the summary names
	// it so that kubeseek can warn
	roleNotAssumed := ""
	if inputDir == "" && profile == "" {
		roleNotAssumed = hint.RoleARN
	}
	if clusterName == "" {
		clusterName = hint.ClusterName
	}
	if region == "" {
		region = hint.Region
	}
	if profile == "" {
		profile = hint.Profile
	}
	// The API server the snapshot was collected from comes before the
	// current kubeconfig, which may point elsewhere by now
	if expectedEndpoint == "" {
		expectedEndpoint = snapshotAPIServer(snap)
	}
	if expectedEndpoint == "" && hint.Server != "" {
		expectedEndpoint = hint.Server
	}

	if inputDir == "" && strings.TrimSpace(clusterName) == "" {
		fmt.Fprintln(stderr, "kubeseek-collector: could not infer EKS cluster name from kubeconfig; pass --aws-cluster NAME")
		return 2
	}

	if runner == nil && inputDir == "" {
		runner = &awscollect.CLIRunner{
			Region:  strings.TrimSpace(region),
			Profile: strings.TrimSpace(profile),
			Timeout: timeout,
		}
	}

	res, err := awscollect.Collect(ctx, awscollect.Options{
		Snapshot:         snap,
		ClusterName:      clusterName,
		Region:           region,
		Profile:          profile,
		ExpectedEndpoint: expectedEndpoint,
		InputDir:         inputDir,
		Runner:           runner,
	})
	if err != nil {
		fmt.Fprintf(stderr, "kubeseek-collector: aws collection failed: %v\n", err)
		return 1
	}
	if err := writeDoc(outPath, res.Doc); err != nil {
		fmt.Fprintf(stderr, "kubeseek-collector: write %s: %v\n", outPath, err)
		return 1
	}

	statuses := map[string]string{}
	for _, k := range res.Supplement.SortedCollectionNames() {
		statuses[k] = res.Supplement.Collections[k].Status
	}
	sum := map[string]any{
		"aws_supplement":         outPath,
		"cluster_id":             res.Supplement.ClusterID,
		"cluster_name":           res.Supplement.ClusterName,
		"region":                 res.Supplement.Region,
		"source":                 res.Supplement.CollectionSource,
		"unverified_on_live_eks": res.Supplement.UnverifiedOnLiveEKS,
		"collections":            statuses,
		"access_entries":         len(res.Supplement.AccessEntries),
		"iam_roles":              len(res.Supplement.IAMRoles),
		"endpoint_check":         res.EndpointCheck,
	}
	if res.EndpointCheck == awscollect.EndpointNotEKS {
		if norm, err := awscollect.NormalizeEndpoint(expectedEndpoint); err == nil {
			sum["expected_endpoint"] = norm
		}
	}
	if roleNotAssumed != "" {
		sum["kubeconfig_role_arn"] = roleNotAssumed
	}
	summary, merr := json.Marshal(sum)
	if merr != nil {
		fmt.Fprintf(stderr, "kubeseek-collector: marshal summary: %v\n", merr)
		return 1
	}
	fmt.Fprintln(stdout, string(summary))
	return 0
}
