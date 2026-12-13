package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

func writeMinimalSnapshot(t *testing.T, dir, clusterID, irsaARN string) string {
	t.Helper()
	res := []any{}
	if irsaARN != "" {
		res = append(res, map[string]any{
			"id":               "k8s://" + clusterID + "/sa-1",
			"type":             "K8S::core::ServiceAccount",
			"api_version":      "v1",
			"kind":             "ServiceAccount",
			"namespace":        "shop",
			"name":             "shop-api",
			"uid":              "sa-1",
			"resource_version": "1",
			"snapshot_id":      "snap-1",
			"labels":           map[string]any{},
			"owner_references": []any{},
			"properties": map[string]any{
				"metadata": map[string]any{
					"annotations": map[string]any{
						"eks.amazonaws.com/role-arn": irsaARN,
					},
				},
			},
		})
	}
	doc := map[string]any{
		"format":      "kubeseek.snapshot.v1",
		"snapshot_id": "snap-1",
		"cluster_id":  clusterID,
		"inventory": map[string]any{
			"resources":   res,
			"collections": map[string]any{},
		},
	}
	if _, err := wire.Seal(doc); err != nil {
		t.Fatal(err)
	}
	b, err := wire.Canonical(doc)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "snapshot.json")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestCollectAWSCommandSavedFilesAndInClusterSkip(t *testing.T) {
	dir := t.TempDir()
	roleARN := "arn:aws:iam::123456789012:role/shop-irsa"
	snapPath := writeMinimalSnapshot(t, dir, "k8s:eks-test", roleARN)
	inDir := filepath.Join(dir, "aws-raw")
	if err := os.MkdirAll(inDir, 0o755); err != nil {
		t.Fatal(err)
	}
	writeJSON := func(name string, v any) {
		b, _ := json.Marshal(v)
		if err := os.WriteFile(filepath.Join(inDir, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeJSON("describe-cluster.json", map[string]any{
		"cluster": map[string]any{
			"name":         "demo-eks",
			"arn":          "arn:aws:eks:ap-northeast-2:123456789012:cluster/demo-eks",
			"endpoint":     "https://DEMO.gr7.ap-northeast-2.eks.amazonaws.com",
			"accessConfig": map[string]any{"authenticationMode": "API"},
			"identity":     map[string]any{"oidc": map[string]any{"issuer": "https://oidc.eks.ap-northeast-2.amazonaws.com/id/DEMO"}},
		},
	})
	writeJSON("list-access-entries.json", map[string]any{"accessEntries": []any{}})
	writeJSON("iam-roles.json", []any{
		map[string]any{
			"Role": map[string]any{
				"RoleName": "shop-irsa",
				"Arn":      roleARN,
				"AssumeRolePolicyDocument": map[string]any{
					"Version":   "2012-10-17",
					"Statement": []any{map[string]any{"Effect": "Allow", "Action": "sts:AssumeRoleWithWebIdentity"}},
				},
			},
		},
	})

	outPath := filepath.Join(dir, "aws-supplement.json")
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{
		"collect-aws",
		"--snapshot", snapPath,
		"--out", outPath,
		"--aws-input-dir", inDir,
		"--expected-endpoint", "https://DEMO.gr7.ap-northeast-2.eks.amazonaws.com",
	}, &stdout, &stderr, nil)
	if code != 0 {
		t.Fatalf("collect-aws exit %d: %s", code, stderr.String())
	}
	snap, err := observation.LoadSnapshot(snapPath)
	if err != nil {
		t.Fatal(err)
	}
	awsSup, err := observation.LoadAWSSupplement(outPath, snap)
	if err != nil {
		t.Fatalf("LoadAWSSupplement: %v", err)
	}
	if awsSup.Cluster == nil || awsSup.Cluster.Name != "demo-eks" || len(awsSup.IAMRoles) != 1 {
		t.Fatalf("unexpected loaded supplement: %+v", awsSup)
	}

	// Endpoint mismatch must fail (exit 1)
	stdout.Reset()
	stderr.Reset()
	code = run(context.Background(), []string{
		"collect-aws",
		"--snapshot", snapPath,
		"--out", filepath.Join(dir, "bad.json"),
		"--aws-input-dir", inDir,
		"--expected-endpoint", "https://WRONG.gr7.ap-northeast-2.eks.amazonaws.com",
	}, &stdout, &stderr, nil)
	if code != 1 || !strings.Contains(stderr.String(), "aws_cluster_endpoint_mismatch") {
		t.Fatalf("expected endpoint mismatch exit 1, got %d (%s)", code, stderr.String())
	}

	// In-cluster live mode must skip without invoking aws CLI (exit 0, skipped:true)
	t.Setenv(envSelfServiceAccount, "kubeseek")
	stdout.Reset()
	stderr.Reset()
	code = run(context.Background(), []string{
		"collect-aws",
		"--snapshot", snapPath,
		"--out", filepath.Join(dir, "skipped.json"),
		"--aws-cluster", "demo-eks",
	}, &stdout, &stderr, nil)
	if code != 0 || !strings.Contains(stdout.String(), `"skipped":true`) {
		t.Fatalf("expected in-cluster skip, got code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}

	// Live mode without kubeconfig or --expected-endpoint must fail (cannot silently skip endpoint check)
	t.Setenv(envSelfServiceAccount, "")
	t.Setenv("KUBECONFIG", filepath.Join(dir, "nonexistent-kubeconfig"))
	stdout.Reset()
	stderr.Reset()
	code = run(context.Background(), []string{
		"collect-aws",
		"--snapshot", snapPath,
		"--out", filepath.Join(dir, "unverified.json"),
		"--aws-cluster", "demo-eks",
	}, &stdout, &stderr, nil)
	if code != 1 || !strings.Contains(stderr.String(), "--expected-endpoint") {
		t.Fatalf("expected missing kubeconfig refusal, got code=%d stderr=%q", code, stderr.String())
	}
}
