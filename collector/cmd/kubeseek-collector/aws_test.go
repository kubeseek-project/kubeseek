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
	return writeSnapshotWithServer(t, dir, clusterID, irsaARN, "")
}

// writeSnapshotWithServer writes a minimal snapshot; apiServer, when set, is
// its collector.api_server.
func writeSnapshotWithServer(t *testing.T, dir, clusterID, irsaARN, apiServer string) string {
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
	if apiServer != "" {
		doc["collector"] = map[string]any{"profile": "kubeseek-api-collector/v1", "api_server": apiServer}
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

// Without --expected-endpoint, collect-aws matches against the API
// server the snapshot recorded; a tunnel or no record keeps the cluster
// section only, a different EKS host still stops the collection.
func TestCollectAWSCommandUsesSnapshotAPIServer(t *testing.T) {
	const demo = "https://DEMO.gr7.ap-northeast-2.eks.amazonaws.com"
	inDir := t.TempDir()
	for name, v := range map[string]any{
		"describe-cluster.json": map[string]any{"cluster": map[string]any{
			"name": "demo-eks", "arn": "arn:aws:eks:ap-northeast-2:123456789012:cluster/demo-eks", "endpoint": demo,
			"accessConfig": map[string]any{"authenticationMode": "API"},
		}},
		"list-access-entries.json":            map[string]any{"accessEntries": []any{}},
		"list-pod-identity-associations.json": map[string]any{"associations": []any{}},
	} {
		b, _ := json.Marshal(v)
		if err := os.WriteFile(filepath.Join(inDir, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("KUBECONFIG", filepath.Join(t.TempDir(), "no-kubeconfig"))
	for _, tc := range []struct {
		name, apiServer string
		code            int
		check, access   string
		expected        string
	}{
		{"recorded EKS endpoint", demo + ":443/", 0, "verified", "COMPLETE", ""},
		{"recorded tunnel", "https://127.0.0.1:6443", 0, "not_eks_host", "NOT_COLLECTED", "https://127.0.0.1:6443"},
		{"nothing recorded", "", 0, "absent", "NOT_COLLECTED", ""},
		{"recorded other EKS cluster", "https://OTHER.gr7.ap-northeast-2.eks.amazonaws.com", 1, "", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			snapPath := writeSnapshotWithServer(t, dir, "k8s:eks-test", "", tc.apiServer)
			var stdout, stderr bytes.Buffer
			code := run(context.Background(), []string{"collect-aws", "--snapshot", snapPath, "--out", filepath.Join(dir, "aws.json"), "--aws-input-dir", inDir}, &stdout, &stderr, nil)
			if code != tc.code {
				t.Fatalf("exit %d, want %d: %s", code, tc.code, stderr.String())
			}
			if tc.code != 0 {
				if !strings.Contains(stderr.String(), "aws_cluster_endpoint_mismatch") {
					t.Fatalf("stderr = %q", stderr.String())
				}
				return
			}
			var sum struct {
				Check       string            `json:"endpoint_check"`
				Expected    string            `json:"expected_endpoint"`
				Collections map[string]string `json:"collections"`
			}
			if err := json.Unmarshal(stdout.Bytes(), &sum); err != nil {
				t.Fatal(err)
			}
			if sum.Check != tc.check || sum.Collections["access_entries"] != tc.access || sum.Collections["cluster"] != "COMPLETE" || sum.Expected != tc.expected {
				t.Fatalf("summary = %s", stdout.String())
			}
		})
	}
}

// The role kubeconfig assumes for Kubernetes is named in the summary
// when AWS collection runs without --aws-profile (kubeseek warns about it);
// it is never written into the supplement.
func TestCollectAWSCommandKubeconfigRoleNotAssumed(t *testing.T) {
	const (
		server = "https://ROLE.gr7.ap-northeast-2.eks.amazonaws.com"
		role   = "arn:aws:iam::123456789012:role/eks-reader"
	)
	t.Setenv(envSelfServiceAccount, "")
	dir := t.TempDir()
	kc := filepath.Join(dir, "kubeconfig")
	cfg := "apiVersion: v1\nkind: Config\ncurrent-context: eks\n" +
		"clusters:\n- name: c\n  cluster:\n    server: " + server + "\n" +
		"users:\n- name: u\n  user:\n    exec:\n      apiVersion: client.authentication.k8s.io/v1beta1\n      command: aws\n" +
		"      args: [eks, get-token, --cluster-name, role-eks, --region, ap-northeast-2, --role-arn, " + role + "]\n" +
		"contexts:\n- name: eks\n  context:\n    cluster: c\n    user: u\n"
	if err := os.WriteFile(kc, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	snapPath := writeMinimalSnapshot(t, dir, "k8s:role", "")
	runner := &cmdFakeRunner{fn: func(args []string) ([]byte, error) {
		switch strings.Join(args[:2], " ") {
		case "eks describe-cluster":
			return json.Marshal(map[string]any{"cluster": map[string]any{"name": "role-eks", "arn": "arn:aws:eks:ap-northeast-2:123456789012:cluster/role-eks", "endpoint": server}})
		case "eks list-access-entries":
			return json.Marshal(map[string]any{"accessEntries": []any{}})
		case "eks list-pod-identity-associations":
			return json.Marshal(map[string]any{"associations": []any{}})
		}
		t.Fatalf("unexpected aws CLI invocation: %v", args)
		return nil, nil
	}}
	for _, tc := range []struct {
		name  string
		extra []string
		want  string
	}{
		{"base profile", nil, role},
		{"explicit profile", []string{"--aws-profile", "eks-reader"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := filepath.Join(t.TempDir(), "aws.json")
			var stdout, stderr bytes.Buffer
			args := append([]string{"--snapshot", snapPath, "--out", out, "--kubeconfig", kc}, tc.extra...)
			if code := runCollectAWS(context.Background(), args, &stdout, &stderr, runner); code != 0 {
				t.Fatalf("exit %d: %s", code, stderr.String())
			}
			var sum struct {
				Role string `json:"kubeconfig_role_arn"`
			}
			if err := json.Unmarshal(stdout.Bytes(), &sum); err != nil || sum.Role != tc.want {
				t.Fatalf("kubeconfig_role_arn = %q, want %q (%s, %v)", sum.Role, tc.want, stdout.String(), err)
			}
			b, err := os.ReadFile(out)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(b), "eks-reader") {
				t.Fatalf("the kubeconfig role was written into the supplement: %s", b)
			}
		})
	}
}

type cmdFakeRunner struct {
	fn func(args []string) ([]byte, error)
}

func (f *cmdFakeRunner) Run(_ context.Context, args []string) ([]byte, error) { return f.fn(args) }
