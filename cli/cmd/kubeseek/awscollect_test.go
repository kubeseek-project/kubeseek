package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

func TestAWSFlagConflictsAndOfflineGuards(t *testing.T) {
	dir := t.TempDir()
	snap := filepath.Join(dir, "snapshot.json")
	if err := os.WriteFile(snap, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	awsFile := filepath.Join(dir, "aws-supplement.json")
	if err := os.WriteFile(awsFile, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	rawDir := filepath.Join(dir, "aws-raw")
	if err := os.MkdirAll(rawDir, 0o755); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name string
		args []string
		want string
	}{
		{
			name: "offline_scan_rejects_live_aws_flag",
			args: []string{"scan", dir, "--aws"},
			want: "--aws",
		},
		{
			name: "offline_scan_rejects_live_aws_cluster",
			args: []string{"scan", dir, "--aws-cluster", "demo"},
			want: "--aws-cluster",
		},
		{
			name: "aws_supplement_conflicts_with_aws_input_dir",
			args: []string{"scan", dir, "--aws-supplement", awsFile, "--aws-input-dir", rawDir},
			want: "--aws-supplement",
		},
		{
			name: "live_collect_rejects_aws_and_aws_input_dir",
			args: []string{"collect", "--aws", "--aws-input-dir", rawDir},
			want: "--aws-input-dir",
		},
		{
			name: "missing_aws_supplement_file",
			args: []string{"scan", dir, "--aws-supplement", filepath.Join(dir, "missing.json")},
			want: "missing.json",
		},
		{
			name: "missing_aws_input_dir",
			args: []string{"scan", dir, "--aws-input-dir", filepath.Join(dir, "no-such-dir")},
			want: "no-such-dir",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := runAppWith(t, "", "", func(a *app) { a.lang = "en" }, tc.args...)
			if r.code != 2 {
				t.Fatalf("args %v: exit=%d, want 2 (stderr=%q)", tc.args, r.code, r.stderr)
			}
			if !strings.Contains(r.stderr, tc.want) {
				t.Fatalf("stderr %q missing %q", r.stderr, tc.want)
			}
		})
	}
}

func TestSummaryAWSSupplementNotes(t *testing.T) {
	a := &app{lang: "ko"}

	dComplete := &digestDoc{
		ClusterID: "k8s:eks-1",
		AWSSupplement: &digestAWSSupplement{
			Source:             "aws_cli",
			ClusterName:        "shop-eks",
			Region:             "ap-northeast-2",
			Unverified:         true,
			AccessEntriesCount: 2,
			IAMRolesCount:      1,
			Collections: map[string]struct {
				Status string `json:"status"`
				Reason string `json:"reason"`
			}{
				"cluster":        {Status: "COMPLETE"},
				"access_entries": {Status: "COMPLETE"},
				"iam_roles":      {Status: "COMPLETE"},
			},
		},
	}
	var buf bytes.Buffer
	if _, err := a.writeSummary(&buf, dComplete, summaryIn{shown: "out"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "AWS EKS 보충: 적용됨 (클러스터 shop-eks, 액세스 항목 2건, IAM 역할(신뢰 정책) 1건, 실제 EKS 미검증).") {
		t.Fatalf("complete summary missing AWS note:\n%s", buf.String())
	}

	dGaps := &digestDoc{
		ClusterID: "k8s:eks-1",
		AWSSupplement: &digestAWSSupplement{
			Source:             "saved_files",
			ClusterName:        "shop-eks",
			Unverified:         true,
			AccessEntriesCount: 0,
			IAMRolesCount:      1,
			Collections: map[string]struct {
				Status string `json:"status"`
				Reason string `json:"reason"`
			}{
				"cluster":        {Status: "COMPLETE"},
				"access_entries": {Status: "FORBIDDEN", Reason: "eks_list_access_entries_forbidden"},
				"iam_roles":      {Status: "COMPLETE"},
			},
		},
	}
	buf.Reset()
	if _, err := a.writeSummary(&buf, dGaps, summaryIn{shown: "out"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "AWS EKS 보충: 일부 공백 포함 적용 (클러스터 shop-eks, 액세스 항목 0건, IAM 역할(신뢰 정책) 1건, 미완료: access_entries=FORBIDDEN, 실제 EKS 미검증).") {
		t.Fatalf("gaps summary missing AWS gap note:\n%s", buf.String())
	}
}

// collect --aws warns, in the user's language, that the AWS data
// of a cluster reached through a tunnel could not be matched to it, and that
// AWS collection did not run as the role kubeconfig signs in with.
func TestCollectAWSWarnings(t *testing.T) {
	out := filepath.Join(t.TempDir(), "res")
	r := runApp(t, "", "collect", "--aws", "-o", out)
	if r.code != 0 {
		t.Fatalf("collect --aws: exit %d: %s", r.code, r.stderr)
	}
	for _, w := range []string{
		"Warning: kubeconfig signs in to Kubernetes as role arn:aws:iam::123456789012:role/eks-reader, but AWS collection ran with the base AWS profile, not that role.",
		"pass --aws-profile",
		"Warning: The Kubernetes API server https://127.0.0.1:6443 is not an EKS endpoint",
	} {
		if !strings.Contains(r.stderr, w) {
			t.Errorf("stderr lacks %q:\n%s", w, r.stderr)
		}
	}

	res := awsCollectSummary{EndpointCheck: "not_eks_host", ExpectedEndpoint: "https://127.0.0.1:6443",
		KubeconfigRoleARN: "arn:aws:iam::123456789012:role/eks-reader"}
	ko := strings.Join((&app{lang: "ko"}).awsCollectWarnings(res, true), "\n")
	for _, w := range []string{
		"kubeconfig는 역할 arn:aws:iam::123456789012:role/eks-reader(으)로 Kubernetes에 로그인하지만, AWS 수집은 이 역할이 아니라 기본 AWS 프로필로 실행했습니다.",
		"--aws-profile로 지정하세요",
		"Kubernetes API 서버 https://127.0.0.1:6443은(는) EKS 엔드포인트가 아니어서",
	} {
		if !strings.Contains(ko, w) {
			t.Errorf("Korean warnings lack %q:\n%s", w, ko)
		}
	}

	a := &app{lang: "en"}
	if got := a.awsCollectWarnings(awsCollectSummary{EndpointCheck: "absent"}, true); len(got) != 1 || !strings.Contains(got[0], "does not record the Kubernetes API server") {
		t.Fatalf("absent endpoint warning: %q", got)
	}
	// a summary follows in scan: it carries the endpoint warning instead
	if got := a.awsCollectWarnings(awsCollectSummary{EndpointCheck: "not_eks_host"}, false); len(got) != 0 {
		t.Fatalf("endpoint warned twice: %q", got)
	}
	if got := a.awsCollectWarnings(awsCollectSummary{EndpointCheck: "verified"}, true); len(got) != 0 {
		t.Fatalf("verified endpoint warned: %q", got)
	}
}

func TestSummaryAWSEndpointUnverifiedNote(t *testing.T) {
	d := &digestDoc{
		ClusterID: "k8s:eks-1",
		AWSSupplement: &digestAWSSupplement{
			Source:      "saved_files",
			ClusterName: "shop-eks",
			Unverified:  true,
			Collections: map[string]struct {
				Status string `json:"status"`
				Reason string `json:"reason"`
			}{
				"cluster":        {Status: "COMPLETE"},
				"access_entries": {Status: "NOT_COLLECTED", Reason: "cluster_endpoint_unverified"},
				"iam_roles":      {Status: "NOT_COLLECTED", Reason: "cluster_endpoint_unverified"},
			},
		},
	}
	for lang, want := range map[string]string{
		"ko": "경고: AWS 정보의 EKS 클러스터를 이 스캔의 Kubernetes API 서버와 대조하지 못해",
		"en": "Warning: the EKS cluster in the AWS data could not be matched to the Kubernetes API server of this scan",
	} {
		var buf bytes.Buffer
		if _, err := (&app{lang: lang}).writeSummary(&buf, d, summaryIn{shown: "out"}); err != nil {
			t.Fatal(err)
		}
		if strings.Count(buf.String(), "cluster_endpoint_unverified") != 1 || !strings.Contains(buf.String(), want) {
			t.Fatalf("%s summary lacks the endpoint note once:\n%s", lang, buf.String())
		}
	}
}

func TestScanWithAWSSupplementEndToEnd(t *testing.T) {
	snapRaw, err := os.ReadFile(filepath.Join(testdata, "snapshot.json"))
	if err != nil {
		t.Fatal(err)
	}
	var snapDoc map[string]any
	if err := json.Unmarshal(snapRaw, &snapDoc); err != nil {
		t.Fatal(err)
	}
	clusterID, _ := snapDoc["cluster_id"].(string)
	if clusterID == "" {
		t.Fatal("testdata snapshot missing cluster_id")
	}

	makeAWSSup := func(cid string) []byte {
		doc := map[string]any{
			"format":                 observation.AWSSupplementFormat,
			"cluster_id":             cid,
			"collected_at":           "2026-12-13T12:00:00Z",
			"source":                 observation.AWSSourceSavedFiles,
			"unverified_on_live_eks": true,
			"cluster_name":           "shop-eks",
			"region":                 "ap-northeast-2",
			"account_id":             "123456789012",
			"collections": map[string]any{
				"cluster":        map[string]any{"status": observation.AWSStatusComplete},
				"access_entries": map[string]any{"status": observation.AWSStatusComplete},
				"iam_roles":      map[string]any{"status": observation.AWSStatusComplete},
			},
			"cluster": map[string]any{
				"name":                "shop-eks",
				"arn":                 "arn:aws:eks:ap-northeast-2:123456789012:cluster/shop-eks",
				"endpoint":            "https://EX.gr7.ap-northeast-2.eks.amazonaws.com",
				"authentication_mode": "API_AND_CONFIG_MAP",
				"oidc_issuer":         "https://oidc.eks.ap-northeast-2.amazonaws.com/id/EX",
			},
		}
		if _, err := wire.Seal(doc); err != nil {
			t.Fatal(err)
		}
		b, err := wire.Canonical(doc)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}

	inDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(inDir, "snapshot.json"), snapRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	if supRaw, err := os.ReadFile(filepath.Join(testdata, "supplement.json")); err == nil {
		if err := os.WriteFile(filepath.Join(inDir, "supplement.json"), supRaw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// Auto-discovered aws-supplement.json in input directory
	if err := os.WriteFile(filepath.Join(inDir, "aws-supplement.json"), makeAWSSup(clusterID), 0o600); err != nil {
		t.Fatal(err)
	}
	outDir := filepath.Join(t.TempDir(), "out")
	r := runApp(t, "",
		"scan", inDir, "--scenario", scenario, "--no-checks", "--no-recommend", "-o", outDir, "--full")
	if r.code != 0 {
		t.Fatalf("scan with aws-supplement failed (exit %d): %s", r.code, r.stderr)
	}
	if !strings.Contains(r.stdout, "AWS EKS supplement: applied (cluster shop-eks, 0 access entries, 0 IAM roles (trust policies), unverified on live EKS).") {
		t.Fatalf("scan stdout missing AWS supplement summary note:\n%s", r.stdout)
	}
	repRaw, err := os.ReadFile(filepath.Join(outDir, "report.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(repRaw), `"aws_supplement_attached":true`) {
		t.Fatalf("report.json missing aws_supplement_attached:true")
	}

	// Mismatched cluster_id via --aws-supplement must fail
	badSup := filepath.Join(t.TempDir(), "bad-aws.json")
	if err := os.WriteFile(badSup, makeAWSSup("k8s:other-cluster"), 0o600); err != nil {
		t.Fatal(err)
	}
	outDir2 := filepath.Join(t.TempDir(), "out2")
	r2 := runAppWith(t, "", "", func(a *app) { a.lang = "en" },
		"scan", inDir, "--scenario", scenario, "--no-checks", "--no-recommend", "--aws-supplement", badSup, "-o", outDir2)
	if r2.code == 0 || !strings.Contains(r2.stderr, "aws_supplement_cluster_mismatch") {
		t.Fatalf("expected cluster mismatch failure, got code=%d stderr=%q", r2.code, r2.stderr)
	}
	if exists(filepath.Join(outDir2, "aws-supplement.json")) {
		t.Fatal("a rejected --aws-supplement was kept with the results")
	}

	// An accepted --aws-supplement is kept with the results; another one in
	// -o DIR is refused.
	goodSup := filepath.Join(t.TempDir(), "good-aws.json")
	if err := os.WriteFile(goodSup, makeAWSSup(clusterID), 0o600); err != nil {
		t.Fatal(err)
	}
	outDir3 := filepath.Join(t.TempDir(), "out3")
	if r3 := runApp(t, "", "scan", inDir, "--scenario", scenario, "--no-checks", "--no-recommend", "--aws-supplement", goodSup, "-o", outDir3); r3.code != 0 {
		t.Fatalf("scan --aws-supplement failed (exit %d): %s", r3.code, r3.stderr)
	}
	if kept, err := os.ReadFile(filepath.Join(outDir3, "aws-supplement.json")); err != nil || string(kept) != string(makeAWSSup(clusterID)) {
		t.Fatalf("--aws-supplement not kept with the results: %v", err)
	}
	outDir4 := t.TempDir()
	if err := os.WriteFile(filepath.Join(outDir4, "aws-supplement.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if r4 := runApp(t, "", "scan", inDir, "--scenario", scenario, "--no-checks", "--no-recommend", "-o", outDir4); r4.code == 0 {
		t.Fatal("scan -o DIR with a stale aws-supplement.json was accepted")
	}
	// naming the output directory's own supplement is not a conflict
	outDir5 := t.TempDir()
	own := filepath.Join(outDir5, "aws-supplement.json")
	if err := os.WriteFile(own, makeAWSSup(clusterID), 0o600); err != nil {
		t.Fatal(err)
	}
	if r5 := runApp(t, "", "scan", inDir, "--scenario", scenario, "--no-checks", "--no-recommend", "--aws-supplement", own, "-o", outDir5); r5.code != 0 {
		t.Fatalf("scan -o DIR --aws-supplement DIR/aws-supplement.json failed (exit %d): %s", r5.code, r5.stderr)
	}
	// --aws-input-dir never overwrites the supplement a collection left
	rawDir := t.TempDir()
	if r6 := runApp(t, "", "scan", inDir, "--no-checks", "--no-recommend", "--aws-input-dir", rawDir, "-o", outDir5); r6.code == 0 || !strings.Contains(r6.stderr, "aws-supplement.json") {
		t.Fatalf("scan --aws-input-dir over an existing aws-supplement.json: code=%d stderr=%q", r6.code, r6.stderr)
	}
}
