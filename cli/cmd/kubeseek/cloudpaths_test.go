package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/spf13/pflag"
)

func TestCheckRunCloudPathsFlag(t *testing.T) {
	a := &app{lang: "ko"}
	for _, tc := range []struct {
		val     string
		wantErr bool
	}{
		{"auto", false},
		{"on", false},
		{"off", false},
		{"ON", false},
		{"bogus", true},
	} {
		fs := pflag.NewFlagSet("test", pflag.ContinueOnError)
		a.addOptions(fs, engineRun)
		if err := fs.Set("cloud-paths", tc.val); err != nil {
			t.Fatal(err)
		}
		err := checkRun(fs)
		if tc.wantErr && err == nil {
			t.Errorf("--cloud-paths %q: expected error", tc.val)
		}
		if !tc.wantErr && err != nil {
			t.Errorf("--cloud-paths %q: unexpected error %v", tc.val, err)
		}
	}
}

func TestWriteSummaryCloudPathsAndCloudIdentity(t *testing.T) {
	a := &app{lang: "ko"}
	roleARN := "arn:aws:iam::123456789012:role/eks-app-role"
	d := &digestDoc{
		ClusterID:   "k8s:eks-test",
		CollectedAt: "2026-12-13T05:00:00Z",
		ObjectNames: true,
		Names: map[string]struct{ Kind, Namespace, Name string }{
			"pod-1": {Kind: "Pod", Namespace: "app", Name: "web"},
			"sa-1":  {Kind: "ServiceAccount", Namespace: "app", Name: "irsa-sa"},
		},
		CloudPaths: &digestCloudPaths{
			Status:     "APPLIED",
			Mode:       "auto",
			Reason:     "aws_evidence_detected",
			Provider:   "aws",
			PathsAdded: 5,
			Unverified: true,
		},
		Paths: []digestPath{
			{
				Scenario: "KubeSeek-072",
				Name:     "ServiceAccount 연결 클라우드 신원 웹 토큰 획득",
				Path:     "p001",
				Value:    "TRUE",
				Effect:   "CLOUD_WEB_IDENTITY_TOKEN_OBTAINED",
				Connections: []digestConn{
					{
						Effect: "CLOUD_WEB_IDENTITY_TOKEN_OBTAINED",
						Source: map[string]any{"kind": "PodContainer", "uid": "pod-1", "container": "app"},
						Via:    []string{"sa-1"},
						Target: map[string]any{"kind": "CloudIdentity", "provider": "aws", "mechanism": "eks_irsa", "id": roleARN},
					},
				},
			},
		},
	}
	var buf bytes.Buffer
	if _, err := a.writeSummary(&buf, d, summaryIn{shown: "out"}); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{
		"KubeSeek-072",
		"클라우드 신원 " + roleARN,
		"클라우드 웹 신원 토큰 획득",
		"클라우드 신원 경로: 적용됨 (경로 5개, 실제 EKS 미검증).",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("summary missing %q:\n%s", want, out)
		}
	}

	// NOT_APPLICABLE cases: no_cloud_evidence and GKE adapter missing
	for _, tc := range []struct {
		cp   *digestCloudPaths
		want string
	}{
		{
			cp:   &digestCloudPaths{Status: "NOT_APPLICABLE", Mode: "auto", Reason: "no_cloud_evidence"},
			want: "클라우드 신원 경로: 적용 안 됨 (클라우드 근거 없음).",
		},
		{
			cp:   &digestCloudPaths{Status: "NOT_APPLICABLE", Mode: "auto", Reason: "adapter_not_implemented", Provider: "GKE"},
			want: "클라우드 신원 경로: 적용 안 됨 (GKE 어댑터 미구현).",
		},
	} {
		buf.Reset()
		d2 := &digestDoc{ClusterID: "k8s:test", CloudPaths: tc.cp}
		if _, err := a.writeSummary(&buf, d2, summaryIn{shown: "out"}); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(buf.String(), tc.want) {
			t.Errorf("summary missing %q:\n%s", tc.want, buf.String())
		}
	}

	// pathMatchesSearch must match CloudIdentity target ARN (id field)
	if !pathMatchesSearch(d, d.Paths[0], "eks-app-role") {
		t.Errorf("pathMatchesSearch failed to match CloudIdentity role ARN")
	}
}

func TestCatalogSelectionIncludesCloudPaths(t *testing.T) {
	c := &catalogDoc{}
	c.Definitions = append(c.Definitions, struct {
		Ref       string   `json:"definition_ref"`
		Namespace string   `json:"namespace"`
		ID        string   `json:"id"`
		Name      string   `json:"name"`
		PathIDs   []string `json:"path_ids"`
	}{
		Ref:       "builtin:KubeSeek-072",
		Namespace: "builtin",
		ID:        "KubeSeek-072",
		Name:      "ServiceAccount 연결 클라우드 신원 웹 토큰 획득",
		PathIDs:   []string{"p001", "p002", "p003", "p004", "p005"},
	})
	for _, pid := range []string{"p001", "p002", "p003", "p004", "p005"} {
		c.CloudSelection.Keys = append(c.CloudSelection.Keys, struct {
			Ref  string `json:"definition_ref"`
			Path string `json:"path_id"`
		}{Ref: "builtin:KubeSeek-072", Path: pid})
	}
	doc, missing := c.selection([]string{"KubeSeek-072"})
	if missing != "" {
		t.Fatalf("missing=%q", missing)
	}
	keys, _ := doc["keys"].([]any)
	if len(keys) != 5 {
		t.Fatalf("selection keys=%d, want 5 (%v)", len(keys), doc)
	}
	if !c.hasCloudKey(doc) {
		t.Fatalf("hasCloudKey(KubeSeek-072) = false, want true")
	}
}

func TestCloudIdentityExportDiffAndFilter(t *testing.T) {
	roleA := "arn:aws:iam::123456789012:role/eks-app-a"
	roleB := "arn:aws:iam::123456789012:role/eks-app-b"
	mkDigest := func(role string) *digestDoc {
		return &digestDoc{
			ClusterID:   "k8s:eks-test",
			CollectedAt: "2026-12-13T05:00:00Z",
			ObjectNames: true,
			Names: map[string]struct{ Kind, Namespace, Name string }{
				"pod-1": {Kind: "Pod", Namespace: "app", Name: "web"},
				"sa-1":  {Kind: "ServiceAccount", Namespace: "app", Name: "irsa-sa"},
			},
			Paths: []digestPath{
				{
					Scenario: "KubeSeek-072",
					Name:     "ServiceAccount 연결 클라우드 신원 웹 토큰 획득",
					Path:     "p001",
					Value:    "TRUE",
					Effect:   "CLOUD_WEB_IDENTITY_TOKEN_OBTAINED",
					Connections: []digestConn{
						{
							Effect: "CLOUD_WEB_IDENTITY_TOKEN_OBTAINED",
							Source: map[string]any{"kind": "PodContainer", "uid": "pod-1", "container": "app"},
							Via:    []string{"sa-1"},
							Target: map[string]any{
								"kind":                "CloudIdentity",
								"provider":            "aws",
								"mechanism":           "eks_irsa",
								"id":                  role,
								"service_account_uid": "sa-1",
							},
						},
					},
				},
			},
		}
	}

	dA := mkDigest(roleA)
	dB := mkDigest(roleB)

	// Export (OCSF & ASFF) must include CloudIdentity ARN (without k8s:// prefix in ASFF) and linked SA.
	fs, _ := exportPaths(dA, dA.Paths, map[string]pathRec{})
	if len(fs) != 1 {
		t.Fatalf("findings = %d, want 1", len(fs))
	}
	ev := exportEval{id: "ev1", cluster: dA.ClusterID, collected: dA.CollectedAt, at: time.Date(2026, 12, 13, 5, 0, 0, 0, time.UTC)}
	ocsf := ocsfFindings(ev, fs)
	rawOCSF, _ := json.Marshal(ocsf)
	if !strings.Contains(string(rawOCSF), `"uid":"`+roleA+`"`) || !strings.Contains(string(rawOCSF), `"uid":"sa-1"`) {
		t.Fatalf("OCSF missing CloudIdentity or SA resource: %s", rawOCSF)
	}
	asff := asffFindings(ev, fs, asffTarget{account: "123456789012", region: "ap-northeast-2", product: "arn:aws:securityhub:ap-northeast-2:123456789012:product/123456789012/default"})
	rawASFF, _ := json.Marshal(asff)
	if !strings.Contains(string(rawASFF), `"Id":"`+roleA+`"`) {
		t.Fatalf("ASFF missing direct CloudIdentity ARN Id: %s", rawASFF)
	}
	if strings.Contains(string(rawASFF), "k8s://k8s:eks-test/CloudIdentity/") {
		t.Fatalf("ASFF must not prefix CloudIdentity ARN with k8s://: %s", rawASFF)
	}

	// diff must detect IAM role ARN change as ConnectionsChanged=true.
	diff := compareResults(dA, dB, [2]*snapDoc{})
	if len(diff.Paths) != 1 || diff.Paths[0].Change != changeKept || !diff.Paths[0].ConnectionsChanged {
		t.Fatalf("diff failed to detect CloudIdentity role ARN change: %+v", diff.Paths)
	}

	// namespace filter must match CloudIdentity target via service_account_uid even if source is in another namespace.
	dCross := mkDigest(roleA)
	dCross.Names["pod-1"] = struct{ Kind, Namespace, Name string }{Kind: "Pod", Namespace: "other", Name: "web"}
	dCross.Paths[0].Connections[0].Via = nil
	if !pathInNamespace(dCross, dCross.Paths[0], "app") {
		t.Fatalf("pathInNamespace did not match CloudIdentity via service_account_uid")
	}

	// Summary in English, empty provider adapter_not_implemented, and legacy digest (CloudPaths == nil).
	aEn := &app{lang: "en"}
	var buf bytes.Buffer
	dNoProv := &digestDoc{
		ClusterID:  "k8s:test",
		CloudPaths: &digestCloudPaths{Status: "NOT_APPLICABLE", Mode: "auto", Reason: "adapter_not_implemented"},
	}
	if _, err := aEn.writeSummary(&buf, dNoProv, summaryIn{shown: "out"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "Cloud identity paths: not applicable (adapter not implemented).") {
		t.Fatalf("unexpected en summary for generic adapter_not_implemented:\n%s", buf.String())
	}
	buf.Reset()
	if _, err := aEn.writeSummary(&buf, &digestDoc{ClusterID: "k8s:legacy"}, summaryIn{shown: "out"}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), "Cloud identity paths:") {
		t.Fatalf("legacy report without cloud_paths should not print cloud paths note:\n%s", buf.String())
	}

	// Stage 4 AWS supplement counts + Pod Identity & IMDS effect rendering in CLI summary
	aKo := &app{lang: "ko"}
	buf.Reset()
	dStage4 := &digestDoc{
		ClusterID:   "k8s:eks-stage4",
		CollectedAt: "2026-12-13T05:00:00Z",
		ObjectNames: true,
		Names: map[string]struct{ Kind, Namespace, Name string }{
			"pod-1": {Kind: "Pod", Namespace: "app", Name: "web"},
		},
		AWSSupplement: &digestAWSSupplement{
			ClusterName:              "shop-eks",
			AccessEntriesCount:       2,
			IAMRolesCount:            3,
			PodIdentityCount:         1,
			EC2InstancesCount:        4,
			IAMInstanceProfilesCount: 1,
		},
		Paths: []digestPath{
			{
				Scenario: "KubeSeek-073",
				Name:     "ServiceAccount 연결 클라우드 Pod Identity 자격 증명 획득",
				Path:     "p001",
				Value:    "TRUE",
				Effect:   "CLOUD_POD_IDENTITY_OBTAINED",
				Connections: []digestConn{{
					Effect: "CLOUD_POD_IDENTITY_OBTAINED",
					Source: map[string]any{"kind": "PodContainer", "uid": "pod-1", "container": "app"},
					Target: map[string]any{"kind": "CloudIdentity", "provider": "aws", "mechanism": "eks_pod_identity", "id": roleA},
				}},
			},
			{
				Scenario: "KubeSeek-074",
				Name:     "노드 메타데이터 서비스(IMDS)로 노드 클라우드 IAM 역할 획득",
				Path:     "p001",
				Value:    "TRUE",
				Effect:   "CLOUD_NODE_IAM_ROLE_OBTAINED",
				Connections: []digestConn{{
					Effect: "CLOUD_NODE_IAM_ROLE_OBTAINED",
					Source: map[string]any{"kind": "PodContainer", "uid": "pod-1", "container": "app"},
					Target: map[string]any{"kind": "CloudIdentity", "provider": "aws", "mechanism": "ec2_imds", "id": roleB},
				}},
			},
		},
	}
	if _, err := aKo.writeSummary(&buf, dStage4, summaryIn{shown: "out"}); err != nil {
		t.Fatal(err)
	}
	outS4 := buf.String()
	for _, want := range []string{
		"Pod Identity 1건, EC2 4건, 인스턴스 프로파일 1건",
		"클라우드 Pod Identity 역할 획득",
		"노드 IMDS로 노드 IAM 역할 획득",
	} {
		if !strings.Contains(outS4, want) {
			t.Errorf("Stage 4 summary missing %q:\n%s", want, outS4)
		}
	}
}

func TestCloudPathsConflictExit2(t *testing.T) {
	// --scenario KubeSeek-072 --cloud-paths off -> exit 2 before collection
	r := runApp(t, collectorFails, "scan", "--scenario", "KubeSeek-072", "--cloud-paths", "off")
	if r.code != exitUsage {
		t.Fatalf("--scenario KubeSeek-072 --cloud-paths off: code=%d want %d (stderr=%s)", r.code, exitUsage, r.stderr)
	}

	// --selection FILE (with KubeSeek-072) --cloud-paths off -> exit 2 before collection
	selFile := filepath.Join(t.TempDir(), "sel.json")
	if err := os.WriteFile(selFile, []byte(`{"mode":"KEYS","keys":[{"definition_ref":"builtin:KubeSeek-072","path_id":"p001"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	r = runApp(t, collectorFails, "scan", "--selection", selFile, "--cloud-paths", "off")
	if r.code != exitUsage {
		t.Fatalf("--selection KubeSeek-072 --cloud-paths off: code=%d want %d (stderr=%s)", r.code, exitUsage, r.stderr)
	}
}
