package main

import (
	"bytes"
	"strings"
	"testing"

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
