package kubeapi

import (
	"os"
	"path/filepath"
	"testing"
)

func TestResolveEKSHintFromExecAndServer(t *testing.T) {
	dir := t.TempDir()
	kc := `apiVersion: v1
kind: Config
current-context: prod-eks
clusters:
- name: prod-eks
  cluster:
    server: https://ABCDEF1234.gr7.ap-northeast-2.eks.amazonaws.com/
contexts:
- name: prod-eks
  context:
    cluster: prod-eks
    user: prod-user
- name: auth-eks
  context:
    cluster: prod-eks
    user: auth-user
users:
- name: prod-user
  user:
    exec:
      apiVersion: client.authentication.k8s.io/v1beta1
      command: aws
      args:
        - eks
        - get-token
        - --cluster-name
        - shop-prod
        - --region=ap-northeast-2
      env:
        - name: AWS_PROFILE
          value: sec-audit
- name: auth-user
  user:
    exec:
      apiVersion: client.authentication.k8s.io/v1beta1
      command: aws-iam-authenticator
      args:
        - token
        - -i
        - shop-auth
`
	p := filepath.Join(dir, "config")
	if err := os.WriteFile(p, []byte(kc), 0o600); err != nil {
		t.Fatal(err)
	}

	h, err := ResolveEKSHint(Options{Kubeconfig: p})
	if err != nil {
		t.Fatalf("ResolveEKSHint: %v", err)
	}
	if h.InCluster {
		t.Fatal("expected InCluster=false")
	}
	if h.Server != "https://ABCDEF1234.gr7.ap-northeast-2.eks.amazonaws.com" {
		t.Fatalf("server = %q", h.Server)
	}
	if h.ClusterName != "shop-prod" || h.Region != "ap-northeast-2" || h.Profile != "sec-audit" {
		t.Fatalf("unexpected hint: %+v", h)
	}

	// aws-iam-authenticator fallback + region inferred from EKS endpoint URL
	h2, err := ResolveEKSHint(Options{Kubeconfig: p, Context: "auth-eks"})
	if err != nil {
		t.Fatalf("ResolveEKSHint auth-eks: %v", err)
	}
	if h2.ClusterName != "shop-auth" || h2.Region != "ap-northeast-2" || h2.Profile != "" {
		t.Fatalf("unexpected auth hint: %+v", h2)
	}
}
