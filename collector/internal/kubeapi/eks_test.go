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

// execEnv is the element type of execConfig.Env (an unnamed struct).
type execEnv = struct {
	Name  string `yaml:"name"`
	Value string `yaml:"value"`
}

// Bugs: Windows exec commands (aws.cmd, aws.bat, full paths) were not
// recognised, and the env precedence depended on the order in exec.env.
func TestExtractEKSHintWindowsCommandsAndEnvPrecedence(t *testing.T) {
	const server = "https://ABC.gr7.ap-northeast-2.eks.amazonaws.com"
	for _, cmd := range []string{
		`C:\Program Files\Amazon\AWSCLIV2\aws.exe`,
		`C:\tools\AWS.CMD`,
		`aws.bat`,
		`/usr/local/bin/aws`,
	} {
		h := extractEKSHint("ctx", server, &execConfig{Command: cmd, Args: []string{"eks", "get-token", "--cluster-name", "win-eks"}})
		if h.ClusterName != "win-eks" {
			t.Errorf("command %q not recognised as aws: %+v", cmd, h)
		}
	}
	for _, cmd := range []string{`C:\bin\aws-iam-authenticator.exe`, `aws-iam-authenticator.cmd`} {
		h := extractEKSHint("ctx", server, &execConfig{Command: cmd, Args: []string{"token", "-i", "auth-eks"}})
		if h.ClusterName != "auth-eks" {
			t.Errorf("command %q not recognised as aws-iam-authenticator: %+v", cmd, h)
		}
	}
	if h := extractEKSHint("ctx", server, &execConfig{Command: `C:\bin\awsx.cmd`, Args: []string{"--cluster-name", "x"}}); h.ClusterName != "" {
		t.Errorf("awsx.cmd must not be read as aws: %+v", h)
	}

	envs := []execEnv{
		{Name: "AWS_DEFAULT_REGION", Value: "us-east-1"},
		{Name: "AWS_DEFAULT_PROFILE", Value: "default-profile"},
		{Name: "AWS_REGION", Value: "eu-west-1"},
		{Name: "AWS_PROFILE", Value: "audit"},
	}
	for _, order := range [][]int{{0, 1, 2, 3}, {3, 2, 1, 0}, {2, 0, 3, 1}} {
		var env []execEnv
		for _, i := range order {
			env = append(env, envs[i])
		}
		h := extractEKSHint("ctx", server, &execConfig{Command: "aws", Args: []string{"eks", "get-token", "--cluster-name", "c"}, Env: env})
		if h.Region != "eu-west-1" || h.Profile != "audit" {
			t.Errorf("env order %v: region=%q profile=%q, want eu-west-1/audit", order, h.Region, h.Profile)
		}
		// Arguments still beat the environment.
		h = extractEKSHint("ctx", server, &execConfig{Command: "aws", Args: []string{"eks", "get-token", "--cluster-name", "c", "--region", "ap-south-1", "--profile", "cli"}, Env: env})
		if h.Region != "ap-south-1" || h.Profile != "cli" {
			t.Errorf("env order %v with args: region=%q profile=%q", order, h.Region, h.Profile)
		}
	}
	// AWS_DEFAULT_* alone is still used.
	h := extractEKSHint("ctx", server, &execConfig{Command: "aws", Env: []execEnv{{Name: "AWS_DEFAULT_REGION", Value: "us-east-2"}, {Name: "AWS_DEFAULT_PROFILE", Value: "dp"}}})
	if h.Region != "us-east-2" || h.Profile != "dp" {
		t.Errorf("default-only env: %+v", h)
	}
}

// The role kubeconfig assumes to sign in to Kubernetes is read into
// the hint (never assumed); anything that is not an IAM role ARN is dropped.
func TestExtractEKSHintRoleARN(t *testing.T) {
	const (
		server = "https://ABC.gr7.ap-northeast-2.eks.amazonaws.com"
		role   = "arn:aws:iam::123456789012:role/path/eks-reader"
	)
	for _, tc := range []struct {
		cmd  string
		args []string
		want string
	}{
		{"aws", []string{"eks", "get-token", "--cluster-name", "c", "--role-arn", role}, role},
		{"aws", []string{"eks", "get-token", "--cluster-name", "c", "--role-arn=" + role}, role},
		{"aws-iam-authenticator", []string{"token", "-i", "c", "-r", role}, role},
		{"aws-iam-authenticator", []string{"token", "-i", "c", "--role", role}, role},
		{"aws-iam-authenticator", []string{"token", "-i", "c", "--role=" + role}, role},
		{"aws", []string{"eks", "get-token", "--cluster-name", "c"}, ""},
		// -r is aws-iam-authenticator's; for aws it is not a role
		{"aws", []string{"eks", "get-token", "--cluster-name", "c", "-r", role}, ""},
		{"aws", []string{"eks", "get-token", "--role-arn", "arn:aws:iam::123456789012:user/alice"}, ""},
		{"aws", []string{"eks", "get-token", "--role-arn", "arn:aws:iam::123456789012:role/x\x1b[31m"}, ""},
		{"aws", []string{"eks", "get-token", "--role-arn"}, ""},
	} {
		h := extractEKSHint("ctx", server, &execConfig{Command: tc.cmd, Args: tc.args})
		if h.RoleARN != tc.want {
			t.Errorf("%s %v: RoleARN = %q, want %q", tc.cmd, tc.args, h.RoleARN, tc.want)
		}
	}
}
