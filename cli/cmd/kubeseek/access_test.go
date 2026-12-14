package main

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

// TestInstallAgentlessAccess: install --agentless asks the kubeconfig's
// address, lifetime and file after the Secret question, issues the token
// after the apply and writes the file only its owner reads.
func TestInstallAgentlessAccess(t *testing.T) {
	dir := t.TempDir()
	r, calls := runKubectlIn(t, dir, "ok", "", false, "install", "--agentless", "--yes", "--secrets")
	if r.code != exitOK {
		t.Fatalf("exit %d: %s", r.code, r.stderr)
	}
	// the token is asked for after the apply, for the reader, 30 days
	var order []string
	for _, c := range calls {
		order = append(order, c.verb())
	}
	if i, j := slices.Index(order, "apply"), slices.Index(order, "create"); i < 0 || j < i {
		t.Fatalf("calls in order %q", order)
	}
	tok := callsOf(calls, "create")[0].Args
	if !slices.Contains(tok, "token") || !slices.Contains(tok, readerSA) || !slices.Contains(tok, "--duration=2592000s") {
		t.Errorf("create token: %q", tok)
	}
	var canToken bool
	for _, c := range callsOf(calls, "auth") {
		canToken = canToken || slices.Contains(c.Args, "--subresource=token")
	}
	if !canToken {
		t.Error("the token permission was not checked")
	}
	ann := callsOf(calls, "annotate")
	if len(ann) != 1 || !slices.Contains(ann[0].Args, annAccessServer+"=https://10.0.0.1:6443") {
		t.Errorf("annotate: %v", ann)
	}
	file := filepath.Join(dir, "kubeseek-reader-test-ctx.kubeconfig")
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	y := string(b)
	for _, s := range []string{
		`server: "https://10.0.0.1:6443"`,
		"certificate-authority-data: " + base64.StdEncoding.EncodeToString([]byte("FAKE CA")),
		`token: "fake.reader.token"`,
		`current-context: "kubeseek-reader@test-ctx"`,
	} {
		if !strings.Contains(y, s) {
			t.Errorf("kubeconfig lacks %q:\n%s", s, y)
		}
	}
	if strings.Contains(y, "tls-server-name") || strings.Contains(y, "admin") {
		t.Errorf("kubeconfig has more than it should:\n%s", y)
	}
	if runtime.GOOS != "windows" {
		if fi, _ := os.Stat(file); fi.Mode().Perm() != 0o600 {
			t.Errorf("mode %v", fi.Mode().Perm())
		}
	}
	for _, s := range []string{"kubeconfig for scans: kubeseek-reader-test-ctx.kubeconfig (token 30d, server https://10.0.0.1:6443)",
		"Installed.", "Wrote kubeseek-reader-test-ctx.kubeconfig", "Only you can read this file",
		"kubeseek scan --kubeconfig kubeseek-reader-test-ctx.kubeconfig", "kubeseek access", "kubeseek uninstall --agentless"} {
		if !strings.Contains(r.stdout, s) {
			t.Errorf("stdout lacks %q:\n%s", s, r.stdout)
		}
	}
	if strings.Contains(r.stdout, "aws eks") {
		t.Errorf("not an EKS sign-in, yet AWS steps:\n%s", r.stdout)
	}

	// the file exists now: without a terminal that stops before anything is applied
	r, calls = runKubectlIn(t, dir, "ok", "", false, "install", "--agentless", "--yes", "--secrets")
	if r.code != exitUsage || len(callsOf(calls, "apply")) != 0 || !strings.Contains(r.stderr, "exists") {
		t.Errorf("existing file: exit %d, %d applies: %s", r.code, len(callsOf(calls, "apply")), r.stderr)
	}

	// the admin's API server is loopback: CI needs --server
	r, calls = runKubectl(t, "loopback", "", false, "install", "--agentless", "--yes", "--secrets")
	if r.code != exitUsage || len(callsOf(calls, "apply")) != 0 || !strings.Contains(r.stderr, "--server") {
		t.Errorf("loopback: exit %d: %s", r.code, r.stderr)
	}
	// with --server another host: the certificate name defaults to the admin's host
	dir = t.TempDir()
	r, _ = runKubectlIn(t, dir, "loopback", "", false, "install", "--agentless", "--yes", "--secrets",
		"--server", "https://203.0.113.5:16443", "--token-duration", "7d", "--output", "scan.kubeconfig")
	if r.code != exitOK {
		t.Fatalf("--server: exit %d: %s", r.code, r.stderr)
	}
	b, _ = os.ReadFile(filepath.Join(dir, "scan.kubeconfig"))
	if !strings.Contains(string(b), `server: "https://203.0.113.5:16443"`) || !strings.Contains(string(b), `tls-server-name: "127.0.0.1"`) {
		t.Errorf("--server kubeconfig:\n%s", b)
	}

	// skipped certificate checks get no token
	r, calls = runKubectl(t, "insecure", "", false, "install", "--agentless", "--yes", "--secrets")
	if r.code != exitRuntime || len(callsOf(calls, "apply")) != 0 || !strings.Contains(r.stderr, "insecure-skip-tls-verify") {
		t.Errorf("insecure: exit %d: %s", r.code, r.stderr)
	}

	// bad flags
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"install", "--agentless", "--yes", "--secrets", "--token-duration", "5m"}, "10m or more"},
		{[]string{"install", "--agentless", "--yes", "--secrets", "--server", "http://10.0.0.1:6443"}, "https://"},
		{[]string{"install", "--image", "k:1", "--yes", "--secrets", "--server", "https://10.0.0.1:6443"}, "--server goes with --agentless only"},
	} {
		r, calls := runKubectl(t, "ok", "", false, tc.args...)
		if r.code != exitUsage || !strings.Contains(r.stderr, tc.want) || len(callsOf(calls, "apply")) != 0 {
			t.Errorf("%v: exit %d: %s", tc.args, r.code, r.stderr)
		}
	}

	// a token that could not be issued leaves the install and says how to retry
	r, _ = runKubectl(t, "tokenfail", "", false, "install", "--agentless", "--yes", "--secrets")
	if r.code != exitRuntime || !strings.Contains(r.stderr, "the token was not issued") || !strings.Contains(r.stderr, "kubeseek access") {
		t.Errorf("tokenfail: exit %d: %s", r.code, r.stderr)
	}
}

// TestAccessAsk: at a terminal another address asks the certificate name;
// a file that exists asks before it is replaced.
func TestAccessAsk(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.kubeconfig"), []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	// address through a tunnel, certificate name "kubernetes", 12h, a.kubeconfig: no, b.kubeconfig
	in := "https://127.0.0.1:16443\nkubernetes\n12h\na.kubeconfig\nn\nb.kubeconfig\n"
	r, calls := runKubectlIn(t, dir, "ok", in, true, "access")
	if r.code != exitOK {
		t.Fatalf("exit %d: %s %s", r.code, r.stdout, r.stderr)
	}
	for _, s := range []string{"Address the scanning computer reaches the API server at [https://10.0.0.1:6443]",
		"Name in the API server certificate [10.0.0.1]", "Token lifetime [30d]", "a.kubeconfig exists. Replace it?"} {
		if !strings.Contains(r.stderr, s) {
			t.Errorf("stderr lacks %q: %s", s, r.stderr)
		}
	}
	if len(callsOf(calls, "apply")) != 0 {
		t.Error("access applied manifests")
	}
	if tok := callsOf(calls, "create"); len(tok) != 1 || !slices.Contains(tok[0].Args, "--duration=43200s") {
		t.Errorf("create token: %v", tok)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "a.kubeconfig")); string(b) != "old" {
		t.Error("a.kubeconfig was replaced after no")
	}
	b, err := os.ReadFile(filepath.Join(dir, "b.kubeconfig"))
	if err != nil || !strings.Contains(string(b), `tls-server-name: "kubernetes"`) || !strings.Contains(string(b), `server: "https://127.0.0.1:16443"`) {
		t.Errorf("b.kubeconfig (%v):\n%s", err, b)
	}

	// the last address and certificate name are the defaults; the same host asks no name
	dir = t.TempDir()
	r, _ = runKubectlIn(t, dir, "readerprev", "\n\n\n\n", true, "access")
	if r.code != exitOK || !strings.Contains(r.stderr, "[https://127.0.0.1:16443]") || !strings.Contains(r.stderr, "[kubernetes]") {
		t.Fatalf("readerprev: exit %d: %s", r.code, r.stderr)
	}
	b, _ = os.ReadFile(filepath.Join(dir, "kubeseek-reader-test-ctx.kubeconfig"))
	if !strings.Contains(string(b), `tls-server-name: "kubernetes"`) {
		t.Errorf("readerprev kubeconfig:\n%s", b)
	}

	// no reader: install first
	r, calls = runKubectl(t, "noreader", "", false, "access")
	if r.code != exitRuntime || !strings.Contains(r.stderr, "kubeseek install --agentless") || len(callsOf(calls, "create")) != 0 {
		t.Errorf("noreader: exit %d: %s", r.code, r.stderr)
	}

	// the API server gave less than asked
	r, _ = runKubectl(t, "tokenshort", "", false, "access")
	if r.code != exitOK || !strings.Contains(r.stdout, "The API server gave 24h instead of the 30d asked") {
		t.Errorf("tokenshort: exit %d: %s", r.code, r.stdout)
	}
}

func TestParseLifetime(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want time.Duration
		ok   bool
	}{
		{"30d", 30 * 24 * time.Hour, true},
		{"12h", 12 * time.Hour, true},
		{"90m", 90 * time.Minute, true},
		{"5m", 5 * time.Minute, false},
		{"0d", 0, false},
		{"99999d", 0, false},
		{"week", 0, false},
	} {
		d, ok := parseLifetime(tc.in)
		if ok != tc.ok || ok && d != tc.want {
			t.Errorf("parseLifetime(%q) = %v %v", tc.in, d, ok)
		}
	}
	if !eksExec(`C:\Program Files\Amazon\AWSCLIV2\aws.exe`, []string{"eks", "get-token"}) || eksExec("kubelogin", nil) {
		t.Error("eksExec")
	}
	if got := defaultAccessFile("arn:aws:eks:ap-northeast-2:1:cluster/prod"); got != "kubeseek-reader-arn-aws-eks-ap-northeast-2-1-cluster-prod.kubeconfig" {
		t.Errorf("defaultAccessFile = %q", got)
	}
}
