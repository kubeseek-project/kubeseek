package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

// TestMain lets TestStdioServe run this test binary as the server:
// KUBESEEK_MCP_TEST_SERVE holds the JSON arguments of "mcp serve".
func TestMain(m *testing.M) {
	if a := os.Getenv("KUBESEEK_MCP_TEST_SERVE"); a != "" {
		var args []string
		if err := json.Unmarshal([]byte(a), &args); err != nil {
			os.Exit(2)
		}
		os.Exit(run("mcp", args))
	}
	os.Exit(m.Run())
}

// A flag error prints the usage with every flag's default: the token from
// the environment must not be one of them.
func TestUsageHidesEnvToken(t *testing.T) {
	const secret = "s3cr3t-token-from-env-0123456789"
	args, _ := json.Marshal([]string{"--no-such-flag"})
	cmd := exec.Command(os.Args[0], "-test.run=^$")
	cmd.Env = append(os.Environ(), "KUBESEEK_MCP_TEST_SERVE="+string(args), "KUBESEEK_MCP_TOKEN="+secret)
	out, _ := cmd.CombinedOutput()
	if !strings.Contains(string(out), "-token") || strings.Contains(string(out), secret) {
		t.Fatalf("usage output:\n%s", out)
	}
}

// TestStdioServe: an MCP client over stdin/stdout initializes, lists the
// tools and calls one against the built-in definitions; the server's log
// on stderr carries the input hash, not the arguments.
func TestStdioServe(t *testing.T) {
	args, _ := json.Marshal([]string{"--workspace", t.TempDir()})
	cmd := exec.Command(os.Args[0], "-test.run=^$")
	cmd.Env = append(os.Environ(), "KUBESEEK_MCP_TEST_SERVE="+string(args))
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cs, err := sdk.NewClient(&sdk.Implementation{Name: "stdio-test", Version: "1"}, nil).Connect(ctx, &sdk.CommandTransport{Command: cmd}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := cs.InitializeResult().ServerInfo.Name; got != "kubeseek" {
		t.Fatalf("server %q", got)
	}
	tools, err := cs.ListTools(ctx, nil)
	if err != nil || len(tools.Tools) != 21 {
		t.Fatalf("tools/list: %v %v", tools, err)
	}
	const marker = "KubeSeek-04"
	res, err := cs.CallTool(ctx, &sdk.CallToolParams{Name: "kubeseek_list_scenarios", Arguments: map[string]any{"query": marker}})
	if err != nil || res.IsError {
		t.Fatalf("tools/call: %v %+v", err, res)
	}
	b, _ := json.Marshal(res.StructuredContent)
	if !strings.Contains(string(b), `"KubeSeek-043"`) {
		t.Fatalf("built-in definitions not served: %s", b)
	}
	if err := cs.Close(); err != nil {
		t.Logf("close: %v", err)
	}
	log := stderr.String()
	if !strings.Contains(log, `"input_sha256"`) || strings.Contains(log, marker) {
		t.Fatalf("stderr must hold the input hash and not the arguments:\n%s", log)
	}
}
