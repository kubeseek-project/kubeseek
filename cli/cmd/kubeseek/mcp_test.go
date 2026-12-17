package main

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// fakeMCPLogEnv makes this test binary stand in for kubeseek-mcp and the
// claude CLI: it appends its arguments to the log and exits.
const fakeMCPLogEnv = "KUBESEEK_TEST_FAKE_MCP_LOG"

func fakeMCP(args []string, log string) int {
	f, err := os.OpenFile(log, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return 3
	}
	b, _ := json.Marshal(args)
	f.Write(append(b, '\n'))
	f.Close()
	return 0
}

// runMCPTest runs kubeseek with fake kubeseek-mcp, claude and kubectl (in
// kubectlMode; empty: no kubectl).
func runMCPTest(t *testing.T, kubectlMode string, args ...string) (result, [][]string, []kubectlCall) {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	mcpLog, kLog := filepath.Join(dir, "mcp.log"), filepath.Join(dir, "kubectl.log")
	r := runAppWith(t, "", "", func(a *app) {
		get := a.getenv
		a.getenv = func(k string) string {
			switch k {
			case toolEnv[mcpTool], toolEnv[claudeTool]:
				return self
			case "LOCALAPPDATA", "HOME", "XDG_CACHE_HOME":
				return filepath.Join(dir, "cache")
			case toolEnv[kubectlTool]:
				if kubectlMode == "" {
					return filepath.Join(dir, "missing", kubectlTool)
				}
				return self
			}
			return get(k)
		}
		a.toolEnv = append(a.toolEnv, fakeMCPLogEnv+"="+mcpLog)
		if kubectlMode != "" {
			a.toolEnv = append(a.toolEnv, fakeKubectlEnv+"="+kubectlMode, fakeKubectlLogEnv+"="+kLog)
		}
	}, args...)
	var runs [][]string
	if f, err := os.Open(mcpLog); err == nil {
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			var a []string
			json.Unmarshal(sc.Bytes(), &a)
			runs = append(runs, a)
		}
		f.Close()
	}
	var calls []kubectlCall
	if f, err := os.Open(kLog); err == nil {
		sc := bufio.NewScanner(f)
		sc.Buffer(nil, 1<<22)
		for sc.Scan() {
			var c kubectlCall
			json.Unmarshal(sc.Bytes(), &c)
			calls = append(calls, c)
		}
		f.Close()
	}
	return r, runs, calls
}

func argAfter(args []string, flag string) string {
	if i := slices.Index(args, flag); i >= 0 && i+1 < len(args) {
		return args[i+1]
	}
	return ""
}

func TestMCPServeLocal(t *testing.T) {
	res := t.TempDir()
	r, runs, _ := runMCPTest(t, "", "mcp", "serve", "--source", "local", "--results", res, "--siem")
	if r.code != exitOK || len(runs) != 1 {
		t.Fatalf("exit %d runs %v\n%s", r.code, runs, r.stderr)
	}
	args := runs[0]
	if args[0] != "mcp" || args[1] != "serve" || argAfter(args, "--workspace") != res || argAfter(args, "--tools") != "results,siem" ||
		argAfter(args, "--lang") != "en" || argAfter(args, "--kubeseek") == "" || slices.Contains(args, "--server") {
		t.Fatalf("kubeseek-mcp args %v", args)
	}
	if r.stdout != "" || !strings.Contains(r.stderr, "results from "+res) {
		t.Fatalf("stdout %q (the protocol's), stderr %q", r.stdout, r.stderr)
	}
}

func TestMCPServeAutoWithoutServer(t *testing.T) {
	r, runs, calls := runMCPTest(t, "nodash", "mcp", "serve", "--context", "prod")
	if r.code != exitOK || len(runs) != 1 || slices.Contains(runs[0], "--server") || argAfter(runs[0], "--tools") != "results" {
		t.Fatalf("exit %d runs %v\n%s", r.code, runs, r.stderr)
	}
	if !strings.Contains(r.stderr, "no KubeSeek server in this cluster") || !strings.Contains(r.stderr, "reading results on this computer") {
		t.Fatalf("stderr %q", r.stderr)
	}
	// no results folder: a folder of its own in the cache, never the
	// directory the client starts it from
	ws := argAfter(runs[0], "--workspace")
	if cwd, _ := os.Getwd(); ws == cwd || !strings.HasSuffix(ws, filepath.Join("cache", "kubeseek", "mcp")) {
		t.Fatalf("workspace %q", ws)
	}
	if st, err := os.Stat(ws); err != nil || !st.IsDir() {
		t.Fatalf("workspace not made: %v", err)
	}
	for _, c := range calls {
		if v := c.verb(); v != "config" && v != "get" {
			t.Fatalf("kubectl %s: only reads before a server is found", v)
		}
		if argAfter(c.Args, "--context") != "prod" {
			t.Fatalf("kubectl without --context: %v", c.Args)
		}
	}
}

func TestMCPServeServerRequired(t *testing.T) {
	r, runs, _ := runMCPTest(t, "nodash", "mcp", "serve", "--source", "server")
	if r.code != exitRuntime || len(runs) != 0 || !strings.Contains(r.stderr, "no KubeSeek server") {
		t.Fatalf("exit %d runs %v\n%s", r.code, runs, r.stderr)
	}
	// the fake port-forward ends at once: no server to read
	r, runs, calls := runMCPTest(t, "fwdfail", "mcp", "serve", "--source", "server")
	if r.code != exitRuntime || len(runs) != 0 || !strings.Contains(r.stderr, "port-forward to the KubeSeek server ended") {
		t.Fatalf("exit %d runs %v\n%s", r.code, runs, r.stderr)
	}
	fwd := callsOf(calls, "port-forward")
	if len(fwd) != 1 || !slices.Contains(fwd[0].Args, "127.0.0.1") || !slices.Contains(fwd[0].Args, "svc/"+dashboardService) {
		t.Fatalf("port-forward %v", fwd)
	}
}

func TestMCPUsage(t *testing.T) {
	for _, args := range [][]string{
		{"mcp", "serve", "--source", "cloud"},
		{"mcp", "serve", "--source", "local", "--context", "prod"},
		{"mcp", "serve", "--results", filepath.Join(t.TempDir(), "missing")},
		{"mcp", "install", "--client", "vscode"},
		{"mcp", "install", "--name", "a b"},
	} {
		if r, runs, _ := runMCPTest(t, "", args...); r.code != exitUsage || len(runs) != 0 {
			t.Errorf("%v: exit %d runs %v\n%s", args, r.code, runs, r.stderr)
		}
	}
}

func TestMCPInstallPrint(t *testing.T) {
	r, _, _ := runMCPTest(t, "", "mcp", "install", "--context", "prod", "--siem")
	if r.code != exitOK {
		t.Fatalf("exit %d\n%s", r.code, r.stderr)
	}
	var doc struct {
		MCPServers map[string]struct {
			Command string   `json:"command"`
			Args    []string `json:"args"`
		} `json:"mcpServers"`
	}
	if err := json.Unmarshal([]byte(r.stdout), &doc); err != nil {
		t.Fatalf("%v\n%s", err, r.stdout)
	}
	e := doc.MCPServers["kubeseek"]
	if !filepath.IsAbs(e.Command) || !slices.Equal(e.Args, []string{"mcp", "serve", "--context", "prod", "--siem", "--lang", "en"}) {
		t.Fatalf("entry %+v", e)
	}
	if !strings.Contains(r.stderr, "claude mcp add --scope user kubeseek --") {
		t.Fatalf("stderr %q", r.stderr)
	}
}

func TestMCPInstallClaudeCode(t *testing.T) {
	r, runs, _ := runMCPTest(t, "", "mcp", "install", "--client", "claude-code", "--force")
	if r.code != exitOK || len(runs) != 2 {
		t.Fatalf("exit %d runs %v\n%s", r.code, runs, r.stderr)
	}
	if !slices.Equal(runs[0], []string{"mcp", "remove", "--scope", "user", "kubeseek"}) {
		t.Fatalf("remove %v", runs[0])
	}
	add := runs[1]
	i := slices.Index(add, "--")
	if i < 0 || !slices.Equal(add[:i], []string{"mcp", "add", "--scope", "user", "kubeseek"}) || !slices.Equal(add[i+2:], []string{"mcp", "serve", "--lang", "en"}) {
		t.Fatalf("add %v", add)
	}
}

func TestMCPInstallDesktop(t *testing.T) {
	cfg := filepath.Join(t.TempDir(), "Claude", "claude_desktop_config.json")
	os.MkdirAll(filepath.Dir(cfg), 0o755)
	old := `{"theme":"dark","mcpServers":{"other":{"command":"x"}}}`
	os.WriteFile(cfg, []byte(old), 0o600)
	r, _, _ := runMCPTest(t, "", "mcp", "install", "--client", "claude-desktop", "--config", cfg)
	if r.code != exitOK {
		t.Fatalf("exit %d\n%s", r.code, r.stderr)
	}
	var doc map[string]any
	b, _ := os.ReadFile(cfg)
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	servers := doc["mcpServers"].(map[string]any)
	if doc["theme"] != "dark" || servers["other"] == nil || servers["kubeseek"] == nil {
		t.Fatalf("config %s", b)
	}
	if bak, _ := os.ReadFile(cfg + ".bak"); string(bak) != old {
		t.Fatalf("backup %q", bak)
	}
	// the same entry again: fine; another one: only with --force
	if r, _, _ := runMCPTest(t, "", "mcp", "install", "--client", "claude-desktop", "--config", cfg); r.code != exitOK {
		t.Fatalf("same again: %d\n%s", r.code, r.stderr)
	}
	if r, _, _ := runMCPTest(t, "", "mcp", "install", "--client", "claude-desktop", "--config", cfg, "--context", "prod"); r.code != exitUsage || !strings.Contains(r.stderr, "--force") {
		t.Fatalf("changed without --force: %d\n%s", r.code, r.stderr)
	}
	if r, _, _ := runMCPTest(t, "", "mcp", "install", "--client", "claude-desktop", "--config", cfg, "--context", "prod", "--force"); r.code != exitOK {
		t.Fatalf("--force: %d\n%s", r.code, r.stderr)
	}
	os.WriteFile(cfg, []byte(`[1]`), 0o600)
	if r, _, _ := runMCPTest(t, "", "mcp", "install", "--client", "claude-desktop", "--config", cfg); r.code != exitRuntime {
		t.Fatalf("not an object: %d\n%s", r.code, r.stderr)
	}
}

func TestDesktopConfigWindows(t *testing.T) {
	roaming, local := t.TempDir(), t.TempDir()
	old := filepath.Join(roaming, "Claude", desktopConfigFile)
	data := filepath.Join(local, "Claude-Data")
	check := func(what, want string) {
		t.Helper()
		if got := desktopConfigWindows(roaming, local); got != want {
			t.Fatalf("%s: %s, want %s", what, got, want)
		}
	}
	check("no Claude-Data", old)
	if got := desktopConfigWindows(roaming, ""); got != old {
		t.Fatalf("no LOCALAPPDATA: %s", got)
	}
	os.MkdirAll(filepath.Join(data, "claude_a"), 0o755)
	os.WriteFile(filepath.Join(data, "README.txt"), []byte("x"), 0o600)
	check("one installation, no config yet", filepath.Join(data, "claude_a", desktopConfigFile))
	os.MkdirAll(filepath.Join(data, "claude_b"), 0o755)
	check("two installations, no config", old)
	b := filepath.Join(data, "claude_b", desktopConfigFile)
	os.WriteFile(b, []byte("{}"), 0o600)
	check("the one with a config", b)
	a := filepath.Join(data, "claude_a", desktopConfigFile)
	os.WriteFile(a, []byte("{}"), 0o600)
	now := time.Now()
	os.Chtimes(b, now.Add(-time.Hour), now.Add(-time.Hour))
	os.Chtimes(a, now, now)
	check("the newest config", a)
}
