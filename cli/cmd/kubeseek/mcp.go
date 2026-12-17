package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"time"

	"github.com/spf13/cobra"
)

// kubeseek mcp is KubeSeek for AI clients (Claude Desktop, Claude Code and
// other MCP clients). serve runs kubeseek-mcp over stdio on this computer;
// it reads the KubeSeek server in the cluster through a kubectl
// port-forward made with the user's own kubeconfig, so whoever may reach
// the cluster may ask, and no address is opened beyond 127.0.0.1. Without a
// server it reads the results directories of kubeseek scan. install
// registers the serve command with a client.

const (
	mcpTool    = "kubeseek-mcp"
	claudeTool = "claude"
)

func init() {
	for k, v := range mcpMessages {
		messages[k] = v
	}
	for k, v := range map[string]string{"f_mcp_source": "SOURCE", "f_mcp_results": "DIR", "f_mcp_client": "CLIENT", "f_mcp_name": "NAME", "f_mcp_config": "FILE"} {
		ownArgs[k] = v
	}
	toolEnv[mcpTool] = "KUBESEEK_MCP"
	toolEnv[claudeTool] = "KUBESEEK_CLAUDE"
}

var mcpMessages = map[string][2]string{
	"mcp_short": {"KubeSeek for AI clients (MCP server)", "AI 클라이언트용 KubeSeek(MCP 서버)"},
	"mcp_long": {"Lets an AI client (Claude Desktop, Claude Code, Cursor ...) answer questions about the cluster from KubeSeek's results: which attack paths hold and why, what to fix first and how, posture checks, what changed, risk acceptances and fix progress. With --siem it also drafts detection rules from the paths.\n\nThe tools only read. Register once with kubeseek mcp install; the client then starts kubeseek mcp serve itself.",
		"AI 클라이언트(Claude Desktop, Claude Code, Cursor 등)가 KubeSeek 결과로 클러스터에 대한 질문에 답하게 합니다: 어떤 공격 경로가 왜 성립하는지, 무엇을 먼저 어떻게 고칠지, 설정 점검, 바뀐 점, 위험 수용과 조치 진행. --siem을 주면 경로에서 탐지 룰도 만듭니다.\n\n도구는 읽기만 합니다. kubeseek mcp install로 한 번 등록하면 클라이언트가 kubeseek mcp serve를 직접 실행합니다."},
	"mcp_serve_short": {"Run the MCP server over stdio (the client starts it)", "MCP 서버를 stdio로 실행(클라이언트가 실행함)"},
	"mcp_serve_long": {"Runs kubeseek-mcp on stdin and stdout for an MCP client. Data, by --source:\n  server  a KubeSeek server of the cluster (the newest scans, posture checks, risk acceptances, fix progress): the one kubeseek install --dashboard put in the cluster, through kubectl port-forward on 127.0.0.1 with your kubeconfig and context, else the dashboard on this computer (kubeseek serve) that scans the same cluster\n  local   the results directories of kubeseek scan on this computer (--results, default ./" + resultsBase + ")\n  auto    server when there is one, else local (default)\n\nThe dashboard on this computer is looked for when the client starts kubeseek mcp serve: start kubeseek serve first, or restart the client after.\n\nMessages go to stderr: stdout carries the protocol.",
		"MCP 클라이언트를 위해 kubeseek-mcp를 stdin·stdout으로 실행합니다. 데이터는 --source로 고릅니다:\n  server  그 클러스터의 KubeSeek 서버(최신 스캔, 설정 점검, 위험 수용, 조치 진행). kubeseek install --dashboard가 클러스터에 띄운 서버를 내 kubeconfig와 context로 127.0.0.1에 kubectl port-forward를 열어 읽고, 없으면 같은 클러스터를 스캔하는 이 컴퓨터의 대시보드(kubeseek serve)를 읽습니다\n  local   이 컴퓨터에 있는 kubeseek scan 결과 폴더(--results, 기본 ./" + resultsBase + ")\n  auto    서버가 있으면 server, 없으면 local (기본)\n\n이 컴퓨터의 대시보드는 클라이언트가 kubeseek mcp serve를 실행할 때 찾습니다. kubeseek serve를 먼저 띄우거나, 띄운 뒤 클라이언트를 다시 시작하세요.\n\n메시지는 stderr로 나갑니다. stdout은 프로토콜 전용입니다."},
	"ex_mcp_serve": {"  # What a client runs (kubeseek mcp install writes it)\n  kubeseek mcp serve\n\n  # Another cluster\n  kubeseek mcp serve --context prod\n\n  # Results on this computer only, with the detection rule tools\n  kubeseek mcp serve --source local --results ./kubeseek-results --siem",
		"  # 클라이언트가 실행하는 명령(kubeseek mcp install이 등록함)\n  kubeseek mcp serve\n\n  # 다른 클러스터\n  kubeseek mcp serve --context prod\n\n  # 이 컴퓨터의 결과만, 탐지 룰 도구 포함\n  kubeseek mcp serve --source local --results ./kubeseek-results --siem"},
	"mcp_install_short": {"Register kubeseek mcp serve with an AI client", "AI 클라이언트에 kubeseek mcp serve 등록"},
	"mcp_install_long": {"Registers this kubeseek as the MCP server \"kubeseek\" (--name) of a client, with the serve flags given here:\n  claude-code     through the claude CLI (claude mcp add --scope user)\n  claude-desktop  in claude_desktop_config.json (a copy of the old file is kept as .bak; --config for another file)\n  print           prints the mcpServers entry to paste into any other client (default)\n\nRestart the client afterwards.",
		"이 kubeseek을 클라이언트의 MCP 서버 \"kubeseek\"(--name)로 등록합니다. 여기 준 serve 플래그도 함께 등록합니다:\n  claude-code     claude CLI로 등록(claude mcp add --scope user)\n  claude-desktop  claude_desktop_config.json에 등록(이전 파일은 .bak으로 남김, 다른 파일은 --config)\n  print           다른 클라이언트에 붙여 넣을 mcpServers 항목 출력(기본)\n\n등록 후 클라이언트를 다시 시작하세요."},
	"ex_mcp_install": {"  kubeseek mcp install --client claude-code\n  kubeseek mcp install --client claude-desktop --context prod\n  kubeseek mcp install            # print the entry",
		"  kubeseek mcp install --client claude-code\n  kubeseek mcp install --client claude-desktop --context prod\n  kubeseek mcp install            # 등록 항목 출력"},
	"f_mcp_source":       {"where the results come from: auto, server, local", "결과를 읽을 곳: auto, server, local"},
	"f_mcp_results":      {"local: results directory of kubeseek scan, or the folder holding them (default ./" + resultsBase + ")", "local: kubeseek scan 결과 폴더 또는 그 상위 폴더 (기본 ./" + resultsBase + ")"},
	"f_mcp_siem":         {"also offer the detection rule tools (Sigma, Splunk, Elastic, Sentinel)", "탐지 룰 도구(Sigma, Splunk, Elastic, Sentinel)도 제공"},
	"f_mcp_client":       {"client: claude-code, claude-desktop, print", "클라이언트: claude-code, claude-desktop, print"},
	"f_mcp_name":         {"server name in the client", "클라이언트에 등록할 서버 이름"},
	"f_mcp_force":        {"replace an existing entry of that name", "같은 이름의 기존 항목 바꾸기"},
	"f_mcp_config":       {"claude-desktop: the config file (default: where the client reads it; on Windows %LOCALAPPDATA%\\Claude-Data\\<install>, else %APPDATA%\\Claude)", "claude-desktop: 설정 파일(기본: 클라이언트가 읽는 곳, Windows는 %LOCALAPPDATA%\\Claude-Data\\<설치>, 없으면 %APPDATA%\\Claude)"},
	"e_mcp_source":       {"--source %q: use auto, server or local", "--source %q: auto, server, local 중 하나를 쓰세요"},
	"e_mcp_client":       {"--client %q: use claude-code, claude-desktop or print", "--client %q: claude-code, claude-desktop, print 중 하나를 쓰세요"},
	"e_mcp_no_workspace": {"no folder for kubeseek-mcp: give --results DIR", "kubeseek-mcp가 쓸 폴더가 없습니다. --results DIR을 주세요"},
	"e_mcp_results":      {"--results %s is not a directory", "--results %s는 폴더가 아닙니다"},
	"e_mcp_with_local":   {"--source local reads no cluster: leave out --context and --kubeconfig", "--source local은 클러스터를 읽지 않습니다. --context와 --kubeconfig를 빼세요"},
	"e_mcp_name":         {"--name %q: letters, digits, - and _ only", "--name %q: 영문자, 숫자, -, _만 쓸 수 있습니다"},
	"mcp_source_server":  {"kubeseek mcp: results from the KubeSeek server in %s (port-forward %s)", "kubeseek mcp: %s의 KubeSeek 서버에서 결과를 읽습니다(port-forward %s)"},
	"mcp_source_local":   {"kubeseek mcp: results from %s", "kubeseek mcp: %s의 결과를 읽습니다"},
	"mcp_local_fallback": {"kubeseek mcp: no KubeSeek server to read (%v); reading results on this computer. To read the dashboard on this computer, start kubeseek serve for this cluster and restart the client", "kubeseek mcp: 읽을 KubeSeek 서버가 없습니다(%v). 이 컴퓨터의 결과를 읽습니다. 이 컴퓨터의 대시보드에서 읽으려면 이 클러스터로 kubeseek serve를 띄운 뒤 클라이언트를 다시 시작하세요"},
	"mcp_source_serve":   {"kubeseek mcp: results from the dashboard on this computer (kubeseek serve, %s)", "kubeseek mcp: 이 컴퓨터의 대시보드(kubeseek serve, %s)에서 결과를 읽습니다"},
	"e_mcp_no_server":    {"no KubeSeek server in this cluster (deployment %s/%s)", "이 클러스터에 KubeSeek 서버가 없습니다(deployment %s/%s)"},
	"e_mcp_forward":      {"the port-forward to the KubeSeek server ended: %v", "KubeSeek 서버로의 port-forward가 끝났습니다: %v"},
	"e_mcp_not_ready":    {"the KubeSeek server did not answer through the port-forward within %s", "KubeSeek 서버가 %s 안에 port-forward로 응답하지 않았습니다"},
	"mcp_forward_again":  {"kubeseek mcp: the port-forward ended; starting it again", "kubeseek mcp: port-forward가 끊겨 다시 엽니다"},
	"e_mcp_exit":         {"kubeseek-mcp stopped (exit %d)", "kubeseek-mcp가 멈췄습니다(종료 코드 %d)"},
	"e_mcp_no_claude":    {"the claude CLI was not found; run this yourself:", "claude CLI를 찾지 못했습니다. 아래 명령을 직접 실행하세요:"},
	"mcp_added":          {"Registered %q with %s. Restart the client.", "%q를 %s에 등록했습니다. 클라이언트를 다시 시작하세요."},
	"e_mcp_exists":       {"%s already has an MCP server %q with another command", "%s에 다른 명령으로 등록된 MCP 서버 %q가 이미 있습니다"},
	"h_mcp_force":        {"Replace it:\t%s --force", "바꾸려면:\t%s --force"},
	"e_mcp_config":       {"%s is not a JSON object: %v", "%s는 JSON 객체가 아닙니다: %v"},
	"mcp_print_code":     {"Claude Code:", "Claude Code:"},
	"mcp_print_other":    {"Other clients (mcpServers entry):", "다른 클라이언트(mcpServers 항목):"},
}

type mcpOpts struct {
	source, kubeconfig, context, results string
	siem                                 bool
}

func (a *app) mcpOptFlags(c *cobra.Command, o *mcpOpts) {
	fs := c.Flags()
	a.own(fs, basic, "source", "", "f_mcp_source", &o.source)
	a.own(fs, basic, "context", "", "f_kubectl_context", &o.context)
	a.own(fs, basic, "kubeconfig", "", "f_kubectl_config", &o.kubeconfig)
	a.own(fs, basic, "results", "", "f_mcp_results", &o.results)
	a.own(fs, basic, "siem", "", "f_mcp_siem", &o.siem)
}

func (a *app) checkMCPOpts(o *mcpOpts) error {
	switch o.source {
	case "auto", "server", "local":
	default:
		return usageErr(errors.New(a.tf("e_mcp_source", o.source)))
	}
	if o.source == "local" && (o.context != "" || o.kubeconfig != "") {
		return usageErr(errors.New(a.t("e_mcp_with_local")))
	}
	if o.results != "" {
		st, err := os.Stat(o.results)
		if err != nil || !st.IsDir() {
			return usageErr(errors.New(a.tf("e_mcp_results", o.results)))
		}
	}
	return nil
}

// workspace is the folder kubeseek-mcp may read and write in: --results,
// else ./kubeseek-results, else a folder of its own in the user's cache.
// Never the current directory: a client starts serve from a folder of its
// own (the home folder, the system folder), and the results tools would read
// and the rule tools write anywhere under it.
func (a *app) mcpWorkspace(o *mcpOpts) (string, error) {
	switch {
	case o.results != "":
		return filepath.Abs(o.results)
	case exists(resultsBase):
		return filepath.Abs(resultsBase)
	}
	var base string
	switch runtime.GOOS {
	case "windows":
		base = a.getenv("LOCALAPPDATA")
	case "darwin":
		if h := a.getenv("HOME"); h != "" {
			base = filepath.Join(h, "Library", "Caches")
		}
	default:
		base = a.getenv("XDG_CACHE_HOME")
		if base == "" && a.getenv("HOME") != "" {
			base = filepath.Join(a.getenv("HOME"), ".cache")
		}
	}
	if base == "" || !filepath.IsAbs(base) {
		return "", errors.New(a.t("e_mcp_no_workspace"))
	}
	ws := filepath.Join(base, "kubeseek", "mcp")
	return ws, os.MkdirAll(ws, 0o700)
}

func (a *app) mcpCmd() *cobra.Command {
	c := &cobra.Command{Use: "mcp", Short: a.t("mcp_short"), Long: a.t("mcp_long"), Args: cobra.NoArgs}
	c.AddCommand(a.mcpServeCmd(), a.mcpInstallCmd())
	return c
}

func (a *app) mcpServeCmd() *cobra.Command {
	o := mcpOpts{source: "auto"}
	c := &cobra.Command{
		Use:     "serve",
		Short:   a.t("mcp_serve_short"),
		Long:    a.t("mcp_serve_long"),
		Example: a.t("ex_mcp_serve"),
		Args:    cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			if err := a.checkMCPOpts(&o); err != nil {
				return err
			}
			bin, err := a.toolPath(mcpTool)
			if err != nil {
				return err
			}
			ws, err := a.mcpWorkspace(&o)
			if err != nil {
				return runtimeErr(err)
			}
			self, err := os.Executable()
			if err != nil {
				return runtimeErr(err)
			}
			groups := "results"
			if o.siem {
				groups = "results,siem"
			}
			args := []string{"mcp", "serve", "--workspace", ws, "--kubeseek", self, "--tools", groups}
			if a.lang != "" {
				args = append(args, "--lang", a.lang)
			}
			if o.source != "local" {
				f, err := a.mcpForward(&o)
				switch {
				case err == nil:
					defer f.stop()
					args = append(args, "--server", f.url)
					fmt.Fprintln(a.stderr, a.tf("mcp_source_server", f.target, f.url))
				default:
					// the dashboard on this computer of the same cluster
					// (servenote.go)
					if u, ok := a.localDashboard(o.kubeconfig, o.context); ok {
						args = append(args, "--server", u)
						fmt.Fprintln(a.stderr, a.tf("mcp_source_serve", u))
					} else if o.source == "server" {
						return err
					} else {
						fmt.Fprintln(a.stderr, a.tf("mcp_local_fallback", err))
					}
				}
			}
			if !contains(args, "--server") {
				fmt.Fprintln(a.stderr, a.tf("mcp_source_local", ws))
			}
			return a.runMCP(bin, args)
		},
	}
	a.mcpOptFlags(c, &o)
	return c
}

// runMCP runs kubeseek-mcp on this process's stdin and stdout.
func (a *app) runMCP(bin string, args []string) error {
	cmd := exec.CommandContext(a.ctx, bin, args...)
	cmd.Env = append(os.Environ(), a.toolEnv...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = a.stdin, a.stdout, a.stderr
	err := cmd.Run()
	if a.ctx.Err() != nil {
		return nil // Ctrl+C or the client went away
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return runtimeErr(errors.New(a.tf("e_mcp_exit", ee.ExitCode())))
	}
	return runtimeErr(err)
}

// forwarder keeps a kubectl port-forward to the server Service open while
// kubeseek-mcp runs, starting it again when it ends (a Pod restart ends it).
type forwarder struct {
	url, target string
	cancel      context.CancelFunc
}

func (f *forwarder) stop() { f.cancel() }

const mcpForwardWait = 20 * time.Second

func (a *app) mcpForward(o *mcpOpts) (*forwarder, error) {
	k, err := a.newKube(o.kubeconfig, o.context)
	if err != nil {
		return nil, err
	}
	target, err := k.target()
	if err != nil {
		return nil, err
	}
	out, err := k.out("-n", installNamespace, "get", "deployment", dashboardDeployment, "--ignore-not-found", "-o", "name", "--request-timeout=10s")
	if err != nil {
		return nil, withHints(runtimeErr(errors.New(a.tf("e_dash_cluster", err))), a.hint("h_context"))
	}
	if strings.TrimSpace(out) == "" {
		return nil, withHints(runtimeErr(errors.New(a.tf("e_mcp_no_server", installNamespace, dashboardDeployment))), a.hint("h_install_dash"))
	}
	port, err := freePort()
	if err != nil {
		return nil, runtimeErr(err)
	}
	ctx, cancel := context.WithCancel(a.ctx)
	start := func() *exec.Cmd {
		c := exec.CommandContext(ctx, k.path, append(append([]string{}, k.global...), "-n", installNamespace, "port-forward",
			"--address", "127.0.0.1", "svc/"+dashboardService, fmt.Sprintf("%d:%d", port, dashboardPort))...)
		c.Env = append(os.Environ(), a.toolEnv...)
		c.Stdout, c.Stderr = a.stderr, a.stderr // stdout is the MCP client's
		return c
	}
	first := start()
	if err := first.Start(); err != nil {
		cancel()
		return nil, runtimeErr(err)
	}
	ended := make(chan error, 1)
	go func() { ended <- first.Wait() }()
	f := &forwarder{url: fmt.Sprintf("http://127.0.0.1:%d", port), target: target, cancel: cancel}
	deadline := time.Now().Add(mcpForwardWait)
	for !serverAnswers(f.url) {
		select {
		case err := <-ended:
			cancel()
			if err == nil {
				err = errors.New("kubectl port-forward exited")
			}
			return nil, withHints(runtimeErr(errors.New(a.tf("e_mcp_forward", err))),
				a.hint("h_dash_pods", k.line("-n", installNamespace, "get", "pods", "-l", "app.kubernetes.io/component=dashboard")))
		case <-time.After(300 * time.Millisecond):
		}
		if time.Now().After(deadline) {
			cancel()
			return nil, runtimeErr(errors.New(a.tf("e_mcp_not_ready", mcpForwardWait)))
		}
	}
	go func() { // keep it open
		<-ended
		for ctx.Err() == nil {
			fmt.Fprintln(a.stderr, a.t("mcp_forward_again"))
			select {
			case <-ctx.Done():
				return
			case <-time.After(2 * time.Second):
			}
			if c := start(); c.Start() == nil {
				c.Wait()
			}
		}
	}()
	return f, nil
}

func freePort() (int, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port, nil
}

func serverAnswers(base string) bool {
	c := &http.Client{Timeout: 2 * time.Second}
	resp, err := c.Get(base + "/api/v1/status")
	if err != nil {
		return false
	}
	resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

func (a *app) mcpInstallCmd() *cobra.Command {
	o := mcpOpts{source: "auto"}
	client, name, config := "print", "kubeseek", ""
	force := false
	c := &cobra.Command{
		Use:     "install",
		Short:   a.t("mcp_install_short"),
		Long:    a.t("mcp_install_long"),
		Example: a.t("ex_mcp_install"),
		Args:    cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			if err := a.checkMCPOpts(&o); err != nil {
				return err
			}
			switch client {
			case "claude-code", "claude-desktop", "print":
			default:
				return usageErr(errors.New(a.tf("e_mcp_client", client)))
			}
			if !validMCPName(name) {
				return usageErr(errors.New(a.tf("e_mcp_name", name)))
			}
			self, err := os.Executable()
			if err != nil {
				return runtimeErr(err)
			}
			args, err := a.mcpServeArgs(&o)
			if err != nil {
				return runtimeErr(err)
			}
			switch client {
			case "claude-code":
				return a.mcpAddClaudeCode(name, self, args, force)
			case "claude-desktop":
				if config == "" {
					config = a.desktopConfigPath()
				}
				return a.mcpAddDesktop(config, name, self, args, force)
			}
			fmt.Fprintln(a.stderr, a.t("mcp_print_code"))
			fmt.Fprintln(a.stderr, "  "+shellLine(append([]string{claudeTool, "mcp", "add", "--scope", "user", name, "--"}, append([]string{self}, args...)...)))
			fmt.Fprintln(a.stderr, a.t("mcp_print_other"))
			b, _ := json.MarshalIndent(map[string]any{"mcpServers": map[string]any{name: map[string]any{"command": self, "args": args}}}, "", "  ")
			fmt.Fprintln(a.stdout, string(b))
			return nil
		},
	}
	a.mcpOptFlags(c, &o)
	fs := c.Flags()
	a.own(fs, basic, "client", "", "f_mcp_client", &client)
	a.own(fs, basic, "name", "", "f_mcp_name", &name)
	a.own(fs, basic, "force", "", "f_mcp_force", &force)
	a.own(fs, advanced, "config", "", "f_mcp_config", &config)
	return c
}

func validMCPName(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
			return false
		}
	}
	return true
}

// mcpServeArgs is the serve command line a client runs, with absolute paths
// (a client starts it from a directory of its own).
func (a *app) mcpServeArgs(o *mcpOpts) ([]string, error) {
	args := []string{"mcp", "serve"}
	if o.source != "auto" {
		args = append(args, "--source", o.source)
	}
	if o.context != "" {
		args = append(args, "--context", o.context)
	}
	if o.kubeconfig != "" {
		p, err := filepath.Abs(o.kubeconfig)
		if err != nil {
			return nil, err
		}
		args = append(args, "--kubeconfig", p)
	}
	if o.source != "server" && (o.results != "" || exists(resultsBase)) {
		ws, err := a.mcpWorkspace(o)
		if err != nil {
			return nil, err
		}
		args = append(args, "--results", ws)
	}
	if o.siem {
		args = append(args, "--siem")
	}
	if a.lang != "" {
		args = append(args, "--lang", a.lang)
	}
	return args, nil
}

func (a *app) mcpAddClaudeCode(name, self string, args []string, force bool) error {
	add := append([]string{"mcp", "add", "--scope", "user", name, "--", self}, args...)
	bin, err := a.toolPath(claudeTool)
	if err != nil {
		fmt.Fprintln(a.stderr, a.t("e_mcp_no_claude"))
		fmt.Fprintln(a.stdout, shellLine(append([]string{claudeTool}, add...)))
		return nil
	}
	run := func(args ...string) error {
		c := exec.CommandContext(a.ctx, bin, args...)
		c.Env = append(os.Environ(), a.toolEnv...)
		c.Stdout, c.Stderr = a.stderr, a.stderr
		return c.Run()
	}
	if force {
		_ = run("mcp", "remove", "--scope", "user", name) // absent is fine
	}
	if err := run(add...); err != nil {
		return withHints(runtimeErr(fmt.Errorf("%s mcp add: %v", claudeTool, err)), a.hint("h_mcp_force", "kubeseek mcp install --client claude-code"))
	}
	fmt.Fprintln(a.stdout, a.tf("mcp_added", name, "Claude Code"))
	return nil
}

// desktopConfigPath is where Claude Desktop keeps its config.
func (a *app) desktopConfigPath() string {
	const file = desktopConfigFile
	switch runtime.GOOS {
	case "windows":
		return desktopConfigWindows(a.getenv("APPDATA"), a.getenv("LOCALAPPDATA"))
	case "darwin":
		return filepath.Join(a.getenv("HOME"), "Library", "Application Support", "Claude", file)
	}
	if x := a.getenv("XDG_CONFIG_HOME"); x != "" {
		return filepath.Join(x, "Claude", file)
	}
	return filepath.Join(a.getenv("HOME"), ".config", "Claude", file)
}

const desktopConfigFile = "claude_desktop_config.json"

// desktopConfigWindows: newer Claude Desktop versions keep their data in a
// folder of %LOCALAPPDATA%\Claude-Data (one per installation) and leave only
// older files in %APPDATA%\Claude, where the app no longer reads its config.
// So the config found in a Claude-Data folder (the newest, if several have
// one), else the Claude-Data folder when there is just one, else
// %APPDATA%\Claude.
func desktopConfigWindows(appdata, localappdata string) string {
	if localappdata != "" {
		base := filepath.Join(localappdata, "Claude-Data")
		if entries, err := os.ReadDir(base); err == nil {
			var dirs []string
			found, at := "", time.Time{}
			for _, e := range entries {
				if !e.IsDir() {
					continue
				}
				dirs = append(dirs, e.Name())
				p := filepath.Join(base, e.Name(), desktopConfigFile)
				if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() && (found == "" || st.ModTime().After(at)) {
					found, at = p, st.ModTime()
				}
			}
			if found != "" {
				return found
			}
			if len(dirs) == 1 {
				return filepath.Join(base, dirs[0], desktopConfigFile)
			}
		}
	}
	return filepath.Join(appdata, "Claude", desktopConfigFile)
}

func (a *app) mcpAddDesktop(path, name, self string, args []string, force bool) error {
	doc := map[string]any{}
	old, err := os.ReadFile(path)
	switch {
	case err == nil:
		if err := json.Unmarshal(old, &doc); err != nil || doc == nil {
			if err == nil {
				err = errors.New("null")
			}
			return runtimeErr(errors.New(a.tf("e_mcp_config", path, err)))
		}
	case !errors.Is(err, fs.ErrNotExist):
		return runtimeErr(err)
	}
	servers, _ := doc["mcpServers"].(map[string]any)
	if servers == nil {
		servers = map[string]any{}
	}
	entry := map[string]any{"command": self, "args": toAny(args)}
	if cur, ok := servers[name]; ok && !reflect.DeepEqual(cur, entry) && !force {
		return withHints(usageErr(errors.New(a.tf("e_mcp_exists", path, name))), a.hint("h_mcp_force", "kubeseek mcp install --client claude-desktop"))
	}
	servers[name] = entry
	doc["mcpServers"] = servers
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return runtimeErr(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return runtimeErr(err)
	}
	if old != nil {
		if err := os.WriteFile(path+".bak", old, 0o600); err != nil {
			return runtimeErr(err)
		}
	}
	if err := writeAtomic(path, append(b, '\n')); err != nil {
		return runtimeErr(err)
	}
	fmt.Fprintln(a.stdout, a.tf("mcp_added", name, path))
	return nil
}

func toAny(xs []string) []any {
	out := make([]any, len(xs))
	for i, x := range xs {
		out[i] = x
	}
	return out
}

// shellLine quotes a command line for showing.
func shellLine(args []string) string {
	q := make([]string, len(args))
	for i, s := range args {
		if s == "" || strings.ContainsAny(s, " \t\"'$`\\&|;<>()") {
			s = `"` + strings.ReplaceAll(s, `"`, `\"`) + `"`
		}
		q[i] = s
	}
	return strings.Join(q, " ")
}
