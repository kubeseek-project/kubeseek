package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/spf13/cobra"
)

// serve runs kubeseek-server locally on this computer (install-design 2-4):
// finds kubeseek-server like the other tools (KUBESEEK_SERVER, next to
// kubeseek, PATH), listens on 127.0.0.1:8080 by default, stores data in
// ./kubeseek-server-data, and collects with the current kubeconfig/context
// (or evaluates a saved collection with --snapshot) until Ctrl+C.

const (
	defaultServeListen = "127.0.0.1:8080"
	defaultServeData   = "kubeseek-server-data"
)

func init() {
	for k, v := range serveMessages {
		messages[k] = v
	}
	ownArgs["f_serve_listen"] = "HOST:PORT"
	ownArgs["f_serve_data"] = "DIR"
	ownArgs["f_serve_snapshot"] = "PATH"
	ownArgs["f_serve_dashboard"] = "DIR"
	ownArgs["f_serve_kubeconfig"] = "FILE"
}

var serveMessages = map[string][2]string{
	"serve_short": {"Run the dashboard server on this computer", "내 컴퓨터에서 대시보드 서버 띄우기"},
	"serve_long": {"Starts kubeseek-server and the dashboard on this computer. Scans run kubeseek with the current kubeconfig and context (with --snapshot, a saved collection is scanned). Ctrl+C stops the server.\n\nThe server has no login yet: keep --listen on 127.0.0.1 unless you protect access separately.",
		"이 컴퓨터에서 kubeseek-server와 대시보드를 띄웁니다. 스캔은 지금 kubeconfig와 context로 kubeseek을 불러 실행합니다(--snapshot을 주면 저장된 수집본을 스캔합니다). Ctrl+C로 서버를 끕니다.\n\n서버에는 아직 로그인이 없습니다. 별도로 접근을 제한하지 않는다면 --listen을 127.0.0.1로 두세요."},
	"ex_serve": {"  # Start on 127.0.0.1:8080 with ./kubeseek-server-data\n  kubeseek serve\n\n  # Another port, data directory and context\n  kubeseek serve --listen 127.0.0.1:18080 --data ./my-data --context prod\n\n  # Browse a saved collection offline\n  kubeseek serve --snapshot ./kubeseek-results/prod-20261212",
		"  # 127.0.0.1:8080과 ./kubeseek-server-data로 띄우기\n  kubeseek serve\n\n  # 포트·데이터 폴더·context 바꾸기\n  kubeseek serve --listen 127.0.0.1:18080 --data ./my-data --context prod\n\n  # 저장한 수집 결과로 오프라인 실행\n  kubeseek serve --snapshot ./kubeseek-results/prod-20261212"},
	"f_serve_listen":     {"address to listen on (127.0.0.1 keeps it on this computer)", "서버가 들을 주소 (127.0.0.1은 이 컴퓨터에서만 접속)"},
	"f_serve_data":       {"directory for the server database and scan results", "서버 DB와 스캔 결과를 둘 디렉터리"},
	"f_serve_kubeconfig": {"kubeconfig file the scans use (default: KUBECONFIG, else ~/.kube/config)", "스캔할 때 쓸 kubeconfig 파일(기본: KUBECONFIG, 아니면 ~/.kube/config)"},
	"f_serve_snapshot":   {"scan a saved collection directory or snapshot.json instead of collecting live", "실시간 수집 대신 저장된 수집 폴더나 snapshot.json을 스캔"},
	"f_serve_dashboard":  {"directory of the dashboard static files (default: $KUBESEEK_DASHBOARD or next to kubeseek-server)", "대시보드 정적 파일 디렉터리 (기본: $KUBESEEK_DASHBOARD 또는 kubeseek-server 옆)"},
	"serve_open":         {"Dashboard: %s", "대시보드: %s"},
	"serve_data":         {"Data: %s", "데이터: %s"},
	"serve_stop":         {"Open it in a browser. Ctrl+C stops the server.", "브라우저에서 여세요. Ctrl+C로 서버를 끕니다."},
	"e_serve_listen":     {"--listen %q must be HOST:PORT (port 1-65535)", "--listen %q은(는) HOST:PORT 형식이어야 합니다(포트 1-65535)"},
	"e_serve_data":       {"--data must not be empty", "--data는 비울 수 없습니다"},
	"e_serve_snap_flag":  {"--snapshot cannot be used with %s", "--snapshot은 %s와 함께 쓸 수 없습니다"},
	"e_serve_dash_dir":   {"--dashboard %s is not a directory", "--dashboard %s은(는) 디렉터리가 아닙니다"},
	"e_serve_exit":       {"kubeseek-server stopped (exit %d); its message is above", "kubeseek-server가 끝났습니다(종료 코드 %d). 위의 메시지를 보세요"},
	"h_serve_listen":     {"Port in use? Another one:\tkubeseek serve --listen 127.0.0.1:18080", "포트가 쓰이고 있으면:\tkubeseek serve --listen 127.0.0.1:18080"},
}

type serveOpts struct {
	listen, data        string
	kubeconfig, context string
	snapshot, dashboard string
	excludeSelf         bool
	noImport            bool // --no-import (serveimport.go)
}

func (a *app) serveCmd() *cobra.Command {
	o := &serveOpts{listen: defaultServeListen, data: defaultServeData}
	c := &cobra.Command{
		Use:     "serve",
		Short:   a.t("serve_short"),
		Long:    a.t("serve_long"),
		Example: a.t("ex_serve"),
		Args:    cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			return a.runServe(o)
		},
	}
	fs := c.Flags()
	a.own(fs, basic, "listen", "", "f_serve_listen", &o.listen)
	a.own(fs, basic, "data", "", "f_serve_data", &o.data)
	a.own(fs, basic, "kubeconfig", "", "f_serve_kubeconfig", &o.kubeconfig)
	a.own(fs, basic, "context", "", "f_kubectl_context", &o.context)
	a.own(fs, advanced, "snapshot", "", "f_serve_snapshot", &o.snapshot)
	a.own(fs, advanced, "dashboard", "", "f_serve_dashboard", &o.dashboard)
	a.own(fs, advanced, "exclude-self", "", "f_exclude_self", &o.excludeSelf)
	a.own(fs, advanced, "no-import", "", "f_serve_no_import", &o.noImport)
	return c
}

func (a *app) runServe(o *serveOpts) error {
	displayURL, err := serveURL(o.listen)
	if err != nil {
		return usageErr(errors.New(a.tf("e_serve_listen", o.listen)))
	}
	if strings.TrimSpace(o.data) == "" {
		return usageErr(errors.New(a.t("e_serve_data")))
	}
	var snapFile, suppFile string
	if o.snapshot != "" {
		for _, pair := range []struct {
			flag string
			set  bool
		}{{"--kubeconfig", o.kubeconfig != ""}, {"--context", o.context != ""}, {"--exclude-self", o.excludeSelf}} {
			if pair.set {
				return usageErr(errors.New(a.tf("e_serve_snap_flag", pair.flag)))
			}
		}
		st, err := os.Stat(o.snapshot)
		if err != nil {
			return runtimeErr(errors.New(a.tf("e_no_path", o.snapshot)))
		}
		if st.IsDir() {
			snapFile = filepath.Join(o.snapshot, snapshotFile)
			if !exists(snapFile) {
				return withHints(runtimeErr(errors.New(a.tf("e_no_snapshot", o.snapshot))), a.hint("h_collect", o.snapshot))
			}
			if p := filepath.Join(o.snapshot, supplementFile); exists(p) {
				suppFile = p
			}
		} else {
			snapFile = o.snapshot
		}
	}

	serverPath, err := a.toolPath(serverTool)
	if err != nil {
		return err
	}

	args := []string{"--listen", o.listen, "--data", o.data}
	if snapFile != "" {
		args = append(args, "--snapshot", snapFile)
		if suppFile != "" {
			args = append(args, "--supplement", suppFile)
		}
	} else {
		args = append(args, "--collect")
		if o.kubeconfig != "" {
			args = append(args, "--collect-arg=--kubeconfig="+o.kubeconfig)
		}
		if o.context != "" {
			args = append(args, "--collect-arg=--context="+o.context)
		}
		if o.excludeSelf {
			args = append(args, "--collect-arg=--exclude-self")
		}
	}

	dashDir := o.dashboard
	if dashDir != "" {
		st, err := os.Stat(dashDir)
		if err != nil {
			return runtimeErr(errors.New(a.tf("e_no_path", dashDir)))
		}
		if !st.IsDir() {
			return usageErr(errors.New(a.tf("e_serve_dash_dir", dashDir)))
		}
	} else if a.getenv("KUBESEEK_DASHBOARD") == "" {
		dashDir = findDashboardDir(serverPath)
	}
	if dashDir != "" {
		args = append(args, "--dashboard", dashDir)
	}

	env := append(os.Environ(), a.toolEnv...)
	if a.getenv("KUBESEEK_CLI") == "" {
		if self, err := os.Executable(); err == nil {
			env = append(env, "KUBESEEK_CLI="+self)
		}
	}
	a.importResults(o, serverPath, env)
	if a.ctx.Err() != nil {
		return nil // Ctrl+C
	}

	fmt.Fprintln(a.stdout, a.c(cGreen, a.tf("serve_open", displayURL)))
	fmt.Fprintln(a.stdout, a.tf("serve_data", o.data))
	fmt.Fprintln(a.stdout, a.t("serve_stop"))

	target := ""
	if o.snapshot == "" {
		target = a.serveTarget(o.kubeconfig, o.context)
	}
	defer a.noteServe(displayURL, target, o.data)() // for kubeseek mcp serve (servenote.go)

	cmd := exec.CommandContext(a.ctx, serverPath, args...)
	cmd.Env = env
	cmd.Stdout, cmd.Stderr = a.stderr, a.stderr
	err = cmd.Run()
	if a.ctx.Err() != nil {
		return nil // Ctrl+C
	}
	if err != nil {
		code := -1
		var ee interface{ ExitCode() int }
		if errors.As(err, &ee) {
			code = ee.ExitCode()
		}
		return withHints(runtimeErr(errors.New(a.tf("e_serve_exit", code))), a.hint("h_serve_listen"))
	}
	return nil
}

// serveURL validates HOST:PORT (port 1-65535) and returns the browser URL,
// mapping unspecified hosts ("", 0.0.0.0, ::) to 127.0.0.1.
func serveURL(listen string) (string, error) {
	host, portStr, err := net.SplitHostPort(listen)
	if err != nil {
		return "", err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", fmt.Errorf("bad port %q", portStr)
	}
	if host == "" {
		host = "127.0.0.1"
	} else if ip := net.ParseIP(host); ip != nil && ip.IsUnspecified() {
		host = "127.0.0.1"
	}
	return "http://" + net.JoinHostPort(host, strconv.Itoa(port)), nil
}

// findDashboardDir looks for a sibling "dashboard" directory containing
// index.html next to kubeseek-server or kubeseek.
func findDashboardDir(serverPath string) string {
	candidates := []string{filepath.Join(filepath.Dir(serverPath), "dashboard")}
	if self, err := os.Executable(); err == nil {
		candidates = append(candidates, filepath.Join(filepath.Dir(self), "dashboard"))
	}
	for _, d := range candidates {
		if exists(filepath.Join(d, "index.html")) {
			return d
		}
	}
	return ""
}
