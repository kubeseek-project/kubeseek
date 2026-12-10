// kubeseek-server is the dashboard's API server.
//
// The runner is a local child process and the input is a fixed collection
// (--snapshot) or a `kubeseek collect` run per evaluation (--collect), in the
// cluster with the Pod's service account or on a computer with a
// kubeconfig. Evaluating and exporting call the kubeseek CLI, so result
// processing lives in one place. A Kubernetes Job runner and a resident
// watch collector are not there yet.
//
// `kubeseek-server import --data DIR --snapshot FILE [--supplement FILE]
// --report FILE` stores an existing scenario-engine report as an evaluation
// (import.go).
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	neturl "net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/kubeseek-project/kubeseek/server/internal/api"
	"github.com/kubeseek-project/kubeseek/server/internal/eval"
	"github.com/kubeseek-project/kubeseek/server/internal/launch"
	"github.com/kubeseek-project/kubeseek/server/internal/source"
	"github.com/kubeseek-project/kubeseek/server/internal/store"
	"github.com/kubeseek-project/kubeseek/server/internal/tools"
)

// Version is set at build time (-ldflags "-X main.Version=...").
var Version = "dev"

// DashboardEnv is the default of --dashboard; the image sets it to where its
// dashboard files are (Dockerfile).
const DashboardEnv = "KUBESEEK_DASHBOARD"

type multi []string

func (m *multi) String() string     { return strings.Join(*m, " ") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

func main() {
	run := run
	if len(os.Args) > 1 && os.Args[1] == "import" {
		os.Args = append(os.Args[:1], os.Args[2:]...)
		run = func(args []string, stderr io.Writer) error { return runImport(args, os.Stdout, stderr) }
	}
	if err := run(os.Args[1:], os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "kubeseek-server:", err)
		os.Exit(1)
	}
}

func run(args []string, stderr io.Writer) error {
	fs := flag.NewFlagSet("kubeseek-server", flag.ContinueOnError)
	fs.SetOutput(stderr)
	listen := fs.String("listen", "127.0.0.1:8080", "address to listen on")
	data := fs.String("data", "", "data directory (SQLite database and evaluation files); required")
	serverURL := fs.String("server-url", "", "URL runners call back (default: http:// + --listen, with 127.0.0.1 for an unspecified host)")
	snapshot := fs.String("snapshot", "", "evaluate this snapshot (a kubeseek collect result)")
	supplement := fs.String("supplement", "", "supplement of --snapshot")
	collect := fs.Bool("collect", false, "run kubeseek collect for every evaluation (the server needs the cluster read access of a scan)")
	var collectArgs multi
	fs.Var(&collectArgs, "collect-arg", "extra kubeseek collect argument (repeatable), for example --collect-arg=--kubeconfig=PATH")
	timeout := fs.Duration("timeout", 0, "time limit of a whole evaluation (0: none)")
	engineTimeout := fs.String("engine-timeout", "0", "kubeseek scan --timeout the runner passes (0: none)")
	allowSnapshot := fs.Bool("allow-snapshot-download", false, "serve the sealed snapshot and supplement under /files (off by default)")
	collectorTokenFile := fs.String("collector-token-file", "", "file holding the token the collector sends to /internal/v1/observation/notify")
	dashboard := fs.String("dashboard", os.Getenv(DashboardEnv), "directory of the dashboard's static files (default: $"+DashboardEnv+", set in the image)")
	var allowedHosts multi
	fs.Var(&allowedHosts, "allowed-host", "host name the server answers besides IP addresses, localhost and the host of --server-url (repeatable), for example its Service name")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected arguments: %v", fs.Args())
	}
	if *data == "" {
		return errors.New("--data is required")
	}
	var src source.Source
	switch {
	case *collect && *snapshot != "":
		return errors.New("--collect and --snapshot cannot be combined")
	case *collect:
		src = source.Collect{Args: collectArgs, Log: stderr}
	case *snapshot != "":
		src = source.Files{Snapshot: *snapshot, Supplement: *supplement}
	default:
		return errors.New("give --snapshot FILE or --collect (a watch collector is not available yet)")
	}
	collectorToken := ""
	if *collectorTokenFile != "" {
		b, err := os.ReadFile(*collectorTokenFile)
		if err != nil {
			return err
		}
		collectorToken = strings.TrimSpace(string(b))
	}

	lg := log.New(stderr, "", log.LstdFlags)
	st, err := store.Open(*data)
	if err != nil {
		return err
	}
	defer st.Close()

	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	url := *serverURL
	if url == "" {
		host, port, _ := net.SplitHostPort(ln.Addr().String())
		if ip := net.ParseIP(host); ip == nil || ip.IsUnspecified() {
			host = "127.0.0.1"
		}
		url = "http://" + net.JoinHostPort(host, port)
	}
	// The runners call --server-url, so its host is one the server answers.
	if u, err := neturl.Parse(url); err == nil && u.Hostname() != "" {
		allowedHosts = append(allowedHosts, u.Hostname())
	}
	if host, _, _ := net.SplitHostPort(ln.Addr().String()); !loopback(host) {
		lg.Printf("warning: listening on %s, beyond this computer, and the server has no login: anyone who can reach it can read the evaluations and start or delete them. Keep it behind kubectl port-forward or a network policy.", ln.Addr())
	}

	m, err := eval.New(eval.Config{Store: st, Source: src, ServerURL: url, Timeout: *timeout, Log: lg,
		Launcher: launch.Local{Args: []string{"--timeout", *engineTimeout}}})
	if err != nil {
		return err
	}
	h := api.New(api.Config{Version: Version, Store: st, Manager: m, Source: src.Name(), Tools: tools.Finder{},
		AllowSnapshotDownload: *allowSnapshot, CollectorToken: collectorToken, Dashboard: *dashboard, AllowedHosts: allowedHosts, Log: lg})
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()
	lg.Printf("kubeseek-server %s listening on %s (runners call %s, input: %s)", Version, ln.Addr(), url, src.Name())
	select {
	case err := <-errc:
		m.Close()
		return err
	case <-ctx.Done():
	}
	lg.Printf("stopping")
	sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = srv.Shutdown(sctx)
	m.Close()
	return nil
}

// loopback reports whether a listen host is reachable from this computer
// only.
func loopback(host string) bool {
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
