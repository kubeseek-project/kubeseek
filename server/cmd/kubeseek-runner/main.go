// kubeseek-runner evaluates one evaluation for kubeseek-server: it
// downloads the sealed input, runs scenario-engine and
// action-recommendation and uploads the result.
// The token comes from KUBESEEK_RUNNER_TOKEN, never from an argument.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/kubeseek-project/kubeseek/server/internal/launch"
	"github.com/kubeseek-project/kubeseek/server/internal/runner"
)

func main() {
	if err := run(os.Args[1:], os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "kubeseek-runner:", err)
		os.Exit(1)
	}
}

func run(args []string, stderr io.Writer) error {
	fs := flag.NewFlagSet("kubeseek-runner", flag.ContinueOnError)
	fs.SetOutput(stderr)
	server := fs.String("server", "", "base URL of kubeseek-server; required")
	id := fs.String("evaluation", "", "evaluation id; required")
	work := fs.String("work", "", "working directory (default: a temporary one, removed at the end)")
	timeout := fs.String("timeout", "0", "scenario-engine --timeout (0: none)")
	workers := fs.Int("workers", 0, "scenario-engine --workers (0: its default)")
	stdinStop := fs.Bool("stop-on-stdin-close", false, "stop when stdin closes (set by kubeseek-server's local runner)")
	report := fs.String("report", "", "use this scenario-engine report instead of running the engine (set by kubeseek-server import)")
	checksFile := fs.String("checks", "", "use this checks.json instead of running scenario-engine check (set by kubeseek-server import)")
	recommendations := fs.String("recommendations", "", "use this action-recommendations.json instead of running action-recommendation (set by kubeseek-server import)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *server == "" || *id == "" {
		return errors.New("--server and --evaluation are required")
	}
	token := os.Getenv(launch.TokenEnv)
	if token == "" {
		return fmt.Errorf("%s is not set", launch.TokenEnv)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if *stdinStop {
		// the local launcher stops the runner by closing its stdin
		go func() {
			_, _ = io.Copy(io.Discard, os.Stdin)
			stop()
		}()
	}
	return runner.Run(ctx, runner.Config{Server: strings.TrimRight(*server, "/"), EvaluationID: *id, Token: token,
		Work: *work, Timeout: *timeout, Workers: *workers, Report: *report, Checks: *checksFile, Recommendations: *recommendations, Log: stderr})
}
