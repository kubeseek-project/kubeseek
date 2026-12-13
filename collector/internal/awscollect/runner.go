package awscollect

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// Sentinel errors classifying AWS CLI failures without leaking raw output.
var (
	ErrForbidden   = errors.New("aws_access_denied")
	ErrNotFound    = errors.New("aws_resource_not_found")
	ErrCLINotFound = errors.New("aws_cli_not_found")
)

// Runner executes one AWS CLI invocation (subcommand + flags) and returns its
// JSON stdout. Tests supply a fake Runner.
type Runner interface {
	Run(ctx context.Context, args []string) ([]byte, error)
}

// CLIRunner invokes the external `aws` CLI directly (no shell).
type CLIRunner struct {
	Binary  string        // default: "aws"
	Region  string        // optional --region
	Profile string        // optional --profile
	Timeout time.Duration // per-call timeout; default: 30s
}

// Run executes `aws <args...> --output json --no-cli-pager` with optional
// --region and --profile flags.
func (r *CLIRunner) Run(ctx context.Context, args []string) ([]byte, error) {
	bin := r.Binary
	if bin == "" {
		bin = "aws"
	}
	timeout := r.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	full := make([]string, 0, len(args)+7)
	full = append(full, args...)
	full = append(full, "--output", "json", "--no-cli-pager")
	if r.Region != "" {
		full = append(full, "--region", r.Region)
	}
	if r.Profile != "" {
		full = append(full, "--profile", r.Profile)
	}

	cmd := exec.CommandContext(cctx, bin, full...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			return nil, ErrCLINotFound
		}
		return nil, classifyCLIError(stderr.String(), err)
	}
	return stdout.Bytes(), nil
}

func classifyCLIError(stderr string, err error) error {
	s := strings.ToLower(stderr)
	switch {
	case strings.Contains(s, "accessdenied"),
		strings.Contains(s, "unauthorizedoperation"),
		strings.Contains(s, "unauthorizedexception"),
		strings.Contains(s, "is not authorized to perform"):
		return fmt.Errorf("%w", ErrForbidden)
	case strings.Contains(s, "resourcenotfoundexception"),
		strings.Contains(s, "nosuchentity"):
		return fmt.Errorf("%w", ErrNotFound)
	case strings.Contains(s, "unable to locate credentials"),
		strings.Contains(s, "expiredtoken"),
		strings.Contains(s, "invalidclienttokenid"),
		strings.Contains(s, "token has expired"):
		return errors.New("aws_credentials_error")
	case strings.Contains(s, "could not connect to the endpoint"),
		strings.Contains(s, "connection timed out"):
		return errors.New("aws_endpoint_unreachable")
	default:
		if errors.Is(err, context.DeadlineExceeded) {
			return errors.New("aws_cli_timeout")
		}
		return errors.New("aws_cli_error")
	}
}
