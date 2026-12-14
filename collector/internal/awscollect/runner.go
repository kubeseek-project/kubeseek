package awscollect

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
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

// Run executes `aws <args...> --output json`. The region and profile go in
// the child environment (AWS_REGION, AWS_DEFAULT_REGION, AWS_PROFILE) and the
// pager is turned off with AWS_PAGER, which both CLI v1 and v2 read; v1
// rejects --no-cli-pager.
//
// Arguments carry names read from the cluster (IAM role names from
// ServiceAccount annotations, for example). When `aws` is a .cmd or .bat file
// on Windows, cmd.exe parses the command line and os/exec does not escape it,
// so any argument outside the character set of AWS names and ARNs is
// refused before the process starts.
func (r *CLIRunner) Run(ctx context.Context, args []string) ([]byte, error) {
	for _, a := range args {
		if !safeCLIArg(a) {
			return nil, ErrUnsafeArgument
		}
	}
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

	full := make([]string, 0, len(args)+4)
	full = append(full, args...)
	full = append(full, "--output", "json")
	// --profile, not AWS_PROFILE: the flag outranks credentials already in the
	// environment (AWS_ACCESS_KEY_ID, AWS_DEFAULT_PROFILE), the variable does not.
	if r.Profile != "" {
		if !safeCLIArg(r.Profile) {
			return nil, ErrUnsafeArgument
		}
		full = append(full, "--profile", r.Profile)
	}

	cmd := exec.CommandContext(cctx, bin, full...)
	cmd.Env = append(os.Environ(), "AWS_PAGER=")
	if r.Region != "" {
		cmd.Env = append(cmd.Env, "AWS_REGION="+r.Region, "AWS_DEFAULT_REGION="+r.Region)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			return nil, ErrCLINotFound
		}
		// A killed process returns *exec.ExitError, not the context error.
		if errors.Is(cctx.Err(), context.DeadlineExceeded) {
			return nil, errors.New("aws_cli_timeout")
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
		return errors.New("aws_cli_error")
	}
}

// ErrUnsafeArgument reports an AWS CLI argument outside the allowed
// character set.
var ErrUnsafeArgument = errors.New("aws_cli_argument_rejected")

// safeCLIArg allows the characters of AWS names, ARNs, ids, flags and
// filter expressions: letters, digits and _ + = , . @ : / * -.
func safeCLIArg(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case strings.ContainsRune("_+=,.@:/*-", r):
		default:
			return false
		}
	}
	return true
}
