// Package tools finds and runs the programs the server and the runner drive
// as processes: the kubeseek CLI, scenario-engine, kubeseek-collector,
// action-recommendation and kubeseek-runner. The server imports none of
// them. Collecting, evaluating and exporting go through the CLI, which keeps
// result processing in one place; the engine is still called for the
// dashboard's own data (catalog, digest, connections).
package tools

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

const (
	CLI       = "kubeseek"
	Engine    = "scenario-engine"
	Collector = "kubeseek-collector"
	Recommend = "action-recommendation"
	Runner    = "kubeseek-runner"
)

// Env names the environment variable that points at each tool, the same
// names kubeseek uses (cli/cmd/kubeseek/tools.go).
var Env = map[string]string{
	CLI:       "KUBESEEK_CLI",
	Engine:    "KUBESEEK_ENGINE",
	Collector: "KUBESEEK_COLLECTOR",
	Recommend: "KUBESEEK_RECOMMEND",
	Runner:    "KUBESEEK_RUNNER",
}

// cliEnv makes the CLI write its messages in English and without color,
// whatever the server's locale: Run reads its "Error: " line.
var cliEnv = []string{"KUBESEEK_LANG=en", "NO_COLOR=1"}

// Finder looks a tool up in its environment variable, next to the running
// executable, then on PATH.
type Finder struct {
	Getenv func(string) string // nil: os.Getenv
}

// ErrMissing is returned when a tool is found nowhere.
var ErrMissing = errors.New("tool not found")

func (f Finder) Path(tool string) (string, error) {
	getenv := f.Getenv
	if getenv == nil {
		getenv = os.Getenv
	}
	if p := getenv(Env[tool]); p != "" {
		return p, nil
	}
	exe := tool
	if runtime.GOOS == "windows" {
		exe += ".exe"
	}
	if self, err := os.Executable(); err == nil {
		p := filepath.Join(filepath.Dir(self), exe)
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p, nil
		}
	}
	if p, err := exec.LookPath(tool); err == nil {
		return p, nil
	}
	return "", fmt.Errorf("%s: %w (set %s)", tool, ErrMissing, Env[tool])
}

// Error is a tool that ran and failed: its exit code and the message it
// printed ("error: ..." of scenario-engine, "<tool>: ..." of the others).
type Error struct {
	Tool string
	Code int
	Msg  string
}

func (e *Error) Error() string {
	if e.Msg == "" {
		return fmt.Sprintf("%s exited with %d", e.Tool, e.Code)
	}
	return fmt.Sprintf("%s: %s", e.Tool, e.Msg)
}

// Run runs a tool and waits. stdout receives its standard output (nil:
// discarded). The last error line of its standard error ("error: ..." of
// scenario-engine, "Error: ..." of kubeseek, "<tool>: ..." of the others)
// becomes the message of an *Error; every line is also written to log, one
// Write per line, when not nil.
func (f Finder) Run(ctx context.Context, tool string, args []string, stdout, log io.Writer) error {
	path, err := f.Path(tool)
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, path, args...)
	if tool == CLI {
		cmd.Env = append(os.Environ(), cliEnv...)
	}
	if stdout != nil {
		cmd.Stdout = stdout
	}
	var errBuf bytes.Buffer
	cmd.Stderr = &errBuf
	err = cmd.Run()
	msg := ""
	sc := bufio.NewScanner(&errBuf)
	sc.Buffer(make([]byte, 64*1024), 16*1024*1024)
	for sc.Scan() {
		line := sc.Text()
		if log != nil {
			fmt.Fprintln(log, line)
		}
		for _, p := range []string{"error: ", "Error: ", tool + ": "} {
			if strings.HasPrefix(line, p) {
				msg = strings.TrimPrefix(line, p)
			}
		}
	}
	if err == nil {
		return nil
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return &Error{Tool: tool, Code: ee.ExitCode(), Msg: msg}
	}
	return fmt.Errorf("%s: %w", tool, err)
}
