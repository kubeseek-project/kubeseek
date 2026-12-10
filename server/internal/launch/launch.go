// Package launch starts the runner of one evaluation. Local runs it as a
// child process of the server; a Kubernetes Job runner is not there yet.
package launch

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"sync"
	"time"

	"github.com/kubeseek-project/kubeseek/server/internal/tools"
)

// TokenEnv carries the evaluation's one-time token to the runner. It is
// never an argument: arguments are visible to every process on the node.
const TokenEnv = "KUBESEEK_RUNNER_TOKEN"

// Spec is what a runner needs: where the server is, which evaluation, and
// the token that authorizes its calls to the internal API.
type Spec struct {
	EvaluationID string
	ServerURL    string
	Token        string
}

// Handle is a started runner.
type Handle interface {
	// Wait blocks until the runner ends. A runner that failed returns an
	// error carrying what it printed last.
	Wait() error
}

// Launcher starts runners. Cancelling ctx stops the runner.
type Launcher interface {
	Launch(ctx context.Context, s Spec) (Handle, error)
}

// Local runs kubeseek-runner as a child process.
type Local struct {
	Tools tools.Finder
	Args  []string // extra runner flags, for example --timeout
	Env   []string // extra environment, for example KUBESEEK_ENGINE=...
}

type localHandle struct {
	cmd    *exec.Cmd
	stderr *tailBuffer
	stdin  *os.File
}

func (l Local) Launch(ctx context.Context, s Spec) (Handle, error) {
	path, err := l.Tools.Path(tools.Runner)
	if err != nil {
		return nil, err
	}
	args := append([]string{"--server", s.ServerURL, "--evaluation", s.EvaluationID, "--stop-on-stdin-close"}, l.Args...)
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = append(append(os.Environ(), l.Env...), TokenEnv+"="+s.Token)
	tb := &tailBuffer{max: 8 << 10}
	cmd.Stderr = tb
	cmd.Stdout = tb
	// Stopping closes the runner's stdin: the runner then stops its own
	// tools before it exits. Killing it would leave scenario-engine running
	// on Windows, where children outlive their parent. The pipe also closes
	// when the server dies.
	pr, pw, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	cmd.Stdin = pr
	cmd.Cancel = func() error { return pw.Close() }
	cmd.WaitDelay = 30 * time.Second // then kill
	if err := cmd.Start(); err != nil {
		pr.Close()
		pw.Close()
		return nil, fmt.Errorf("%s: %w", tools.Runner, err)
	}
	pr.Close()
	return &localHandle{cmd: cmd, stderr: tb, stdin: pw}, nil
}

func (h *localHandle) Wait() error {
	err := h.cmd.Wait()
	h.stdin.Close()
	if err != nil {
		return fmt.Errorf("%s: %v: %s", tools.Runner, err, bytes.TrimSpace(h.stderr.Bytes()))
	}
	return nil
}

// tailBuffer keeps the last max bytes written to it.
type tailBuffer struct {
	mu  sync.Mutex
	max int
	b   []byte
}

func (t *tailBuffer) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.b = append(t.b, p...)
	if len(t.b) > t.max {
		t.b = append([]byte(nil), t.b[len(t.b)-t.max:]...)
	}
	return len(p), nil
}

func (t *tailBuffer) Bytes() []byte {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]byte(nil), t.b...)
}

// Func runs a function as the runner, in a goroutine. For tests.
type Func func(ctx context.Context, s Spec) error

type funcHandle struct{ done chan error }

func (f Func) Launch(ctx context.Context, s Spec) (Handle, error) {
	h := &funcHandle{done: make(chan error, 1)}
	go func() { h.done <- f(ctx, s) }()
	return h, nil
}

func (h *funcHandle) Wait() error { return <-h.done }
