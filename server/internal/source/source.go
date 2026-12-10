// Package source gives the server the cluster state to evaluate: a sealed
// snapshot and, when there is one, its supplement.
//
// The server takes a fixed collection (Files) or collects the cluster for
// every evaluation with `kubeseek collect` (Collect). Collect is how the
// server runs in the cluster and on a user's computer: it needs the cluster
// read access of a scan, through the Pod's service account or the given
// kubeconfig. A resident `kubeseek-collector watch` is not there yet.
package source

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/kubeseek-project/kubeseek/server/internal/tools"
)

// File names inside an evaluation directory.
const (
	SnapshotFile   = "snapshot.json"
	SupplementFile = "supplement.json"
)

// Source seals the current cluster state into dir as SnapshotFile and,
// when present, SupplementFile.
type Source interface {
	Seal(ctx context.Context, dir string) error
	Name() string
}

// Files is a fixed collection, for example the output of `kubeseek collect`.
type Files struct {
	Snapshot   string
	Supplement string // "" when there is none
}

func (f Files) Name() string { return "files" }

func (f Files) Seal(_ context.Context, dir string) error {
	if err := copyFile(f.Snapshot, filepath.Join(dir, SnapshotFile)); err != nil {
		return fmt.Errorf("snapshot: %w", err)
	}
	if f.Supplement != "" {
		if err := copyFile(f.Supplement, filepath.Join(dir, SupplementFile)); err != nil {
			return fmt.Errorf("supplement: %w", err)
		}
	}
	return nil
}

func copyFile(from, to string) error {
	in, err := os.Open(from)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(to, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

// Collect runs `kubeseek collect -o DIR` for every evaluation: the CLI writes
// SnapshotFile and SupplementFile into the evaluation directory. The server
// then has the cluster read access of a scan.
type Collect struct {
	Tools tools.Finder
	Args  []string // extra kubeseek collect flags, for example --kubeconfig and --context
	Log   io.Writer
}

func (c Collect) Name() string { return "collect" }

func (c Collect) Seal(ctx context.Context, dir string) error {
	args := append([]string{"collect", "--output", dir}, c.Args...)
	return c.Tools.Run(ctx, tools.CLI, args, nil, c.Log)
}
