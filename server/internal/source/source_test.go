package source_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kubeseek-project/kubeseek/server/internal/source"
	"github.com/kubeseek-project/kubeseek/server/internal/tools"
)

// The test binary doubles as kubeseek when fakeEnv is set.
const fakeEnv = "KUBESEEK_SOURCE_TEST_FAKE"

func TestMain(m *testing.M) {
	if os.Getenv(fakeEnv) != "" {
		os.Exit(fakeCollect(os.Args[1:]))
	}
	os.Exit(m.Run())
}

// fakeCollect is kubeseek collect --output DIR: it writes the snapshot and
// the supplement into DIR.
func fakeCollect(args []string) int {
	if os.Getenv("KUBESEEK_LANG") != "en" {
		fmt.Fprintln(os.Stderr, "Error: kubeseek runs in English for the server")
		return 2
	}
	if len(args) != 5 || args[0] != "collect" || args[1] != "--output" || args[3] != "--context" || args[4] != "c1" {
		fmt.Fprintln(os.Stderr, "Error: unexpected arguments", strings.Join(args, " "))
		return 2
	}
	for _, f := range []string{source.SnapshotFile, source.SupplementFile} {
		if err := os.WriteFile(filepath.Join(args[2], f), []byte("{}"), 0o600); err != nil {
			fmt.Fprintln(os.Stderr, "Error:", err)
			return 4
		}
	}
	return 0
}

// TestCollect: the server collects through kubeseek collect, with the
// given flags, into the evaluation directory.
func TestCollect(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(fakeEnv, "1")
	finder := tools.Finder{Getenv: func(name string) string {
		if name == tools.Env[tools.CLI] {
			return self
		}
		return ""
	}}
	dir := t.TempDir()
	c := source.Collect{Tools: finder, Args: []string{"--context", "c1"}}
	if err := c.Seal(context.Background(), dir); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{source.SnapshotFile, source.SupplementFile} {
		if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
			t.Errorf("%s: %v", f, err)
		}
	}
	if c.Name() != "collect" {
		t.Errorf("name %q", c.Name())
	}
}
