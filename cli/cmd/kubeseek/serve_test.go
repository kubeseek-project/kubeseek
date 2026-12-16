package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	fakeServerEnv    = "KUBESEEK_TEST_FAKE_SERVER" // ok | fail | hang
	fakeServerLogEnv = "KUBESEEK_TEST_FAKE_SERVER_LOG"
)

type fakeServerRecord struct {
	Args []string `json:"args"`
	CLI  string   `json:"cli"`
}

func fakeServer(mode string, args []string, logFile string) int {
	if len(args) > 0 && args[0] == "import" { // kubeseek-server import: one line each
		if logFile != "" {
			f, err := os.OpenFile(logFile+".imports", os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
			if err == nil {
				b, _ := json.Marshal(args)
				fmt.Fprintln(f, string(b))
				f.Close()
			}
		}
		if mode == "import-fail" {
			fmt.Fprintln(os.Stderr, "evaluation e1: failed: the report does not match the snapshot")
			return 1
		}
		return 0
	}
	if logFile != "" {
		b, _ := json.Marshal(fakeServerRecord{Args: args, CLI: os.Getenv("KUBESEEK_CLI")})
		_ = os.WriteFile(logFile, b, 0o600)
	}
	switch mode {
	case "fail":
		fmt.Fprintln(os.Stderr, "kubeseek-server: address already in use")
		return 1
	case "hang":
		time.Sleep(time.Minute)
		return 1
	default:
		return 0
	}
}

func runServeTest(t *testing.T, ctx context.Context, mode string, args ...string) (result, fakeServerRecord) {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	logFile := filepath.Join(t.TempDir(), "server-log.json")
	var out, errb bytes.Buffer
	env := map[string]string{
		"KUBESEEK_LANG":       "en",
		toolEnv[serverTool]:   self,
		"KUBESEEK_CONFIG_DIR": t.TempDir(),
	}
	a := &app{
		ctx:    ctx,
		stdout: &out,
		stderr: &errb,
		getenv: func(k string) string { return env[k] },
		now:    func() time.Time { return time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC) },
		toolEnv: []string{
			fakeServerEnv + "=" + mode,
			fakeServerLogEnv + "=" + logFile,
		},
	}
	code := a.run(append([]string{"serve"}, args...))
	var rec fakeServerRecord
	if b, err := os.ReadFile(logFile); err == nil {
		_ = json.Unmarshal(b, &rec)
	}
	return result{code: code, stdout: out.String(), stderr: errb.String()}, rec
}

func TestServeDefaultAndFlags(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), "srv-data")
	dashDir := t.TempDir()
	r, rec := runServeTest(t, context.Background(), "ok",
		"--listen", "127.0.0.1:18080",
		"--data", dataDir,
		"--kubeconfig", "/tmp/kc",
		"--context", "prod",
		"--exclude-self",
		"--dashboard", dashDir,
	)
	if r.code != exitOK {
		t.Fatalf("serve exit %d, want 0\nstdout: %s\nstderr: %s", r.code, r.stdout, r.stderr)
	}
	wantIn(t, "serve stdout", r.stdout, "Dashboard: http://127.0.0.1:18080", "Data: "+dataDir, "Ctrl+C")
	for _, want := range []string{
		"--listen", "127.0.0.1:18080",
		"--data", dataDir,
		"--collect",
		"--collect-arg=--kubeconfig=/tmp/kc",
		"--collect-arg=--context=prod",
		"--collect-arg=--exclude-self",
		"--dashboard", dashDir,
	} {
		if !slices.Contains(rec.Args, want) {
			t.Errorf("server args %v missing %q", rec.Args, want)
		}
	}
	if rec.CLI == "" {
		t.Errorf("KUBESEEK_CLI not passed to kubeseek-server")
	}
}

func TestServeSnapshotDir(t *testing.T) {
	dir := t.TempDir()
	snap := filepath.Join(dir, snapshotFile)
	supp := filepath.Join(dir, supplementFile)
	if err := os.WriteFile(snap, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(supp, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	r, rec := runServeTest(t, context.Background(), "ok", "--snapshot", dir)
	if r.code != exitOK {
		t.Fatalf("serve --snapshot exit %d\n%s", r.code, r.stderr)
	}
	if slices.Contains(rec.Args, "--collect") {
		t.Errorf("server args should not contain --collect with --snapshot: %v", rec.Args)
	}
	if !slices.Contains(rec.Args, "--snapshot") || !slices.Contains(rec.Args, snap) || !slices.Contains(rec.Args, supp) {
		t.Errorf("server args missing snapshot/supplement: %v", rec.Args)
	}
}

func TestServeErrorsAndInterrupt(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		want int
	}{
		{"bad listen", []string{"--listen", "not-a-host"}, exitUsage},
		{"port zero", []string{"--listen", "127.0.0.1:0"}, exitUsage},
		{"empty data", []string{"--data", ""}, exitUsage},
		{"snapshot + context", []string{"--snapshot", t.TempDir(), "--context", "prod"}, exitUsage},
		{"missing snapshot dir", []string{"--snapshot", filepath.Join(t.TempDir(), "missing")}, exitRuntime},
		{"dir without snapshot.json", []string{"--snapshot", t.TempDir()}, exitRuntime},
		{"missing dashboard dir", []string{"--dashboard", filepath.Join(t.TempDir(), "no-dash")}, exitRuntime},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, _ := runServeTest(t, context.Background(), "ok", tc.args...)
			if r.code != tc.want {
				t.Errorf("%s: exit %d, want %d\n%s", tc.name, r.code, tc.want, r.stderr)
			}
		})
	}
	notDir := filepath.Join(t.TempDir(), "file.txt")
	if err := os.WriteFile(notDir, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if r, _ := runServeTest(t, context.Background(), "ok", "--dashboard", notDir); r.code != exitUsage {
		t.Errorf("dashboard file: exit %d, want 2\n%s", r.code, r.stderr)
	}

	// Server exit error reports runtime error with hint
	r, _ := runServeTest(t, context.Background(), "fail")
	if r.code != exitRuntime || !strings.Contains(r.stderr, "kubeseek-server stopped (exit 1)") || !strings.Contains(r.stderr, "--listen 127.0.0.1:18080") {
		t.Errorf("serve fail: exit %d\n%s", r.code, r.stderr)
	}

	// Ctrl+C (context cancel) exits cleanly with 0
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(150 * time.Millisecond)
		cancel()
	}()
	r, _ = runServeTest(t, ctx, "hang")
	if r.code != exitOK {
		t.Errorf("serve cancel: exit %d, want 0\n%s", r.code, r.stderr)
	}
}

func TestServeURL(t *testing.T) {
	for _, tc := range []struct {
		in, want string
	}{
		{"127.0.0.1:8080", "http://127.0.0.1:8080"},
		{":8080", "http://127.0.0.1:8080"},
		{"0.0.0.0:9090", "http://127.0.0.1:9090"},
		{"[::]:8080", "http://127.0.0.1:8080"},
		{"[::1]:8080", "http://[::1]:8080"},
	} {
		got, err := serveURL(tc.in)
		if err != nil || got != tc.want {
			t.Errorf("serveURL(%q) = (%q, %v), want (%q, nil)", tc.in, got, err, tc.want)
		}
	}
}
