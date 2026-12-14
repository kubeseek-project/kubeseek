package mcp

import (
	"bytes"
	"context"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/sigma"
)

// The scan-result tools read what `kubeseek scan` left in a results
// directory (report.json, action-recommendations.json, checks.json,
// snapshot.json) through the kubeseek CLI's own read-only commands, so a path
// is explained and ranked exactly as the CLI and the dashboard show it:
//
//	report DIR [--path S/P]   summary, or one path in detail
//	checks DIR [ID]           posture checks
//	diff OLD NEW              what changed between two results
//	assets DIR                the objects of the snapshot
//
// The CLI runs without a shell, with --flag=value arguments only (a value
// can never be read as another flag), on directories inside the workspace,
// with a time limit and a cap on its output. Nothing here collects from a
// cluster or writes a file.

const (
	cliTimeout     = 9 * time.Second // inside the 10 s tool call limit
	maxCLIOutput   = 1 << 20         // bytes of stdout handed back to the model
	maxCLIStderr   = 64 << 10
	reportName     = "report.json"
	maxWalkEntries = 50000 // files and folders looked at when listing results
)

// cliPath finds the kubeseek binary: --kubeseek, else the one next to this
// server's executable, else kubeseek on PATH.
func (a *App) cliPath() (string, error) {
	if a.cfg.CLIPath != "" {
		return a.cfg.CLIPath, nil
	}
	name := "kubeseek"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	if exe, err := os.Executable(); err == nil {
		p := filepath.Join(filepath.Dir(exe), name)
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p, nil
		}
	}
	if p, err := exec.LookPath("kubeseek"); err == nil {
		return p, nil
	}
	return "", &toolError{Code: "E-NO-CLI", Message: "the kubeseek CLI was not found next to kubeseek-mcp or on PATH",
		Hint: "build it (make build / .\\build.ps1) or start the server with --kubeseek PATH"}
}

// capped keeps the first max bytes written to it and remembers whether more came.
type capped struct {
	buf  bytes.Buffer
	max  int
	over bool
}

func (c *capped) Write(p []byte) (int, error) {
	if room := c.max - c.buf.Len(); room > 0 {
		if len(p) > room {
			c.buf.Write(p[:room])
			c.over = true
		} else {
			c.buf.Write(p)
		}
	} else if len(p) > 0 {
		c.over = true
	}
	return len(p), nil
}

// runCLI runs one read-only kubeseek command and returns its stdout and the
// warnings it printed on stderr.
func (a *App) runCLI(lang string, args ...string) ([]byte, []string, error) {
	bin, err := a.cliPath()
	if err != nil {
		return nil, nil, err
	}
	if lang == "" {
		lang = a.cfg.Lang
	}
	if lang != "" {
		args = append(args, "--lang="+lang)
	}
	ctx, cancel := context.WithTimeout(context.Background(), cliTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Dir = a.cfg.Workspace
	cmd.Env = append(os.Environ(), "NO_COLOR=1")
	out := &capped{max: maxCLIOutput}
	errOut := &capped{max: maxCLIStderr}
	cmd.Stdout, cmd.Stderr = out, errOut
	cmd.WaitDelay = time.Second // do not wait on pipes a killed CLI left open
	runErr := cmd.Run()
	warnings := stderrLines(errOut.buf.String())
	switch {
	case ctx.Err() != nil:
		return nil, nil, &toolError{Code: "E-TIMEOUT", Message: fmt.Sprintf("kubeseek %s took longer than %s", args[0], cliTimeout)}
	case runErr != nil:
		msg := strings.Join(warnings, "\n")
		if msg == "" {
			msg = runErr.Error()
		}
		return nil, nil, &toolError{Code: "E-CLI", Message: msg}
	case out.over:
		return nil, nil, &toolError{Code: "E-LIMIT", Message: fmt.Sprintf("kubeseek %s printed more than %d bytes", args[0], maxCLIOutput),
			Hint: "narrow it with the filters (scenario, namespace, severity, search) or use format text"}
	}
	return out.buf.Bytes(), warnings, nil
}

func stderrLines(s string) []string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if l = strings.TrimSpace(l); l != "" && len(out) < 20 {
			out = append(out, l)
		}
	}
	return out
}

// resultsDir resolves a workspace-relative results directory (one holding
// report.json) to the absolute path the CLI is given. Empty means the
// directory of --report, else the newest results directory in the workspace.
func (a *App) resultsDir(rel string) (string, string, error) {
	if rel == "" {
		if a.cfg.DefaultReport != "" {
			if c, err := cleanRel(a.cfg.DefaultReport); err == nil {
				rel = path.Dir(c)
			}
		} else if rs := a.findResults(1); len(rs) > 0 {
			rel = rs[0].Dir
		} else {
			return "", "", &toolError{Code: "E-NOT-FOUND", Message: "no results directory (a folder with report.json) in the workspace",
				Hint: "run kubeseek scan with its output inside the workspace, or pass results_dir"}
		}
	}
	c, err := cleanRel(rel)
	if err != nil {
		return "", "", &toolError{Code: "E-PATH", Message: err.Error()}
	}
	// os.Root refuses a path that leaves the workspace, symbolic links included.
	if st, err := a.root.Stat(path.Join(c, reportName)); err != nil || st.IsDir() {
		return "", "", &toolError{Code: "E-NOT-FOUND", Message: c + " has no " + reportName, Hint: "call kubeseek_list_results"}
	}
	return filepath.Join(a.cfg.Workspace, filepath.FromSlash(c)), c, nil
}

// resultEntry is one results directory of the workspace.
type resultEntry struct {
	Dir             string `json:"results_dir"`
	ReportTime      string `json:"report_time"`
	Recommendations bool   `json:"action_recommendations"`
	Checks          bool   `json:"posture_checks"`
	Snapshot        bool   `json:"snapshot"`
	Exceptions      bool   `json:"exceptions"`
	mod             time.Time
}

// findResults lists the directories holding report.json, newest first, down
// to four levels below the workspace root.
func (a *App) findResults(limit int) []resultEntry {
	var out []resultEntry
	fsys := a.root.FS()
	seen := 0
	fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if seen++; seen > maxWalkEntries {
			return fs.SkipAll // a huge workspace: list what was found so far
		}
		if d.IsDir() {
			if p != "." && (strings.HasPrefix(d.Name(), ".") || strings.Count(p, "/") >= 4) {
				return fs.SkipDir
			}
			return nil
		}
		if d.Name() != reportName {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		dir := path.Dir(p)
		has := func(name string) bool {
			st, err := fs.Stat(fsys, path.Join(dir, name))
			return err == nil && !st.IsDir()
		}
		out = append(out, resultEntry{Dir: dir, ReportTime: info.ModTime().UTC().Format(time.RFC3339), mod: info.ModTime(),
			Recommendations: has("action-recommendations.json"), Checks: has("checks.json"), Snapshot: has("snapshot.json"),
			Exceptions: has("exceptions.yaml")})
		return nil
	})
	sort.Slice(out, func(i, j int) bool { return out[i].mod.After(out[j].mod) })
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

var reArgValue = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/@,-]{0,127}$`)

// flagValue checks a value the model passes on to the CLI: one line, no
// leading dash, bounded. Free text (search) allows spaces too.
func flagValue(name, v string, freeText bool) error {
	bad := v == "" || strings.HasPrefix(v, "-") || sigma.HasControl(v, false) || len(v) > 200
	if !freeText && !bad {
		bad = !reArgValue.MatchString(v)
	}
	if bad {
		return &invalidParams{msg: fmt.Sprintf("%s %q is not an accepted value", name, v)}
	}
	return nil
}

// oneOf checks an enumerated value.
func oneOf(name, v string, allowed ...string) error {
	for _, x := range allowed {
		if v == x {
			return nil
		}
	}
	return &invalidParams{msg: fmt.Sprintf("%s must be one of %s", name, strings.Join(allowed, ", "))}
}
