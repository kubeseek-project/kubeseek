package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

// The tools kubeseek runs. Each is looked up in its environment variable,
// next to the kubeseek executable, then on PATH.
const (
	engineTool    = "scenario-engine"
	collectorTool = "kubeseek-collector"
	recommendTool = "action-recommendation"
	serverTool    = "kubeseek-server"
)

var toolEnv = map[string]string{engineTool: "KUBESEEK_ENGINE", collectorTool: "KUBESEEK_COLLECTOR", recommendTool: "KUBESEEK_RECOMMEND",
	serverTool: "KUBESEEK_SERVER", kubectlTool: "KUBESEEK_KUBECTL"} // kubectl: install and uninstall only

// toolPath finds a tool's executable.
func (a *app) toolPath(tool string) (string, error) {
	if p := a.getenv(toolEnv[tool]); p != "" {
		return p, nil
	}
	exe := tool
	if runtime.GOOS == "windows" {
		exe += ".exe"
	}
	if self, err := os.Executable(); err == nil {
		if p := filepath.Join(filepath.Dir(self), exe); exists(p) {
			return p, nil
		}
	}
	if p, err := exec.LookPath(tool); err == nil {
		return p, nil
	}
	return "", withHints(runtimeErr(errors.New(a.tf("e_tool_missing", tool))), a.hint("h_tool", exe, toolEnv[tool]))
}

// toolError is a tool's failure: its exit code and the message it printed.
type toolError struct {
	tool string
	code int
	msg  string
}

func (e *toolError) Error() string {
	if e.msg == "" {
		return fmt.Sprintf("%s exited with %d", e.tool, e.code)
	}
	return e.msg
}

// toolRun is one run of a tool. stdout receives its output (nil: kept in
// out); each stderr line goes to line, which returns false to pass the
// line on to kubeseek's stderr.
type toolRun struct {
	tool   string
	args   []string
	stdout io.Writer
	line   func(string) bool
	out    bytes.Buffer
}

// runTool runs the tool and waits. A failure is a *toolError carrying the
// tool's "error:" (scenario-engine), "kubeseek-collector:" or
// "action-recommendation:" message. action-recommendation also writes its
// success summary with that prefix: it is not passed on.
func (a *app) runTool(r *toolRun) error {
	path, err := a.toolPath(r.tool)
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(a.ctx, path, r.args...)
	cmd.Env = append(os.Environ(), a.toolEnv...)
	if r.stdout != nil {
		cmd.Stdout = r.stdout
	} else {
		cmd.Stdout = &r.out
	}
	pipe, err := cmd.StderrPipe()
	if err != nil {
		return runtimeErr(err)
	}
	if err := cmd.Start(); err != nil {
		return runtimeErr(fmt.Errorf("%s: %v", r.tool, err))
	}
	msg := ""
	sc := bufio.NewScanner(pipe)
	sc.Buffer(make([]byte, 64*1024), 64*1024*1024)
	for sc.Scan() {
		line := sc.Text()
		switch {
		case strings.HasPrefix(line, "error: "):
			msg = strings.TrimPrefix(line, "error: ")
		case strings.HasPrefix(line, collectorTool+": "):
			msg = strings.TrimPrefix(line, collectorTool+": ")
		case strings.HasPrefix(line, recommendTool+": "):
			msg = strings.TrimPrefix(line, recommendTool+": ")
		case r.line != nil && r.line(line):
		default:
			fmt.Fprintln(a.stderr, line)
		}
	}
	err = cmd.Wait()
	if err == nil {
		return nil
	}
	if a.ctx.Err() != nil {
		return runtimeErr(errors.New(a.t("e_interrupted")))
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return &toolError{tool: r.tool, code: ee.ExitCode(), msg: msg}
	}
	return runtimeErr(fmt.Errorf("%s: %v", r.tool, err))
}

// engine runs a scenario-engine command and returns its stdout.
func (a *app) engine(args ...string) ([]byte, error) {
	r := &toolRun{tool: engineTool, args: args}
	err := a.runTool(r)
	return r.out.Bytes(), err
}

// toolFailed is the user-facing error of a tool failure, with the tool's
// flag names renamed to kubeseek's.
func toolFailed(err error, opts []option) error {
	var te *toolError
	if errors.As(err, &te) {
		return runtimeErr(errors.New(kubeseekNames(te.msg, opts)))
	}
	return runtimeErr(err)
}

// ---- what kubeseek reads from scenario-engine ----

// catalogDoc is the part of `scenario-engine catalog` kubeseek uses.
type catalogDoc struct {
	Definitions []struct {
		Ref       string   `json:"definition_ref"`
		Namespace string   `json:"namespace"`
		ID        string   `json:"id"`
		Name      string   `json:"name"`
		PathIDs   []string `json:"path_ids"`
	} `json:"definitions"`
	Registration []struct {
		File   string `json:"file"`
		Reason string `json:"reason"`
		Status string `json:"status"`
	} `json:"registration"`
	DefaultSelection struct {
		Keys []struct {
			Ref  string `json:"definition_ref"`
			Path string `json:"path_id"`
		} `json:"keys"`
	} `json:"default_selection"`
	CloudSelection struct {
		Keys []struct {
			Ref  string `json:"definition_ref"`
			Path string `json:"path_id"`
		} `json:"keys"`
	} `json:"cloud_selection"`
	raw []byte
}

func (a *app) catalog(dirs []string) (*catalogDoc, error) {
	args := []string{"catalog"}
	for _, d := range dirs {
		args = append(args, "--scenarios", d)
	}
	out, err := a.engine(args...)
	if err != nil {
		return nil, toolFailed(err, engineRun)
	}
	c := &catalogDoc{raw: out}
	if err := json.Unmarshal(out, c); err != nil {
		return nil, runtimeErr(fmt.Errorf("%s catalog: %v", engineTool, err))
	}
	return c, nil
}

// selection is the KEYS selection of the named scenarios (an id, case
// ignored, or a definition ref): of a built-in scenario the paths of the
// default selection, of a user scenario every path. An unknown name is
// returned as missing.
func (c *catalogDoc) selection(ids []string) (doc map[string]any, missing string) {
	want := map[string]bool{}
	for _, id := range ids {
		want[strings.ToLower(id)] = true
	}
	inDefault := map[[2]string]bool{}
	for _, k := range c.DefaultSelection.Keys {
		inDefault[[2]string{k.Ref, k.Path}] = true
	}
	for _, k := range c.CloudSelection.Keys {
		inDefault[[2]string{k.Ref, k.Path}] = true
	}
	found := map[string]bool{}
	keys := []any{}
	for _, d := range c.Definitions {
		id, ref := strings.ToLower(d.ID), strings.ToLower(d.Ref)
		if !want[id] && !want[ref] {
			continue
		}
		found[id], found[ref] = true, true
		for _, p := range d.PathIDs {
			if d.Namespace == "builtin" && !inDefault[[2]string{d.Ref, p}] {
				continue
			}
			keys = append(keys, map[string]any{"definition_ref": d.Ref, "path_id": p})
		}
	}
	for _, id := range ids {
		if !found[strings.ToLower(id)] {
			return nil, id
		}
	}
	return map[string]any{"mode": "KEYS", "keys": keys}, ""
}

func (c *catalogDoc) hasCloudKey(doc map[string]any) bool {
	cloud := map[[2]string]bool{}
	for _, k := range c.CloudSelection.Keys {
		cloud[[2]string{k.Ref, k.Path}] = true
	}
	keys, _ := doc["keys"].([]any)
	for _, item := range keys {
		m, _ := item.(map[string]any)
		ref, _ := m["definition_ref"].(string)
		pid, _ := m["path_id"].(string)
		if cloud[[2]string{ref, pid}] {
			return true
		}
	}
	return false
}

// reportDoc is the part of a report kubeseek reads, from
// `scenario-engine results`, which verifies the report first.
type reportDoc struct {
	Results []struct {
		ID    string `json:"id"`
		Ref   string `json:"definition_ref"`
		Paths []struct {
			ID     any `json:"id"`
			Result struct {
				Value any `json:"value"`
			} `json:"result"`
		} `json:"paths"`
	} `json:"results"`
}

func (a *app) readReport(path string) (*reportDoc, error) {
	out, err := a.engine("results", "--report", path)
	if err != nil {
		return nil, toolFailed(err, engineRun)
	}
	var r reportDoc
	if err := json.Unmarshal(out, &r); err != nil {
		return nil, runtimeErr(fmt.Errorf("%s results: %v", engineTool, err))
	}
	return &r, nil
}

// bucket is a path result's value: TRUE, FALSE or UNKNOWN.
func bucket(v any) string {
	switch v {
	case true:
		return "TRUE"
	case false:
		return "FALSE"
	}
	return "UNKNOWN"
}
