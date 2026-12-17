package mcp

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"

	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/catalog"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/config"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/definition"
	rtpkg "github.com/kubeseek-project/kubeseek/mcp/internal/siem/runtime"
)

// Config configures the server.
type Config struct {
	Workspace      string // root for report_path and output_dir
	DefinitionsDir string // optional definitions directory; empty means the built-in definitions
	DefaultReport  string // optional report path relative to Workspace
	CatalogFile    string // optional catalog override
	CLIPath        string // kubeseek CLI for the scan-result tools; empty: next to this binary, else PATH
	Lang           string // ko | en for the scan-result tools; empty: the CLI's own choice
	// Server is a kubeseek-server base URL: the scan-result tools read its
	// API instead of results directories in the workspace.
	Server string
	// Tools are the groups offered: results, siem; empty means both.
	Tools []string
}

// App holds loaded state shared by tools.
type App struct {
	cfg     Config
	api     *apiClient // with Config.Server
	root    *os.Root
	defs    definition.Source
	cat     *catalog.Catalog
	rt      *rtpkg.Catalog
	mu      sync.Mutex
	reports map[string]*definition.Report
	conf    *config.Config
}

// Conf returns the workspace config (empty if none).
func (a *App) Conf() *config.Config {
	if a.conf == nil {
		return &config.Config{}
	}
	return a.conf
}

func (a *App) loadConfig() error {
	f, err := a.root.Open(config.Path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 1<<20))
	if err != nil {
		return err
	}
	c, err := config.Parse(b)
	if err != nil {
		return err
	}
	a.conf = c
	return nil
}

const maxReportBytes = 256 << 20

// NewApp validates configuration and opens the workspace.
func NewApp(cfg Config) (*App, error) {
	if cfg.Workspace == "" {
		return nil, errors.New("--workspace is required")
	}
	root, err := os.OpenRoot(cfg.Workspace)
	if err != nil {
		return nil, fmt.Errorf("workspace: %w", err)
	}
	defs := definition.Builtin()
	if cfg.DefinitionsDir != "" {
		if st, err := os.Stat(cfg.DefinitionsDir); err != nil || !st.IsDir() {
			root.Close()
			return nil, fmt.Errorf("definitions directory %s is not readable", cfg.DefinitionsDir)
		}
		defs = definition.NewDir(cfg.DefinitionsDir)
	}
	cat := catalog.Builtin()
	if cfg.CatalogFile != "" {
		if cat, err = catalog.LoadFile(cfg.CatalogFile); err != nil {
			root.Close()
			return nil, fmt.Errorf("catalog: %w", err)
		}
	}
	a := &App{cfg: cfg, root: root, defs: defs, cat: cat, rt: rtpkg.Builtin(), reports: map[string]*definition.Report{}}
	for _, g := range cfg.Tools {
		if g != groupResults && g != groupSIEM {
			root.Close()
			return nil, fmt.Errorf("--tools: %q is not a tool group (results, siem)", g)
		}
	}
	if cfg.Server != "" {
		base, err := checkServerURL(cfg.Server)
		if err != nil {
			root.Close()
			return nil, err
		}
		a.api = newAPIClient(base)
	}
	if err := a.loadConfig(); err != nil {
		root.Close()
		return nil, fmt.Errorf("%s: %w", config.Path, err)
	}
	return a, nil
}

// offers says whether a tool group is on.
func (a *App) offers(group string) bool {
	if len(a.cfg.Tools) == 0 {
		return true
	}
	for _, g := range a.cfg.Tools {
		if g == group {
			return true
		}
	}
	return false
}

// toolset is what this server offers: the SIEM rule tools and the
// scan-result tools of its data source.
func (a *App) toolset() []*tool {
	var out []*tool
	if a.offers(groupResults) {
		if a.api != nil {
			out = append(out, serverResultTools...)
		} else {
			out = append(out, resultTools...)
		}
	}
	if a.offers(groupSIEM) {
		out = append(out, tools...)
	}
	return out
}

// Close releases the workspace root. Windows keeps an open directory handle
// from being removed, so callers close the app when they are done.
func (a *App) Close() error { return a.root.Close() }

// NewAppWith builds an app from explicit parts (tests).
func NewAppWith(root *os.Root, defs definition.Source, cat *catalog.Catalog, defaultReport string) *App {
	return &App{cfg: Config{DefaultReport: defaultReport}, root: root, defs: defs, cat: cat, rt: rtpkg.Builtin(), reports: map[string]*definition.Report{}}
}

// cleanRel validates a workspace-relative path.
func cleanRel(p string) (string, error) {
	if p == "" {
		return "", errors.New("empty path")
	}
	if filepath.IsAbs(p) || strings.HasPrefix(p, "/") || strings.HasPrefix(p, `\`) || filepath.VolumeName(p) != "" {
		return "", fmt.Errorf("path %q must be relative to the workspace", p)
	}
	c := path.Clean(filepath.ToSlash(p))
	if c == ".." || strings.HasPrefix(c, "../") || strings.Contains(c, "/../") {
		return "", fmt.Errorf("path %q leaves the workspace", p)
	}
	return c, nil
}

// report loads (and caches) a report; "" means the configured default, else
// the newest evaluation's (autoReport), else none.
func (a *App) report(rel string) (*definition.Report, error) {
	if rel == "" {
		rel = a.cfg.DefaultReport
	}
	if rel == "" {
		r, _ := a.autoReport()
		return r, nil
	}
	c, err := cleanRel(rel)
	if err != nil {
		return nil, &toolError{Code: "E-PATH", Message: err.Error()}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if r, ok := a.reports[c]; ok {
		return r, nil
	}
	f, err := a.root.Open(c) // os.Root refuses traversal and symlink escapes
	if err != nil {
		return nil, &toolError{Code: "E-PATH", Message: err.Error()}
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxReportBytes+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxReportBytes {
		return nil, &toolError{Code: "E-LIMIT", Message: "report larger than 256 MiB"}
	}
	r, err := definition.ParseReport(b)
	if err != nil {
		return nil, &toolError{Code: "E-REPORT", Message: err.Error(), Hint: "pass the engine's kubeseek.scenario-report.v1 JSON"}
	}
	a.reports[c] = r
	return r, nil
}

// writeFile writes inside the workspace, creating directories.
func (a *App) writeFile(rel string, data []byte, overwrite bool) error {
	c, err := cleanRel(rel)
	if err != nil {
		return &toolError{Code: "E-PATH", Message: err.Error()}
	}
	dir := path.Dir(c)
	if dir != "." {
		cur := ""
		for _, part := range strings.Split(dir, "/") {
			cur = path.Join(cur, part)
			if err := a.root.Mkdir(cur, 0o755); err != nil && !errors.Is(err, fs.ErrExist) {
				return &toolError{Code: "E-PATH", Message: err.Error()}
			}
		}
	}
	flags := os.O_WRONLY | os.O_CREATE | os.O_TRUNC
	if !overwrite {
		flags = os.O_WRONLY | os.O_CREATE | os.O_EXCL
	}
	f, err := a.root.OpenFile(c, flags, 0o644)
	if err != nil {
		if errors.Is(err, fs.ErrExist) {
			return &toolError{Code: "E-EXISTS", Message: rel + " already exists", Hint: "set overwrite: true"}
		}
		return &toolError{Code: "E-PATH", Message: err.Error()}
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func bytesReader(b []byte) io.Reader { return bytes.NewReader(b) }
