package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"time"

	"go.yaml.in/yaml/v3"
)

// Before kubeseek serve starts the server, it puts the scan results of the
// cluster it scans into the server's data directory (kubeseek-server
// import), so the dashboard lists the scans made with the CLI too. The
// results are those in kubeseek-results whose target.json names the API
// server of the kubeconfig and context serve uses, and that are not in yet:
// the data directory keeps the SHA-256 of each report.json put in
// (importedFile), and of each that failed, so a failed one does not add a
// failed evaluation at every start. A result made while the server ran goes
// in the same way.
// They go in oldest first; at most mostImports, the newest. --no-import, or
// --snapshot, leaves them out.
//
// The server orders evaluations by when they were stored, so a result put
// in after the server's own evaluations comes after them even when it was
// scanned earlier; its scan time is the evaluation's collected_at.
const (
	mostImports   = 10
	importTimeout = 15 * time.Minute
)

func init() {
	for k, v := range serveImportMessages {
		messages[k] = v
	}
}

var serveImportMessages = map[string][2]string{
	"f_serve_no_import":  {"do not put this cluster's scan results (kubeseek-results) into the dashboard", "이 클러스터의 스캔 결과(kubeseek-results)를 대시보드에 넣지 않음"},
	"serve_import":       {"Putting %d scan results of this cluster into the dashboard:", "이 클러스터의 스캔 결과 %d개를 대시보드에 넣습니다:"},
	"serve_import_one":   {"  (%d/%d) %s", "  (%d/%d) %s"},
	"serve_import_older": {"  The %d older ones are left out: at most the newest %d go in.", "  오래된 %d개는 넣지 않았습니다. 최근 %d개까지만 넣습니다."},
	"e_serve_import":     {"could not put %s into the dashboard: %s", "%s를 대시보드에 넣지 못했습니다: %s"},
	"serve_import_again": {"  It is not tried again. To try again, delete %s.", "  다시 시도하지 않습니다. 다시 넣으려면 %s를 지우세요."},
}

// importResults puts the cluster's newer scan results into o.data with
// serverPath import (env: the server's environment).
func (a *app) importResults(o *serveOpts, serverPath string, env []string) {
	if o.snapshot != "" || o.noImport {
		return
	}
	kc := a.kubeConfFiles(o.kubeconfig)
	ctx := o.context
	if ctx == "" {
		ctx = kc.Current
	}
	done := readImported(o.data)
	var todo []string // newest first
	sums := map[string]string{}
	for _, r := range resultsAt(savedResults(), kc.server(ctx)) {
		sum, err := fileSHA256(filepath.Join(r.dir, reportFile))
		if err != nil || done[sum] || !exists(filepath.Join(r.dir, snapshotFile)) {
			continue
		}
		if d, err := filepath.Abs(r.dir); err == nil {
			todo = append(todo, d)
			sums[d] = sum
		}
	}
	if len(todo) == 0 {
		return
	}
	older := 0
	if len(todo) > mostImports {
		older, todo = len(todo)-mostImports, todo[:mostImports]
	}
	slices.Reverse(todo)
	if a.onImport != nil {
		a.onImport(true)
		defer a.onImport(false)
	}
	fmt.Fprintln(a.stdout, a.tf("serve_import", len(todo)))
	for i, d := range todo {
		if a.ctx.Err() != nil {
			return
		}
		fmt.Fprintln(a.stdout, a.tf("serve_import_one", i+1, len(todo), d))
		args := []string{"import", "--data", o.data, "--snapshot", filepath.Join(d, snapshotFile), "--report", filepath.Join(d, reportFile)}
		if p := filepath.Join(d, supplementFile); exists(p) {
			args = append(args, "--supplement", p)
		}
		if p := filepath.Join(d, checksFile); exists(p) {
			args = append(args, "--checks", p)
		}
		ictx, cancel := context.WithTimeout(a.ctx, importTimeout)
		cmd := exec.CommandContext(ictx, serverPath, args...)
		cmd.Env = env
		var out bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &out
		err := cmd.Run()
		if err != nil && ictx.Err() != nil && a.ctx.Err() == nil {
			err = ictx.Err()
		}
		cancel()
		if a.ctx.Err() != nil {
			return // Ctrl+C: not kept, tried at the next start
		}
		// kept whether it went in or failed
		done[sums[d]] = true
		if werr := writeImported(o.data, done); werr != nil {
			fmt.Fprintln(a.stderr, a.e(cYellow, a.t("warning")+":")+" "+a.tf("e_serve_import", filepath.Base(d), werr))
		}
		if err != nil {
			why := lastLine(out.String())
			if why == "" {
				why = err.Error()
			}
			fmt.Fprintln(a.stderr, a.e(cYellow, a.t("warning")+":")+" "+a.tf("e_serve_import", filepath.Base(d), why))
			fmt.Fprintln(a.stderr, a.tf("serve_import_again", filepath.Join(o.data, importedFile)))
		}
	}
	if older > 0 {
		fmt.Fprintln(a.stdout, a.tf("serve_import_older", older, mostImports))
	}
	fmt.Fprintln(a.stdout)
}

// kubeConfFiles reads the contexts of the kubeconfig from its files, as a
// scan finds them (file, else the KUBECONFIG list, else ~/.kube/config):
// serve does not need kubectl. As with kubectl, the first file to name a
// context, a cluster or the current context wins.
func (a *app) kubeConfFiles(file string) *kubeConf {
	files := []string{file}
	if file == "" {
		if files = filepath.SplitList(a.getenv("KUBECONFIG")); len(files) == 0 {
			files = []string{filepath.Join(a.homeDir(), ".kube", "config")}
		}
	}
	kc := &kubeConf{}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		// YAML to the JSON kubectl config view gives
		var v any
		if yaml.Unmarshal(b, &v) != nil {
			continue
		}
		j, err := json.Marshal(v)
		var one kubeConf
		if err != nil || json.Unmarshal(j, &one) != nil {
			continue
		}
		if kc.Current == "" {
			kc.Current = one.Current
		}
		kc.Contexts = append(kc.Contexts, one.Contexts...)
		kc.Clusters = append(kc.Clusters, one.Clusters...)
	}
	return kc
}

// importedFile, in the data directory, lists the SHA-256 of the report.json
// of each scan result kubeseek serve put in or failed to.
const importedFile = "kubeseek-cli-imports.json"

type importedDoc struct {
	Reports []string `json:"reports"`
}

// readImported is the set of reports already put into dir.
func readImported(dir string) map[string]bool {
	set := map[string]bool{}
	var doc importedDoc
	if b, err := os.ReadFile(filepath.Join(dir, importedFile)); err == nil && json.Unmarshal(b, &doc) == nil {
		for _, s := range doc.Reports {
			set[s] = true
		}
	}
	return set
}

// writeImported keeps set in dir.
func writeImported(dir string, set map[string]bool) error {
	doc := importedDoc{Reports: make([]string, 0, len(set))}
	for s := range set {
		doc.Reports = append(doc.Reports, s)
	}
	slices.Sort(doc.Reports)
	b, _ := json.MarshalIndent(doc, "", "  ")
	return os.WriteFile(filepath.Join(dir, importedFile), append(b, '\n'), 0o600)
}

// fileSHA256 is the hex SHA-256 of a file.
func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
