package api_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
)

// The test binary doubles as kubeseek, scenario-engine and
// action-recommendation when fakeEnv is set: the runner and the server run
// it as a process, as they would run the real tools.
const (
	fakeEnv    = "KUBESEEK_SERVER_TEST_FAKE" // "ok", or what to break
	sampleSnap = "../../../validation/sample/snapshot.json"
	// sampleChecks is the format sample of checks.json, bound to sampleSnap
	sampleChecks = "../../../contracts/examples/checks/checks.json"
	clusterName  = "fixture:offline"
)

func TestMain(m *testing.M) {
	if mode := os.Getenv(fakeEnv); mode != "" {
		os.Exit(fake(mode, os.Args[1:]))
	}
	os.Exit(m.Run())
}

func flagValue(args []string, name string) string {
	for i, a := range args {
		if a == name && i+1 < len(args) {
			return args[i+1]
		}
	}
	return ""
}

func fileSHA(path string) string {
	b, _ := os.ReadFile(path)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func writeJSON(path string, v any) error {
	b, _ := json.Marshal(v)
	return os.WriteFile(path, b, 0o600)
}

func code(err error) int {
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	return 0
}

// has reports whether args holds flag.
func has(args []string, flag string) bool {
	for _, a := range args {
		if a == flag {
			return true
		}
	}
	return false
}

// viaScan is set while the fake kubeseek scan runs the fake engine: the
// runner evaluates through kubeseek, never with scenario-engine run itself.
var viaScan bool

// fakeCLI is a minimal kubeseek: scan DIR runs the fake engine, html and
// recommendation into DIR as kubeseek scan does; report --format echoes
// what it was given (the findings themselves are the CLI's, tested there).
func fakeCLI(mode string, args []string) int {
	if os.Getenv("KUBESEEK_LANG") != "en" {
		fmt.Fprintln(os.Stderr, "Error: kubeseek runs in English for the server")
		return 2
	}
	switch args[0] {
	case "scan":
		if len(args) < 2 || !has(args, "--html") || flagValue(args, "--timeout") == "" {
			fmt.Fprintln(os.Stderr, "Error: scan DIR --html --timeout D expected, got", args)
			return 2
		}
		dir := args[1]
		snapshot, supplement := filepath.Join(dir, "snapshot.json"), filepath.Join(dir, "supplement.json")
		run := []string{"run", "--snapshot", snapshot, "--out", filepath.Join(dir, "report.json")}
		if _, err := os.Stat(supplement); err == nil {
			run = append(run, "--supplement", supplement)
		} else {
			supplement = ""
		}
		if mode == "engine-fails" {
			fmt.Fprintln(os.Stderr, "Error: scenario-engine: the engine broke")
			return 4
		}
		viaScan = true
		if rc := fake(mode, run); rc != 0 {
			return rc
		}
		if rc := fake(mode, []string{"html", "--out", filepath.Join(dir, "report.html")}); rc != 0 {
			return rc
		}
		if mode == "recommend-fails" {
			fmt.Fprintln(os.Stderr, "Warning: no action recommendation: input error (exit 2): input_invalid: broken")
			return 0
		}
		rec := []string{"--report", filepath.Join(dir, "report.json"), "--snapshot", snapshot, "--out", filepath.Join(dir, "action-recommendations.json")}
		if supplement != "" {
			rec = append(rec, "--supplement", supplement)
		}
		return fake(mode, rec)
	case "report":
		if _, err := os.Stat(args[1]); err != nil {
			fmt.Fprintln(os.Stderr, "Error:", err)
			return 4
		}
		out := map[string]any{"format": "kubeseek." + flagValue(args, "--format") + "-export.v1",
			"evaluation": filepath.Base(filepath.Dir(args[1])), "args": args[2:]}
		if f := flagValue(args, "--exceptions"); f != "" {
			b, err := os.ReadFile(f)
			if err != nil {
				fmt.Fprintln(os.Stderr, "Error:", err)
				return 2
			}
			var set any
			_ = json.Unmarshal(b, &set)
			out["exceptions_file"] = set
		}
		b, _ := json.Marshal(out)
		os.Stdout.Write(b)
		return 0
	case "checks":
		// csv: a CSV of its arguments and the ids of the exceptions file;
		// ocsf and asff: a JSON object of the same
		format := flagValue(args, "--format")
		if _, err := os.Stat(filepath.Join(args[1], "checks.json")); err != nil || (format != "csv" && format != "ocsf" && format != "asff") {
			fmt.Fprintln(os.Stderr, "Error: checks DIR --format csv|ocsf|asff expected, got", args)
			return 2
		}
		if format != "csv" {
			ids := []string{}
			if f := flagValue(args, "--exceptions"); f != "" {
				b, _ := os.ReadFile(f)
				var set struct {
					Exceptions []struct {
						ID string `json:"id"`
					} `json:"exceptions"`
				}
				_ = json.Unmarshal(b, &set)
				for _, x := range set.Exceptions {
					ids = append(ids, x.ID)
				}
			}
			_ = json.NewEncoder(os.Stdout).Encode(map[string]any{"format": "kubeseek." + format + "-checks-export.v1", "args": strings.Join(args[2:], " "), "exceptions": ids})
			return 0
		}
		fmt.Fprintf(os.Stdout, "args,%s\n", strings.Join(args[2:], " "))
		if f := flagValue(args, "--exceptions"); f != "" {
			b, err := os.ReadFile(f)
			if err != nil {
				fmt.Fprintln(os.Stderr, "Error:", err)
				return 2
			}
			var set struct {
				Exceptions []struct {
					ID    string `json:"id"`
					Check string `json:"check"`
				} `json:"exceptions"`
			}
			_ = json.Unmarshal(b, &set)
			for _, x := range set.Exceptions {
				fmt.Fprintf(os.Stdout, "exception,%s,%s\n", x.ID, x.Check)
			}
		}
		return 0
	}
	fmt.Fprintln(os.Stderr, "Error: unknown command", args[0])
	return 2
}

// fake is a minimal kubeseek / scenario-engine / action-recommendation.
func fake(mode string, args []string) int {
	if len(args) == 0 {
		return 2
	}
	switch args[0] {
	case "scan", "report", "checks":
		return fakeCLI(mode, args)
	}
	bind := func(snapshot, supplement string) (string, any) {
		c, err := observation.LoadContext(snapshot, supplement)
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
		return c.SnapshotSHA, c.SupplementSHAValue()
	}
	switch args[0] {
	case "catalog":
		fmt.Println(`{"definitions":[{"id":"KubeSeek-001"}]}`)
		return 0
	case "run":
		if !viaScan {
			fmt.Fprintln(os.Stderr, "error: scenario-engine run called directly, not through kubeseek scan")
			return 2
		}
		if mode == "engine-fails" {
			fmt.Fprintln(os.Stderr, "error: the engine broke")
			return 1
		}
		snap, sup := bind(flagValue(args, "--snapshot"), flagValue(args, "--supplement"))
		if mode == "wrong-snapshot" {
			snap = strings.Repeat("0", 64)
		}
		out := flagValue(args, "--out")
		if mode == "progress" {
			// halfway through, long enough for the runner to read it
			_ = os.WriteFile(out+".progress.jsonl", []byte(`{"completed_paths":0,"total_paths":2,"phase":"started"}`+"\n"+
				`{"completed_paths":1,"total_paths":2,"phase":"path_completed","path":{"id":"p1"}}`+"\n"), 0o600)
			time.Sleep(1500 * time.Millisecond)
		}
		_ = os.WriteFile(out+".summary.txt", []byte("summary\n"), 0o600)
		return code(writeJSON(out, map[string]any{"format": "kubeseek.scenario-report.v1", "snapshot_sha256": snap,
			"supplement_sha256": sup, "results": []any{map[string]any{"id": "KubeSeek-001"}}}))
	case "digest":
		d := map[string]any{"format": "kubeseek.report-digest.v1", "object_names": true, "cluster_id": clusterName,
			"paths": []any{
				map[string]any{"scenario": "KubeSeek-001", "path": "1", "value": "TRUE",
					"connections": []any{map[string]any{"effect": "x", "source": map[string]any{"uid": "u-web"}}}},
				map[string]any{"scenario": "KubeSeek-002", "path": "1", "value": "UNKNOWN", "reasons": []any{"r"}},
				map[string]any{"scenario": "KubeSeek-003", "path": "2", "value": "FALSE"},
			},
			"names": map[string]any{"u-web": map[string]any{"kind": "Pod", "name": "web"}, "u-other": map[string]any{"kind": "Pod", "name": "db"}}}
		b, _ := json.Marshal(d)
		os.Stdout.Write(b)
		return 0
	case "check":
		// the format sample, bound to this input and report
		if mode == "check-fails" {
			fmt.Fprintln(os.Stderr, "error: the check broke")
			return 1
		}
		if flagValue(args, "--frameworks") == "" {
			fmt.Fprintln(os.Stderr, "error: the server asks for the framework results")
			return 2
		}
		var doc map[string]any
		b, err := os.ReadFile(sampleChecks)
		if err != nil {
			return code(err)
		}
		if err := json.Unmarshal(b, &doc); err != nil {
			return code(err)
		}
		snap, sup := bind(flagValue(args, "--snapshot"), flagValue(args, "--supplement"))
		if mode == "wrong-checks" {
			snap = strings.Repeat("2", 64)
		}
		doc["snapshot_sha256"], doc["supplement_sha256"] = snap, sup
		doc["report_sha256"] = fileSHA(flagValue(args, "--report"))
		return code(writeJSON(flagValue(args, "--out"), doc))
	case "connections":
		return code(writeJSON(flagValue(args, "--out"), map[string]any{"connections": []any{}}))
	case "html":
		return code(os.WriteFile(flagValue(args, "--out"), []byte("<html></html>"), 0o600))
	case "--report": // action-recommendation
		if mode == "recommend-fails" {
			fmt.Fprintln(os.Stderr, "action-recommendation: input_invalid: broken")
			return 2
		}
		snap, sup := bind(flagValue(args, "--snapshot"), flagValue(args, "--supplement"))
		rep := fileSHA(flagValue(args, "--report"))
		if mode == "wrong-report" {
			rep = strings.Repeat("1", 64)
		}
		return code(writeJSON(flagValue(args, "--out"), map[string]any{"format": "kubeseek.action-recommendations.v1",
			"report_sha256": rep, "snapshot_sha256": snap, "supplement_sha256": sup, "candidates": []any{},
			// the TRUE path graded (case as written), the UNKNOWN one too: only TRUE paths count
			"path_results": []any{
				map[string]any{"path_id": "KubeSeek-001/1", "impact": map[string]any{"severity": "high"}},
				map[string]any{"path_id": "KubeSeek-002/1", "impact": map[string]any{"severity": "CRITICAL"}},
			}}))
	}
	fmt.Fprintln(os.Stderr, "error: unknown command", args[0])
	return 2
}
