package mcp

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The test binary stands in for the kubeseek CLI: with KUBESEEK_FAKE_CLI set
// it prints its arguments (or a canned answer) and exits.
func TestMain(m *testing.M) {
	if mode := os.Getenv("KUBESEEK_FAKE_CLI"); mode != "" {
		args := os.Args[1:]
		switch {
		case mode == "fail":
			fmt.Fprintln(os.Stderr, "오류: 경로 KubeSeek-999/p001가 보고서에 없습니다")
			os.Exit(1)
		case mode == "slow":
			time.Sleep(20 * time.Second)
		case mode == "flood":
			os.Stdout.Write([]byte(strings.Repeat("x", maxCLIOutput+10)))
		case contains(args, "--format=csv"):
			fmt.Print("\xef\xbb\xbf\"scenario\",\"path\",\"value\",\"risk_score\"\n\"KubeSeek-009\",\"p001\",\"TRUE\",\"42\"\n\"KubeSeek-015\",\"p001\",\"UNKNOWN\",\"\"\n")
		case contains(args, "--format=json"):
			b, _ := json.Marshal(map[string]any{"format": "kubeseek.path-detail.v1", "args": args})
			os.Stdout.Write(b)
		default:
			fmt.Fprintln(os.Stderr, "경고: snapshot.json가 없어서 오브젝트를 uid로 적습니다")
			fmt.Print(strings.Join(args, "\n"))
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func contains(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

// newResultsServer makes a workspace with two results directories and points
// the scan-result tools at the fake CLI.
func newResultsServer(t *testing.T, mode string) (*Server, string) {
	t.Helper()
	t.Setenv("KUBESEEK_FAKE_CLI", mode)
	ws := t.TempDir()
	for i, d := range []string{"results/old", "results/new"} {
		p := filepath.Join(ws, filepath.FromSlash(d))
		os.MkdirAll(p, 0o755)
		os.WriteFile(filepath.Join(p, "report.json"), []byte(`{}`), 0o644)
		os.WriteFile(filepath.Join(p, "action-recommendations.json"), []byte(`{}`), 0o644)
		mt := time.Now().Add(time.Duration(i-2) * time.Hour)
		os.Chtimes(filepath.Join(p, "report.json"), mt, mt)
	}
	os.WriteFile(filepath.Join(ws, "results", "new", "checks.json"), []byte(`{}`), 0o644)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	app, err := newTestApp(t, Config{Workspace: ws, DefinitionsDir: defDir, CLIPath: exe, Lang: "ko"})
	if err != nil {
		t.Fatal(err)
	}
	return NewServer(app, slog.New(slog.NewTextHandler(io.Discard, nil))), ws
}

func TestListResultsNewestFirst(t *testing.T) {
	s, _ := newResultsServer(t, "echo")
	sc, isErr := call(t, s, "kubeseek_list_results", map[string]any{})
	if isErr {
		t.Fatal(sc)
	}
	rs := sc["results"].([]any)
	if len(rs) != 2 {
		t.Fatalf("results %v", rs)
	}
	first := rs[0].(map[string]any)
	if first["results_dir"] != "results/new" || first["posture_checks"] != true || first["action_recommendations"] != true {
		t.Fatalf("first %v", first)
	}
}

func TestExplainPathRunsCLI(t *testing.T) {
	s, ws := newResultsServer(t, "echo")
	sc, isErr := call(t, s, "kubeseek_explain_path", map[string]any{"scenario_id": "KubeSeek-009", "path_id": "p001", "criterion": "risk"})
	if isErr {
		t.Fatal(sc)
	}
	// default results_dir: the newest one
	want := []string{"report", filepath.Join(ws, "results", "new"), "--path=KubeSeek-009/p001", "--format=text", "--criterion=risk", "--lang=ko"}
	if got := strings.Split(sc["text"].(string), "\n"); strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("argv %q, want %q", got, want)
	}
	if sc["results_dir"] != "results/new" || len(sc["warnings"].([]any)) != 1 {
		t.Fatalf("result %v", sc)
	}
	// json comes back as data
	sc, isErr = call(t, s, "kubeseek_explain_path", map[string]any{"results_dir": "results/old", "scenario_id": "KubeSeek-009", "path_id": "p001", "format": "json", "lang": "en"})
	if isErr {
		t.Fatal(sc)
	}
	data := sc["data"].(map[string]any)
	if data["format"] != "kubeseek.path-detail.v1" || !strings.Contains(fmt.Sprint(data["args"]), filepath.Join(ws, "results", "old")) || !strings.Contains(fmt.Sprint(data["args"]), "--lang=en") {
		t.Fatalf("data %v", data)
	}
}

func TestScanSummaryTable(t *testing.T) {
	s, _ := newResultsServer(t, "echo")
	sc, isErr := call(t, s, "kubeseek_scan_summary", map[string]any{"format": "table", "limit": 1})
	if isErr {
		t.Fatal(sc)
	}
	rows := sc["rows"].([]any)
	if len(rows) != 1 || sc["total"] != float64(2) || sc["truncated"] != true {
		t.Fatalf("table %v", sc)
	}
	if r := rows[0].(map[string]any); r["scenario"] != "KubeSeek-009" || r["risk_score"] != "42" {
		t.Fatalf("row %v", r)
	}
}

func TestScanSummaryFlags(t *testing.T) {
	s, _ := newResultsServer(t, "echo")
	sc, isErr := call(t, s, "kubeseek_scan_summary", map[string]any{"scenario": []string{"KubeSeek-009"}, "namespace": "lab-shop",
		"severity": []string{"high", "critical"}, "value": []string{"true", "unknown"}, "search": "db cred"})
	if isErr {
		t.Fatal(sc)
	}
	argv := sc["text"].(string)
	for _, f := range []string{"--scenario=KubeSeek-009", "--namespace=lab-shop", "--severity=high,critical", "--value=true,unknown", "--search=db cred"} {
		if !strings.Contains(argv, f) {
			t.Fatalf("missing %s in %q", f, argv)
		}
	}
}

// Values the model passes on can never become another flag, leave the
// workspace or carry control characters.
func TestResultToolsRejectBadInput(t *testing.T) {
	s, ws := newResultsServer(t, "echo")
	outside := t.TempDir()
	os.WriteFile(filepath.Join(outside, "report.json"), []byte(`{}`), 0o644)
	for name, c := range map[string]struct {
		tool string
		args map[string]any
	}{
		"flag as namespace":  {"kubeseek_scan_summary", map[string]any{"namespace": "--output=x"}},
		"flag as search":     {"kubeseek_scan_summary", map[string]any{"search": "-o x"}},
		"newline in search":  {"kubeseek_scan_summary", map[string]any{"search": "a\nb"}},
		"bad severity":       {"kubeseek_scan_summary", map[string]any{"severity": []string{"urgent"}}},
		"bad scenario":       {"kubeseek_scan_summary", map[string]any{"scenario": []string{"../x"}}},
		"bad path id":        {"kubeseek_explain_path", map[string]any{"scenario_id": "KubeSeek-009", "path_id": "p001 --output=x"}},
		"flag as check":      {"kubeseek_posture_checks", map[string]any{"check_id": "--run"}},
		"space in kind":      {"kubeseek_list_assets", map[string]any{"kind": "Pod Secret"}},
		"unknown argument":   {"kubeseek_list_assets", map[string]any{"output": "x"}},
		"infra with table":   {"kubeseek_scan_summary", map[string]any{"format": "table", "include_infra": true}},
		"compare needs both": {"kubeseek_compare_results", map[string]any{"old_dir": "results/old"}},
	} {
		if err := callErr(t, s, c.tool, c.args); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	for name, dir := range map[string]string{"parent": "../" + filepath.Base(outside), "absolute": outside, "no report": "results"} {
		sc, isErr := call(t, s, "kubeseek_scan_summary", map[string]any{"results_dir": dir})
		if !isErr {
			t.Errorf("%s: %v", name, sc)
		}
	}
	_ = ws
}

func TestCompareResults(t *testing.T) {
	s, ws := newResultsServer(t, "echo")
	sc, isErr := call(t, s, "kubeseek_compare_results", map[string]any{"old_dir": "results/old", "new_dir": "results/new"})
	if isErr {
		t.Fatal(sc)
	}
	want := "diff\n" + filepath.Join(ws, "results", "old") + "\n" + filepath.Join(ws, "results", "new") + "\n--format=text"
	if !strings.HasPrefix(sc["text"].(string), want) {
		t.Fatalf("argv %q", sc["text"])
	}
}

func TestCLIFailures(t *testing.T) {
	for mode, code := range map[string]string{"fail": "E-CLI", "flood": "E-LIMIT"} {
		s, _ := newResultsServer(t, mode)
		sc, isErr := call(t, s, "kubeseek_explain_path", map[string]any{"scenario_id": "KubeSeek-999", "path_id": "p001"})
		if !isErr || sc["code"] != code {
			t.Fatalf("%s: %v", mode, sc)
		}
		if mode == "fail" && !strings.Contains(sc["message"].(string), "보고서에 없습니다") {
			t.Fatalf("message %v", sc)
		}
	}
	// no CLI at all
	t.Setenv("KUBESEEK_FAKE_CLI", "echo")
	app, err := newTestApp(t, Config{Workspace: t.TempDir(), DefinitionsDir: defDir, CLIPath: filepath.Join(t.TempDir(), "missing")})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := app.runCLI("", "report"); err == nil {
		t.Fatal("missing CLI ran")
	}
}

func TestCLITimeout(t *testing.T) {
	if testing.Short() {
		t.Skip("waits for the CLI time limit")
	}
	s, _ := newResultsServer(t, "slow")
	s.timeout = 15 * time.Second
	start := time.Now()
	sc, isErr := call(t, s, "kubeseek_explain_path", map[string]any{"scenario_id": "KubeSeek-009", "path_id": "p001"})
	if !isErr || sc["code"] != "E-TIMEOUT" || time.Since(start) > 14*time.Second {
		t.Fatalf("%v after %s", sc, time.Since(start))
	}
}
