package mcp

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

const reportChoices = `"s03.target":{"resource_ref":{"apiVersion":"v1","kind":"Secret","namespace":"prod-app","name":"db-cred","uid":"secret-1"}}`

// callTexts runs a tool and returns its structured content and every text
// item of the result.
func callTexts(t *testing.T, s *Server, tool string, args any) (map[string]any, []string) {
	t.Helper()
	res, err := session(t, s).CallTool(context.Background(), &sdk.CallToolParams{Name: tool, Arguments: args})
	if err != nil {
		t.Fatalf("%s: protocol error %v", tool, err)
	}
	if res.IsError {
		t.Fatalf("%s: tool error %+v", tool, res.Content)
	}
	var texts []string
	for _, c := range res.Content {
		if tc, ok := c.(*sdk.TextContent); ok {
			texts = append(texts, tc.Text)
		}
	}
	b, _ := json.Marshal(res.StructuredContent)
	var sc map[string]any
	json.Unmarshal(b, &sc)
	return sc, texts
}

func irStatus(sc map[string]any) string {
	ev, _ := sc["evaluation"].(map[string]any)
	s, _ := ev["status"].(string)
	return s
}

func warned(texts []string) bool {
	for _, x := range texts[1:] {
		if strings.HasPrefix(x, "Warning: No engine report was used") {
			return true
		}
	}
	return false
}

// reportServer serves the evaluations list and, when report is not nil,
// evNew's report.json; it records the requests.
func reportServer(t *testing.T, report []byte) (string, *[]string) {
	t.Helper()
	var mu sync.Mutex
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.URL.Path)
		mu.Unlock()
		switch r.URL.Path {
		case "/api/v1/evaluations":
			io.WriteString(w, `{"evaluations":[{"id":"20261214T030000Z-aaaaaa","state":"RUNNING"},{"id":"`+evNew+`","state":"SUCCEEDED"},{"id":"`+evOld+`","state":"SUCCEEDED"}]}`)
		case "/api/v1/evaluations/" + evNew + "/files/report.json":
			if report == nil {
				w.WriteHeader(http.StatusNotFound)
				io.WriteString(w, `{"error":{"code":"not_found","message":"the evaluation has no report.json"}}`)
				return
			}
			w.Write(report)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv.URL, &seen
}

func newSIEMServer(t *testing.T, cfg Config) *Server {
	t.Helper()
	cfg.DefinitionsDir = defDir
	app, err := newTestApp(t, cfg)
	if err != nil {
		t.Fatal(err)
	}
	return NewServer(app, slog.New(slog.NewTextHandler(io.Discard, nil)))
}

var ir022 = map[string]any{"scenario_id": "KubeSeek-022", "path_id": "p001"}

// With the server as source and no --report, the SIEM tools read the report
// of the server's newest succeeded evaluation, as the scan-result tools do.
func TestSIEMToolsUseNewestServerReport(t *testing.T) {
	file := filepath.Join(t.TempDir(), "report.json")
	writeReport(t, file, reportChoices)
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	url, seen := reportServer(t, b)
	s := newSIEMServer(t, Config{Workspace: t.TempDir(), Server: url})
	sc, texts := callTexts(t, s, "kubeseek_extract_detection_ir", ir022)
	if irStatus(sc) != "TRUE" || warned(texts) {
		t.Fatalf("status %q, texts %v", irStatus(sc), texts)
	}
	draft, texts := callTexts(t, s, "kubeseek_draft_sigma_rule", map[string]any{"scenario_id": "KubeSeek-022", "path_id": "p001",
		"rule_date": "2026-12-17", "scope_to_cluster_context": true})
	if warned(texts) || !strings.Contains(texts[0], "prod-app") {
		t.Fatalf("draft not scoped to the report's namespace: %v", texts)
	}
	if lin, _ := draft["lineage"].(map[string]any); lin["evaluation_status"] != "TRUE" {
		t.Fatalf("lineage %v", draft["lineage"])
	}
	fetched := 0
	for _, p := range *seen {
		if strings.HasSuffix(p, "/files/report.json") {
			fetched++
		}
	}
	if fetched != 1 {
		t.Fatalf("report fetched %d times, want once (kept after the first): %v", fetched, *seen)
	}
}

// A call that names its report keeps it; one with no report anywhere still
// works but says the result is not tied to the cluster.
func TestSIEMToolsWarnWithoutReport(t *testing.T) {
	url, _ := reportServer(t, nil)
	s := newSIEMServer(t, Config{Workspace: t.TempDir(), Server: url})
	sc, texts := callTexts(t, s, "kubeseek_extract_detection_ir", ir022)
	if irStatus(sc) != "NONE" || !warned(texts) || !strings.Contains(texts[1], "no report.json") {
		t.Fatalf("status %q, texts %v", irStatus(sc), texts)
	}

	// --source local: the newest results directory of the workspace
	ws := t.TempDir()
	s = newSIEMServer(t, Config{Workspace: ws})
	if sc, texts := callTexts(t, s, "kubeseek_extract_detection_ir", ir022); irStatus(sc) != "NONE" || !warned(texts) {
		t.Fatalf("empty workspace: status %q, texts %v", irStatus(sc), texts)
	}
	os.MkdirAll(filepath.Join(ws, "scan-1"), 0o755)
	writeReport(t, filepath.Join(ws, "scan-1", "report.json"), reportChoices)
	if sc, texts := callTexts(t, s, "kubeseek_extract_detection_ir", ir022); irStatus(sc) != "TRUE" || warned(texts) {
		t.Fatalf("workspace scan: status %q, texts %v", irStatus(sc), texts)
	}

	// an explicit report_path wins and needs no warning
	os.MkdirAll(filepath.Join(ws, "other"), 0o755)
	writeReport(t, filepath.Join(ws, "other", "r.json"), reportChoices)
	args := map[string]any{"scenario_id": "KubeSeek-022", "path_id": "p001", "report_path": "other/r.json"}
	if sc, texts := callTexts(t, newSIEMServer(t, Config{Workspace: ws, Server: url}), "kubeseek_extract_detection_ir", args); irStatus(sc) != "TRUE" || warned(texts) {
		t.Fatalf("report_path: status %q, texts %v", irStatus(sc), texts)
	}

	// other report-taking tools find the same report
	if _, texts := callTexts(t, s, "kubeseek_list_scenarios", map[string]any{}); warned(texts) {
		t.Fatalf("list_scenarios with a workspace report warned: %v", texts)
	}
}
