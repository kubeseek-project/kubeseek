package api_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/server/internal/store"
	"github.com/kubeseek-project/kubeseek/server/internal/tools"
)

// writeReport writes a scenario-engine report bound to snapshotSHA, with a
// summary file next to it.
func writeReport(t *testing.T, snapshotSHA string, supplementSHA any) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "report.json")
	if err := writeJSON(p, map[string]any{"format": "kubeseek.scenario-report.v1", "snapshot_sha256": snapshotSHA,
		"supplement_sha256": supplementSHA, "results": []any{map[string]any{"id": "KubeSeek-001"}}}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p+".summary.txt", []byte("imported summary\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// An imported report goes through the same checks as an evaluated one; the
// engine is not run (the fake engine would fail).
func TestImportReport(t *testing.T) {
	c, err := observation.LoadContext(sampleSnap, "")
	if err != nil {
		t.Fatal(err)
	}
	report := writeReport(t, c.SnapshotSHA, c.SupplementSHAValue())
	e := newEnvReport(t, "engine-fails", tools.Finder{}, "", "", report)
	ev, err := e.m.Start(store.Import)
	if err != nil {
		t.Fatal(err)
	}
	got := e.wait(ev.ID, 30*time.Second)
	if got.State != store.Succeeded || got.Trigger != store.Import {
		t.Fatalf("state %s trigger %s error %q", got.State, got.Trigger, got.Error)
	}
	if got.ReportSHA256 != fileSHA(report) {
		t.Errorf("report_sha256 %s, want the imported file's %s", got.ReportSHA256, fileSHA(report))
	}
	if len(got.Warnings) == 0 || !strings.Contains(got.Warnings[0], "imported report") {
		t.Errorf("warnings %q do not say the report was imported", got.Warnings)
	}
	b, err := os.ReadFile(filepath.Join(e.st.Dir(ev.ID), "report.json.summary.txt"))
	if err != nil || string(b) != "imported summary\n" {
		t.Errorf("summary next to the report was not kept: %q %v", b, err)
	}
	if _, err := os.Stat(filepath.Join(e.st.Dir(ev.ID), "action-recommendations.json")); err != nil {
		t.Errorf("the recommendation still runs on an imported report: %v", err)
	}
}

// The recommendation next to an imported report, made from it, is taken as it
// is (the criteria of the CLI scan stand); one made from another report is
// left aside and action-recommendation runs.
func TestImportReportRecommendations(t *testing.T) {
	c, err := observation.LoadContext(sampleSnap, "")
	if err != nil {
		t.Fatal(err)
	}
	for name, own := range map[string]bool{"made from it": true, "from another report": false} {
		t.Run(name, func(t *testing.T) {
			report := writeReport(t, c.SnapshotSHA, c.SupplementSHAValue())
			sum := fileSHA(report)
			if !own {
				sum = strings.Repeat("1", 64)
			}
			if err := writeJSON(filepath.Join(filepath.Dir(report), "action-recommendations.json"), map[string]any{
				"format": "kubeseek.action-recommendations.v1", "report_sha256": sum, "snapshot_sha256": c.SnapshotSHA,
				"supplement_sha256": c.SupplementSHAValue(), "criteria_from_cli": true}); err != nil {
				t.Fatal(err)
			}
			e := newEnvReport(t, "engine-fails", tools.Finder{}, "", "", report)
			ev, err := e.m.Start(store.Import)
			if err != nil {
				t.Fatal(err)
			}
			got := e.wait(ev.ID, 30*time.Second)
			if got.State != store.Succeeded {
				t.Fatalf("state %s error %q", got.State, got.Error)
			}
			b, err := os.ReadFile(filepath.Join(e.st.Dir(ev.ID), "action-recommendations.json"))
			if err != nil {
				t.Fatal(err)
			}
			if taken := strings.Contains(string(b), "criteria_from_cli"); taken != own {
				t.Errorf("the CLI's recommendation taken = %v, want %v", taken, own)
			}
			want := "imported action recommendation:"
			if !own {
				want = "imported action recommendation left aside"
			}
			if !strings.Contains(strings.Join(got.Warnings, "\n"), want) {
				t.Errorf("warnings %q do not say %q", got.Warnings, want)
			}
		})
	}
}

func TestImportReportRefused(t *testing.T) {
	for name, report := range map[string]func(t *testing.T) string{
		"other snapshot": func(t *testing.T) string { return writeReport(t, strings.Repeat("0", 64), nil) },
		"missing file":   func(t *testing.T) string { return filepath.Join(t.TempDir(), "none.json") },
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnvReport(t, "ok", tools.Finder{}, "", "", report(t))
			ev, err := e.m.Start(store.Import)
			if err != nil {
				t.Fatal(err)
			}
			got := e.wait(ev.ID, 30*time.Second)
			if got.State != store.Failed || got.Error == "" {
				t.Fatalf("state %s error %q, want a failure", got.State, got.Error)
			}
			if name == "other snapshot" && !strings.Contains(got.Error, "snapshot_sha256") {
				t.Errorf("error %q does not name the snapshot binding", got.Error)
			}
		})
	}
}
