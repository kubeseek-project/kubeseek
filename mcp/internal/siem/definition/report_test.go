package definition_test

import (
	"os"
	"strings"
	"testing"

	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/definition"
)

// testdata/engine-report.json is the report the engine wrote for the CLI's
// test snapshot (cli/cmd/kubeseek/testdata), cut to three scenarios and the
// first two witnesses of KubeSeek-043 p001: an UNKNOWN scenario, a FALSE one
// and the snapshot's one TRUE path (a static Pod manifest written from Pod
// default/app). The witnesses differ only in whether the start's
// ServiceAccount is known.
func engineReport(t *testing.T) *definition.Report {
	t.Helper()
	b, err := os.ReadFile("testdata/engine-report.json")
	if err != nil {
		t.Fatal(err)
	}
	rep, err := definition.ParseReport(b)
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

func TestEngineReportStatuses(t *testing.T) {
	rep := engineReport(t)
	for _, c := range []struct{ id, path, status string }{
		{"KubeSeek-001", "p001", "UNKNOWN"},
		{"KubeSeek-019", "p001", "FALSE"},
		{"KubeSeek-043", "p001", "TRUE"},
	} {
		p, ok := rep.Find(c.id, c.path)
		if !ok || p.Status != c.status {
			t.Fatalf("%s/%s: %+v %v, want %s", c.id, c.path, p, ok, c.status)
		}
	}
	if p, _ := rep.Find("KubeSeek-043", "p001"); p.Witnesses() != 2 || p.DefinitionRef != "builtin:KubeSeek-043" || p.Reason != "decisive_any" {
		t.Fatalf("043 p001: %d witnesses, %+v", p.Witnesses(), p)
	}
	if got := rep.DefinitionRef("KubeSeek-019"); got != "builtin:KubeSeek-019" {
		t.Fatalf("definition_ref %q", got)
	}
}

// TestEngineReportBinding: the start is Pod default/app running as
// default/default; the steps bind a host file (a KubeSeek kind, not an API
// object) and the mirror Pod the kubelet would create (no uid: not
// observed). Neither is an object a rule can name.
func TestEngineReportBinding(t *testing.T) {
	rep := engineReport(t)
	def, err := definition.Builtin().Get("KubeSeek-043")
	if err != nil {
		t.Fatal(err)
	}
	p, _ := rep.Find("KubeSeek-043", "p001")
	b := p.Bind(def)
	if len(b.Subjects) != 1 || b.Subjects[0].Username() != "system:serviceaccount:default:default" {
		t.Fatalf("subjects %+v", b.Subjects)
	}
	if strings.Join(b.Namespaces, ",") != "default" {
		t.Fatalf("namespaces %v", b.Namespaces)
	}
	if len(b.Targets) != 0 {
		t.Fatalf("targets %+v", b.Targets)
	}
	for id, bd := range b.Steps {
		if len(bd.Names) != 0 {
			t.Fatalf("step %s binds names %v", id, bd.Names)
		}
	}
}

// TestCheckDefinition: a report computed from another definition file is
// refused, so its path ids and bindings are never read against a
// definition they were not made from.
func TestCheckDefinition(t *testing.T) {
	rep := engineReport(t)
	def, err := definition.Builtin().Get("KubeSeek-043")
	if err != nil {
		t.Fatal(err)
	}
	same := *def
	same.SHA256 = "bf50655d6e3b6fc27fc7b947571eee508f5fc415c91457095439987e9cbbb8af" // scenario_file_sha256 in the fixture
	if err := rep.CheckDefinition(&same); err != nil {
		t.Fatal(err)
	}
	other := same
	other.SHA256 = strings.Repeat("0", 64)
	if err := rep.CheckDefinition(&other); err == nil || !strings.Contains(err.Error(), "another definition file") {
		t.Fatalf("mismatch accepted: %v", err)
	}
	absent := same
	absent.ID = "KubeSeek-999"
	if err := rep.CheckDefinition(&absent); err != nil {
		t.Fatalf("scenario not in the report: %v", err)
	}
}

// TestParseReportRejects: a document the adapter cannot read exactly is an
// error, never an empty or partial report.
func TestParseReportRejects(t *testing.T) {
	const ok = `{"id":"KubeSeek-001","scenario_file_sha256":"x","paths":[{"id":"p001","result":{"value":false},"candidates":[]}]}`
	for name, doc := range map[string]string{
		"other format":        `{"format":"kubeseek.scenario-report.v2","results":[]}`,
		"no results":          `{"format":"kubeseek.scenario-report.v1"}`,
		"result without id":   `{"format":"kubeseek.scenario-report.v1","results":[{"paths":[]}]}`,
		"duplicate scenario":  `{"format":"kubeseek.scenario-report.v1","results":[` + ok + `,` + ok + `]}`,
		"path without result": `{"format":"kubeseek.scenario-report.v1","results":[{"id":"A","paths":[{"id":"p001"}]}]}`,
		"duplicate path":      `{"format":"kubeseek.scenario-report.v1","results":[{"id":"A","paths":[{"id":"p001","result":{"value":true}},{"id":"p001","result":{"value":true}}]}]}`,
		"value as string":     `{"format":"kubeseek.scenario-report.v1","results":[{"id":"A","paths":[{"id":"p001","result":{"value":"TRUE"}}]}]}`,
		"unknown value":       `{"format":"kubeseek.scenario-report.v1","results":[{"id":"A","paths":[{"id":"p001","result":{"value":"MAYBE"}}]}]}`,
		"candidate value":     `{"format":"kubeseek.scenario-report.v1","results":[{"id":"A","paths":[{"id":"p001","result":{"value":true},"candidates":[{"result":{"value":1}}]}]}]}`,
		"choices not object":  `{"format":"kubeseek.scenario-report.v1","results":[{"id":"A","paths":[{"id":"p001","result":{"value":true},"candidates":[{"result":{"value":true},"choices":[]}]}]}]}`,
	} {
		if _, err := definition.ParseReport([]byte(doc)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
