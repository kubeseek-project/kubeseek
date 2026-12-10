package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestExport: report --format csv|ocsf|asff from a digest and the action
// recommendation next to the report, in the shapes the dashboard gives.
func TestExport(t *testing.T) {
	a := &app{lang: "ko"}
	dir := filepath.Join(t.TempDir(), "2026-12-08T10-00-00")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	report := filepath.Join(dir, reportFile)
	os.WriteFile(report, []byte("{}"), 0o600)
	rec := `{"candidates": [{"key": "c1", "description": "Remove hostPath from Pod shop/app"}],
	 "path_results": [
	  {"path_id": "KubeSeek-015/p001", "impact": {"severity": "HIGH", "label": "Secret read"},
	   "risk": {"score": 56}, "criteria": [{"criterion": "RISK", "top_candidates": ["c1"]}]},
	  {"path_id": "KubeSeek-016/p001", "impact": {"score": null}, "risk": {"score": null}}]}`
	os.WriteFile(filepath.Join(dir, recommendFile), []byte(rec), 0o600)

	d := &digestDoc{ClusterID: "k8s:abc", CollectedAt: "2026-12-08T01:00:00Z",
		Names: map[string]struct{ Kind, Namespace, Name string }{
			"app": {"Pod", "shop", "app"}, "db": {"Secret", "shop", "db"}, "node": {"Node", "", "n1"}}}
	conn := func(src, dst string) []digestConn {
		return []digestConn{{Effect: "SECRET_READ", Source: map[string]any{"kind": "Pod", "uid": src}, Target: map[string]any{"kind": "Secret", "uid": dst}}}
	}
	d.Paths = []digestPath{
		{Scenario: "KubeSeek-016", Name: "=cmd", Path: "p001", Value: "TRUE", Effect: "EXEC", Connections: conn("app", "node")},
		{Scenario: "KubeSeek-015", Name: "Secret", Path: "p002", Value: "FALSE"},
		{Scenario: "KubeSeek-015", Name: "Secret", Path: "p001", Value: "TRUE", Effect: "SECRET_READ", Connections: append(conn("app", "db"), conn("app", "db")...)},
		{Scenario: "KubeSeek-017", Name: "x", Path: "p001", Value: "UNKNOWN", Reasons: []string{"a", "b"}},
	}
	export := func(format string, in exportIn) string {
		t.Helper()
		in.report = report
		var buf bytes.Buffer
		if err := a.writeExport(&buf, format, d, in); err != nil {
			t.Fatal(err)
		}
		return buf.String()
	}

	// csv: every path, those that hold first; a cell that starts like a
	// formula is text; a byte order mark only for a file
	out := export("csv", exportIn{})
	rows := strings.Split(strings.TrimSuffix(out, "\r\n"), "\r\n")
	want := []string{
		`"scenario","path","name","value","severity","risk_score","effect","sources","targets","reasons"`,
		`"KubeSeek-015","p001","Secret","TRUE","HIGH","56","SECRET_READ","Pod shop/app","Secret shop/db",""`,
		`"KubeSeek-016","p001","'=cmd","TRUE","","","EXEC","Pod shop/app","Secret n1",""`,
		`"KubeSeek-017","p001","x","UNKNOWN","","","","","","a; b"`,
		`"KubeSeek-015","p002","Secret","FALSE","","","","","",""`,
	}
	if strings.Join(rows, "\n") != strings.Join(want, "\n") {
		t.Errorf("csv:\n%s\nwant:\n%s", strings.Join(rows, "\n"), strings.Join(want, "\n"))
	}
	if strings.HasPrefix(out, "\uFEFF") || !strings.HasPrefix(export("csv", exportIn{bom: true}), "\uFEFF") {
		t.Error("byte order mark: only for a file")
	}
	if got := export("csv", exportIn{only: []string{"kubeseek-017"}}); strings.Count(got, "\r\n") != 2 {
		t.Errorf("csv --scenario:\n%s", got)
	}

	// ocsf: the paths that hold, one finding each
	var ocsf struct {
		Format     string           `json:"format"`
		Evaluation string           `json:"evaluation"`
		Exported   int              `json:"exported"`
		Suppressed int              `json:"suppressed"`
		Excluded   map[string]int   `json:"excluded"`
		Findings   []map[string]any `json:"findings"`
	}
	if err := json.Unmarshal([]byte(export("ocsf", exportIn{})), &ocsf); err != nil {
		t.Fatal(err)
	}
	if ocsf.Format != "kubeseek.ocsf-export.v1" || ocsf.Evaluation != "2026-12-08T10-00-00" || ocsf.Exported != 2 || ocsf.Suppressed != 0 ||
		ocsf.Excluded["FALSE"] != 1 || ocsf.Excluded["UNKNOWN"] != 1 || len(ocsf.Findings) != 2 {
		t.Fatalf("ocsf head: %+v", ocsf)
	}
	f := ocsf.Findings[0]
	if f["class_uid"] != float64(2004) || f["severity"] != "High" || f["status"] != "New" ||
		f["finding_info"].(map[string]any)["uid"] != "k8s:abc/KubeSeek-015/p001" ||
		f["remediation"].(map[string]any)["desc"] != "Remove hostPath from Pod shop/app" || len(f["resources"].([]any)) != 2 {
		t.Errorf("ocsf finding: %v", f)
	}
	if g := ocsf.Findings[1]; g["severity"] != "Unknown" || g["remediation"] != nil {
		t.Errorf("unrated finding: %v", g)
	}

	// asff: the AWS target goes into each finding; unrated is INFORMATIONAL
	// and says so
	target := asffTarget{"123456789012", "cn-north-1", "arn:aws-cn:securityhub:cn-north-1:123456789012:product/123456789012/default"}
	var asff struct {
		Findings []map[string]any `json:"Findings"`
	}
	if err := json.Unmarshal([]byte(export("asff", exportIn{asff: target})), &asff); err != nil {
		t.Fatal(err)
	}
	if len(asff.Findings) != 2 {
		t.Fatalf("asff: %d findings", len(asff.Findings))
	}
	x, y := asff.Findings[0], asff.Findings[1]
	res := x["Resources"].([]any)[0].(map[string]any)
	if x["AwsAccountId"] != "123456789012" || x["ProductArn"] != target.product || x["Severity"].(map[string]any)["Label"] != "HIGH" ||
		res["Partition"] != "aws-cn" || res["Id"] != "k8s://k8s:abc/Pod/shop/app" || x["Workflow"].(map[string]any)["Status"] != "NEW" {
		t.Errorf("asff finding: %v", x)
	}
	if y["Severity"].(map[string]any)["Label"] != "INFORMATIONAL" || y["ProductFields"].(map[string]any)["kubeseek/severity"] != "UNRATED" {
		t.Errorf("unrated asff finding: %v", y)
	}

	// the AWS target is checked before anything is read
	if err := a.checkASFF(asffTarget{"12345", target.region, target.product}); err == nil || !strings.Contains(err.Error(), "--aws-account-id") {
		t.Errorf("bad account: %v", err)
	}
	if err := a.checkASFF(target); err != nil {
		t.Errorf("good target: %v", err)
	}
}
