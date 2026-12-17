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
	var stderr bytes.Buffer
	a := &app{lang: "ko", stderr: &stderr}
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
	// and the document is only the findings, as BatchImportFindings takes
	// them (no BOM); the counts go to stderr
	stderr.Reset()
	doc := export("asff", exportIn{asff: target})
	var top map[string]json.RawMessage
	if err := json.Unmarshal([]byte(doc), &top); err != nil || len(top) != 1 || top["Findings"] == nil || strings.HasPrefix(doc, "\xef\xbb\xbf") {
		t.Fatalf("asff document: %v\n%s", err, doc)
	}
	if s := stderr.String(); !strings.Contains(s, "항목 2건(성립 경로 하나에 한 건), 그중 억제 0건 · 평가 2026-12-08T10-00-00 · 클러스터 k8s:abc") ||
		!strings.Contains(s, "성립 안 함(F) 1개, 판단 불가(U) 1개") {
		t.Errorf("asff summary:\n%s", s)
	}
	var asff struct {
		Findings []map[string]any `json:"Findings"`
	}
	if err := json.Unmarshal([]byte(doc), &asff); err != nil {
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

// TestASFFEnv: what the flags leave out comes from the environment, and
// without a product ARN the account's own default product is used.
func TestASFFEnv(t *testing.T) {
	own := func(partition, region string) string {
		return "arn:" + partition + ":securityhub:" + region + ":123456789012:product/123456789012/default"
	}
	for _, c := range []struct {
		name  string
		env   map[string]string
		flags asffTarget
		want  asffTarget
	}{
		{"nothing", nil, asffTarget{}, asffTarget{}},
		{"kubeseek env", map[string]string{"KUBESEEK_AWS_ACCOUNT_ID": "123456789012", "KUBESEEK_AWS_REGION": "ap-northeast-2"}, asffTarget{},
			asffTarget{"123456789012", "ap-northeast-2", own("aws", "ap-northeast-2")}},
		{"AWS CLI region", map[string]string{"KUBESEEK_AWS_ACCOUNT_ID": "123456789012", "AWS_REGION": "eu-west-1", "AWS_DEFAULT_REGION": "us-east-1"}, asffTarget{},
			asffTarget{"123456789012", "eu-west-1", own("aws", "eu-west-1")}},
		{"AWS_DEFAULT_REGION", map[string]string{"KUBESEEK_AWS_ACCOUNT_ID": "123456789012", "AWS_DEFAULT_REGION": "us-east-1"}, asffTarget{},
			asffTarget{"123456789012", "us-east-1", own("aws", "us-east-1")}},
		{"china", map[string]string{"KUBESEEK_AWS_ACCOUNT_ID": "123456789012", "KUBESEEK_AWS_REGION": "cn-north-1"}, asffTarget{},
			asffTarget{"123456789012", "cn-north-1", own("aws-cn", "cn-north-1")}},
		{"gov", map[string]string{"KUBESEEK_AWS_ACCOUNT_ID": "123456789012", "KUBESEEK_AWS_REGION": "us-gov-west-1"}, asffTarget{},
			asffTarget{"123456789012", "us-gov-west-1", own("aws-us-gov", "us-gov-west-1")}},
		{"product env", map[string]string{"KUBESEEK_AWS_ACCOUNT_ID": "123456789012", "KUBESEEK_AWS_REGION": "ap-northeast-2",
			"KUBESEEK_AWS_PRODUCT_ARN": "arn:aws:securityhub:ap-northeast-2:999999999999:product/vendor/x"}, asffTarget{},
			asffTarget{"123456789012", "ap-northeast-2", "arn:aws:securityhub:ap-northeast-2:999999999999:product/vendor/x"}},
		{"flags first", map[string]string{"KUBESEEK_AWS_ACCOUNT_ID": "111111111111", "KUBESEEK_AWS_REGION": "us-east-1"},
			asffTarget{account: "123456789012", region: "ap-northeast-2"},
			asffTarget{"123456789012", "ap-northeast-2", own("aws", "ap-northeast-2")}},
		{"bad account: no product made", map[string]string{"KUBESEEK_AWS_ACCOUNT_ID": "1234", "KUBESEEK_AWS_REGION": "ap-northeast-2"}, asffTarget{},
			asffTarget{"1234", "ap-northeast-2", ""}},
	} {
		a := &app{lang: "en", getenv: func(k string) string { return c.env[k] }}
		if got := a.asffEnv(c.flags); got != c.want {
			t.Errorf("%s: %+v, want %+v", c.name, got, c.want)
		}
	}

	// report --format asff with the target in the environment only
	out := filepath.Join(t.TempDir(), "out")
	if r := runApp(t, "", "scan", collected(t), "-o", out, "--scenario", recScenario); r.code != exitOK {
		t.Fatalf("scan: exit %d\n%s", r.code, r.stderr)
	}
	env := func(a *app) {
		get := a.getenv
		a.getenv = func(k string) string {
			switch k {
			case "KUBESEEK_AWS_ACCOUNT_ID":
				return "123456789012"
			case "AWS_REGION":
				return "ap-northeast-2"
			}
			return get(k)
		}
	}
	r := runAppWith(t, "", "", env, "report", out, "--format", "asff")
	if r.code != exitOK || !strings.Contains(r.stdout, `"ProductArn": "`+own("aws", "ap-northeast-2")+`"`) {
		t.Errorf("asff from the environment: exit %d\n%s%s", r.code, r.stdout, r.stderr)
	}
	// nothing anywhere: the error names the flag and both ways to give it
	r = runApp(t, "", "report", out, "--format", "asff")
	if r.code != exitUsage || !strings.Contains(r.stderr, "--aws-account-id") || !strings.Contains(r.stderr, "KUBESEEK_AWS_ACCOUNT_ID") {
		t.Errorf("asff without a target: exit %d\n%s", r.code, r.stderr)
	}
}
