package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// exportDoc is what the tests read of a checks export.
type exportDoc struct {
	Format     string           `json:"format"`
	ClusterID  string           `json:"cluster_id"`
	Results    []string         `json:"results"`
	Exported   int              `json:"exported"`
	Suppressed int              `json:"suppressed"`
	Checks     string           `json:"checks_sha256"`
	Exceptions string           `json:"exceptions_sha256"`
	Cut        *int             `json:"related_requirements_truncated"`
	InfraLeft  *int             `json:"infrastructure_excluded"`
	OCSF       []map[string]any `json:"findings"`
	ASFF       []map[string]any `json:"Findings"`
}

func readExport(t *testing.T, r result) exportDoc {
	t.Helper()
	if r.code != exitOK {
		t.Fatalf("exit %d\n%s", r.code, r.stderr)
	}
	var d exportDoc
	if err := json.Unmarshal([]byte(r.stdout), &d); err != nil {
		t.Fatalf("%v\n%s", err, r.stdout)
	}
	return d
}

// byUID indexes OCSF findings by finding_info.uid.
func byUID(fs []map[string]any) map[string]map[string]any {
	out := map[string]map[string]any{}
	for _, f := range fs {
		out[f["finding_info"].(map[string]any)["uid"].(string)] = f
	}
	return out
}

func TestChecksExport(t *testing.T) {
	dir := exampleChecks(t)
	if err := os.WriteFile(filepath.Join(dir, snapshotFile), []byte(`{"cluster_id":"c-123"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	exc := writeExc(t, t.TempDir(), checkExc)
	const api = "c-123/pod.privileged/Deployment/shop/api"

	// OCSF, default results: failing (accepted too) and unknown objects
	d := readExport(t, runApp(t, "", "checks", dir, "--format", "ocsf"))
	if d.Format != "kubeseek.ocsf-checks-export.v1" || d.ClusterID != "c-123" || d.Exported != 8 || d.Suppressed != 0 || d.Checks == "" ||
		strings.Join(d.Results, ",") != "fail,accepted,unknown" {
		t.Errorf("ocsf head: %+v", d)
	}
	required := []string{"activity_id", "category_uid", "class_uid", "cloud", "compliance", "finding_info", "metadata", "osint",
		"severity_id", "time", "type_uid"}
	for _, f := range d.OCSF {
		for _, k := range required {
			if _, ok := f[k]; !ok {
				t.Errorf("finding %v lacks %s", f["finding_info"], k)
			}
		}
		if f["class_uid"].(float64) != 2003 || f["type_uid"].(float64) != 200301 || f["category_uid"].(float64) != 2 {
			t.Errorf("class: %v %v %v", f["class_uid"], f["type_uid"], f["category_uid"])
		}
		if c := f["compliance"].(map[string]any); len(c["standards"].([]any)) == 0 {
			t.Errorf("no standards: %v", c)
		}
	}
	f := byUID(d.OCSF)[api]
	if f == nil {
		t.Fatalf("no finding %s among %v", api, byUID(d.OCSF))
	}
	c := f["compliance"].(map[string]any)
	if c["control"] != "pod.privileged" || c["status_id"].(float64) != 3 || f["status_id"].(float64) != 1 || f["severity_id"].(float64) != 4 {
		t.Errorf("shop/api: %v", f)
	}
	b, _ := json.Marshal(c)
	wantIn(t, "compliance", string(b), `"Kubernetes Pod Security Standards v1.33"`, `"NSA/CISA Kubernetes Hardening Guidance"`,
		`"ISMS-P 2.5.5"`, `"NIST SP 800-53 Rev. 5 AC-6"`)
	unknown := 0
	for _, f := range d.OCSF {
		if c := f["compliance"].(map[string]any); c["status_id"].(float64) == 2 {
			unknown++
			if c["status_detail"] == "" {
				t.Errorf("unknown without detail: %v", c)
			}
		}
	}
	if unknown != 3 {
		t.Errorf("%d unknown findings, want 3", unknown)
	}

	// the same ids exported again, whenever
	os.Chtimes(filepath.Join(dir, checksFile), time.Now(), time.Now().Add(time.Hour))
	again := byUID(readExport(t, runApp(t, "", "checks", dir, "--format", "ocsf")).OCSF)
	for uid := range byUID(d.OCSF) {
		if again[uid] == nil {
			t.Errorf("finding %s not exported again", uid)
		}
	}

	// accepted: suppressed with a comment; --result all adds the passing ones
	d = readExport(t, runApp(t, "", "checks", dir, "--format", "ocsf", "--exceptions", exc, "--result", "all"))
	if d.Exported != 14 || d.Suppressed != 2 || d.Exceptions == "" { // shop/api of two checks
		t.Errorf("ocsf all with exceptions: %+v", d)
	}
	f = byUID(d.OCSF)[api]
	if f["status_id"].(float64) != 3 || !strings.Contains(f["comment"].(string), "Risk accepted until") {
		t.Errorf("accepted shop/api: %v", f)
	}
	if f := byUID(d.OCSF)["c-123/pod.privileged/Deployment/shop/web"]; f == nil || f["status_id"].(float64) != 4 ||
		f["compliance"].(map[string]any)["status_id"].(float64) != 1 {
		t.Errorf("passing shop/web: %v", f)
	}
	if d := readExport(t, runApp(t, "", "checks", dir, "--format", "ocsf", "--exceptions", exc, "--result", "accepted")); d.Exported != 2 {
		t.Errorf("--result accepted: %d findings", d.Exported)
	}
	if d := readExport(t, runApp(t, "", "checks", dir, "--format", "ocsf", "--exceptions", exc, "--result", "fail")); d.Exported != 3 {
		t.Errorf("--result fail with two accepted: %d findings, want 3", d.Exported)
	}

	// ASFF
	aws := []string{"--aws-account-id", "123456789012", "--aws-region", "ap-northeast-2"}
	// only the findings, as BatchImportFindings takes them; the counts on stderr
	r := runApp(t, "", append([]string{"checks", dir, "--format", "asff", "--exceptions", exc}, aws...)...)
	d = readExport(t, r)
	var top map[string]json.RawMessage
	if err := json.Unmarshal([]byte(r.stdout), &top); err != nil || len(top) != 1 || len(d.ASFF) != 8 {
		t.Errorf("asff document: %d findings, keys %v", len(d.ASFF), top)
	}
	wantIn(t, "asff summary", r.stderr, "8 findings (one per check and object), 2 of them suppressed", "Results exported: fail, accepted, unknown",
		"checks.json sha256 ", "Exceptions file sha256 ")
	if strings.Contains(r.stderr, "cut to") || strings.Contains(r.stderr, "Node infrastructure") {
		t.Errorf("asff summary without cuts or --exclude-infra:\n%s", r.stderr)
	}
	statuses := map[string]int{}
	for _, f := range d.ASFF {
		comp := f["Compliance"].(map[string]any)
		statuses[comp["Status"].(string)+"/"+f["Workflow"].(map[string]any)["Status"].(string)]++
		if f["Id"] == "kubeseek/"+api {
			b, _ := json.Marshal(f)
			wantIn(t, "asff shop/api", string(b), `"SecurityControlId":"pod.privileged"`, `"ISMS-P 2.5.5"`,
				`"Software and Configuration Checks/Industry and Regulatory Standards"`, `"Label":"HIGH"`,
				`"ProductArn":"arn:aws:securityhub:ap-northeast-2:123456789012:product/123456789012/default"`, `"kubeseek/accepted":"Risk accepted until`)
		}
		if comp["Status"] == "WARNING" && comp["StatusReasons"] == nil {
			t.Errorf("WARNING without reasons: %v", comp)
		}
	}
	if statuses["FAILED/NEW"] != 3 || statuses["FAILED/SUPPRESSED"] != 2 || statuses["WARNING/NEW"] != 3 {
		t.Errorf("asff statuses: %v", statuses)
	}

	// --exclude-infra: the node infrastructure object (calico-node, failing)
	// is left out and counted; the check's other objects stay
	const calico = "c-123/pod.privileged/DaemonSet/kube-system/calico-node"
	d = readExport(t, runApp(t, "", "checks", dir, "--format", "ocsf"))
	if byUID(d.OCSF)[calico] == nil {
		t.Errorf("calico-node not exported by default")
	}
	d = readExport(t, runApp(t, "", "checks", dir, "--format", "ocsf", "--exclude-infra"))
	if d.Exported != 7 || d.InfraLeft == nil || *d.InfraLeft != 1 || byUID(d.OCSF)[calico] != nil || byUID(d.OCSF)[api] == nil {
		t.Errorf("ocsf --exclude-infra: %+v", d)
	}
	r = runApp(t, "", append([]string{"checks", dir, "--format", "asff", "--exclude-infra", "--result", "all"}, aws...)...)
	if d = readExport(t, r); len(d.ASFF) != 13 {
		t.Errorf("asff --exclude-infra --result all: %d findings", len(d.ASFF))
	}
	wantIn(t, "asff --exclude-infra summary", r.stderr, "13 findings", "Node infrastructure objects left out: 1", "Results exported: all")
	for _, f := range d.ASFF {
		if f["Id"] == "kubeseek/"+calico {
			t.Errorf("calico-node in asff --exclude-infra")
		}
	}
	// a result that picks no infrastructure object counts none
	if d := readExport(t, runApp(t, "", "checks", dir, "--format", "ocsf", "--exclude-infra", "--result", "pass")); d.InfraLeft == nil || *d.InfraLeft != 0 {
		t.Errorf("--result pass --exclude-infra: %+v", d)
	}

	for _, args := range [][]string{
		{"checks", dir, "--exclude-infra"},
		{"checks", dir, "--format", "json", "--exclude-infra"},
		{"checks", dir, "pod.privileged", "--format", "ocsf"},
		{"checks", dir, "--format", "ocsf", "--aws-region", "ap-northeast-2"},
		{"checks", dir, "--format", "asff"}, // no AWS account, nothing to ask
	} {
		if r := runApp(t, "", args...); r.code != exitUsage {
			t.Errorf("%q: exit %d, want 2\n%s", args, r.code, r.stderr)
		}
	}
}

// TestRelatedRequirementsCut: ASFF takes 32 related requirements.
func TestRelatedRequirementsCut(t *testing.T) {
	a := &app{lang: "en"}
	v, err := a.loadChecks(exampleChecks(t))
	if err != nil {
		t.Fatal(err)
	}
	c := &v.res.Checks[0]
	c.Mappings = map[string][]string{}
	for i := range 40 {
		c.Mappings["nist-800-53"] = append(c.Mappings["nist-800-53"], "AC-"+string(rune('A'+i%26))+string(rune('0'+i/26)))
	}
	if len(c.Objects) == 0 {
		t.Skip("first example check has no objects")
	}
	out, cut := v.asffChecks(exportEval{cluster: "c"}, []chkFinding{{c: c, o: c.Objects[0]}}, asffTarget{region: "ap-northeast-2"})
	if cut != 1 || len(out[0]["Compliance"].(map[string]any)["RelatedRequirements"].([]string)) != 32 {
		t.Errorf("cut %d: %v", cut, out[0]["Compliance"])
	}
}
