package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/kubeseek-project/kubeseek/contracts/checks"
)

// checks --format ocsf|asff: the posture checks as standard findings
// (posture-checks-design 8.7), one finding per check × object, as a CSV
// row. --result picks the objects (default failing, accepted and unknown;
// all adds the passing ones, so a finding fixed since is resolved); the
// other filters work as for the list. An object an exception accepts is a
// suppressed finding with a comment, as the path export has it. ocsf has a
// header with the counts (kubeseek.ocsf-checks-export.v1); asff is only
// {"Findings": […]} for BatchImportFindings, its counts on stderr
// (asffout.go).
//
// A finding's id is the snapshot's cluster id, the check id and the
// object's kind, namespace and name (not its uid): exported again, the
// same object is the same finding.

// chkFinding is one check × object to export.
type chkFinding struct {
	c        *checks.Check
	o        checks.Object
	accepted *accepted
}

func (f *chkFinding) ns() string {
	if f.o.Namespace != nil {
		return *f.o.Namespace
	}
	return ""
}

func (f *chkFinding) key(cluster string) string {
	return cluster + "/" + f.c.ID + "/" + f.o.Kind + "/" + f.ns() + "/" + f.o.Name
}

// exportResults are the object results --result asks for; accepted is a
// failing object an exception accepts.
func exportResults(results []string) map[string]bool {
	want := map[string]bool{checks.Fail: true, resAccepted: true, checks.Unknown: true}
	if len(results) > 0 {
		want = map[string]bool{}
		for _, r := range results {
			if r == "all" {
				for _, x := range resultValues {
					want[x] = true
				}
			}
			want[resultValues[r]] = true
		}
	}
	return want
}

// chkFindings are the objects of rows the results ask for. exclInfra
// (--exclude-infra) leaves out the objects of node infrastructure
// components, whatever their result; left counts those the results asked for.
func (v *chkView) chkFindings(rows []*chkRow, results []string, exclInfra bool) (out []chkFinding, left int) {
	want := exportResults(results)
	for _, r := range rows {
		for _, o := range r.objects {
			res := o.Result
			acc := v.acceptedBy(r.c.ID, o.UID)
			if res == checks.Fail && len(acc) > 0 {
				res = resAccepted
			}
			if !want[res] {
				continue
			}
			if exclInfra && o.Infrastructure != nil {
				left++
				continue
			}
			f := chkFinding{c: r.c, o: o}
			if len(acc) > 0 {
				f.accepted = v.x.acceptedIDs(acc)
			}
			out = append(out, f)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].key("") < out[j].key("") })
	return out, left
}

// standards are a check's grounds as OCSF names them.
func (v *chkView) standards(c *checks.Check) []string {
	var out []string
	seen := map[string]bool{}
	for _, b := range c.Basis {
		s := strings.ToUpper(b.Source)
		switch b.Source {
		case "pss":
			s = "Kubernetes Pod Security Standards"
			if v.res.PSSVersion != nil {
				s += " " + *v.res.PSSVersion
			}
		case "nsa-cisa":
			s = "NSA/CISA Kubernetes Hardening Guidance"
		case "custom":
			s = "KubeSeek Custom Posture Checks"
		}
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// requirements are the framework controls a check maps to, each with its
// framework's name: "ISMS-P 2.5.5", "NIST SP 800-53 Rev. 5 AC-6". They are
// references, not a compliance verdict.
func (v *chkView) requirements(c *checks.Check) []string {
	var out []string
	for _, fw := range v.res.Frameworks {
		name := fw.ID
		switch fw.ID {
		case "isms-p":
			name = "ISMS-P"
		case "nist-800-53":
			name = "NIST SP 800-53"
			if fw.Version != "" {
				name += " " + fw.Version
			}
		}
		for _, id := range c.Mappings[fw.ID] {
			out = append(out, name+" "+id)
		}
	}
	return out
}

func (v *chkView) reasonEN(code *string) string {
	if code == nil {
		return ""
	}
	if t, ok := v.res.Labels.Reasons[*code]; ok && t.En != "" {
		return t.En
	}
	return *code
}

func (f *chkFinding) title() string {
	t := f.c.Title.Pick("en")
	if t == "" {
		t = f.c.ID
	}
	return t
}

func (f *chkFinding) objText() string {
	if ns := f.ns(); ns != "" {
		return f.o.Kind + " " + ns + "/" + f.o.Name
	}
	return f.o.Kind + " " + f.o.Name
}

func (f *chkFinding) description(ev exportEval) string {
	var b strings.Builder
	b.WriteString(f.title() + " (" + f.c.ID + "): " + f.objText() + " is " + f.o.Result + ". ")
	if d := f.c.Description.Pick("en"); d != "" {
		b.WriteString(d + " ")
	}
	b.WriteString("From the observed configuration of KubeSeek evaluation " + ev.id + ".")
	return b.String()
}

// unmapped is what OCSF and ASFF have no field for.
func (v *chkView) unmapped(ev exportEval, f *chkFinding) map[string]any {
	m := map[string]any{"evaluation": ev.id, "cluster_id": ev.cluster, "check": f.c.ID, "group": f.c.Group,
		"severity": strings.ToUpper(f.c.Severity), "result": f.o.Result, "from_template": f.o.FromTemplate}
	if f.c.Level != nil {
		m["level"] = *f.c.Level
	}
	if f.o.Reason != nil {
		m["reason"] = *f.o.Reason
	}
	if f.o.Pods != nil {
		m["pods"] = map[string]int{"total": f.o.Pods.Total, "fail": f.o.Pods.Fail}
	}
	if f.o.Infrastructure != nil {
		m["infrastructure"] = *f.o.Infrastructure
	}
	if len(f.o.Evidence) > 0 {
		m["evidence"] = f.o.Evidence
	}
	if v.paths && len(f.o.Paths) > 0 {
		m["paths"] = f.o.Paths
	}
	if f.accepted != nil {
		m["exceptions"] = f.accepted.ids
	}
	return m
}

// checksExport writes the findings of rows.
func (a *app) checksExport(w io.Writer, format, dir string, v *chkView, rows []*chkRow, results []string, exclInfra bool, t asffTarget) error {
	ev := exportEval{id: filepath.Base(dir), cluster: snapshotCluster(dir), at: time.Now()}
	if abs, err := filepath.Abs(dir); err == nil {
		ev.id = filepath.Base(abs)
	}
	if st, err := os.Stat(filepath.Join(dir, checksFile)); err == nil {
		ev.at = st.ModTime()
	}
	if ev.cluster == "" {
		fmt.Fprintln(a.stderr, a.e(cYellow, a.t("warning")+":")+" "+a.tf("w_export_no_snapshot", filepath.Join(dir, snapshotFile)))
	}
	fs, infraLeft := v.chkFindings(rows, results, exclInfra)
	suppressed := 0
	for _, f := range fs {
		if f.accepted != nil {
			suppressed++
		}
	}
	sel := results
	if len(sel) == 0 {
		sel = []string{"fail", "accepted", "unknown"}
	}
	if format == "asff" {
		// only the findings, as BatchImportFindings takes them; the counts to stderr
		out, cut := v.asffChecks(ev, fs, t)
		fmt.Fprintln(a.stderr, a.tf("asff_sum_checks", len(fs), suppressed, ev.id, orDash(ev.cluster)))
		fmt.Fprintln(a.stderr, a.tf("asff_sum_results", strings.Join(sel, ", ")))
		if exclInfra {
			fmt.Fprintln(a.stderr, a.tf("asff_sum_infra", infraLeft))
		}
		if cut > 0 {
			fmt.Fprintln(a.stderr, a.tf("asff_sum_cut", cut))
		}
		fmt.Fprintln(a.stderr, a.tf("asff_sum_checks_sha", v.res.SHA256))
		if v.exc != nil {
			fmt.Fprintln(a.stderr, a.tf("asff_sum_exc_sha", v.exc.SHA256))
		}
		doc, err := asffDoc(out)
		if err != nil {
			return err
		}
		_, err = w.Write(doc)
		return err
	}
	head := map[string]any{
		"format":        "kubeseek." + format + "-checks-export.v1",
		"evaluation":    ev.id,
		"cluster_id":    ev.cluster,
		"scope":         "one finding per check and object",
		"results":       sel,
		"exported":      len(fs),
		"suppressed":    suppressed,
		"checks_sha256": v.res.SHA256,
	}
	if v.exc != nil {
		head["exceptions_sha256"] = v.exc.SHA256
	}
	if exclInfra { // objects of node infrastructure components left out
		head["infrastructure_excluded"] = infraLeft
	}
	head["ocsf_version"] = "1.3.0"
	head["findings"] = v.ocsfChecks(ev, fs)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(head)
}

var ocsfCompliance = map[string]struct {
	id   int
	name string
}{checks.Pass: {1, "Pass"}, checks.Unknown: {2, "Warning"}, checks.Fail: {3, "Fail"}}

// ocsfChecks are OCSF 1.3.0 Compliance Findings (class 2003).
func (v *chkView) ocsfChecks(ev exportEval, fs []chkFinding) []map[string]any {
	out := []map[string]any{}
	for i := range fs {
		f := &fs[i]
		sev := ocsfSeverity[strings.ToUpper(f.c.Severity)]
		sevName := "Unknown"
		if sev > 0 {
			sevName = []string{"", "Informational", "Low", "Medium", "High", "Critical"}[sev]
		}
		status, statusID := "New", 1
		switch {
		case f.accepted != nil:
			status, statusID = "Suppressed", 3
		case f.o.Result == checks.Pass:
			status, statusID = "Resolved", 4
		}
		cs := ocsfCompliance[f.o.Result]
		comp := map[string]any{
			"control":      f.c.ID,
			"standards":    v.standards(f.c),
			"requirements": v.requirements(f.c),
			"status_id":    cs.id, "status": cs.name,
			"status_code": f.o.Result,
		}
		if f.o.Result == checks.Unknown {
			comp["status_detail"] = v.reasonEN(f.o.Reason)
		}
		res := map[string]any{"uid": f.o.UID, "type": f.o.Kind, "name": f.o.Name}
		if ns := f.ns(); ns != "" {
			res["namespace"] = ns
		}
		uid := f.key(ev.cluster)
		x := map[string]any{
			"activity_id": 1, "activity_name": "Create",
			"category_uid": 2, "category_name": "Findings",
			"class_uid": 2003, "class_name": "Compliance Finding",
			"type_uid": 200301, "type_name": "Compliance Finding: Create",
			"severity_id": sev, "severity": sevName,
			"status_id": statusID, "status": status,
			"time":  ev.at.UnixMilli(),
			"cloud": map[string]any{"provider": "Kubernetes"},
			"metadata": map[string]any{
				"version": "1.3.0",
				"product": map[string]any{"name": "KubeSeek", "vendor_name": "KubeSeek", "version": version},
				"uid":     uid,
			},
			"finding_info": map[string]any{
				"uid":   uid,
				"title": f.title() + ": " + f.objText(),
				"desc":  f.description(ev),
				"types": []string{"Kubernetes posture check"},
			},
			"compliance": comp,
			"osint":      []any{},
			"resources":  []map[string]any{res},
			"unmapped":   map[string]any{"kubeseek": v.unmapped(ev, f)},
		}
		if fix := f.c.Remediation.Pick("en"); fix != "" {
			x["remediation"] = map[string]any{"desc": fix}
		}
		if f.accepted != nil {
			x["comment"] = f.accepted.comment()
		}
		out = append(out, x)
	}
	return out
}

var asffCompliance = map[string]string{checks.Pass: "PASSED", checks.Unknown: "WARNING", checks.Fail: "FAILED"}

// asffChecks are ASFF findings with a Compliance object; cut counts the
// findings whose related requirements were cut to ASFF's 32.
func (v *chkView) asffChecks(ev exportEval, fs []chkFinding, t asffTarget) (out []map[string]any, cut int) {
	when := ev.at.UTC().Format(time.RFC3339)
	out = []map[string]any{}
	for i := range fs {
		f := &fs[i]
		sev, ok := asffSeverity[strings.ToUpper(f.c.Severity)]
		if !ok {
			sev = "INFORMATIONAL"
		}
		comp := map[string]any{"Status": asffCompliance[f.o.Result], "SecurityControlId": f.c.ID}
		if req := v.requirements(f.c); len(req) > 0 {
			if len(req) > 32 { // ASFF limit
				req = req[:32]
				cut++
			}
			comp["RelatedRequirements"] = req
		}
		if f.o.Result == checks.Unknown && f.o.Reason != nil {
			comp["StatusReasons"] = []map[string]string{{"ReasonCode": *f.o.Reason, "Description": v.reasonEN(f.o.Reason)}}
		}
		id := "k8s://" + ev.cluster + "/" + f.o.Kind + "/" + f.ns() + "/" + f.o.Name
		other := map[string]string{"kind": f.o.Kind, "namespace": f.ns(), "name": f.o.Name, "uid": f.o.UID}
		fields := map[string]string{"kubeseek/evaluation": ev.id, "kubeseek/check": f.c.ID, "kubeseek/group": f.c.Group,
			"kubeseek/result": f.o.Result}
		if f.o.Infrastructure != nil {
			fields["kubeseek/infrastructure"] = *f.o.Infrastructure
		}
		if v.paths && len(f.o.Paths) > 0 {
			fields["kubeseek/paths"] = truncate(strings.Join(f.o.Paths, " "), 2048)
		}
		workflow := "NEW"
		switch {
		case f.accepted != nil:
			workflow = "SUPPRESSED"
			fields["kubeseek/exceptions"] = strings.Join(f.accepted.ids, ",")
			fields["kubeseek/accepted"] = truncate(f.accepted.comment(), 2048)
		case f.o.Result == checks.Pass:
			workflow = "RESOLVED"
		}
		x := map[string]any{
			"SchemaVersion": "2018-10-08",
			"Id":            truncate("kubeseek/"+f.key(ev.cluster), 512),
			"ProductArn":    t.product,
			"GeneratorId":   truncate("kubeseek/check/"+f.c.ID, 512),
			"AwsAccountId":  t.account,
			"Types":         []string{"Software and Configuration Checks/Industry and Regulatory Standards"},
			"CreatedAt":     when,
			"UpdatedAt":     when,
			"Severity":      map[string]string{"Label": sev},
			"Title":         truncate(f.title()+": "+f.objText(), 256),
			"Description":   truncate(f.description(ev), 1024),
			"Compliance":    comp,
			"Resources": []map[string]any{{"Type": "Other", "Id": truncate(id, 512), "Partition": awsPartition(t.region),
				"Region": t.region, "Details": map[string]any{"Other": other}}},
			"Workflow":      map[string]string{"Status": workflow},
			"RecordState":   "ACTIVE",
			"ProductFields": fields,
		}
		if fix := f.c.Remediation.Pick("en"); fix != "" {
			x["Remediation"] = map[string]any{"Recommendation": map[string]string{"Text": truncate(fix, 512)}}
		}

		out = append(out, x)
	}
	return out, cut
}
