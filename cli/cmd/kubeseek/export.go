package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/kubeseek-project/kubeseek/contracts/exceptions"
)

// Export of stored results (report --format csv|ocsf|asff), the same files
// the dashboard gives:
//
//   - csv: every path, one row each, as the dashboard's paths CSV
//     (dashboard/frontend/src/screens/reports.tsx pathsCSV).
//   - ocsf, asff: the paths that hold as standard findings, one finding per
//     path, as the dashboard server's export (server/internal/api/export.go).
//     FALSE and UNKNOWN paths are no findings; ocsf's header
//     (kubeseek.ocsf-export.v1) counts them. asff is only {"Findings": […]},
//     what Security Hub's BatchImportFindings takes, and the counts go to
//     stderr (asffout.go). With an exceptions file (--exceptions, or
//     exceptions.yaml in the results directory) a path it accepts is a
//     suppressed finding, as the server exports an approved exception, and
//     the header (asff: stderr) gives the file's sha256. csv then has an
//     exception column.
//
// Both are made from the engine digest and action-recommendations.json next
// to the report. The evaluation id is the results directory's name and the
// time the report's modification time.

var exportFormats = []string{"csv", "ocsf", "asff"}

func isExport(format string) bool {
	for _, f := range exportFormats {
		if f == format {
			return true
		}
	}
	return false
}

var (
	awsAccountRE = regexp.MustCompile(`^[0-9]{12}$`)
	awsRegionRE  = regexp.MustCompile(`^[a-z]{2}(-gov|-iso[a-z]*)?-[a-z]+-[0-9]$`)
	productArnRE = regexp.MustCompile(`^arn:aws(-cn|-us-gov)?:securityhub:[a-z0-9-]+:[0-9]{12}:product/[A-Za-z0-9_./-]+$`)
)

// asffTarget is where ASFF findings go: AWS account, region and the
// Security Hub product ARN. ASFF needs all three.
type asffTarget struct{ account, region, product string }

func (t asffTarget) empty() bool { return t.account == "" && t.region == "" && t.product == "" }

// asffEnv fills what the flags left out from the environment, so the
// target can be kept in a shell profile: KUBESEEK_AWS_ACCOUNT_ID,
// KUBESEEK_AWS_REGION (else AWS_REGION, AWS_DEFAULT_REGION as the AWS CLI
// reads them) and KUBESEEK_AWS_PRODUCT_ARN. Without a product ARN it is
// the account's own default product,
// arn:<partition>:securityhub:REGION:ACCOUNT:product/ACCOUNT/default, the
// one Security Hub takes findings of the account itself with.
func (a *app) asffEnv(t asffTarget) asffTarget { return a.asffEnvOnly(t).withOwnProduct() }

// asffEnvOnly is asffEnv without the account's own product.
func (a *app) asffEnvOnly(t asffTarget) asffTarget {
	first := func(have string, keys ...string) string {
		for _, k := range keys {
			if have == "" {
				have = a.getenv(k)
			}
		}
		return have
	}
	t.account = first(t.account, "KUBESEEK_AWS_ACCOUNT_ID")
	t.region = first(t.region, "KUBESEEK_AWS_REGION", "AWS_REGION", "AWS_DEFAULT_REGION")
	t.product = first(t.product, "KUBESEEK_AWS_PRODUCT_ARN")
	return t
}

// or fills t's empty values from o.
func (t asffTarget) or(o asffTarget) asffTarget {
	if t.account == "" {
		t.account = o.account
	}
	if t.region == "" {
		t.region = o.region
	}
	if t.product == "" {
		t.product = o.product
	}
	return t
}

// ownProduct is the account's own default product ARN ("" when the
// account or the region is malformed).
func (t asffTarget) ownProduct() string {
	if !awsAccountRE.MatchString(t.account) || !awsRegionRE.MatchString(t.region) {
		return ""
	}
	partition := "aws"
	switch {
	case strings.HasPrefix(t.region, "cn-"):
		partition = "aws-cn"
	case strings.HasPrefix(t.region, "us-gov-"):
		partition = "aws-us-gov"
	}
	return fmt.Sprintf("arn:%s:securityhub:%s:%s:product/%s/default", partition, t.region, t.account, t.account)
}

// withOwnProduct gives t the account's own product when it has none.
func (t asffTarget) withOwnProduct() asffTarget {
	if t.product == "" {
		t.product = t.ownProduct()
	}
	return t
}

// check refuses a missing or malformed value, naming the flag.
func (a *app) checkASFF(t asffTarget) error {
	for _, f := range []struct {
		flag, value string
		re          *regexp.Regexp
	}{{"--aws-account-id", t.account, awsAccountRE}, {"--aws-region", t.region, awsRegionRE}, {"--aws-product-arn", t.product, productArnRE}} {
		if !f.re.MatchString(f.value) {
			return withHints(usageErr(errors.New(a.tf("e_asff_value", f.flag, f.value))), a.hint("h_asff"), a.hint("h_asff_env"))
		}
	}
	return nil
}

// exportRec is what the export reads of action-recommendations.json.
type exportRec struct {
	Candidates []struct {
		Key         string `json:"key"`
		Description string `json:"description"`
	} `json:"candidates"`
	PathResults []struct {
		PathID string `json:"path_id"`
		Impact *struct {
			Severity string `json:"severity"`
			Label    string `json:"label"`
		} `json:"impact"`
		Risk *struct {
			Score *int `json:"score"`
		} `json:"risk"`
		Criteria []struct {
			Criterion     string   `json:"criterion"`
			TopCandidates []string `json:"top_candidates"`
		} `json:"criteria"`
	} `json:"path_results"`
}

// pathRec is one path's part of the recommendation.
type pathRec struct {
	severity, impact, fix string
	risk                  *int
}

func readExportRec(file string) map[string]pathRec {
	out := map[string]pathRec{}
	b, err := os.ReadFile(file)
	if err != nil {
		return out
	}
	var rec exportRec
	if json.Unmarshal(b, &rec) != nil {
		return out
	}
	fixes := map[string]string{}
	for _, c := range rec.Candidates {
		fixes[c.Key] = c.Description
	}
	for _, pr := range rec.PathResults {
		var x pathRec
		if pr.Impact != nil {
			x.severity, x.impact = pr.Impact.Severity, pr.Impact.Label
		}
		if pr.Risk != nil {
			x.risk = pr.Risk.Score
		}
		for _, c := range pr.Criteria {
			if c.Criterion == "RISK" && len(c.TopCandidates) > 0 {
				x.fix = fixes[c.TopCandidates[0]]
			}
		}
		out[pr.PathID] = x
	}
	return out
}

// exportIn is what an export is made from.
type exportIn struct {
	report     string // report.json
	dirs, only []string
	filter     pathFilter
	asff       asffTarget
	bom        bool   // csv for a file: a byte order mark, so Excel reads UTF-8
	exc        *excIn // the risk acceptance file, if any
}

func (a *app) export(w io.Writer, format string, in exportIn) error {
	snapshot := filepath.Join(filepath.Dir(in.report), snapshotFile)
	d, err := a.digest(in.report, snapshot, in.dirs)
	if err != nil {
		return err
	}
	if !d.ObjectNames {
		// without the snapshot the digest has no names and no cluster id
		fmt.Fprintln(a.stderr, a.e(cYellow, a.t("warning")+":")+" "+a.tf("w_export_no_snapshot", snapshot))
	}
	return a.writeExport(w, format, d, in)
}

// writeExport writes the export of a digest.
func (a *app) writeExport(w io.Writer, format string, d *digestDoc, in exportIn) error {
	recs := readExportRec(filepath.Join(filepath.Dir(in.report), recommendFile))
	pf := in.filter.withOnly(in.only)
	if pf.namespace != "" && !d.ObjectNames {
		return runtimeErr(errors.New(a.tf("e_no_snapshot", filepath.Dir(in.report))))
	}
	var paths []digestPath
	for _, p := range d.Paths {
		sev := recs[p.Scenario+"/"+p.Path].severity
		if pf.matches(d, p, sev) {
			paths = append(paths, p)
		}
	}
	exc := a.applyExceptions(in.exc, d)
	if format == "csv" {
		return a.exportCSV(w, d, paths, recs, in.bom, exc)
	}
	abs, err := filepath.Abs(in.report)
	if err != nil {
		return err
	}
	ev := exportEval{id: filepath.Base(filepath.Dir(abs)), cluster: d.ClusterID, collected: d.CollectedAt, at: time.Now()}
	if st, err := os.Stat(in.report); err == nil {
		ev.at = st.ModTime()
	}
	findings, excluded := exportPaths(d, paths, recs)
	suppressed := 0
	for i := range findings {
		if exc != nil {
			findings[i].accepted = in.exc.accepted(exc.Path(findings[i].scenario, findings[i].path))
		}
		if findings[i].accepted != nil {
			suppressed++
		}
	}
	if format == "asff" {
		// only the findings, as BatchImportFindings takes them; the counts to stderr
		fmt.Fprintln(a.stderr, a.tf("asff_sum_paths", len(findings), suppressed, ev.id, orDash(ev.cluster)))
		fmt.Fprintln(a.stderr, a.tf("asff_sum_excluded", excluded["FALSE"], excluded["UNKNOWN"]))
		if exc != nil {
			fmt.Fprintln(a.stderr, a.tf("asff_sum_exc_sha", exc.SHA256))
		}
		doc, err := asffDoc(asffFindings(ev, findings, in.asff))
		if err != nil {
			return err
		}
		_, err = w.Write(doc)
		return err
	}
	head := map[string]any{
		"format":     "kubeseek." + format + "-export.v1",
		"evaluation": ev.id,
		"cluster_id": ev.cluster,
		"scope":      "TRUE paths only, one finding per path",
		"exported":   len(findings),
		"suppressed": suppressed,
		"excluded":   excluded,
	}
	if exc != nil {
		head["exceptions_sha256"] = exc.SHA256
	}
	head["ocsf_version"] = "1.3.0"
	head["findings"] = ocsfFindings(ev, findings)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(head)
}

// ---- csv ----

var valueOrder = map[string]int{"TRUE": 0, "UNKNOWN": 1, "FALSE": 2}

func (a *app) exportCSV(w io.Writer, d *digestDoc, paths []digestPath, recs map[string]pathRec, bom bool, exc *exceptions.Result) error {
	paths = append([]digestPath(nil), paths...)
	sort.SliceStable(paths, func(i, j int) bool {
		p, q := paths[i], paths[j]
		if valueOrder[p.Value] != valueOrder[q.Value] {
			return valueOrder[p.Value] < valueOrder[q.Value]
		}
		if p.Scenario != q.Scenario {
			return p.Scenario < q.Scenario
		}
		return p.Path < q.Path
	})
	rows := [][]string{{"scenario", "path", "name", "value", "severity", "risk_score", "effect", "sources", "targets", "reasons"}}
	if exc != nil {
		rows[0] = append(rows[0], "exception")
	}
	for _, p := range paths {
		r := recs[p.Scenario+"/"+p.Path]
		risk := ""
		if r.risk != nil {
			risk = fmt.Sprint(*r.risk)
		}
		ends := func(target bool) string {
			var out []string
			seen := map[string]bool{}
			for _, c := range p.Connections {
				ref := c.Source
				if target {
					ref = c.Target
				}
				l := a.objText(d, ref)
				if l == "" {
					l = "—"
				}
				if !seen[l] {
					seen[l] = true
					out = append(out, l)
				}
			}
			return strings.Join(out, "; ")
		}
		row := []string{p.Scenario, p.Path, p.Name, p.Value, r.severity, risk, p.Effect, ends(false), ends(true), strings.Join(p.Reasons, "; ")}
		if exc != nil {
			row = append(row, excCell(exc.Path(p.Scenario, p.Path)))
		}
		rows = append(rows, row)
	}
	var b strings.Builder
	if bom {
		b.WriteString("\uFEFF")
	}
	for i, row := range rows {
		if i > 0 {
			b.WriteString("\r\n")
		}
		for j, cell := range row {
			if j > 0 {
				b.WriteByte(',')
			}
			b.WriteString(csvCell(cell))
		}
	}
	b.WriteString("\r\n")
	_, err := io.WriteString(w, b.String())
	return err
}

// csvCell quotes a cell; one that starts like a formula gets a leading '
// so a spreadsheet shows it as text.
func csvCell(s string) string {
	if s != "" && strings.ContainsRune("=+@-\t\r\n", rune(s[0])) {
		s = "'" + s
	}
	return `"` + strings.ReplaceAll(s, `"`, `""`) + `"`
}

// ---- standard findings ----

type exportEval struct {
	id, cluster, collected string
	at                     time.Time // when the evaluation finished
}

// finding is what one finding is made from.
type finding struct {
	key, scenario, path, name, effect string
	severity, impact, fix             string // "" without a recommendation
	resources                         []findingResource
	accepted                          *accepted // an exception accepts the path
}

type findingResource struct{ UID, Kind, Namespace, Name string }

func exportPaths(d *digestDoc, paths []digestPath, recs map[string]pathRec) ([]finding, map[string]int) {
	excluded := map[string]int{"FALSE": 0, "UNKNOWN": 0}
	var out []finding
	for _, p := range paths {
		if p.Value != "TRUE" {
			excluded[p.Value]++
			continue
		}
		key := p.Scenario + "/" + p.Path
		r := recs[key]
		f := finding{key: key, scenario: p.Scenario, path: p.Path, name: p.Name, effect: p.Effect, severity: r.severity, impact: r.impact, fix: r.fix}
		seen := map[string]bool{}
		add := func(uid string) {
			if uid == "" || seen[uid] {
				return
			}
			seen[uid] = true
			res := findingResource{UID: uid}
			if n, ok := d.Names[uid]; ok {
				res.Kind, res.Namespace, res.Name = n.Kind, n.Namespace, n.Name
			}
			f.resources = append(f.resources, res)
		}
		addRef := func(ref map[string]any) {
			if ref == nil {
				return
			}
			add(refStr(ref, "uid"))
			add(refStr(ref, "service_account_uid"))
			if refStr(ref, "kind") == "CloudIdentity" {
				if id := refStr(ref, "id"); id != "" && !seen["CloudIdentity:"+id] {
					seen["CloudIdentity:"+id] = true
					f.resources = append(f.resources, findingResource{UID: id, Kind: "CloudIdentity", Name: id})
				}
			}
		}
		for _, c := range p.Connections {
			addRef(c.Source)
			addRef(c.Target)
		}
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].key < out[j].key })
	return out, excluded
}

func (f *finding) description(ev exportEval) string {
	var b strings.Builder
	b.WriteString(f.name + " (" + f.key + "). ")
	if f.effect != "" {
		b.WriteString("Effect " + f.effect + ". ")
	}
	if f.impact != "" {
		b.WriteString("Impact: " + f.impact + ". ")
	}
	b.WriteString("Established from the observed configuration of the snapshot collected at " + ev.collected +
		" (KubeSeek evaluation " + ev.id + "); not an observed attack.")
	return b.String()
}

func truncate(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return string(r[:n-1]) + "…"
}

var ocsfSeverity = map[string]int{"INFO": 1, "INFORMATIONAL": 1, "LOW": 2, "MEDIUM": 3, "HIGH": 4, "CRITICAL": 5}

func ocsfFindings(ev exportEval, fs []finding) []map[string]any {
	out := []map[string]any{}
	for _, f := range fs {
		sev := ocsfSeverity[strings.ToUpper(f.severity)]
		sevName := "Unknown"
		if sev > 0 {
			sevName = []string{"", "Informational", "Low", "Medium", "High", "Critical"}[sev]
		}
		status, statusID := "New", 1
		if f.accepted != nil {
			status, statusID = "Suppressed", 3
		}
		resources := []map[string]any{}
		for _, r := range f.resources {
			res := map[string]any{"uid": r.UID, "type": r.Kind, "name": r.Name}
			if r.Namespace != "" {
				res["namespace"] = r.Namespace
			}
			resources = append(resources, res)
		}
		x := map[string]any{
			"activity_id": 1, "activity_name": "Create",
			"category_uid": 2, "category_name": "Findings",
			"class_uid": 2004, "class_name": "Detection Finding",
			"type_uid": 200401, "type_name": "Detection Finding: Create",
			"severity_id": sev, "severity": sevName,
			"status_id": statusID, "status": status,
			"time": ev.at.UnixMilli(),
			"metadata": map[string]any{
				"version": "1.3.0",
				"product": map[string]any{"name": "KubeSeek", "vendor_name": "KubeSeek", "version": version},
				"uid":     ev.cluster + "/" + f.key,
			},
			"finding_info": map[string]any{
				"uid":   ev.cluster + "/" + f.key,
				"title": f.name,
				"desc":  f.description(ev),
				"types": []string{"Kubernetes attack path"},
			},
			"resources": resources,
			"unmapped": map[string]any{"kubeseek": map[string]any{
				"evaluation": ev.id, "cluster_id": ev.cluster, "scenario": f.scenario, "path": f.path, "effect": f.effect,
			}},
		}
		if f.fix != "" {
			x["remediation"] = map[string]any{"desc": f.fix}
		}
		if f.accepted != nil {
			x["comment"] = f.accepted.comment()
			x["unmapped"].(map[string]any)["kubeseek"].(map[string]any)["exceptions"] = f.accepted.ids
		}
		out = append(out, x)
	}
	return out
}

func awsPartition(region string) string {
	switch {
	case strings.HasPrefix(region, "cn-"):
		return "aws-cn"
	case strings.HasPrefix(region, "us-gov-"):
		return "aws-us-gov"
	}
	return "aws"
}

var asffSeverity = map[string]string{"INFO": "INFORMATIONAL", "INFORMATIONAL": "INFORMATIONAL", "LOW": "LOW", "MEDIUM": "MEDIUM", "HIGH": "HIGH", "CRITICAL": "CRITICAL"}

func asffFindings(ev exportEval, fs []finding, t asffTarget) []map[string]any {
	when := ev.at.UTC().Format(time.RFC3339)
	out := []map[string]any{}
	for _, f := range fs {
		sev, rated := asffSeverity[strings.ToUpper(f.severity)]
		if !rated {
			// ASFF needs a severity; an unrated path says so in its fields
			sev = "INFORMATIONAL"
		}
		resources := []map[string]any{}
		for i, r := range f.resources {
			if i == 32 { // ASFF limit
				break
			}
			id := "k8s://" + ev.cluster + "/" + r.Kind + "/" + r.Namespace + "/" + r.Name
			if r.Kind == "CloudIdentity" {
				id = r.UID
			} else if r.Name == "" {
				id = "k8s://" + ev.cluster + "/uid/" + r.UID
			}
			resources = append(resources, map[string]any{
				"Type": "Other", "Id": truncate(id, 512), "Partition": awsPartition(t.region), "Region": t.region,
				"Details": map[string]any{"Other": map[string]string{"kind": r.Kind, "namespace": r.Namespace, "name": r.Name, "uid": r.UID}},
			})
		}
		fields := map[string]string{
			"kubeseek/evaluation": ev.id, "kubeseek/scenario": f.scenario, "kubeseek/path": f.path, "kubeseek/effect": f.effect,
		}
		if !rated {
			fields["kubeseek/severity"] = "UNRATED"
		}
		workflow := "NEW"
		if f.accepted != nil {
			workflow = "SUPPRESSED"
			fields["kubeseek/exceptions"] = strings.Join(f.accepted.ids, ",")
		}
		x := map[string]any{
			"SchemaVersion": "2018-10-08",
			"Id":            truncate("kubeseek/"+ev.cluster+"/"+f.key, 512),
			"ProductArn":    t.product,
			"GeneratorId":   truncate("kubeseek/"+f.scenario, 512),
			"AwsAccountId":  t.account,
			"Types":         []string{"TTPs"},
			"CreatedAt":     when,
			"UpdatedAt":     when,
			"Severity":      map[string]string{"Label": sev},
			"Title":         truncate(f.name+" ("+f.key+")", 256),
			"Description":   truncate(f.description(ev), 1024),
			"Resources":     resources,
			"Workflow":      map[string]string{"Status": workflow},
			"RecordState":   "ACTIVE",
			"ProductFields": fields,
		}
		if f.fix != "" {
			x["Remediation"] = map[string]any{"Recommendation": map[string]string{"Text": truncate(f.fix, 512)}}
		}
		out = append(out, x)
	}
	return out
}
