package mcp

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

// Tools that answer what someone responsible for a cluster asks about a scan:
// which attack paths hold and how risky they are, why one holds, where to cut
// it and what to change first, how the posture checks came out, what changed
// since the last scan, and which objects the scan saw. They read a results
// directory through the kubeseek CLI (cli.go) and judge nothing themselves.

var (
	pResultsDir = str("Workspace-relative results directory of kubeseek scan (holds report.json). Default: the directory of the server's --report, else the newest one in the workspace (kubeseek_list_results)")
	pLang       = enum("Language of text output; default: the server's --lang", "ko", "en")
	reScenario  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
)

var resultTools = []*tool{
	{
		Name: "kubeseek_list_results", Title: "List scan results in the workspace", ReadOnly: true,
		Description: "List the results directories of kubeseek scan in the workspace (folders with report.json), newest first, and which of action recommendations, posture checks, snapshot (object names) and risk-acceptance exceptions each has. Start here to pick results_dir for the other scan-result tools.",
		Input:       obj(nil, map[string]any{"limit": map[string]any{"type": "integer", "minimum": 1, "maximum": 200}}),
		handler:     hListResults,
	},
	{
		Name: "kubeseek_scan_summary", Title: "Attack paths of a scan, riskiest first", ReadOnly: true,
		Description: "What a scan found: how many paths hold (TRUE), are undetermined (UNKNOWN) or do not hold, and the holding paths by scenario, riskiest first, each with where it starts, what it reaches and its risk score; plus the posture check block and the top action recommendations, as `kubeseek report` prints them. " +
			"format table returns one row per path (scenario, path, name, value, severity, risk_score, effect, sources, targets, reasons) for sorting and counting. Filters narrow both. " +
			"TRUE means reachable with the collected settings and permissions; it does not mean an attack happened.",
		Input: obj(nil, map[string]any{
			"results_dir": pResultsDir, "format": enum("text (default): the CLI summary; table: one row per path", "text", "table"),
			"scenario": strList("Only these scenario ids"), "namespace": str("Only paths that touch this namespace"),
			"severity":      map[string]any{"type": "array", "items": enum("", "critical", "high", "medium", "low"), "description": "Only paths of these impact severities (needs action recommendations)"},
			"value":         map[string]any{"type": "array", "items": enum("", "true", "unknown", "false", "all"), "description": "Path verdicts to include (text default: true; table default: all)"},
			"search":        str("Only paths whose id, name, effect, reason or object contains this text"),
			"include_infra": boolean("text: also list paths that start from node infrastructure components only"),
			"limit":         map[string]any{"type": "integer", "minimum": 1, "maximum": 2000, "description": "table: at most this many rows (default 300)"},
			"lang":          pLang,
		}),
		handler: hScanSummary,
	},
	{
		Name: "kubeseek_explain_path", Title: "Explain one attack path and how to cut it", ReadOnly: true,
		Description: "One path in detail, as the dashboard's path summary and analysis evidence show it: whether it holds and in one sentence what it does, the route (start, through, reaches), why it holds (the observed connections, the assumptions it relies on), why it is undetermined when it is UNKNOWN, " +
			"where it can be cut (fix points: any one alternative cuts the witnesses through it, with the RBAC objects, settings and requests concerned), and the action recommendation: risk = impact x likelihood, the first-ranked candidates by each criterion (risk, service impact, blocking effect, ease) with why they are risky, official bases and kubectl commands to check and edit. " +
			"format json returns kubeseek.path-detail.v1 for exact fields.",
		Input: obj([]string{"scenario_id", "path_id"}, map[string]any{
			"results_dir": pResultsDir, "scenario_id": pScenario, "path_id": pPath,
			"criterion": enum("Show the action recommendation by this criterion only, with its ranks", "risk", "service-impact", "blocking-effect", "ease"),
			"format":    enum("text (default) or json", "text", "json"), "lang": pLang,
		}),
		handler: hExplainPath,
	},
	{
		Name: "kubeseek_posture_checks", Title: "Posture check results of a scan", ReadOnly: true,
		Description: "The configuration checks of a scan (Pod Security Standards, RBAC, network and other groups): which checks fail or could not be decided, on which objects, with severity; one check in detail with check_id. framework maps results to ISMS-P or NIST 800-53 controls (reference only, not a compliance verdict). " +
			"Needs checks.json in the results directory.",
		Input: obj(nil, map[string]any{
			"results_dir": pResultsDir, "check_id": str("One check in detail"),
			"result": map[string]any{"type": "array", "items": enum("", "fail", "unknown", "pass", "na", "accepted", "all"), "description": "Results to show (default fail, unknown)"},
			"group":  str("Check group, e.g. pod-security, rbac, network"), "level": enum("PSS level", "baseline", "restricted"),
			"namespace": str("Only objects of this namespace"),
			"severity":  map[string]any{"type": "array", "items": enum("", "high", "medium", "low")},
			"framework": enum("Show the mapped controls of this framework", "isms-p", "nist-800-53"),
			"format":    enum("text (default) or table (one row per check and object)", "text", "table"),
			"limit":     map[string]any{"type": "integer", "minimum": 1, "maximum": 5000, "description": "table: at most this many rows (default 500)"},
			"lang":      pLang,
		}),
		handler: hPostureChecks,
	},
	{
		Name: "kubeseek_compare_results", Title: "What changed between two scans", ReadOnly: true,
		Description: "Compare two results directories (older first): paths that newly hold, no longer hold or changed verdict, and how the counts moved. format json lists every changed path.",
		Input: obj([]string{"old_dir", "new_dir"}, map[string]any{
			"old_dir": str("Older workspace-relative results directory"), "new_dir": str("Newer workspace-relative results directory"),
			"format": enum("text (default) or json", "text", "json"), "lang": pLang,
		}),
		handler: hCompareResults,
	},
	{
		Name: "kubeseek_list_assets", Title: "Objects the scan collected", ReadOnly: true,
		Description: "The Kubernetes objects of the scan's snapshot (kind, namespace, name, uid, labels), e.g. to resolve a uid that a path shows or to see what runs in a namespace. Needs snapshot.json in the results directory.",
		Input: obj(nil, map[string]any{
			"results_dir": pResultsDir, "kind": str("Only these kinds, e.g. Pod,Deployment"), "namespace": str("Only this namespace (- for cluster-scoped)"),
			"search": str("Only objects whose kind, namespace, name, uid or label contains this text"),
			"format": enum("text (default) or json", "text", "json"), "lang": pLang,
		}),
		handler: hListAssets,
	},
}

func init() {
	for _, t := range resultTools {
		t.group = groupResults
	}
}

// ---- handlers ----

func hListResults(a *App, args json.RawMessage) (any, error) {
	var in struct {
		Limit int `json:"limit"`
	}
	if err := decode(args, &in); err != nil {
		return nil, err
	}
	if in.Limit == 0 {
		in.Limit = 50
	}
	rs := a.findResults(in.Limit)
	if rs == nil {
		rs = []resultEntry{}
	}
	return map[string]any{"results": rs, "note": "results_dir of the other scan-result tools takes one of these; without it they use the newest"}, nil
}

// textResult is a CLI text answer.
func textResult(dir string, out []byte, warnings []string) map[string]any {
	m := map[string]any{"results_dir": dir, "text": string(out)}
	if len(warnings) > 0 {
		m["warnings"] = warnings
	}
	return m
}

// jsonResult hands the CLI's JSON document back as it is.
func jsonResult(dir string, out []byte, warnings []string) (map[string]any, error) {
	if !json.Valid(out) {
		return nil, &toolError{Code: "E-CLI", Message: "kubeseek did not print JSON"}
	}
	m := map[string]any{"results_dir": dir, "data": json.RawMessage(out)}
	if len(warnings) > 0 {
		m["warnings"] = warnings
	}
	return m, nil
}

// tableResult reads CSV into rows keyed by the header.
func tableResult(dir string, out []byte, warnings []string, limit int) (map[string]any, error) {
	r := csv.NewReader(bytes.NewReader(bytes.TrimPrefix(out, []byte("\xef\xbb\xbf"))))
	recs, err := r.ReadAll()
	if err != nil {
		return nil, &toolError{Code: "E-CLI", Message: "kubeseek printed unreadable CSV: " + err.Error()}
	}
	rows := []map[string]string{}
	total := 0
	if len(recs) > 0 {
		head := recs[0]
		for _, rec := range recs[1:] {
			total++
			if len(rows) >= limit {
				continue
			}
			row := map[string]string{}
			for i, h := range head {
				if i < len(rec) && rec[i] != "" {
					row[h] = rec[i]
				}
			}
			rows = append(rows, row)
		}
	}
	m := map[string]any{"results_dir": dir, "rows": rows, "total": total, "truncated": total > len(rows)}
	if len(warnings) > 0 {
		m["warnings"] = warnings
	}
	return m, nil
}

func hScanSummary(a *App, args json.RawMessage) (any, error) {
	var in struct {
		ResultsDir   string   `json:"results_dir"`
		Format       string   `json:"format"`
		Scenario     []string `json:"scenario"`
		Namespace    string   `json:"namespace"`
		Severity     []string `json:"severity"`
		Value        []string `json:"value"`
		Search       string   `json:"search"`
		IncludeInfra bool     `json:"include_infra"`
		Limit        int      `json:"limit"`
		Lang         string   `json:"lang"`
	}
	if err := decode(args, &in); err != nil {
		return nil, err
	}
	if in.Format == "" {
		in.Format = "text"
	}
	if err := oneOf("format", in.Format, "text", "table"); err != nil {
		return nil, err
	}
	if in.IncludeInfra && in.Format != "text" {
		return nil, &invalidParams{msg: "include_infra applies to format text only"}
	}
	dir, rel, err := a.resultsDir(in.ResultsDir)
	if err != nil {
		return nil, err
	}
	cli := []string{"report", dir}
	if in.Format == "table" {
		cli = append(cli, "--format=csv")
		if len(in.Value) == 0 {
			in.Value = []string{"all"}
		}
	}
	for _, s := range in.Scenario {
		if !reScenario.MatchString(s) {
			return nil, &invalidParams{msg: fmt.Sprintf("scenario %q is not a scenario id", s)}
		}
		cli = append(cli, "--scenario="+s)
	}
	if in.Namespace != "" {
		if err := flagValue("namespace", in.Namespace, false); err != nil {
			return nil, err
		}
		cli = append(cli, "--namespace="+in.Namespace)
	}
	for _, s := range in.Severity {
		if err := oneOf("severity", s, "critical", "high", "medium", "low"); err != nil {
			return nil, err
		}
	}
	if len(in.Severity) > 0 {
		cli = append(cli, "--severity="+strings.Join(in.Severity, ","))
	}
	for _, v := range in.Value {
		if err := oneOf("value", v, "true", "unknown", "false", "all"); err != nil {
			return nil, err
		}
	}
	if len(in.Value) > 0 {
		cli = append(cli, "--value="+strings.Join(in.Value, ","))
	}
	if in.Search != "" {
		if err := flagValue("search", in.Search, true); err != nil {
			return nil, err
		}
		cli = append(cli, "--search="+in.Search)
	}
	if in.IncludeInfra {
		cli = append(cli, "--include-infra")
	}
	lang, err := langOf(in.Lang)
	if err != nil {
		return nil, err
	}
	out, warns, err := a.runCLI(lang, cli...)
	if err != nil {
		return nil, err
	}
	if in.Format == "table" {
		if in.Limit == 0 {
			in.Limit = 300
		}
		return tableResult(rel, out, warns, in.Limit)
	}
	return textResult(rel, out, warns), nil
}

func hExplainPath(a *App, args json.RawMessage) (any, error) {
	var in struct {
		ResultsDir string `json:"results_dir"`
		ScenarioID string `json:"scenario_id"`
		PathID     string `json:"path_id"`
		Criterion  string `json:"criterion"`
		Format     string `json:"format"`
		Lang       string `json:"lang"`
	}
	if err := decode(args, &in); err != nil {
		return nil, err
	}
	if !reScenario.MatchString(in.ScenarioID) || !reScenario.MatchString(in.PathID) {
		return nil, &invalidParams{msg: "scenario_id and path_id are required, e.g. KubeSeek-015 and p002"}
	}
	if in.Format == "" {
		in.Format = "text"
	}
	if err := oneOf("format", in.Format, "text", "json"); err != nil {
		return nil, err
	}
	dir, rel, err := a.resultsDir(in.ResultsDir)
	if err != nil {
		return nil, err
	}
	cli := []string{"report", dir, "--path=" + in.ScenarioID + "/" + in.PathID, "--format=" + in.Format}
	if in.Criterion != "" {
		if err := oneOf("criterion", in.Criterion, "risk", "service-impact", "blocking-effect", "ease"); err != nil {
			return nil, err
		}
		cli = append(cli, "--criterion="+in.Criterion)
	}
	lang, err := langOf(in.Lang)
	if err != nil {
		return nil, err
	}
	out, warns, err := a.runCLI(lang, cli...)
	if err != nil {
		return nil, err
	}
	if in.Format == "json" {
		return jsonResult(rel, out, warns)
	}
	return textResult(rel, out, warns), nil
}

func hPostureChecks(a *App, args json.RawMessage) (any, error) {
	var in struct {
		ResultsDir string   `json:"results_dir"`
		CheckID    string   `json:"check_id"`
		Result     []string `json:"result"`
		Group      string   `json:"group"`
		Level      string   `json:"level"`
		Namespace  string   `json:"namespace"`
		Severity   []string `json:"severity"`
		Framework  string   `json:"framework"`
		Format     string   `json:"format"`
		Limit      int      `json:"limit"`
		Lang       string   `json:"lang"`
	}
	if err := decode(args, &in); err != nil {
		return nil, err
	}
	if in.Format == "" {
		in.Format = "text"
	}
	if err := oneOf("format", in.Format, "text", "table"); err != nil {
		return nil, err
	}
	dir, rel, err := a.resultsDir(in.ResultsDir)
	if err != nil {
		return nil, err
	}
	cli := []string{"checks", dir}
	if in.CheckID != "" {
		if err := flagValue("check_id", in.CheckID, false); err != nil {
			return nil, err
		}
		cli = append(cli, in.CheckID)
	}
	if in.Format == "table" {
		cli = append(cli, "--format=csv")
	}
	for _, r := range in.Result {
		if err := oneOf("result", r, "fail", "unknown", "pass", "na", "accepted", "all"); err != nil {
			return nil, err
		}
	}
	if len(in.Result) > 0 {
		cli = append(cli, "--result="+strings.Join(in.Result, ","))
	}
	if in.Group != "" {
		if err := flagValue("group", in.Group, false); err != nil {
			return nil, err
		}
		cli = append(cli, "--group="+in.Group)
	}
	if in.Level != "" {
		if err := oneOf("level", in.Level, "baseline", "restricted"); err != nil {
			return nil, err
		}
		cli = append(cli, "--level="+in.Level)
	}
	if in.Namespace != "" {
		if err := flagValue("namespace", in.Namespace, false); err != nil {
			return nil, err
		}
		cli = append(cli, "--namespace="+in.Namespace)
	}
	for _, s := range in.Severity {
		if err := oneOf("severity", s, "high", "medium", "low"); err != nil {
			return nil, err
		}
	}
	if len(in.Severity) > 0 {
		cli = append(cli, "--severity="+strings.Join(in.Severity, ","))
	}
	if in.Framework != "" {
		if err := oneOf("framework", in.Framework, "isms-p", "nist-800-53"); err != nil {
			return nil, err
		}
		cli = append(cli, "--framework="+in.Framework)
	}
	lang, err := langOf(in.Lang)
	if err != nil {
		return nil, err
	}
	out, warns, err := a.runCLI(lang, cli...)
	if err != nil {
		return nil, err
	}
	if in.Format == "table" {
		if in.Limit == 0 {
			in.Limit = 500
		}
		return tableResult(rel, out, warns, in.Limit)
	}
	return textResult(rel, out, warns), nil
}

func hCompareResults(a *App, args json.RawMessage) (any, error) {
	var in struct {
		OldDir string `json:"old_dir"`
		NewDir string `json:"new_dir"`
		Format string `json:"format"`
		Lang   string `json:"lang"`
	}
	if err := decode(args, &in); err != nil {
		return nil, err
	}
	if in.OldDir == "" || in.NewDir == "" {
		return nil, &invalidParams{msg: "old_dir and new_dir are required (kubeseek_list_results)"}
	}
	if in.Format == "" {
		in.Format = "text"
	}
	if err := oneOf("format", in.Format, "text", "json"); err != nil {
		return nil, err
	}
	oldAbs, oldRel, err := a.resultsDir(in.OldDir)
	if err != nil {
		return nil, err
	}
	newAbs, newRel, err := a.resultsDir(in.NewDir)
	if err != nil {
		return nil, err
	}
	lang, err := langOf(in.Lang)
	if err != nil {
		return nil, err
	}
	out, warns, err := a.runCLI(lang, "diff", oldAbs, newAbs, "--format="+in.Format)
	if err != nil {
		return nil, err
	}
	rel := oldRel + " -> " + newRel
	if in.Format == "json" {
		return jsonResult(rel, out, warns)
	}
	return textResult(rel, out, warns), nil
}

func hListAssets(a *App, args json.RawMessage) (any, error) {
	var in struct {
		ResultsDir string `json:"results_dir"`
		Kind       string `json:"kind"`
		Namespace  string `json:"namespace"`
		Search     string `json:"search"`
		Format     string `json:"format"`
		Lang       string `json:"lang"`
	}
	if err := decode(args, &in); err != nil {
		return nil, err
	}
	if in.Format == "" {
		in.Format = "text"
	}
	if err := oneOf("format", in.Format, "text", "json"); err != nil {
		return nil, err
	}
	dir, rel, err := a.resultsDir(in.ResultsDir)
	if err != nil {
		return nil, err
	}
	cli := []string{"assets", dir, "--format=" + in.Format}
	if in.Kind != "" {
		if err := flagValue("kind", in.Kind, false); err != nil {
			return nil, err
		}
		cli = append(cli, "--kind="+in.Kind)
	}
	if in.Namespace != "" {
		if in.Namespace != "-" {
			if err := flagValue("namespace", in.Namespace, false); err != nil {
				return nil, err
			}
		}
		cli = append(cli, "--namespace="+in.Namespace)
	}
	if in.Search != "" {
		if err := flagValue("search", in.Search, true); err != nil {
			return nil, err
		}
		cli = append(cli, "--search="+in.Search)
	}
	lang, err := langOf(in.Lang)
	if err != nil {
		return nil, err
	}
	out, warns, err := a.runCLI(lang, cli...)
	if err != nil {
		return nil, err
	}
	if in.Format == "json" {
		return jsonResult(rel, out, warns)
	}
	return textResult(rel, out, warns), nil
}

func langOf(l string) (string, error) {
	if l == "" {
		return "", nil
	}
	return l, oneOf("lang", l, "ko", "en")
}
