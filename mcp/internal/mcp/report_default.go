package mcp

import (
	"encoding/json"
	"path"
	"strings"

	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/definition"
)

// The SIEM rule tools take an engine report to know which paths hold, which
// identities and namespaces a path runs through, and so how far a rule can
// be scoped. Without --report they read the same evaluation the scan-result
// tools read: the newest succeeded one of the KubeSeek server, or the newest
// results directory in the workspace. A rule drafted with no report at all is
// a generic one for the scenario, so the tool result says so.

// serverReportKey marks a report read from the server in App.reports.
const serverReportKey = "evaluation:"

// autoReport finds the report a SIEM tool uses when neither the call nor
// --report names one. It never fails the tool: with no report it returns nil
// and why, and the tool goes on without one.
func (a *App) autoReport() (*definition.Report, string) {
	if a.api != nil {
		id, err := a.api.evaluation("")
		if err != nil {
			return nil, "the KubeSeek server gave no newest succeeded evaluation: " + err.Error()
		}
		key := serverReportKey + id
		a.mu.Lock()
		r, ok := a.reports[key]
		a.mu.Unlock()
		if ok {
			return r, ""
		}
		// not through the API cache: the parsed report is kept below instead
		b, err := a.api.get("/evaluations/"+id+"/files/"+reportName, nil, false)
		if err != nil {
			return nil, "could not read the report of evaluation " + id + ": " + err.Error()
		}
		r, err = definition.ParseReport(b)
		if err != nil {
			return nil, "the report of evaluation " + id + " is unreadable: " + err.Error()
		}
		a.mu.Lock()
		for k := range a.reports { // keep only the newest evaluation's report
			if strings.HasPrefix(k, serverReportKey) {
				delete(a.reports, k)
			}
		}
		a.reports[key] = r
		a.mu.Unlock()
		return r, ""
	}
	rs := a.findResults(1)
	if len(rs) == 0 {
		return nil, "no results directory (a folder with " + reportName + ") in the workspace"
	}
	r, err := a.report(path.Join(rs[0].Dir, reportName))
	if err != nil {
		return nil, "could not read " + path.Join(rs[0].Dir, reportName) + ": " + err.Error()
	}
	return r, ""
}

// noReportWarning is the warning a SIEM tool result carries when the call
// ran without a report: nothing in report_path, no --report and none found.
// Empty when the tool takes no report or had one.
func (a *App) noReportWarning(t *tool, args json.RawMessage) string {
	if t.group == groupResults || a.cfg.DefaultReport != "" {
		return ""
	}
	props, _ := t.Input["properties"].(map[string]any)
	if _, ok := props["report_path"]; !ok {
		return ""
	}
	var in struct {
		ReportPath string `json:"report_path"`
	}
	if json.Unmarshal(args, &in) == nil && in.ReportPath != "" {
		return ""
	}
	r, why := a.autoReport()
	if r != nil {
		return ""
	}
	return "No engine report was used (" + why + "), so this result does not know which paths hold, " +
		"evaluation.status is NONE and rules cannot be scoped to the cluster's namespaces and identities. " +
		"Pass report_path (a report.json inside the workspace) or start kubeseek mcp serve where a scan result is."
}
