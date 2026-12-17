package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/kubeseek-project/kubeseek/contracts/exceptions"
	"github.com/spf13/cobra"
)

func (a *app) reportCmd() *cobra.Command {
	format, output, criterion, excFile, pathID := "text", "", "", "", ""
	var only, dirs []string
	var pf pathFilter
	var aws asffTarget
	var includeInfra, full bool
	c := &cobra.Command{
		Use:     "report [DIR|report.json]",
		Short:   a.t("report_short"),
		Long:    a.t("report_long"),
		Args:    cobra.MaximumNArgs(1),
		Example: a.t("ex_report"),
		RunE: func(c *cobra.Command, args []string) error {
			switch format {
			case "text", "json", "html", "csv", "ocsf", "asff":
			default:
				return withHints(usageErr(errors.New(a.tf("e_format", format))), a.hint("h_values", "text, json, html, csv, ocsf, asff"))
			}
			if format == "json" && len(only) > 1 {
				return usageErr(errors.New(a.t("e_json_one")))
			}
			if format != "asff" && !aws.empty() {
				return usageErr(errors.New(a.tf("e_flag_format", "--aws-*", format)))
			}
			if format == "asff" {
				var err error
				if aws, err = a.resolveASFF(aws); err != nil {
					return err
				}
			}
			if isExport(format) && criterion != "" {
				return usageErr(errors.New(a.tf("e_flag_format", "--criterion", format)))
			}
			if (format == "json" || format == "html") && excFile != "" {
				return usageErr(errors.New(a.tf("e_flag_format", "--exceptions", format)))
			}
			if pathID != "" && format != "text" && format != "json" {
				return usageErr(errors.New(a.tf("e_flag_format", "--path", format)))
			}
			if includeInfra && format != "text" {
				return usageErr(errors.New(a.tf("e_flag_format", "--include-infra", format)))
			}
			var err error
			if pf.values, err = a.lowerAll("--value", pf.values, pathValues); err != nil {
				return err
			}
			if pf.severities, err = a.lowerAll("--severity", pf.severities, pathSeverities); err != nil {
				return err
			}
			pf.scenarios = only
			if pf.extra() {
				if pathID != "" {
					return usageErr(errors.New(a.tf("e_path_with", pf.firstExtraFlag())))
				}
				if format == "html" || format == "json" {
					return usageErr(errors.New(a.tf("e_flag_format", pf.firstExtraFlag(), format)))
				}
				if len(pf.values) > 0 && (format == "ocsf" || format == "asff") {
					return usageErr(errors.New(a.tf("e_flag_format", "--value", format)))
				}
			}
			if pathID != "" && len(only) > 0 {
				return usageErr(errors.New(a.tf("e_path_with", "--scenario")))
			}
			if len(args) == 0 {
				dir, ok := a.lastDir, a.lastDir != ""
				if !ok {
					dir, ok = latestResult()
				}
				if !ok {
					return withHints(usageErr(errors.New(a.tf("e_report_none", resultsBase))), a.hint("h_scan"))
				}
				fmt.Fprintln(a.stderr, a.tf("report_using", dir))
				args = []string{dir}
			}
			path := args[0]
			st, err := os.Stat(path)
			switch {
			case err != nil:
				return withHints(runtimeErr(errors.New(a.tf("e_no_path", path))), a.hint("h_results_dirs", resultsBase))
			case st.IsDir():
				path = filepath.Join(path, reportFile)
				if !exists(path) {
					h := a.hint("h_scan")
					if exists(filepath.Join(args[0], snapshotFile)) {
						h = a.hint("h_analyze", args[0])
					}
					return withHints(runtimeErr(errors.New(a.tf("e_no_report", args[0]))), h)
				}
			}
			// exceptions: --exceptions, else the copy scan kept next to the report
			var exc *excIn
			if format != "json" && format != "html" {
				file := excFile
				if file == "" && exists(filepath.Join(filepath.Dir(path), exceptionsFile)) {
					file = filepath.Join(filepath.Dir(path), exceptionsFile)
				}
				if file != "" {
					if exc, err = a.readExceptions(file, dirs); err != nil {
						return err
					}
					// check exceptions: against the checks of this folder
					if v, err := a.loadChecks(filepath.Dir(path)); err == nil {
						if err := a.resolveCheckExc(exc, exceptions.NamesOf(v.res)); err != nil {
							return err
						}
					}
				}
			}
			if format == "html" {
				out := output
				if out == "" {
					out = filepath.Join(filepath.Dir(path), htmlFile)
				}
				// the chapter of this folder's checks, when they are of the same snapshot
				chk := ""
				if _, err := a.loadChecks(filepath.Dir(path)); err == nil {
					chk = filepath.Join(filepath.Dir(path), checksFile)
				} else if !errors.Is(err, errNoChecks) {
					fmt.Fprintln(a.stderr, a.e(cYellow, a.t("warning")+":")+" "+err.Error())
				}
				st, err := a.writeHTML(path, filepath.Join(filepath.Dir(path), snapshotFile), dirs, out, only, chk)
				if err != nil {
					return err
				}
				fmt.Fprintln(a.stdout, a.tf("html_stats", out, st.Paths, st.Connections))
				return nil
			}
			recFile := filepath.Join(filepath.Dir(path), recommendFile)
			if len(pf.severities) > 0 {
				if !exists(recFile) {
					return runtimeErr(errors.New(a.tf("e_no_rec_file", filepath.Dir(path))))
				}
				if _, err := readRecommend(recFile); err != nil {
					return runtimeErr(err)
				}
			}
			toFile := output != "" && output != "-"
			if isExport(format) {
				var buf bytes.Buffer
				in := exportIn{report: path, dirs: dirs, only: only, filter: pf, asff: aws, bom: toFile && format == "csv", exc: exc}
				if err := a.export(&buf, format, in); err != nil {
					return runtimeErr(err)
				}
				if format == "asff" { // split into files of 100 for BatchImportFindings
					return runtimeErr(a.asffOut(output, buf.Bytes(), aws.region))
				}
				if !toFile {
					_, err := a.stdout.Write(buf.Bytes())
					return runtimeErr(err)
				}
				return runtimeErr(writeAtomic(output, buf.Bytes()))
			}
			rec := recIn{file: recFile, shown: args[0], infra: includeInfra}
			if criterion != "" {
				if !exists(rec.file) {
					return runtimeErr(errors.New(a.tf("e_no_rec_file", filepath.Dir(path))))
				}
				d, err := readRecommend(rec.file)
				if err != nil {
					return runtimeErr(err)
				}
				ids := d.criterionIDs()
				id, ok := pickCriterion(criterion, ids, d.CriteriaLabels)
				if !ok {
					return withHints(usageErr(errors.New(a.tf("e_unknown_criterion", criterion))), a.hint("h_values", criterionValues(ids)))
				}
				rec.criterion = id
			}
			var buf bytes.Buffer
			if pathID != "" {
				in := pathDetailIn{report: path, snapshot: filepath.Join(filepath.Dir(path), snapshotFile), dirs: dirs, id: pathID,
					shown: args[0], format: format, rec: rec, exc: exc, color: a.color && (output == "" || output == "-")}
				if err := a.pathDetail(&buf, in); err != nil {
					return err
				}
			} else if err := a.reportOutput(&buf, format, path, dirs, pf, rec, exc, a.color && (output == "" || output == "-"), full); err != nil {
				return runtimeErr(err)
			}
			if output == "" || output == "-" {
				if _, err := a.stdout.Write(buf.Bytes()); err != nil {
					return runtimeErr(err)
				}
				// the short summary at a terminal: Enter opens the result screen
				if format == "text" && pathID == "" && !full && !pf.active() && rec.criterion == "" {
					return runtimeErr(a.offerExplore(a.exploreDir(filepath.Dir(path), dirs, includeInfra, exc)))
				}
				return nil
			}
			return runtimeErr(writeAtomic(output, buf.Bytes()))
		},
	}
	fs := c.Flags()
	a.own(fs, basic, "format", "", "f_format_report", &format)
	a.own(fs, basic, "output", "o", "f_output_file", &output)
	a.own(fs, basic, "scenario", "", "f_scenario_rep", &only)
	a.own(fs, basic, "namespace", "n", "f_report_namespace", &pf.namespace)
	a.own(fs, basic, "severity", "", "f_report_severity", &pf.severities)
	a.own(fs, basic, "value", "", "f_report_value", &pf.values)
	a.own(fs, basic, "search", "", "f_report_search", &pf.search)
	a.own(fs, basic, "path", "", "f_path", &pathID)
	a.own(fs, basic, "criterion", "", "f_criterion", &criterion)
	a.own(fs, basic, "exceptions", "", "f_exceptions_rep", &excFile)
	a.own(fs, basic, "include-infra", "", "f_include_infra", &includeInfra)
	a.own(fs, basic, "full", "", "f_full_summary", &full)
	a.own(fs, advanced, "aws-account-id", "", "f_aws_account", &aws.account)
	a.own(fs, advanced, "aws-region", "", "f_aws_region", &aws.region)
	a.own(fs, advanced, "aws-product-arn", "", "f_aws_product", &aws.product)
	a.own(fs, advanced, "scenarios-dir", "", "f_scenarios_dir", dirsVar{&dirs})
	return c
}

func scenarioArgs(dirs []string) []string {
	var out []string
	for _, d := range dirs {
		out = append(out, "--scenarios", d)
	}
	return out
}

func (a *app) reportOutput(w io.Writer, format, path string, dirs []string, pf pathFilter, rec recIn, exc *excIn, color, full bool) error {
	shown := rec.shown
	only := pf.scenarios
	switch format {
	case "text":
		var chk chkIn
		if !pf.active() { // filtered: no posture check block
			chk = a.summaryChecks(filepath.Dir(path), rec.infra)
		}
		_, err := a.summary(w, summaryIn{report: path, snapshot: filepath.Join(filepath.Dir(path), snapshotFile), dirs: dirs, only: only, filter: pf, shown: shown, color: color, rec: rec, exc: exc, chk: chk,
			short: !full && !pf.active() && rec.criterion == ""})
		return err
	default: // json
		if len(only) == 0 {
			return toolFailed(a.runTool(&toolRun{tool: engineTool, args: []string{"results", "--report", path}, stdout: w}), engineRun)
		}
		rep, err := a.readReport(path)
		if err != nil {
			return err
		}
		ref := ""
		for _, row := range rep.Results {
			if strings.EqualFold(row.ID, only[0]) || row.Ref == only[0] {
				ref = row.Ref
			}
		}
		if ref == "" {
			return withHints(runtimeErr(errors.New(a.tf("e_scenario_none", only[0]))), a.hint("h_report_text", shown))
		}
		return toolFailed(a.runTool(&toolRun{tool: engineTool, args: []string{"results", "--report", path, "--definition", ref}, stdout: w}), engineRun)
	}
}

func matchAny(id string, only []string) bool {
	for _, o := range only {
		if strings.EqualFold(id, o) {
			return true
		}
	}
	return false
}

// htmlStats is what `scenario-engine html` reports.
type htmlStats struct {
	Paths       int  `json:"paths"`
	Connections int  `json:"connections"`
	Nodes       int  `json:"nodes"`
	ObjectNames bool `json:"object_names"`
}

// writeHTML runs `scenario-engine html`: report.html from the report and,
// for object names, the snapshot it was computed from.
func (a *app) writeHTML(reportPath, snapshotPath string, dirs []string, out string, only []string, checksPath string) (htmlStats, error) {
	st := htmlStats{}
	args := []string{"html", "--report", reportPath, "--out", out}
	if snapshotPath != "" && exists(snapshotPath) {
		args = append(args, "--snapshot", snapshotPath)
	}
	if checksPath != "" {
		args = append(args, "--checks", checksPath) // the posture check chapter
	}
	for _, id := range only {
		args = append(args, "--definition", id)
	}
	res, err := a.engine(append(args, scenarioArgs(dirs)...)...)
	if err != nil {
		return st, toolFailed(err, engineRun)
	}
	if err := json.Unmarshal(res, &st); err != nil {
		return st, runtimeErr(fmt.Errorf("%s html: %v", engineTool, err))
	}
	if !st.ObjectNames {
		fmt.Fprintln(a.stderr, a.t("e_html_no_snap"))
	}
	return st, nil
}

// writeAtomic writes data through a temporary file in the same directory.
func writeAtomic(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".kubeseek-*")
	if err != nil {
		return err
	}
	_, werr := tmp.Write(data)
	if err := errors.Join(werr, tmp.Close()); err != nil {
		os.Remove(tmp.Name())
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		os.Remove(tmp.Name())
		return err
	}
	return nil
}
