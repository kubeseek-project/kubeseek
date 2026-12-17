package main

import (
	"bytes"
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

	"github.com/kubeseek-project/kubeseek/contracts/checks"
	"github.com/kubeseek-project/kubeseek/contracts/exceptions"
	"github.com/spf13/cobra"
)

// kubeseek checks [DIR] [ID] (cli-design 3-12, 3): the posture checks of a
// scan, as a list, one check, a framework's controls, CSV or the file.

// checkID is the shape of a check id: words joined by dots.
var checkID = regexp.MustCompile(`^[a-z0-9-]+(\.[a-z0-9-]+)+$`)

type chkFlags struct {
	result, group, level, severity []string
	namespace, framework           string
	includeInfra, run              bool
	excludeInfra                   bool // --exclude-infra: csv, ocsf, asff
	format, output                 string
	exceptions                     string // --exceptions FILE
	customChecks                   []string
	aws                            asffTarget
}

// filtered: a list filter is given.
func (o *chkFlags) filtered() bool { return len(o.result) > 0 || o.narrowed() }

// narrowed: a filter that leaves out checks or objects, so the counts are
// made again (--result only picks the rows shown).
func (o *chkFlags) narrowed() bool {
	return len(o.group) > 0 || len(o.level) > 0 || len(o.severity) > 0 || o.namespace != ""
}

var resultValues = map[string]string{"fail": checks.Fail, "unknown": checks.Unknown, "pass": checks.Pass, "na": checks.NotApplicable, "accepted": resAccepted}

func (a *app) checksCmd() *cobra.Command {
	o := &chkFlags{format: "text"}
	c := &cobra.Command{
		Use:     "checks [DIR] [ID]",
		Short:   a.t("checks_short"),
		Long:    a.t("checks_long"),
		Args:    cobra.MaximumNArgs(2),
		Example: a.t("ex_checks"),
		RunE: func(c *cobra.Command, args []string) error {
			return a.checks(o, args)
		},
	}
	fs := c.Flags()
	a.own(fs, basic, "result", "", "f_checks_result", &o.result)
	a.own(fs, basic, "group", "", "f_checks_group", &o.group)
	a.own(fs, basic, "level", "", "f_checks_level", &o.level)
	a.own(fs, basic, "namespace", "n", "f_checks_namespace", &o.namespace)
	a.own(fs, basic, "severity", "", "f_checks_severity", &o.severity)
	a.own(fs, basic, "framework", "", "f_checks_framework", &o.framework)
	a.own(fs, basic, "format", "", "f_format_checks", &o.format)
	a.own(fs, basic, "output", "o", "f_output_plain", &o.output)
	a.own(fs, basic, "exceptions", "", "f_checks_exceptions", &o.exceptions)
	a.own(fs, advanced, "aws-account-id", "", "f_aws_account", &o.aws.account)
	a.own(fs, advanced, "aws-region", "", "f_aws_region", &o.aws.region)
	a.own(fs, advanced, "aws-product-arn", "", "f_aws_product", &o.aws.product)
	a.own(fs, advanced, "include-infra", "", "f_checks_include_infra", &o.includeInfra)
	a.own(fs, advanced, "exclude-infra", "", "f_checks_exclude_infra", &o.excludeInfra)
	a.own(fs, advanced, "run", "", "f_checks_run", &o.run)
	a.own(fs, advanced, "custom-checks", "", "f_custom_checks", dirsVar{&o.customChecks})
	return c
}

// lowerAll lower-cases values and checks them against allowed (nil: any).
func (a *app) lowerAll(flag string, vs []string, allowed []string) ([]string, error) {
	var out []string
	for _, v := range vs {
		v = strings.ToLower(strings.TrimSpace(v))
		if v == "" {
			continue
		}
		if allowed != nil && !contains(allowed, v) {
			return nil, withHints(usageErr(errors.New(a.tf("e_flag_value", flag, v))), a.hint("h_values", strings.Join(allowed, ", ")))
		}
		out = append(out, v)
	}
	return out, nil
}

func (a *app) checks(o *chkFlags, args []string) error {
	switch o.format {
	case "text", "json", "csv", "ocsf", "asff":
	default:
		return withHints(usageErr(errors.New(a.tf("e_format", o.format))), a.hint("h_values", "text, json, csv, ocsf, asff"))
	}
	if len(o.customChecks) > 0 && !o.run {
		return usageErr(errors.New(a.t("e_custom_checks_no_run")))
	}
	if o.format != "asff" && !o.aws.empty() {
		return usageErr(errors.New(a.tf("e_flag_format", "--aws-*", o.format)))
	}
	if o.excludeInfra && o.format != "csv" && o.format != "ocsf" && o.format != "asff" {
		return usageErr(errors.New(a.tf("e_flag_format", "--exclude-infra", o.format)))
	}
	var err error
	if o.result, err = a.lowerAll("--result", o.result, []string{"fail", "unknown", "pass", "na", "accepted", "all"}); err != nil {
		return err
	}
	if o.level, err = a.lowerAll("--level", o.level, []string{"baseline", "restricted"}); err != nil {
		return err
	}
	if o.severity, err = a.lowerAll("--severity", o.severity, severities); err != nil {
		return err
	}
	if o.group, err = a.lowerAll("--group", o.group, nil); err != nil {
		return err
	}
	o.framework = strings.ToLower(o.framework)
	if o.framework != "" && !contains(checkFrameworks, o.framework) {
		return withHints(usageErr(errors.New(a.tf("e_flag_value", "--framework", o.framework))), a.hint("h_values", strings.Join(checkFrameworks, ", ")))
	}
	filtered := o.filtered()

	// DIR and ID: one argument is a directory when it exists, else an id
	dir, id := "", ""
	switch len(args) {
	case 2:
		dir, id = args[0], args[1]
	case 1:
		switch {
		case exists(args[0]):
			dir = args[0]
		case checkID.MatchString(strings.ToLower(args[0])):
			id = args[0]
		default:
			return withHints(usageErr(errors.New(a.tf("e_checks_arg", args[0]))), a.hint("h_help", "kubeseek checks"))
		}
	}
	switch {
	case o.format == "json" && (filtered || id != "" || o.framework != "" || o.exceptions != ""):
		return usageErr(errors.New(a.t("e_checks_json_filter")))
	case o.framework != "" && (filtered || id != ""):
		return usageErr(errors.New(a.t("e_framework_with")))
	case o.framework != "" && o.format != "text":
		return usageErr(errors.New(a.tf("e_flag_format", "--framework", o.format)))
	case id != "" && (o.format == "csv" || o.format == "ocsf" || o.format == "asff"):
		return usageErr(errors.New(a.tf("e_flag_format", "ID", o.format)))
	}
	if dir == "" {
		d, ok := a.lastDir, a.lastDir != ""
		if !ok {
			d, ok = latestResult()
		}
		if !ok {
			return withHints(usageErr(errors.New(a.tf("e_report_none", resultsBase))), a.hint("h_scan"))
		}
		fmt.Fprintln(a.stderr, a.tf("report_using", d))
		dir = d
	}
	st, err := os.Stat(dir)
	if err != nil {
		return withHints(runtimeErr(errors.New(a.tf("e_no_path", dir))), a.hint("h_results_dirs", resultsBase))
	}
	if !st.IsDir() { // checks.json or report.json of a results directory
		dir = filepath.Dir(dir)
	}
	if !exists(filepath.Join(dir, reportFile)) {
		h := a.hint("h_scan")
		if exists(filepath.Join(dir, snapshotFile)) {
			h = a.hint("h_analyze", dir)
		}
		return withHints(runtimeErr(errors.New(a.tf("e_no_report", dir))), h)
	}
	if o.run {
		if err := a.addChecks(dir, o.customChecks); err != nil {
			return err
		}
	}
	v, err := a.loadChecks(dir)
	if errors.Is(err, errNoChecks) {
		err = runtimeErr(errors.New(a.tf("e_no_checks", dir)))
		if exists(filepath.Join(dir, snapshotFile)) {
			withHints(err, a.hint("h_checks_run", dir))
		}
		return err
	}
	if err != nil {
		return runtimeErr(err)
	}
	// exceptions: --exceptions, else the copy scan kept in the directory
	if o.format != "json" {
		file := o.exceptions
		if file == "" && exists(filepath.Join(dir, exceptionsFile)) {
			file = filepath.Join(dir, exceptionsFile)
		}
		if file != "" {
			x, err := a.parseExceptions(file)
			if err != nil {
				return err
			}
			if err := a.resolveCheckExc(x, exceptions.NamesOf(v.res)); err != nil {
				return err
			}
			a.accept(v, x, snapshotCluster(dir))
		}
	}
	if o.format == "asff" { // asked only once the results read
		if o.aws, err = a.resolveASFF(o.aws); err != nil {
			return err
		}
	}

	toFile := o.output != "" && o.output != "-"
	color := a.color && !toFile
	var buf bytes.Buffer
	switch {
	case o.format == "json":
		buf.Write(v.raw) // the engine's file as it is
	case id != "":
		if err := a.checkDetail(&buf, v, dir, id, o.includeInfra, color); err != nil {
			return err
		}
	case o.framework != "":
		if err := a.frameworkView(&buf, v, o.framework, color); err != nil {
			return err
		}
	default:
		rows, nsCluster := a.filterRows(v, o)
		if o.format == "ocsf" || o.format == "asff" {
			if err := a.checksExport(&buf, o.format, dir, v, rows, o.result, o.excludeInfra, o.aws); err != nil {
				return runtimeErr(err)
			}
		} else if o.format == "csv" {
			if toFile {
				buf.WriteString("\uFEFF")
			}
			a.checksCSV(&buf, v, rows, o.result, o.excludeInfra)
		} else {
			a.checksList(&buf, v, dir, o, rows, nsCluster, color)
		}
	}
	if o.format == "asff" { // split into files of 100 for BatchImportFindings
		return runtimeErr(a.asffOut(o.output, buf.Bytes(), o.aws.region))
	}
	if !toFile {
		_, err := a.stdout.Write(buf.Bytes())
		return runtimeErr(err)
	}
	return runtimeErr(writeAtomic(o.output, buf.Bytes()))
}

// addChecks is checks DIR --run: the checks of a result made without them,
// from its own snapshot and report; the paths are not evaluated again.
func (a *app) addChecks(dir string, customChecks []string) error {
	if exists(filepath.Join(dir, checksFile)) {
		return usageErr(errors.New(a.tf("e_checks_exist", dir)))
	}
	snapshot := filepath.Join(dir, snapshotFile)
	if !exists(snapshot) {
		return withHints(runtimeErr(errors.New(a.tf("e_no_snapshot", dir))), a.hint("h_collect", dir))
	}
	supplement := ""
	if p := filepath.Join(dir, supplementFile); exists(p) {
		supplement = p
	}
	start := time.Now()
	out := filepath.Join(dir, checksFile)
	err := a.runTool(&toolRun{tool: engineTool, args: checkArgs(snapshot, supplement, filepath.Join(dir, reportFile), out, customChecks)})
	if err != nil {
		var te *toolError
		if a.ctx.Err() == nil && errors.As(err, &te) && te.code == 2 {
			return usageErr(errors.New(te.msg))
		}
		return toolFailed(err, nil)
	}
	if _, err := readChecks(out); err != nil {
		os.Remove(out)
		return runtimeErr(fmt.Errorf("%s: %v", out, err))
	}
	fmt.Fprintln(a.stderr, a.tf("chk_run_done", dir, fmtDur(time.Since(start))))
	return nil
}

// ---- filters ----

// filterRows applies the list filters. --namespace keeps the objects of
// that namespace (and the Namespace of that name) and decides the check's
// result again from them by the contract's rule; a check whose objects are
// all cluster-scoped is left out and counted in nsCluster.
func (a *app) filterRows(v *chkView, o *chkFlags) (rows []*chkRow, nsCluster int) {
	for i := range v.res.Checks {
		c := &v.res.Checks[i]
		if len(o.group) > 0 && !contains(o.group, strings.ToLower(c.Group)) {
			continue
		}
		if len(o.level) > 0 && (c.Level == nil || !contains(o.level, strings.ToLower(*c.Level))) {
			continue
		}
		if len(o.severity) > 0 && !contains(o.severity, strings.ToLower(c.Severity)) {
			continue
		}
		objs, result := c.Objects, c.Result
		if o.namespace != "" && len(c.Objects) > 0 {
			var kept []checks.Object
			namespaced := false
			for _, ob := range c.Objects {
				if ob.Namespace != nil || ob.Kind == "Namespace" {
					namespaced = true
				}
				if ob.Namespace != nil && *ob.Namespace == o.namespace || ob.Kind == "Namespace" && ob.Name == o.namespace {
					kept = append(kept, ob)
				}
			}
			if !namespaced {
				nsCluster++
				continue
			}
			r, ok := checks.CheckResult(kept)
			// every listed object passes, yet the engine could not list every target
			targetsUnknown := c.Result == checks.Unknown && c.Counts.Fail == 0 && c.Counts.Unknown == 0
			switch {
			case targetsUnknown && (!ok || r == checks.Pass):
				r = checks.Unknown
			case !ok:
				r = checks.NotApplicable
			}
			objs, result = kept, r
		}
		rows = append(rows, rowOf(c, objs, result, o.includeInfra, v))
	}
	sortRows(rows)
	return rows, nsCluster
}

// wanted: the rows --result shows (default fail and unknown).
func wanted(rows []*chkRow, results []string) (shown []*chkRow, hiddenPass, hiddenNA, hiddenAcc int) {
	want := map[string]bool{checks.Fail: true, checks.Unknown: true}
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
	for _, r := range rows {
		if want[r.shown()] {
			shown = append(shown, r)
			continue
		}
		if len(results) == 0 {
			switch r.shown() {
			case checks.Pass:
				hiddenPass++
			case checks.NotApplicable:
				hiddenNA++
			case resAccepted:
				hiddenAcc++
			}
		}
	}
	return shown, hiddenPass, hiddenNA, hiddenAcc
}

// ---- list ----

func (a *app) checksList(w io.Writer, v *chkView, dir string, o *chkFlags, rows []*chkRow, nsCluster int, color bool) {
	c := func(code, s string) string { return paint(color, code, s) }
	pss := "—"
	if v.res.PSSVersion != nil {
		pss = *v.res.PSSVersion
	}
	fmt.Fprintln(w, c(cBold, a.tf("chk_head", dir, pss, len(v.res.Checks))))
	if conds := a.filterConds(v, o); conds != "" {
		fmt.Fprintln(w, c(cDim, a.tf("chk_filtered", conds)))
	}
	byCheck, byObject, na := tally(rows)
	if !o.narrowed() {
		byCheck, byObject = exceptions.Tallies(v.res, v.exc) // the server's count
	}
	counts := a.tf("chk_counts", byCheck.Fail, byCheck.Unknown, byCheck.Pass, na)
	if byCheck.Accepted > 0 {
		counts += " " + a.tf("chk_accepted", byCheck.Accepted)
	}
	fmt.Fprintln(w, counts)
	rate := &table{}
	rate.add(a.rateLine(byCheck), c(cDim, a.t("chk_by_checks")))
	rate.add(a.rateLine(byObject), c(cDim, a.t("chk_by_objects")))
	rate.print(w, "")
	fmt.Fprintln(w)

	shown, hidPass, hidNA, hidAcc := wanted(rows, o.result)
	tb := &table{right: map[int]bool{3: true}}
	tb.add(c(cDim, "ID"), c(cDim, a.t("col_severity")), c(cDim, a.t("col_result")), c(cDim, a.t("col_objects")), c(cDim, a.t("col_path")), c(cDim, a.t("col_check")))
	infraObjs, infraChecks := 0, 0
	for _, r := range rows {
		if r.infraFail > 0 {
			infraObjs += r.infraFail
			infraChecks++
		}
	}
	for _, r := range shown {
		objs := "—"
		if r.result != checks.Unknown && r.result != checks.NotApplicable {
			total := len(r.objects)
			if !o.includeInfra {
				for _, ob := range r.objects {
					if ob.Infrastructure != nil {
						total--
					}
				}
			}
			objs = fmt.Sprintf("%d/%d", r.failShown, total)
		}
		path := ""
		if r.hasPath {
			path = c(cRed, a.t("chk_path_tag"))
		}
		name := a.title(r.c)
		reason := r.c.Reason
		if r.result != r.c.Result {
			reason = nil // decided again by --namespace
		}
		if why := a.reasonLabel(v, reason); why != "" {
			name += "  " + c(cDim, "("+why+")")
		}
		if r.infraFail > 0 && !o.includeInfra {
			name += "  " + c(cDim, a.tf("chk_infra_n", r.infraFail))
		}
		if r.accepted > 0 && r.shown() != resAccepted {
			name += "  " + c(cDim, a.tf("chk_accepted_n", r.accepted))
		}
		tb.add(r.c.ID, c(sevColor(r.c.Severity), a.sevLabel(r.c.Severity)), c(resultColor(r.shown()), resultMark(r.shown()))+" "+a.resultLabel(r.shown()), objs, path, name)
	}
	if len(shown) > 0 {
		tb.print(w, "")
	} else {
		fmt.Fprintln(w, c(cGreen, a.t("chk_none_shown")))
	}
	if hidPass+hidNA > 0 {
		fmt.Fprintln(w, c(cDim, a.tf("chk_hidden", hidPass, hidNA)))
	}
	if hidAcc > 0 {
		fmt.Fprintln(w, c(cDim, a.tf("chk_hidden_acc", hidAcc)))
	}
	for _, n := range a.excNotes(v) {
		fmt.Fprintln(w, c(cDim, n))
	}
	if infraObjs > 0 && !o.includeInfra {
		fmt.Fprintln(w, c(cDim, a.tf("chk_infra_left", infraObjs, infraChecks)))
	}
	if nsCluster > 0 {
		fmt.Fprintln(w, c(cDim, a.tf("chk_ns_cluster", nsCluster)))
	}
	if !v.paths && v.res.ReportSHA256 != nil {
		fmt.Fprintln(w, c(cDim, a.t("chk_paths_untrusted")))
	}
	if len(shown) > 0 {
		h := a.hint("chk_open", dir, shown[0].c.ID)
		fmt.Fprintln(w, h[0]+" "+c(cCyan, h[1]))
	}
}

// filterConds is the filter line of the list: "group rbac · namespace shop".
func (a *app) filterConds(v *chkView, o *chkFlags) string {
	var parts []string
	if len(o.group) > 0 {
		var names []string
		for _, g := range o.group {
			name := g
			if l, ok := v.res.Labels.Groups[g]; ok && l.Pick(a.lang) != "" {
				name = l.Pick(a.lang)
			}
			names = append(names, name)
		}
		parts = append(parts, a.tf("chk_cond_group", strings.Join(names, ", ")))
	}
	if len(o.level) > 0 {
		parts = append(parts, "PSS "+strings.Join(o.level, ", "))
	}
	if len(o.severity) > 0 {
		parts = append(parts, strings.ToUpper(strings.Join(o.severity, ", ")))
	}
	if o.namespace != "" {
		parts = append(parts, a.tf("chk_cond_ns", o.namespace))
	}
	if len(o.result) > 0 {
		parts = append(parts, a.tf("chk_cond_result", strings.Join(o.result, ", ")))
	}
	return strings.Join(parts, " · ")
}

// ---- one check ----

// findCheck finds a check by id or alias, case ignored.
func findCheck(res *checks.Results, id string) (c *checks.Check, alias bool) {
	for i := range res.Checks {
		if strings.EqualFold(res.Checks[i].ID, id) {
			return &res.Checks[i], false
		}
	}
	for i := range res.Checks {
		for _, al := range res.Checks[i].Aliases {
			if strings.EqualFold(al, id) {
				return &res.Checks[i], true
			}
		}
	}
	return nil, false
}

func objName(o checks.Object) string {
	if o.Namespace != nil && *o.Namespace != "" {
		return o.Kind + " " + *o.Namespace + "/" + o.Name
	}
	return o.Kind + " " + o.Name
}

func (a *app) basisLabel(b checks.Basis) string {
	src := map[string]string{"pss": "PSS", "nsa-cisa": "NSA/CISA", "custom": a.t("chk_basis_custom")}[b.Source]
	if src == "" {
		src = strings.ToUpper(b.Source)
	}
	name := b.Control
	if name == "" {
		name = b.Section
	}
	if name == "" {
		return src
	}
	return src + ` "` + name + `"`
}

// evidenceValue is what the engine read: the value, or why there is none.
func (a *app) evidenceValue(e checks.Evidence) string {
	switch e.ValueState {
	case checks.Withheld:
		return a.t("chk_val_withheld")
	case checks.NotCollected:
		return a.t("chk_val_not_collected")
	case checks.Absent:
		return a.t("chk_val_absent")
	}
	if s, ok := e.Observed.(string); ok {
		return s
	}
	b, _ := json.Marshal(e.Observed)
	return string(b)
}

func (a *app) evidenceLine(e checks.Evidence) string {
	line := e.Field + " = " + a.evidenceValue(e)
	if e.Container != nil && *e.Container != "" {
		line = *e.Container + "  " + line
	}
	return line
}

// related is the mapping line of a check: framework titles from the result,
// with control titles when the result has them.
func (a *app) related(v *chkView, c *checks.Check) string {
	var parts []string
	for _, fid := range checkFrameworks {
		ids := c.Mappings[fid]
		if len(ids) == 0 {
			continue
		}
		name := strings.ToUpper(fid)
		titles := map[string]string{}
		for _, f := range v.res.Frameworks {
			if f.ID != fid {
				continue
			}
			if t := f.Title.Pick(a.lang); t != "" {
				name = t
			}
			for _, ctl := range f.Controls {
				titles[ctl.ID] = ctl.Title.Pick(a.lang)
			}
		}
		var cs []string
		for _, id := range ids {
			if t := titles[id]; t != "" {
				cs = append(cs, id+" "+t)
			} else {
				cs = append(cs, id)
			}
		}
		parts = append(parts, name+" "+strings.Join(cs, ", "))
	}
	return strings.Join(parts, " · ")
}

func (a *app) checkDetail(w io.Writer, v *chkView, dir, id string, includeInfra, color bool) error {
	c := func(code, s string) string { return paint(color, code, s) }
	ck, alias := findCheck(v.res, id)
	if ck == nil {
		err := usageErr(errors.New(a.tf("e_unknown_check", id, dir)))
		best, bestD := "", 4
		for _, x := range v.res.Checks {
			if d := editDistance(strings.ToLower(id), x.ID); d < bestD {
				best, bestD = x.ID, d
			}
		}
		if best != "" {
			withHints(err, a.hint("h_did_you_mean", "kubeseek checks "+dir+" "+best))
		}
		return withHints(err, a.hint("h_checks", dir))
	}
	if alias {
		fmt.Fprintln(a.stderr, a.tf("chk_alias", id, ck.ID))
	}
	r := rowOf(ck, ck.Objects, ck.Result, includeInfra, v)
	total := len(ck.Objects)

	fmt.Fprintln(w, c(cBold, ck.ID)+"  "+c(cBold, a.title(ck)))
	meta := []string{a.tf("chk_sev", strings.ToUpper(ck.Severity))}
	if ck.Level != nil {
		meta = append(meta, a.t("chk_level_"+*ck.Level))
	}
	if g, ok := v.res.Labels.Groups[ck.Group]; ok && g.Pick(a.lang) != "" {
		meta = append(meta, g.Pick(a.lang))
	}
	res := c(resultColor(r.shown()), a.resultLabel(r.shown()))
	if ck.Result == checks.Fail {
		res += " (" + a.tf("chk_objs_of", ck.Counts.Fail, total) + ")"
	}
	if r.accepted > 0 && r.shown() != resAccepted {
		res += " " + a.tf("chk_accepted_n", r.accepted)
	}
	meta = append(meta, a.tf("chk_result_is", res))
	fmt.Fprintln(w, strings.Join(meta, " · "))
	if why := a.reasonLabel(v, ck.Reason); why != "" {
		fmt.Fprintln(w, a.tf("chk_why", why))
	}
	var basis []string
	for _, b := range ck.Basis {
		basis = append(basis, a.basisLabel(b))
	}
	fmt.Fprintln(w, a.t("chk_basis")+": "+strings.Join(basis, " · "))
	if rel := a.related(v, ck); rel != "" {
		fmt.Fprintln(w, a.t("chk_related")+": "+rel)
	}
	if d := ck.Description.Pick(a.lang); d != "" {
		fmt.Fprintln(w)
		fmt.Fprintln(w, c(cBold, a.t("chk_what")))
		indented(w, d)
	}

	var fail, infra, unknown []checks.Object
	for _, ob := range ck.Objects {
		switch {
		case ob.Result == checks.Fail && ob.Infrastructure != nil && !includeInfra:
			infra = append(infra, ob)
		case ob.Result == checks.Fail:
			fail = append(fail, ob)
		case ob.Result == checks.Unknown:
			unknown = append(unknown, ob)
		}
	}
	firstPath := ""
	writeObjs := func(objs []checks.Object, limit int) {
		sort.SliceStable(objs, func(i, j int) bool {
			x, y := len(v.acceptedBy(ck.ID, objs[i].UID)) > 0, len(v.acceptedBy(ck.ID, objs[j].UID)) > 0
			if x != y {
				return y // the accepted ones last
			}
			p, q := v.paths && len(objs[i].Paths) > 0, v.paths && len(objs[j].Paths) > 0
			if p != q {
				return p
			}
			return podsFail(objs[i]) > podsFail(objs[j])
		})
		tb := &table{}
		var evidence [][]string
		for i, ob := range objs {
			if i == limit {
				break
			}
			pods := ""
			switch {
			case ob.FromTemplate:
				pods = a.t("chk_template")
			case ob.Pods != nil:
				pods = a.tf("chk_pods", ob.Pods.Total, ob.Pods.Fail)
			}
			paths := ""
			if v.paths && len(ob.Paths) > 0 {
				ids := ob.Paths
				more := ""
				if len(ids) > 3 {
					more = " " + a.tf("sum_more_ids", len(ids)-3)
					ids = ids[:3]
				}
				paths = c(cRed, a.t("chk_path_tag")) + " " + strings.Join(ids, " ") + more
				if firstPath == "" {
					firstPath = ob.Paths[0]
				}
			}
			name := objName(ob)
			if ob.Infrastructure != nil && includeInfra {
				name += " " + c(cDim, a.t("chk_infra_tag"))
			}
			if acc := v.acceptedBy(ck.ID, ob.UID); len(acc) > 0 {
				paths = c(cDim, a.tf("chk_exc", a.excUntil(v.x, acc)))
			}
			tb.add(name, c(cDim, pods), paths)
			var ev []string
			for k, e := range ob.Evidence {
				if k == 4 {
					break
				}
				ev = append(ev, a.evidenceLine(e))
			}
			evidence = append(evidence, ev)
		}
		for i, l := range tb.lines() {
			fmt.Fprintln(w, "  "+l)
			for _, e := range evidence[i] {
				fmt.Fprintln(w, "    "+c(cDim, e))
			}
		}
		if len(objs) > limit {
			fmt.Fprintln(w, "  "+c(cDim, a.tf("chk_more_objs", len(objs)-limit)))
		}
	}
	if len(fail) > 0 {
		fmt.Fprintln(w)
		fmt.Fprintln(w, c(cBold, a.tf("chk_failed_objs", len(fail))))
		writeObjs(fail, 20)
	}
	if len(infra) > 0 {
		fmt.Fprintln(w)
		fmt.Fprintln(w, c(cBold, a.tf("chk_infra_head", len(infra))))
		writeObjs(infra, 5)
	}
	if len(unknown) > 0 {
		fmt.Fprintln(w)
		fmt.Fprintln(w, c(cBold, a.tf("chk_unknown_objs", len(unknown))))
		byWhy := map[string]int{}
		var whys []string
		for _, ob := range unknown {
			l := a.reasonLabel(v, ob.Reason)
			if byWhy[l] == 0 {
				whys = append(whys, l)
			}
			byWhy[l]++
		}
		tb := &table{}
		for _, l := range whys {
			tb.add(c(cYellow, l), c(cDim, a.tf("chk_objects_n", byWhy[l])))
		}
		tb.print(w, "  ")
		for i, ob := range unknown {
			if i == 5 {
				fmt.Fprintln(w, "  "+c(cDim, a.tf("chk_more_objs", len(unknown)-5)))
				break
			}
			fmt.Fprintln(w, "    "+objName(ob))
		}
	}
	if r.counts.Pass > 0 {
		fmt.Fprintln(w)
		fmt.Fprintln(w, a.tf("chk_passed_objs", r.counts.Pass))
	}
	if fix := ck.Remediation.Pick(a.lang); fix != "" {
		fmt.Fprintln(w)
		fmt.Fprintln(w, c(cBold, a.t("chk_fix")))
		indented(w, fix)
	}
	if firstPath != "" {
		fmt.Fprintln(w)
		fmt.Fprintln(w, c(cBold, a.t("sum_next")))
		tb := &table{}
		tb.add(a.t("sum_next_path"), c(cCyan, "kubeseek report "+dir+" --path "+firstPath))
		tb.print(w, "  ")
	}
	return nil
}

func podsFail(o checks.Object) int {
	if o.Pods == nil {
		return 0
	}
	return o.Pods.Fail
}

func indented(w io.Writer, s string) {
	for _, l := range strings.Split(strings.TrimRight(s, "\n"), "\n") {
		fmt.Fprintln(w, strings.TrimRight("  "+l, " "))
	}
}

// ---- a framework's controls ----

// frameworkView shows the control results the engine decided, as they are:
// kubeseek does not count the mappings again.
func (a *app) frameworkView(w io.Writer, v *chkView, fid string, color bool) error {
	c := func(code, s string) string { return paint(color, code, s) }
	var f *checks.Framework
	for i := range v.res.Frameworks {
		if v.res.Frameworks[i].ID == fid {
			f = &v.res.Frameworks[i]
		}
	}
	if f == nil {
		return runtimeErr(errors.New(a.tf("e_no_framework", strings.ToUpper(fid))))
	}
	name := f.Title.Pick(a.lang)
	if name == "" {
		name = strings.ToUpper(fid)
	}
	fmt.Fprintln(w, c(cBold, a.tf("chk_fw_head", name))+"  "+c(cDim, f.Version))
	fmt.Fprintln(w, c(cYellow, a.t("chk_fw_note")))
	if v.exc != nil {
		fmt.Fprintln(w, c(cDim, a.t("chk_fw_no_exc")))
	}
	s := f.Summary
	fmt.Fprintln(w, a.tf("chk_counts", s.Fail, s.Unknown, s.Pass, s.NotApplicable))
	fmt.Fprintln(w, a.rateLine(exceptions.Tally{Pass: s.Pass, Fail: s.Fail, Unknown: s.Unknown}))
	fmt.Fprintln(w)
	order := map[string]int{checks.Fail: 0, checks.Unknown: 1, checks.Pass: 2, checks.NotApplicable: 3}
	var ctls []checks.Control
	for _, ctl := range f.Controls {
		if ctl.Result != checks.NotAssessed {
			ctls = append(ctls, ctl)
		}
	}
	sort.SliceStable(ctls, func(i, j int) bool { return order[ctls[i].Result] < order[ctls[j].Result] })
	tb := &table{}
	tb.add(c(cDim, "ID"), c(cDim, a.t("col_result")), c(cDim, a.t("col_control")), c(cDim, a.t("col_checks")))
	for _, ctl := range ctls {
		tb.add(ctl.ID, c(resultColor(ctl.Result), a.resultLabel(ctl.Result)), ctl.Title.Pick(a.lang), strings.Join(ctl.Checks, ", "))
	}
	tb.print(w, "")
	if s.NotAssessed > 0 {
		fmt.Fprintln(w)
		fmt.Fprintln(w, c(cDim, a.tf("chk_fw_untested", s.NotAssessed)))
	}
	return nil
}

// ---- csv ----

// checksCSV is one row per check and object (cli-design 3-12, 4); a check
// without objects is one row with the object cells empty.
// checksCSV writes the rows' objects --result picks (as the standard
// findings: default failing, accepted and unknown); a check without
// objects is one row when its result is picked. exclInfra (--exclude-infra)
// leaves out the objects of node infrastructure components, whatever their
// result; the check_result cell stays the engine's.
func (a *app) checksCSV(w io.Writer, v *chkView, rows []*chkRow, results []string, exclInfra bool) {
	want := exportResults(results)
	withExc := v.exc != nil
	head := []string{"check", "title", "group", "level", "severity", "check_result", "kind", "namespace", "name", "object_result",
		"pods_total", "pods_fail", "from_template", "evidence", "reason", "paths", "basis", "isms_p", "nist_800_53"}
	if withExc {
		head = append(head, "exception")
	}
	out := [][]string{head}
	order := map[string]int{checks.Fail: 0, checks.Unknown: 1, resAccepted: 2, checks.Pass: 3}
	for _, r := range rows {
		ck := r.c
		level := ""
		if ck.Level != nil {
			level = *ck.Level
		}
		var basis []string
		for _, b := range ck.Basis {
			basis = append(basis, a.basisLabel(b))
		}
		base := []string{ck.ID, a.title(ck), ck.Group, level, strings.ToUpper(ck.Severity), r.shown()}
		tail := func(reason *string, paths []string) []string {
			ps := ""
			if v.paths {
				ps = strings.Join(paths, " ")
			}
			why := ""
			if reason != nil {
				why = *reason
			}
			return []string{why, ps, strings.Join(basis, "; "), strings.Join(ck.Mappings["isms-p"], "; "), strings.Join(ck.Mappings["nist-800-53"], "; ")}
		}
		if len(r.objects) == 0 {
			if !want[r.shown()] {
				continue
			}
			row := append(append(append([]string{}, base...), "", "", "", "", "", "", "", ""), tail(ck.Reason, nil)...)
			if withExc {
				row = append(row, "")
			}
			out = append(out, row)
			continue
		}
		var objs []checks.Object
		for _, ob := range r.objects {
			res := ob.Result
			if res == checks.Fail && len(v.acceptedBy(ck.ID, ob.UID)) > 0 {
				res = resAccepted
			}
			if want[res] && !(exclInfra && ob.Infrastructure != nil) {
				objs = append(objs, ob)
			}
		}
		sort.SliceStable(objs, func(i, j int) bool {
			p, q := objs[i], objs[j]
			rank := func(o checks.Object) int {
				if o.Result == checks.Fail && len(v.acceptedBy(ck.ID, o.UID)) > 0 {
					return order[resAccepted]
				}
				return order[o.Result]
			}
			if rank(p) != rank(q) {
				return rank(p) < rank(q)
			}
			return objName(p) < objName(q)
		})
		for _, ob := range objs {
			ns, total, failN := "", "", ""
			if ob.Namespace != nil {
				ns = *ob.Namespace
			}
			if ob.Pods != nil {
				total, failN = fmt.Sprint(ob.Pods.Total), fmt.Sprint(ob.Pods.Fail)
			}
			var ev []string
			for _, e := range ob.Evidence {
				l := e.Field + "=" + a.evidenceValue(e)
				if e.Container != nil && *e.Container != "" {
					l = *e.Container + ":" + l
				}
				ev = append(ev, l)
			}
			row := append(append([]string{}, base...), ob.Kind, ns, ob.Name, ob.Result, total, failN, fmt.Sprint(ob.FromTemplate), strings.Join(ev, "; "))
			row = append(row, tail(ob.Reason, ob.Paths)...)
			if withExc {
				cell := ""
				if acc := v.acceptedBy(ck.ID, ob.UID); len(acc) > 0 {
					cell = string(exceptions.Accepted) + ": " + strings.Join(acc, ", ")
				}
				row = append(row, cell)
			}
			out = append(out, row)
		}
	}
	var b strings.Builder
	for _, row := range out {
		for j, cell := range row {
			if j > 0 {
				b.WriteByte(',')
			}
			b.WriteString(csvCell(cell))
		}
		b.WriteString("\r\n")
	}
	io.WriteString(w, b.String())
}
