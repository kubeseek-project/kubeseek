package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// The results directory: every step writes fixed names into it.
const (
	snapshotFile      = "snapshot.json"
	supplementFile    = "supplement.json"
	awsSupplementFile = "aws-supplement.json"
	probesFile        = "admission-probes.json"
	reportFile        = "report.json"
	htmlFile          = "report.html"
	resultsBase       = "kubeseek-results"
)

// awsFlags configure optional read-only AWS EKS supplement collection.
type awsFlags struct {
	aws      bool   // --aws
	cluster  string // --aws-cluster
	region   string // --aws-region
	profile  string // --aws-profile
	inputDir string // --aws-input-dir (offline saved AWS CLI JSON dir)
}

func (w *awsFlags) enabled() bool {
	return w.aws || w.cluster != "" || w.region != "" || w.profile != "" || w.inputDir != ""
}

func (a *app) addAWSCollectFlags(fs *pflag.FlagSet, w *awsFlags) {
	a.own(fs, advanced, "aws", "", "f_aws", &w.aws)
	a.own(fs, advanced, "aws-cluster", "", "f_aws_cluster", &w.cluster)
	a.own(fs, advanced, "aws-region", "", "f_aws_collect_region", &w.region)
	a.own(fs, advanced, "aws-profile", "", "f_aws_profile", &w.profile)
	a.own(fs, advanced, "aws-input-dir", "", "f_aws_input_dir", &w.inputDir)
}

// evalFlags are the kubeseek-only options of scan.
type evalFlags struct {
	output                   string
	scenarios                []string
	html, failOnPaths, probe bool
	progressJSON             bool
	criteria, criterion      string // user criteria file; the criterion shown
	noRecommend              bool
	includeInfra             bool     // --include-infra
	exceptions               string   // risk acceptance file (--exceptions)
	exc                      *excIn   // read by preflight
	noChecks                 bool     // --no-checks
	failOnChecks             string   // --fail-on-checks LEVEL
	customChecks             []string // --custom-checks PATH
	awsSupplement            string   // --aws-supplement FILE
	full                     bool     // --full: the whole summary
	aws                      awsFlags
}

func (a *app) addEvalFlags(c *cobra.Command, o *evalFlags) {
	fs := c.Flags()
	a.own(fs, basic, "output", "o", "f_output_scan", &o.output)
	a.own(fs, basic, "scenario", "", "f_scenario", &o.scenarios)
	a.own(fs, basic, "html", "", "f_html", &o.html)
	a.own(fs, basic, "fail-on-paths", "", "f_fail_on_paths", &o.failOnPaths)
	a.own(fs, basic, "fail-on-checks", "", "f_fail_on_checks", &o.failOnChecks)
	a.own(fs, basic, "criterion", "", "f_criterion", &o.criterion)
	a.own(fs, basic, "exceptions", "", "f_exceptions", &o.exceptions)
	a.own(fs, basic, "full", "", "f_full_summary", &o.full)
	a.own(fs, advanced, "criteria", "", "f_criteria", &o.criteria)
	a.own(fs, advanced, "no-recommend", "", "f_no_recommend", &o.noRecommend)
	a.own(fs, advanced, "include-infra", "", "f_include_infra", &o.includeInfra)
	a.own(fs, advanced, "no-checks", "", "f_no_checks", &o.noChecks)
	a.own(fs, advanced, "custom-checks", "", "f_custom_checks", dirsVar{&o.customChecks})
	a.own(fs, advanced, "aws-supplement", "", "f_aws_supplement", &o.awsSupplement)
	a.own(fs, hidden, "progress-json", "", "f_progress_json", &o.progressJSON)
	a.addOptions(fs, engineRun)
}

// scan without DIR collects the cluster and evaluates; with DIR it
// evaluates the collection saved there (kubeseek collect), offline.
func (a *app) scanCmd() *cobra.Command {
	o := &evalFlags{}
	c := &cobra.Command{
		Use:     "scan [DIR]",
		Short:   a.t("scan_short"),
		Long:    a.t("scan_long"),
		Args:    cobra.MaximumNArgs(1),
		Example: a.t("ex_scan"),
		RunE: func(c *cobra.Command, args []string) error {
			fs := c.Flags()
			if len(args) == 1 {
				for _, name := range collectingFlags {
					if f := fs.Lookup(name); f != nil && f.Changed {
						return withHints(usageErr(errors.New(a.tf("e_offline_flag", "--"+name))), a.hint("h_help", c.CommandPath()))
					}
				}
				return a.scanDir(fs, args[0], o)
			}
			pl, err := a.preflight(fs, o, o.output, true)
			if err != nil {
				return err
			}
			defer pl.cleanup()
			a.scanBanner(o.progressJSON)
			total := 3
			if o.aws.enabled() {
				total++
			}
			if o.probe {
				total++
			}
			if !o.noChecks {
				total++
			}
			st := a.newSteps(total, o.progressJSON)
			dir, server, err := a.collectInto(fs, o.output, o.aws.enabled(), st)
			if err != nil {
				return err
			}
			if o.aws.enabled() {
				if err := a.collectAWSInto(dir, dir, fs, &o.aws, true, server, false, st); err != nil {
					return err
				}
			}
			if o.probe {
				if err := a.probeInto(dir, fs, st); err != nil {
					return err
				}
			}
			return a.evaluate(fs, pl, dir, dir, o, st)
		},
	}
	a.addEvalFlags(c, o)
	a.addOptions(c.Flags(), collectorCollect)
	a.addAWSCollectFlags(c.Flags(), &o.aws)
	a.own(c.Flags(), advanced, "probe-admission", "", "f_probe", &o.probe)
	return c
}

// collectingFlags are the scan flags that only mean something when scan
// collects (no DIR).
var collectingFlags = []string{"kubeconfig", "context", "request-timeout", "page-size", "allow-insecure-tls", "exclude-self", "probe-admission", "aws", "aws-cluster", "aws-region", "aws-profile"}

// scanDir evaluates the collection saved in dir: the report goes into dir,
// or into -o DIR, never over an existing report.
func (a *app) scanDir(fs *pflag.FlagSet, in string, o *evalFlags) error {
	if !exists(filepath.Join(in, snapshotFile)) {
		return withHints(runtimeErr(errors.New(a.tf("e_no_snapshot", in))), a.hint("h_collect", in))
	}
	out := in
	if o.output != "" {
		out = o.output
		// an AWS supplement already in -o DIR belongs to another collection,
		// unless it is the one named by --aws-supplement
		if p := filepath.Join(out, awsSupplementFile); !same(in, out) && exists(p) && !same(o.awsSupplement, p) {
			return withHints(usageErr(errors.New(a.tf("e_dir_not_empty", out, awsSupplementFile))), a.hint("h_other_dir"))
		}
	} else {
		for _, f := range []string{reportFile, recommendFile, checksFile} {
			if exists(filepath.Join(in, f)) {
				return withHints(usageErr(errors.New(a.tf("e_dir_not_empty", in, f))),
					a.hint("h_view", in), a.hint("h_analyze_to", in))
			}
		}
	}
	if o.exceptions == "" && o.output == "" && exists(filepath.Join(in, exceptionsFile)) {
		// the results directory's own exceptions, as report DIR reads them
		o.exceptions = filepath.Join(in, exceptionsFile)
	}
	pl, err := a.preflight(fs, o, o.output, false)
	if err != nil {
		return err
	}
	defer pl.cleanup()
	// --aws-input-dir writes aws-supplement.json into the results directory:
	// never over the one a collection left there
	if p := filepath.Join(out, awsSupplementFile); o.aws.inputDir != "" && exists(p) {
		return withHints(usageErr(errors.New(a.tf("e_dir_not_empty", out, awsSupplementFile))), a.hint("h_other_dir"))
	}
	if err := os.MkdirAll(out, 0o700); err != nil {
		return runtimeErr(err)
	}
	a.scanBanner(o.progressJSON)
	total := 2
	if o.aws.inputDir != "" {
		total++
	}
	if !o.noChecks {
		total++
	}
	st := a.newSteps(total, o.progressJSON)
	if o.aws.inputDir != "" {
		if err := a.collectAWSInto(in, out, fs, &o.aws, false, "", false, st); err != nil {
			return err
		}
	}
	return a.evaluate(fs, pl, in, out, o, st)
}

func (a *app) collectCmd() *cobra.Command {
	output, probe := "", false
	var aws awsFlags
	c := &cobra.Command{
		Use:     "collect",
		Short:   a.t("collect_short"),
		Long:    a.t("collect_long"),
		Example: a.t("ex_collect"),
		Args:    cobra.NoArgs,
		RunE: func(c *cobra.Command, args []string) error {
			fs := c.Flags()
			if err := a.checkAWSFlags(&aws, ""); err != nil {
				return err
			}
			pl, err := a.preflight(fs, nil, output, true)
			if err != nil {
				return err
			}
			defer pl.cleanup()
			total := 1
			if aws.enabled() {
				total++
			}
			if probe {
				total++
			}
			st := a.newSteps(total, false)
			dir, server, err := a.collectInto(fs, output, aws.enabled(), st)
			if err != nil {
				return err
			}
			if aws.enabled() {
				if err := a.collectAWSInto(dir, dir, fs, &aws, true, server, true, st); err != nil {
					return err
				}
			}
			if probe {
				if err := a.probeInto(dir, fs, st); err != nil {
					return err
				}
			}
			fmt.Fprintln(a.stdout, a.tf("results_dir", dir))
			fmt.Fprintln(a.stdout, a.tf("next_analyze", dir))
			return nil
		},
	}
	a.own(c.Flags(), basic, "output", "o", "f_output_collect", &output)
	a.addOptions(c.Flags(), collectorCollect)
	a.addAWSCollectFlags(c.Flags(), &aws)
	a.own(c.Flags(), advanced, "probe-admission", "", "f_probe", &probe)
	return c
}

// analyzeCmd is the former name of scan DIR, kept hidden for older
// scripts.
func (a *app) analyzeCmd() *cobra.Command {
	o := &evalFlags{}
	c := &cobra.Command{
		Use:    "analyze DIR",
		Short:  a.t("analyze_short"),
		Long:   a.t("analyze_long"),
		Args:   cobra.ExactArgs(1),
		Hidden: true,
		RunE: func(c *cobra.Command, args []string) error {
			return a.scanDir(c.Flags(), args[0], o)
		},
	}
	a.addEvalFlags(c, o)
	return c
}

// plan is what preflight prepared: the selection file of --scenario.
type plan struct{ selection string }

func (p *plan) cleanup() {
	if p != nil && p.selection != "" {
		os.Remove(p.selection)
	}
}

// preflight refuses a bad invocation before anything is collected or
// evaluated: option values, scenario ids and the output directory. With
// --scenario it writes the selection file the engine is given.
func (a *app) preflight(fs *pflag.FlagSet, o *evalFlags, output string, collecting bool) (*plan, error) {
	pl := &plan{}
	if o != nil {
		if err := checkRun(fs); err != nil {
			return nil, usageErr(err)
		}
		if len(o.scenarios) > 0 && value(fs, "selection") != "" {
			return nil, usageErr(errors.New(a.t("e_scenario_selection")))
		}
		if err := a.checkRecommendFlags(o); err != nil {
			return nil, err
		}
		if o.failOnChecks != "" {
			if !validSeverity(o.failOnChecks) {
				return nil, withHints(usageErr(errors.New(a.tf("e_flag_value", "--fail-on-checks", o.failOnChecks))), a.hint("h_values", strings.Join(severities, ", ")))
			}
			if o.noChecks {
				return nil, usageErr(errors.New(a.t("e_no_checks_gate_off")))
			}
		}
		if len(o.customChecks) > 0 && o.noChecks {
			return nil, usageErr(errors.New(a.t("e_custom_checks_off")))
		}
		if err := a.checkAWSFlags(&o.aws, o.awsSupplement); err != nil {
			return nil, err
		}
		checkedCustom := false
		if o.exceptions != "" {
			x, err := a.readExceptions(o.exceptions, list(fs, "scenarios-dir"))
			if err != nil {
				return nil, err
			}
			if x.hasChecks() { // the check ids, before anything is collected
				names, err := a.checkNames(o.customChecks)
				if err != nil {
					return nil, err
				}
				checkedCustom = true
				if err := a.resolveCheckExc(x, names); err != nil {
					return nil, err
				}
			}
			o.exc = x
		}
		if len(o.customChecks) > 0 && !checkedCustom {
			if _, err := a.checkNames(o.customChecks); err != nil {
				return nil, err
			}
		}
	}
	if collecting {
		if err := checkCollect(fs); err != nil {
			return nil, usageErr(err)
		}
	}
	if output != "" {
		for _, f := range []string{reportFile, recommendFile, checksFile, snapshotFile, awsSupplementFile} {
			if !collecting && (f == snapshotFile || f == awsSupplementFile) {
				continue
			}
			if exists(filepath.Join(output, f)) {
				err := usageErr(errors.New(a.tf("e_dir_not_empty", output, f)))
				if f != snapshotFile {
					withHints(err, a.hint("h_view", output))
				}
				return nil, withHints(err, a.hint("h_other_dir"))
			}
		}
	}
	if o != nil && len(o.scenarios) > 0 {
		cat, err := a.catalog(list(fs, "scenarios-dir"))
		if err != nil {
			return nil, err
		}
		doc, missing := cat.selection(o.scenarios)
		if missing != "" {
			return nil, withHints(usageErr(errors.New(a.tf("e_unknown_scen", missing))), a.hint("h_list"))
		}
		if strings.EqualFold(strings.TrimSpace(value(fs, "cloud-paths")), "off") && cat.hasCloudKey(doc) {
			return nil, usageErr(errors.New(a.t("e_cloud_paths_conflict")))
		}
		b, _ := json.Marshal(doc)
		f, err := os.CreateTemp("", "kubeseek-selection-*.json")
		if err != nil {
			return nil, runtimeErr(err)
		}
		_, werr := f.Write(b)
		if err := errors.Join(werr, f.Close()); err != nil {
			os.Remove(f.Name())
			return nil, runtimeErr(err)
		}
		pl.selection = f.Name()
	} else if o != nil && value(fs, "selection") != "" && strings.EqualFold(strings.TrimSpace(value(fs, "cloud-paths")), "off") {
		if raw, err := os.ReadFile(value(fs, "selection")); err == nil {
			var doc map[string]any
			if json.Unmarshal(raw, &doc) == nil && doc["mode"] == "KEYS" {
				cat, err := a.catalog(list(fs, "scenarios-dir"))
				if err != nil {
					return nil, err
				}
				if cat.hasCloudKey(doc) {
					return nil, usageErr(errors.New(a.t("e_cloud_paths_conflict")))
				}
			}
		}
	}
	return pl, nil
}

// collectInto runs kubeseek-collector and writes snapshot.json and
// supplement.json into the output directory (a new one by default, named
// after the cluster: the collection goes to a temporary directory first).
// It also returns the target API server URL when known (for AWS cluster
// endpoint verification).
func (a *app) collectInto(fs *pflag.FlagSet, output string, needServer bool, st *steps) (string, string, error) {
	targetServer, targetContext := "", ""
	// the target, and its credential: expired stops here, expiring soon is
	// warned of (quiet too: it is about to stop CI)
	tr := &toolRun{tool: collectorTool, args: append([]string{"target"}, toolArgs(fs, collectorCollect, "kubeconfig", "context", "allow-insecure-tls")...)}
	doctor := append([]string{"kubeseek", "doctor"}, toolArgs(fs, collectorCollect, "kubeconfig", "context")...)
	if err := a.runTool(tr); err != nil {
		// no kubeconfig at all: said so, with where one comes from
		kc := ""
		if f := fs.Lookup("kubeconfig"); f != nil {
			kc = f.Value.String()
		}
		if look := a.missingKubeconfig(kc); len(look) > 0 {
			return "", "", a.noKubeconfigErr(look)
		}
		return "", "", withHints(toolFailed(err, collectorCollect), a.hint("h_doctor", commandLine(doctor)))
	}
	var t struct {
		Context, Server string
		Credential      targetCred `json:"credential"`
	}
	if json.Unmarshal(tr.out.Bytes(), &t) == nil {
		targetServer, targetContext = t.Server, t.Context
		if !st.quiet {
			fmt.Fprintln(a.stderr, a.tf("target", t.Context, t.Server))
		}
		switch level, text := a.expiry(t.Credential); level {
		case docFail:
			return "", "", withHints(runtimeErr(errors.New(a.tf("e_cred_expired", text))), a.renewHints(t.Credential)...)
		case docWarn:
			fmt.Fprintln(a.stderr, a.e(cYellow, a.t("warning")+":")+" "+a.tf("w_cred_expiring", text))
			for _, h := range a.renewHints(t.Credential) {
				fmt.Fprintln(a.stderr, "  "+h[0]+" "+a.e(cCyan, h[1]))
			}
		}
	}
	work, temp := output, false
	if output != "" {
		if err := os.MkdirAll(output, 0o700); err != nil {
			return "", "", runtimeErr(err)
		}
	} else {
		if err := os.MkdirAll(resultsBase, 0o700); err != nil {
			return "", "", runtimeErr(err)
		}
		d, err := os.MkdirTemp(resultsBase, ".collecting-")
		if err != nil {
			return "", "", runtimeErr(err)
		}
		work, temp = d, true
	}
	st.begin("step_collect")
	cp := &collectProgress{a: a}
	st.show(cp.render)
	args := append([]string{"collect", "--out", filepath.Join(work, snapshotFile), "--supplement-out", filepath.Join(work, supplementFile),
		"--progress-json"}, toolArgs(fs, collectorCollect)...)
	r := &toolRun{tool: collectorTool, args: args, line: func(line string) bool {
		if !cp.event(line) {
			return false
		}
		st.refresh()
		return true
	}}
	if err := a.runTool(r); err != nil {
		st.stop()
		if temp {
			os.RemoveAll(work)
		}
		var te *toolError
		if errors.As(err, &te) { // not a stop: what kubeseek doctor finds
			return "", "", withHints(toolFailed(err, collectorCollect), a.hint("h_doctor", commandLine(doctor)))
		}
		return "", "", toolFailed(err, collectorCollect)
	}
	var res struct {
		ClusterID  string `json:"cluster_id"`
		Complete   int    `json:"collections_complete"`
		Incomplete int    `json:"collections_incomplete"`
	}
	if err := json.Unmarshal(r.out.Bytes(), &res); err != nil {
		st.stop()
		return "", "", runtimeErr(fmt.Errorf("%s: %v", collectorTool, err))
	}
	dir := work
	if temp {
		var err error
		if dir, err = a.resultsDir(res.ClusterID); err == nil {
			err = moveFiles(work, dir)
		}
		if err != nil {
			st.stop()
			return "", "", runtimeErr(err)
		}
	}
	if targetServer != "" {
		writeTarget(dir, targetContext, targetServer)
	}
	st.done(a.tf("step_collect_done", res.Complete, res.Incomplete, st.elapsed()))
	return dir, targetServer, nil
}

// target.json says which kubeconfig context and API server a collection
// came from: the first screen finds a cluster's results by it (home.go).
// The cluster's own id says nothing of the context it is reached by.
const targetFile = "target.json"

type targetDoc struct {
	Context string `json:"context"`
	Server  string `json:"server"`
}

// writeTarget writes dir's target.json; failing is no error of the scan.
func writeTarget(dir, context, server string) {
	b, err := json.Marshal(targetDoc{context, server})
	if err == nil {
		os.WriteFile(filepath.Join(dir, targetFile), append(b, '\n'), 0o600)
	}
}

// readTarget is dir's target.json (zero without one).
func readTarget(dir string) targetDoc {
	var t targetDoc
	if b, err := os.ReadFile(filepath.Join(dir, targetFile)); err == nil {
		json.Unmarshal(b, &t)
	}
	return t
}

// resultsDir makes kubeseek-results/<cluster>-<YYYYMMDD-HHMMSS> (with -2,
// -3 ... when taken).
func (a *app) resultsDir(cluster string) (string, error) {
	base := filepath.Join(resultsBase, dirName(cluster)+"-"+a.now().Format("20060102-150405"))
	dir := base
	for i := 2; ; i++ {
		err := os.Mkdir(dir, 0o700)
		if err == nil {
			return dir, nil
		}
		if !errors.Is(err, os.ErrExist) || i > 100 {
			return "", err
		}
		dir = fmt.Sprintf("%s-%d", base, i)
	}
}

// moveFiles moves the files of from into to and removes from.
func moveFiles(from, to string) error {
	entries, err := os.ReadDir(from)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if err := os.Rename(filepath.Join(from, e.Name()), filepath.Join(to, e.Name())); err != nil {
			return err
		}
	}
	return os.Remove(from)
}

// dirName makes a cluster id safe as a directory name.
func dirName(cluster string) string {
	var b strings.Builder
	for _, r := range cluster {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '_', r == '-':
			b.WriteRune(r)
		default:
			b.WriteRune('-')
		}
	}
	s := strings.Trim(b.String(), "-.")
	if len(s) > 40 {
		s = strings.TrimRight(s[:40], "-.")
	}
	if s == "" {
		s = "cluster"
	}
	return s
}

// checkAWSFlags rejects conflicting or missing AWS supplement inputs before
// anything is collected or evaluated.
func (a *app) checkAWSFlags(w *awsFlags, awsSupplement string) error {
	if awsSupplement != "" && w.enabled() {
		return usageErr(errors.New(a.t("e_aws_supplement_conflict")))
	}
	if w.inputDir != "" && (w.aws || w.profile != "") {
		return usageErr(errors.New(a.t("e_aws_mode_conflict")))
	}
	if awsSupplement != "" && !exists(awsSupplement) {
		return usageErr(errors.New(a.tf("e_no_path", awsSupplement)))
	}
	if w.inputDir != "" {
		st, err := os.Stat(w.inputDir)
		if err != nil || !st.IsDir() {
			return usageErr(errors.New(a.tf("e_no_path", w.inputDir)))
		}
	}
	return nil
}

// collectAWSInto runs `kubeseek-collector collect-aws` to build
// aws-supplement.json from either live AWS CLI calls (agentless only) or a
// directory of saved AWS CLI JSON files. warnEndpoint: warn here when the
// AWS data could not be matched to the cluster (no summary follows).
func (a *app) collectAWSInto(in, out string, fs *pflag.FlagSet, w *awsFlags, live bool, expectedEndpoint string, warnEndpoint bool, st *steps) error {
	st.begin("step_collect_aws")
	args := []string{"collect-aws", "--snapshot", filepath.Join(in, snapshotFile), "--out", filepath.Join(out, awsSupplementFile)}
	if w.inputDir != "" {
		args = append(args, "--aws-input-dir", w.inputDir)
	}
	if w.cluster != "" {
		args = append(args, "--aws-cluster", w.cluster)
	}
	if w.region != "" {
		args = append(args, "--aws-region", w.region)
	}
	if w.profile != "" {
		args = append(args, "--aws-profile", w.profile)
	}
	if live {
		if expectedEndpoint != "" {
			args = append(args, "--expected-endpoint", expectedEndpoint)
		}
		args = append(args, toolArgs(fs, collectorCollect, "kubeconfig", "context", "request-timeout")...)
	}
	r := &toolRun{tool: collectorTool, args: args}
	if err := a.runTool(r); err != nil {
		st.stop()
		return toolFailed(err, collectorCollect)
	}
	var res awsCollectSummary
	if json.Unmarshal(r.out.Bytes(), &res) == nil && res.Skipped {
		st.done(a.t("step_collect_aws_skipped"))
		return nil
	}
	st.done(awsSupplementFile + " (" + st.elapsed() + ")")
	for _, w := range a.awsCollectWarnings(res, warnEndpoint) {
		fmt.Fprintln(a.stderr, a.e(cYellow, a.t("warning")+":")+" "+w)
	}
	return nil
}

// awsCollectSummary is the JSON line `kubeseek-collector collect-aws`
// prints.
type awsCollectSummary struct {
	Skipped bool   `json:"skipped"`
	Reason  string `json:"reason"`
	// EndpointCheck: verified | absent | not_eks_host | cluster_not_collected
	EndpointCheck    string `json:"endpoint_check"`
	ExpectedEndpoint string `json:"expected_endpoint"`
	// KubeconfigRoleARN is the role kubeconfig assumes for Kubernetes when
	// AWS collection ran without --aws-profile (never assumed by KubeSeek)
	KubeconfigRoleARN string `json:"kubeconfig_role_arn"`
}

// awsCollectWarnings are the warnings after AWS collection: the kubeconfig
// role that AWS collection did not use, and (when no summary follows to
// say it) the AWS data that could not be matched to the cluster.
func (a *app) awsCollectWarnings(res awsCollectSummary, warnEndpoint bool) []string {
	var out []string
	if res.KubeconfigRoleARN != "" {
		out = append(out, a.tf("w_aws_role_not_assumed", res.KubeconfigRoleARN))
	}
	if warnEndpoint {
		switch res.EndpointCheck {
		case "not_eks_host":
			server := res.ExpectedEndpoint
			if server == "" {
				server = "-"
			}
			out = append(out, a.tf("w_aws_endpoint_not_eks", server))
		case "absent":
			out = append(out, a.t("w_aws_endpoint_absent"))
		}
	}
	return out
}

// probeInto runs the admission probe of scan --probe-admission with the
// kubeconfig, context and request timeout of the collection.
func (a *app) probeInto(dir string, fs *pflag.FlagSet, st *steps) error {
	st.begin("step_probe")
	st.stop() // the probe prints its own lines
	args := append([]string{"probe-admission", "--execute", "--snapshot", filepath.Join(dir, snapshotFile),
		"--supplement", filepath.Join(dir, supplementFile), "--out", filepath.Join(dir, probesFile)},
		toolArgs(fs, collectorCollect, "kubeconfig", "context", "request-timeout")...)
	if err := a.runTool(&toolRun{tool: engineTool, args: args, stdout: a.stdout}); err != nil {
		return toolFailed(err, engineProbe)
	}
	st.done(probesFile + " (" + st.elapsed() + ")")
	return nil
}

// evaluate runs `scenario-engine run` on the inputs of dir in and writes
// report.json into out, then writes the HTML report, prints the summary and
// applies the path gate.
func (a *app) evaluate(fs *pflag.FlagSet, pl *plan, in, out string, o *evalFlags, st *steps) error {
	snapshot, supplement, probes, awsSup := filepath.Join(in, snapshotFile), "", "", o.awsSupplement
	if p := filepath.Join(in, supplementFile); exists(p) {
		supplement = p
	}
	if p := filepath.Join(in, probesFile); exists(p) {
		probes = p
	}
	// an explicit --aws-supplement is kept with the results once the engine
	// accepts it, so that scanning or comparing them later sees the same AWS
	// evidence
	var keepAWS []byte
	if awsSup != "" {
		if dst := filepath.Join(out, awsSupplementFile); !same(awsSup, dst) {
			raw, err := os.ReadFile(awsSup)
			if err != nil {
				return runtimeErr(err)
			}
			if old, err := os.ReadFile(dst); err == nil && !bytes.Equal(old, raw) {
				return withHints(usageErr(errors.New(a.tf("e_dir_not_empty", out, awsSupplementFile))), a.hint("h_other_dir"))
			}
			keepAWS = raw
		}
	} else {
		if p := filepath.Join(out, awsSupplementFile); exists(p) {
			awsSup = p
		} else if p := filepath.Join(in, awsSupplementFile); exists(p) {
			awsSup = p
		}
	}
	reportPath := filepath.Join(out, reportFile)
	args := []string{"run", "--snapshot", snapshot, "--out", reportPath}
	if supplement != "" {
		args = append(args, "--supplement", supplement)
	}
	if probes != "" {
		args = append(args, "--admission-probes", probes)
	}
	if awsSup != "" {
		args = append(args, "--aws-supplement", awsSup)
	}
	if pl.selection != "" {
		args = append(args, "--selection", pl.selection)
	}
	args = append(args, toolArgs(fs, engineRun)...)

	st.begin("step_eval")
	ev := newEvalProgress(a, reportPath+".progress.jsonl")
	st.show(ev.render)
	r := &toolRun{tool: engineTool, args: args, stdout: a.stdout, line: func(line string) bool {
		if o.progressJSON || !strings.HasPrefix(line, "{") || !ev.event(line) {
			return false // passed on to stderr
		}
		st.refresh()
		return true
	}}
	stopFollow := func() {}
	if st.watching() {
		stopFollow = ev.follow()
	}
	err := a.runTool(r)
	stopFollow()
	if err != nil {
		st.stop()
		var te *toolError
		if errors.As(err, &te) && strings.Contains(te.msg, "deadline exceeded") {
			return withHints(runtimeErr(errors.New(a.tf("e_eval_timeout", value(fs, "timeout"), ev.done, ev.total))),
				a.hint("h_timeout", moreTime(value(fs, "timeout"))))
		}
		return toolFailed(err, engineRun)
	}
	if keepAWS != nil {
		if err := writeAtomic(filepath.Join(out, awsSupplementFile), keepAWS); err != nil {
			st.stop()
			return runtimeErr(err)
		}
	}
	st.done(a.tf("step_eval_done", ev.total, st.elapsed()))

	// the posture checks: after the report, whose paths they link to
	var chkWarn, checksPath string
	if !o.noChecks {
		st.begin("step_check")
		res, warn, err := a.runChecks(snapshot, supplement, reportPath, out, o.customChecks)
		if err != nil {
			st.stop()
			return err
		}
		chkWarn = warn
		if res != nil {
			checksPath = filepath.Join(out, checksFile)
			st.done(a.tf("step_check_done", len(res.Checks), res.Summary.Checks.Fail, st.elapsed()))
		} else {
			st.done(a.t("step_check_failed"))
		}
	}

	st.begin("step_report")
	files := []string{reportFile}
	if checksPath != "" {
		files = append(files, checksFile)
	}
	html := ""
	dirs := list(fs, "scenarios-dir")
	if o.html {
		html = filepath.Join(out, htmlFile)
		if _, err := a.writeHTML(reportPath, snapshot, dirs, html, nil, checksPath); err != nil {
			st.stop()
			return err
		}
		files = append(files, htmlFile)
	}
	var warn string
	var recErr error // a bad --criteria: reported after the summary
	rec := ""
	if !o.noRecommend {
		var wrote bool
		wrote, warn, recErr = a.recommend(snapshot, supplement, reportPath, out, o.criteria, o.criterion)
		if wrote {
			files = append(files, recommendFile)
			rec = filepath.Join(out, recommendFile)
		}
		if recErr != nil && a.ctx.Err() != nil {
			st.stop()
			return recErr
		}
	}
	if kept, err := o.exc.keep(out); err != nil {
		st.stop()
		return runtimeErr(err)
	} else if kept {
		files = append(files, exceptionsFile)
	}
	st.done(strings.Join(files, ", "))
	a.lastDir = out // report without DIR in the kubeseek shell
	for _, w := range []string{chkWarn, warn} {
		if w != "" {
			fmt.Fprintln(a.stderr, a.e(cYellow, a.t("warning")+":")+" "+w)
		}
	}
	if !st.quiet {
		fmt.Fprintln(a.stderr)
	}

	var chk chkIn
	if o.noChecks {
		chk = chkIn{note: a.t("chk_missing"), infra: o.includeInfra}
	} else {
		chk = a.summaryChecks(out, o.includeInfra)
	}
	holding, err := a.summary(a.stdout, summaryIn{report: reportPath, snapshot: snapshot, dirs: dirs, shown: out, html: html, color: a.color,
		rec: recIn{file: rec, criterion: o.criterion, limit: 10, shown: out, infra: o.includeInfra}, exc: o.exc, chk: chk,
		short: !o.full && o.criterion == ""})
	if err != nil {
		return err
	}
	fmt.Fprintln(a.stdout)
	fmt.Fprintln(a.stdout, a.tf("results_dir", out))
	if recErr != nil {
		return recErr
	}
	// the short summary at a terminal, no gate asked: Enter opens the
	// result screen
	if !o.full && o.criterion == "" && !o.failOnPaths && o.failOnChecks == "" {
		if err := a.offerExplore(a.exploreDir(out, dirs, o.includeInfra, o.exc)); err != nil {
			return runtimeErr(err)
		}
	}
	return a.gates(o, holding, chk.view)
}

// gates applies --fail-on-paths and --fail-on-checks: exit 1 when one
// holds, with a line on stderr for each that does when both are given.
func (a *app) gates(o *evalFlags, holding int, v *chkView) error {
	pathsHit := o.failOnPaths && holding > 0
	if o.failOnChecks == "" {
		if pathsHit {
			return &exitError{code: exitPaths}
		}
		return nil
	}
	if v == nil {
		return runtimeErr(errors.New(a.t("e_no_checks_gate")))
	}
	level := strings.ToUpper(o.failOnChecks)
	failing, unknown := checkGate(v, o.failOnChecks)
	if unknown > 0 {
		fmt.Fprintln(a.stderr, a.tf("chk_gate_unknown", unknown))
	}
	if pathsHit {
		fmt.Fprintln(a.stderr, a.tf("chk_gate_paths", holding))
	}
	if failing > 0 {
		fmt.Fprintln(a.stderr, a.tf("chk_gate", level, failing))
	}
	if pathsHit || failing > 0 {
		return &exitError{code: exitPaths}
	}
	return nil
}

func exists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}
