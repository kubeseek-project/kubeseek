// Command scenario-engine evaluates Kubernetes attack-path scenarios
// offline against collector snapshots and publishes findings and full
// reports.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime/pprof"
	"sort"
	"strings"
	"time"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
	"github.com/kubeseek-project/kubeseek/engine/internal/catalog"
	"github.com/kubeseek-project/kubeseek/engine/internal/engine"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
	"github.com/kubeseek-project/kubeseek/engine/internal/native"
	"github.com/kubeseek-project/kubeseek/engine/internal/progress"
	"github.com/kubeseek-project/kubeseek/engine/internal/report"
	"github.com/kubeseek-project/kubeseek/engine/internal/resources"
)

func main() {
	code := runMain(os.Args[1:], os.Stdout, os.Stderr)
	stopProfile()
	os.Exit(code)
}

func runMain(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: scenario-engine <catalog|template|run|results|probe-admission> [flags]")
		return 1
	}
	var err error
	switch args[0] {
	case "check": // check.go: exit codes of its own
		return cmdCheck(args[1:], stdout, stderr)
	case "catalog":
		err = cmdCatalog(args[1:], stdout)
	case "template":
		err = cmdTemplate(args[1:], stdout)
	case "run":
		err = cmdRun(args[1:], stdout, stderr)
	case "results":
		err = cmdResults(args[1:], stdout)
	case "native-probe":
		err = cmdNativeProbe(args[1:], stdout)
	case "connections":
		err = cmdConnections(args[1:], stdout)
	case "probe-admission":
		err = cmdProbeAdmission(args[1:], stdout, stderr)
	case "show": // kubeseek.go
		err = cmdShow(args[1:], stdout)
	case "html":
		err = cmdHTML(args[1:], stdout, stderr)
	case "digest":
		err = cmdDigest(args[1:], stdout)
	default:
		err = fmt.Errorf("unknown command %q", args[0])
	}
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	return 0
}

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

func newFlagSet(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	return fs
}

func scenarioDirs(dirs []string) []string {
	if len(dirs) > 0 {
		return dirs
	}
	if st, err := os.Stat("scenarios"); err == nil && st.IsDir() {
		return []string{"scenarios"}
	}
	return nil
}

func cmdCatalog(args []string, stdout io.Writer) error {
	fs := newFlagSet("catalog")
	var dirs multiFlag
	fs.Var(&dirs, "scenarios", "user scenario directory (repeatable)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cat, err := catalog.Load(scenarioDirs(dirs))
	if err != nil {
		return err
	}
	b, err := wire.Indented(cat.Wire())
	if err != nil {
		return err
	}
	_, err = stdout.Write(b)
	return err
}

func cmdTemplate(args []string, stdout io.Writer) error {
	fs := newFlagSet("template")
	id := fs.String("id", "KubeSeek-900", "scenario id")
	name := fs.String("name", "New scenario", "scenario name")
	out := fs.String("out", "", "output file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	body := templateYAML(*id, *name)
	if err := catalog.ValidateDefinition([]byte(body)); err != nil {
		return fmt.Errorf("template_invalid: %w", err)
	}
	if *out == "" || *out == "-" {
		_, err := io.WriteString(stdout, body)
		return err
	}
	f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return fmt.Errorf("template_output_exists_or_unwritable: %w", err)
	}
	if _, err := io.WriteString(f, body); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

type runFlags struct {
	snapshot, supplement, selection, analysis    string
	admissionProbes, awsSupplement               string
	executionKind, evaluationMode, models        string
	reportFormat, out, nativeRegistry            string
	workers, maxCandidates, inputLimitScale      int
	timeout                                      string
	scenarios                                    multiFlag
	rbacClassWidening, prefixSharing             bool
	earlyAbandon                                 bool
	objectAbstraction, tFirst, modelReuse        bool
	fieldReads, shapeOnly, rowSharing, queryGate bool
	controllerCatalog                            string
	builtinControllerCatalog                     bool
	cloudPaths                                   string
	memoryGuard                                  int64
	search                                       string
	nativeV133, nativeV134, nativeV136           string
	nativeV133SHA, nativeV134SHA, nativeV136SHA  string
}

func cmdRun(args []string, stdout, stderr io.Writer) error {
	started := time.Now()
	if p := os.Getenv("KUBESEEK_CPUPROFILE"); p != "" {
		if cf, err := os.Create(p); err == nil {
			_ = pprof.StartCPUProfile(cf)
			defer func() { pprof.StopCPUProfile(); cf.Close() }()
		}
	}
	fs := newFlagSet("run")
	var f runFlags
	fs.StringVar(&f.snapshot, "snapshot", "", "")
	fs.StringVar(&f.supplement, "supplement", "", "")
	fs.StringVar(&f.admissionProbes, "admission-probes", "", "")
	fs.StringVar(&f.awsSupplement, "aws-supplement", "", "")
	fs.StringVar(&f.selection, "selection", "", "")
	fs.StringVar(&f.analysis, "analysis", "", "")
	fs.StringVar(&f.executionKind, "execution-kind", "", "")
	fs.StringVar(&f.evaluationMode, "evaluation-mode", "CONFIGURATION", "")
	fs.StringVar(&f.models, "models", "AUTO", "")
	fs.IntVar(&f.workers, "workers", 0, "")
	fs.IntVar(&f.maxCandidates, "max-candidates", 256, "")
	fs.BoolVar(&f.rbacClassWidening, "rbac-class-widening", true, "")
	fs.StringVar(&f.search, "search", engine.SearchGraph, "")
	fs.IntVar(&f.inputLimitScale, "input-limit-scale", 1, "")
	fs.BoolVar(&f.prefixSharing, "prefix-sharing", true, "")
	fs.BoolVar(&f.earlyAbandon, "early-abandon", true, "stop a shared prefix's last step once its work bound is passed")
	fs.BoolVar(&f.objectAbstraction, "object-abstraction", true, "")
	fs.BoolVar(&f.tFirst, "t-first", true, "")
	fs.BoolVar(&f.modelReuse, "model-reuse", true, "")
	fs.BoolVar(&f.fieldReads, "field-reads", true, "narrow a dotted DependsOn to one request field")
	fs.BoolVar(&f.shapeOnly, "shape-only-proposals", true, "leave body-only generator inputs unresolved for request shapes")
	fs.BoolVar(&f.rowSharing, "row-sharing", true, "share hint-free and overlaid source rows")
	fs.BoolVar(&f.queryGate, "query-gate", true, "start gate on permission query shapes")
	fs.StringVar(&f.controllerCatalog, "controller-catalog", "", "controller behavior catalog laid over the built-in one (KubeSeek-070/071)")
	fs.BoolVar(&f.builtinControllerCatalog, "builtin-controller-catalog", true, "use the built-in controller catalog")
	fs.StringVar(&f.cloudPaths, "cloud-paths", catalog.CloudPathsAuto, "cloud identity paths mode: auto, on, or off")
	fs.Int64Var(&f.memoryGuard, "memory-guard", resources.GuardBytes, "")
	fs.StringVar(&f.timeout, "timeout", "30s", "")
	fs.StringVar(&f.reportFormat, "report-format", "findings", "")
	fs.StringVar(&f.out, "out", "", "")
	fs.StringVar(&f.nativeRegistry, "native-registry", "", "")
	fs.Var(&f.scenarios, "scenarios", "")
	fs.StringVar(&f.nativeV133, "native-v133", "", "")
	fs.StringVar(&f.nativeV134, "native-v134", "", "")
	fs.StringVar(&f.nativeV136, "native-v136", "", "")
	fs.StringVar(&f.nativeV133SHA, "native-v133-sha256", "", "")
	fs.StringVar(&f.nativeV134SHA, "native-v134-sha256", "", "")
	fs.StringVar(&f.nativeV136SHA, "native-v136-sha256", "", "")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected arguments: %v", fs.Args())
	}
	if f.snapshot == "" {
		return errors.New("--snapshot is required")
	}
	if f.executionKind == "" {
		if f.analysis != "" {
			f.executionKind = "SCENARIO"
		} else {
			f.executionKind = "CONFIGURATION"
		}
	}
	switch {
	case f.executionKind == "CONFIGURATION" && f.analysis != "":
		return errors.New("--execution-kind CONFIGURATION cannot be combined with --analysis")
	case f.executionKind == "SCENARIO" && f.analysis == "":
		return errors.New("--execution-kind SCENARIO requires --analysis")
	case f.executionKind == "SCENARIO":
		return errors.New("execution_confirmation_unsupported: SCENARIO execution with explicit analysis is not supported by this engine")
	case f.executionKind != "CONFIGURATION":
		return fmt.Errorf("unsupported --execution-kind %q", f.executionKind)
	}
	if f.evaluationMode != "CONFIGURATION" {
		return fmt.Errorf("unsupported --evaluation-mode %q", f.evaluationMode)
	}
	if f.maxCandidates < 0 || f.maxCandidates > 10000 {
		return fmt.Errorf("--max-candidates must be within 1..10000 (0 selects the default 256)")
	}
	if f.maxCandidates == 0 {
		f.maxCandidates = 256
	}
	if f.search != engine.SearchGraph && f.search != engine.SearchEnumerate {
		return fmt.Errorf("--search must be graph or enumerate")
	}
	switch strings.ToLower(strings.TrimSpace(f.cloudPaths)) {
	case "", catalog.CloudPathsAuto, catalog.CloudPathsOn, catalog.CloudPathsOff:
	default:
		return fmt.Errorf("unsupported --cloud-paths value %q (use auto, on or off)", f.cloudPaths)
	}
	switch f.workers {
	case 0, 1, 2, 4:
	default:
		return errors.New("--workers must be 0 (auto), 1, 2 or 4")
	}
	timeout, err := time.ParseDuration(f.timeout)
	if err != nil || timeout <= 0 {
		return fmt.Errorf("--timeout must be a positive duration")
	}
	detail := ""
	switch f.reportFormat {
	case "findings":
		detail = report.DetailFindings
	case "full":
		detail = "FULL"
	default:
		return fmt.Errorf("unsupported --report-format %q", f.reportFormat)
	}
	outPath := f.out
	if outPath == "" {
		outPath = "findings.json"
		if _, err := os.Stat(outPath); err == nil {
			return errors.New("default_report_already_exists: use --out")
		}
	}

	helperSHA := ""
	for _, h := range []struct{ path, sha, slot string }{
		{f.nativeV133, f.nativeV133SHA, "v133"}, {f.nativeV134, f.nativeV134SHA, "v134"}, {f.nativeV136, f.nativeV136SHA, "v136"},
	} {
		if h.path == "" {
			if h.sha != "" {
				return fmt.Errorf("--native-%s-sha256 requires --native-%s", h.slot, h.slot)
			}
			continue
		}
		got, err := native.VerifyHelper(h.path, h.sha)
		if err != nil {
			return err
		}
		helperSHA = got
	}
	var registry *native.Registry
	if f.nativeRegistry != "" {
		if registry, err = native.LoadRegistry(f.nativeRegistry); err != nil {
			return err
		}
	}

	if f.inputLimitScale < 1 || f.inputLimitScale > 64 {
		return fmt.Errorf("--input-limit-scale must be within 1..64")
	}
	if f.inputLimitScale > 1 {
		observation.InputLimits = wire.Limits{MaxBytes: int64(f.inputLimitScale) * wire.DefaultMaxBytes, MaxVisits: f.inputLimitScale * wire.DefaultMaxVisits}
	}
	oc, err := observation.LoadContext(f.snapshot, f.supplement)
	if err != nil {
		return err
	}
	if f.admissionProbes != "" {
		probes, err := observation.LoadAdmissionProbes(f.admissionProbes, oc.Snapshot)
		if err != nil {
			return err
		}
		oc.AttachAdmissionProbes(probes)
	}
	if f.awsSupplement != "" {
		awsSup, err := observation.LoadAWSSupplement(f.awsSupplement, oc.Snapshot)
		if err != nil {
			return err
		}
		oc.AttachAWSSupplement(awsSup)
	}
	var fileCatalog *observation.ControllerCatalog
	if f.controllerCatalog != "" {
		if fileCatalog, err = observation.LoadControllerCatalog(f.controllerCatalog); err != nil {
			return err
		}
	}
	cat, err := catalog.Load(scenarioDirs(f.scenarios))
	if err != nil {
		return err
	}
	// the built-in controller catalog (checked against the source lock); a
	// catalog file replaces entries by id
	var builtinCatalog *observation.ControllerCatalog
	if f.builtinControllerCatalog {
		if builtinCatalog, err = observation.ParseControllerCatalogBytes(cat.ControllerCatalog); err != nil {
			return err
		}
	}
	mergedCatalog, replacedEntries := observation.MergeControllerCatalogs(builtinCatalog, fileCatalog)
	switch {
	case fileCatalog != nil: // an input: part of the context digest
		oc.AttachControllerCatalog(mergedCatalog)
	case builtinCatalog != nil:
		oc.UseBuiltinControllerCatalog(builtinCatalog)
	}
	sel, err := cat.ResolveSelection(f.selection)
	if err != nil {
		return err
	}
	provider, cloudProvider := cloudEvidenceOf(oc)
	cloudDecision, err := cat.ApplyCloudPaths(sel, f.cloudPaths, provider, cloudProvider)
	if err != nil {
		return err
	}
	// node identities obtained through a node's cloud role join the start
	// pool only together with the cloud identity paths
	oc.CloudIdentityPaths = cloudDecision.Applied()
	var plan *engine.ModelPlan
	if f.models != "NONE" {
		if plan, err = engine.LoadModelPlan(); err != nil {
			return err
		}
	}
	models, err := engine.ResolveModels(f.models, plan)
	if err != nil {
		return err
	}
	resources.ApplyMemoryLimit()
	rc, err := resources.Start(f.workers, 500*time.Millisecond)
	if err != nil {
		return err
	}
	progressPath := ""
	if outPath != "-" {
		progressPath = outPath + ".progress.jsonl"
	}
	supSHA := oc.SupplementSHA
	header := map[string]any{"context_sha256": oc.ContextSHA, "snapshot_sha256": oc.SnapshotSHA, "supplement_sha256": supSHA}
	if oc.AdmissionProbes != nil {
		header["admission_probes_sha256"] = oc.AdmissionProbes.SHA256
	}
	if oc.ControllerCatalog != nil {
		header["controller_catalog_sha256"] = oc.ControllerCatalog.SHA256
		header["controller_catalog_entries"] = len(oc.ControllerCatalog.Entries)
		if builtinCatalog != nil {
			header["controller_catalog_builtin_sha256"] = builtinCatalog.SHA256
		}
		if fileCatalog != nil {
			header["controller_catalog_file_sha256"] = fileCatalog.SHA256
		}
		if len(replacedEntries) > 0 {
			header["controller_catalog_replaced_builtin_entries"] = replacedEntries
		}
	}
	pw, err := progress.Open(progressPath, stderr, header)
	if err != nil {
		rc.Stop()
		return err
	}
	defer pw.Close()

	findings := detail == report.DetailFindings
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	run, err := engine.Execute(ctx, oc, cat, sel, engine.Options{
		Models: models, MaxCandidates: f.maxCandidates, EvaluationMode: f.evaluationMode,
		ExecutionKind: f.executionKind, Started: started, ModelPlan: plan, Native: registry,
		RetainAll: !findings, EvidenceBudget: evidenceBudget(len(sel.Keys), len(models)), EvidenceBorrowMax: evidenceBorrowMax,
		NoRBACClassWidening: !f.rbacClassWidening, Search: f.search, NoPrefixSharing: !f.prefixSharing, NoEarlyAbandon: !f.earlyAbandon, NoObjectAbstraction: !f.objectAbstraction, NoTFirst: !f.tFirst, NoModelReuse: !f.modelReuse, MemoryGuard: f.memoryGuard,
		NoFieldReads: !f.fieldReads, NoShapeOnly: !f.shapeOnly, NoRowSharing: !f.rowSharing, NoQueryGate: !f.queryGate,
		Workers: effectiveWorkers(f.workers, rc),
		Progress: func(ev map[string]any) {
			if pr, ok := ev["$path"].(*engine.PathRun); ok {
				delete(ev, "$path")
				ev["path"] = progressPathBody(pr, findings)
			}
			pw.Event(ev)
		},
	})
	elapsed := func() any { return wire.Float(time.Since(started).Seconds()) }
	terminal := func() {
		pw.StderrOnly(map[string]any{"phase": "native_helper_performance", "helper_present": helperSHA != "",
			"native_helper": map[string]any{"sha256": helperSHA, "requests": 0}, "workers_requested": f.workers})
		pw.StderrOnly(map[string]any{"phase": "runtime_performance", "time_semantics": "inclusive_wall_ns_may_overlap_not_cpu",
			"timings": map[string]any{"total_wall_ns": time.Since(started).Nanoseconds()}})
		pw.StderrOnly(rc.Stop())
	}
	// every failure after the progress log is open ends with an error event
	// and the terminal resource events
	fail := func(err error) error {
		pw.Event(map[string]any{"phase": "error", "error": err.Error(), "elapsed_seconds": elapsed()})
		terminal()
		return err
	}
	if err != nil {
		return fail(err)
	}
	if p := os.Getenv("KUBESEEK_MEMPROFILE"); p != "" {
		if mf, err := os.Create(p); err == nil {
			_ = pprof.WriteHeapProfile(mf)
			mf.Close()
		}
	}
	pw.Event(map[string]any{"phase": "finalizing", "completed_paths": run.TotalPaths, "total_paths": run.TotalPaths, "elapsed_seconds": elapsed()})
	planDigest := ""
	if plan != nil {
		planDigest = plan.Digest
	}
	doc, err := report.Build(run, report.Meta{
		Detail: detail, ExecutionKind: f.executionKind, EvaluationMode: f.evaluationMode,
		Selection: sel, Catalog: cat, ModelPlanDigest: planDigest, ModelPlanUsed: plan != nil,
		NativeHelperSHA: helperSHA, SearchPolicy: "DISTINCT_RELATIONS", CloudPaths: cloudDecision,
	})
	if err != nil {
		return fail(err)
	}
	if err := report.Verify(doc); err != nil {
		return fail(fmt.Errorf("report_self_check_failed: %w", err))
	}
	if outPath == "-" {
		if err := report.WriteStdout(stdout, doc); err != nil {
			return fail(err)
		}
	} else if err := report.Publish(outPath, doc, report.SummaryInputs{ModelPlanDigest: planDigest, NativeHelperSHA: helperSHA}); err != nil {
		return fail(err)
	}
	pw.Event(map[string]any{"phase": "done", "completed_paths": run.TotalPaths, "total_paths": run.TotalPaths, "elapsed_seconds": elapsed()})
	terminal()
	return pw.Err()
}

// topCauses lists the n most frequent U causes (count descending, then
// cause), deterministic.
func topCauses(causes map[string]uint64, n int) []any {
	keys := make([]string, 0, len(causes))
	for k := range causes {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if causes[keys[i]] != causes[keys[j]] {
			return causes[keys[i]] > causes[keys[j]]
		}
		return keys[i] < keys[j]
	})
	if len(keys) > n {
		keys = keys[:n]
	}
	out := make([]any, len(keys))
	for i, k := range keys {
		out[i] = map[string]any{"cause": k, "lineages": causes[k]}
	}
	return out
}

func progressPathBody(pr *engine.PathRun, findings bool) map[string]any {
	short := func(r *evaluate.Result) map[string]any {
		return map[string]any{"reason": r.Reason, "status": publicStatus(r.Status), "value": r.Value.Wire()}
	}
	var models []any
	for _, m := range pr.Models {
		// budget_exhausted: the candidate budget (attempts or the bounded
		// queue work) stopped the enumeration; covered: F candidates counted
		// in an earlier refutation class (a refutation cover or an RBAC
		// refutation class) instead of as attempts
		row := map[string]any{"attempts": m.Attempts, "enumeration_complete": m.EnumerationComplete,
			"model_id": m.Profile.ID, "result": short(m.Result), "budget_exhausted": m.BudgetExhausted, "covered": m.Covered,
			"witness_lineages": m.WitnessLineages, "states": m.States, "shared_steps": m.SharedSteps, "u_saturated": m.USaturated, "phase": m.Phase, "t_only_attempts": m.TOnlyAttempts, "t_impossible_by": m.TImpossibleBy, "reused_from": m.ReusedFrom, "memory_limited": m.MemoryLimited}
		if m.DeferredRounds > 0 || m.DeferredLeft > 0 {
			// assignments past a state's budget, expanded after the
			// rest of the search while the value was undecided
			row["deferred"] = map[string]any{"rounds": m.DeferredRounds, "expanded": m.DeferredExpanded, "left": m.DeferredLeft}
		}
		if len(m.UCauses) > 0 {
			// why lineages stayed U ("<step>|<check>|<status>:<reason>")
			row["u_causes"] = topCauses(m.UCauses, 20)
		}
		if len(m.ULimits) > 0 {
			// search limits met after the input decided U: not U causes
			row["u_limits"] = topCauses(m.ULimits, 20)
		}
		if len(m.UCombos) > 0 || m.UCombosOmitted > 0 {
			// start and goal combinations of U lineages
			row["u_combinations"] = map[string]any{"listed": len(m.UCombos), "lineages_not_listed": m.UCombosOmitted}
		}
		witness := false
		for _, c := range m.Candidates {
			if c.Witness() {
				witness = true
			}
		}
		if len(m.Connections) > 0 || m.UnverifiableWitnesses > 0 || m.UntracedWitnesses > 0 {
			// the verification record of every witness's connections
			// (the report shows those of the retained witnesses)
			conns := map[string]any{}
			for id, n := range m.Connections {
				conns[id] = n
			}
			row["witness_connections"] = map[string]any{"counts": conns, "shown_in_report": m.ShownConnections(),
				"duplicate_witnesses": m.DuplicateWitnesses, "unverifiable_projections": m.UnverifiableWitnesses,
				"untraced_witnesses": m.UntracedWitnesses, "dropped_witnesses": m.DroppedWitnesses}
		}
		if findings && !witness && len(m.Candidates) > 0 {
			c := m.Candidates[0]
			obs := c.Result
			for _, s := range c.Steps {
				if s.Result.Value != evaluate.True {
					obs = s.Result
					break
				}
			}
			row["diagnostic_sample"] = map[string]any{"kind": "FIRST_OBSERVED_CANDIDATE_SAMPLE",
				"observed_reason": obs.Reason, "observed_status": publicStatus(obs.Status)}
		}
		models = append(models, row)
	}
	return map[string]any{"attempts": pr.Attempts, "enumeration_complete": pr.EnumerationComplete, "id": pr.Decl.ID,
		"model_results": models, "result": short(pr.Result), "stopped_on_witness": pr.StoppedOnWitness}
}

func publicStatus(s string) string {
	if s == evaluate.StatusLinkPending {
		return evaluate.StatusInputMissing
	}
	return s
}

func cmdResults(args []string, stdout io.Writer) error {
	fs := newFlagSet("results")
	path := fs.String("report", "", "")
	def := fs.String("definition", "", "")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *path == "" {
		return errors.New("--report is required")
	}
	st, err := report.Read(*path)
	if err != nil {
		return err
	}
	var out []byte
	if *def == "" {
		out, err = st.AllOutput()
	} else {
		out, err = st.DefinitionOutput(*def)
	}
	if err != nil {
		return err
	}
	_, err = stdout.Write(out)
	return err
}

// cmdNativeProbe sends one raw request line to a registered helper and
// prints the checked exchange. It is a diagnostic for black-box helper
// verification and never evaluates scenarios.
func cmdNativeProbe(args []string, stdout io.Writer) error {
	fs := newFlagSet("native-probe")
	regPath := fs.String("registry", "", "")
	id := fs.String("helper", "", "")
	protocol := fs.String("protocol", "", "")
	req := fs.String("request", "", "")
	if err := fs.Parse(args); err != nil {
		return err
	}
	reg, err := native.LoadRegistry(*regPath)
	if err != nil {
		return err
	}
	var h *native.Helper
	for _, x := range reg.Helpers {
		if x.ID == *id {
			h = x
		}
	}
	if h == nil {
		return fmt.Errorf("helper %q is not registered", *id)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	x, err := native.CallRaw(ctx, h, *protocol, []byte(*req))
	if err != nil {
		return err
	}
	out := map[string]any{"exchange": x.Evidence(), "response": x.Response}
	b, err := wire.Indented(out)
	if err != nil {
		return err
	}
	_, err = stdout.Write(b)
	return err
}

// evidenceBudget divides the 64,000,000 B detail budget by the selected
// paths and then by the models (each divisor at least 1).
// evidenceBorrowMax bounds what one path and model may retain of witnesses
// beyond its share from the shares earlier runs left (the evidence pool): the total
// stays within the 64 MB of all shares, and one run cannot take a large
// part of the process memory for retained traces.
const evidenceBorrowMax = 2_000_000

// effectiveWorkers is the number of definitions evaluated at a time: an
// explicit --workers, or the resource controller's admission decision
// (CPU and memory slots) capped at 4, the largest value --workers takes.
// The report does not depend on it (engine/parallel.go).
func effectiveWorkers(requested int, rc *resources.Controller) int {
	if requested > 0 {
		return requested
	}
	w := rc.Workers()
	if w > 4 {
		w = 4
	}
	if w < 1 {
		w = 1
	}
	return w
}

func evidenceBudget(paths, models int) int64 {
	b := int64(64_000_000)
	if paths < 1 {
		paths = 1
	}
	if models < 1 {
		models = 1
	}
	return b / int64(paths) / int64(models)
}
