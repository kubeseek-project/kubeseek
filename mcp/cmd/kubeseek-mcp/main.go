// Command kubeseek-mcp serves KubeSeek's SIEM rule tools over MCP and offers
// the same operations as CLI subcommands for CI use.
package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	"github.com/kubeseek-project/kubeseek/mcp/internal/esqlcheck"
	"github.com/kubeseek-project/kubeseek/mcp/internal/mcp"
	"github.com/kubeseek-project/kubeseek/mcp/internal/version"
)

const usage = `kubeseek-mcp %s — Sigma / SIEM rules from KubeSeek scenario-engine paths

Usage:
  kubeseek-mcp mcp serve  [--workspace DIR] [--report FILE] [--catalog FILE] [--kubeseek PATH] [--lang ko|en]
                           [--server URL] [--tools results,siem]
                           [--transport stdio|http] [--listen 127.0.0.1:8765] [env KUBESEEK_MCP_TOKEN | --token-file F | --no-auth]
                           [--tls-cert FILE --tls-key FILE] [--allow-remote] [--allow-plaintext]
  kubeseek-mcp coverage   [--report FILE]
  kubeseek-mcp scenarios  [--report FILE] [--status TRUE|FALSE|UNKNOWN]
  kubeseek-mcp ir         --scenario ID --path ID [--report FILE] [--targets splunk,elastic,sentinel]
  kubeseek-mcp draft      --scenario ID --path ID --date YYYY-MM-DD [--report FILE] [--grouping per_signal|any_step|sequence] [--timespan 30m] [--scope] [--include-denied] [--allow-non-true]
  kubeseek-mcp tune       --bundle FILE --patch FILE
  kubeseek-mcp validate   (--bundle FILE | RULE.yml...) [--strict] [--targets ...]
  kubeseek-mcp test       (--bundle FILE | RULE.yml) [--events FILE.jsonl]
  kubeseek-mcp compile    (--bundle FILE | RULE.yml) [--targets ...] [--elastic esql|lucene|both] [--profile siem=name]
  kubeseek-mcp policy     --scenario ID [--paths p001,p002]
  kubeseek-mcp package    --bundle FILE [--targets ...] [--interval 10m]
  kubeseek-mcp export     --bundle FILE --out DIR [--overwrite]
  kubeseek-mcp replay     --scenario ID --path ID [--bundle FILE] [--baseline audit.ndjson] [--apply-suggestions] [--include-events]
  kubeseek-mcp runtime    [--scenario ID [--path ID]] [--targets ...] [--date YYYY-MM-DD] [--no-autotune]
  kubeseek-mcp build      --out DIR [--date YYYY-MM-DD] [--report FILE] [--baseline audit.ndjson] [--scenarios A,B]
                           [--no-autotune] [--min-recall 0.8] [--max-noise 50] [--fail-on-high] [--targets ...] [--interval 10m]
  kubeseek-mcp diff       --old manifest.json --new manifest.json [--out scorecard.md] [--allow-regression]
  kubeseek-mcp esql-check --dir BUILD_DIR --es http://localhost:9200 [--strict] [--wait 120s]   (env ES_USERNAME/ES_PASSWORD or ES_API_KEY)

Scenario definitions are the ones built into KubeSeek; --definitions DIR reads another directory instead.
Paths for --report/--bundle/--out are resolved inside --workspace (default: current directory).
Exit codes: 0 ok, 1 validation failed, 2 bad input, 3 internal error.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintf(os.Stderr, usage, version.Generator)
		os.Exit(2)
	}
	cmd := os.Args[1]
	args := os.Args[2:]
	if cmd == "mcp" {
		if len(args) == 0 || args[0] != "serve" {
			fmt.Fprintln(os.Stderr, "usage: kubeseek-mcp mcp serve ...")
			os.Exit(2)
		}
		args = args[1:]
	}
	if cmd == "-h" || cmd == "--help" || cmd == "help" {
		fmt.Printf(usage, version.Generator)
		return
	}
	if cmd == "version" {
		fmt.Println(version.Generator)
		return
	}
	switch cmd {
	case "diff":
		os.Exit(runDiff(args))
	case "esql-check":
		os.Exit(runESQL(args))
	}
	os.Exit(run(cmd, args))
}

type common struct {
	fs          *flag.FlagSet
	definitions *string
	workspace   *string
	report      *string
	catalog     *string
	kubeseek    *string
	lang        *string
	server      *string
	tools       *string
}

func newCommon(name string) common {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	return common{
		fs:          fs,
		definitions: fs.String("definitions", "", "read scenario definitions from this directory instead of the built-in ones"),
		workspace:   fs.String("workspace", ".", "workspace root for reports and outputs"),
		report:      fs.String("report", "", "engine report (kubeseek.scenario-report.v1), workspace-relative"),
		catalog:     fs.String("catalog", "", "catalog override file"),
		kubeseek:    fs.String("kubeseek", "", "kubeseek CLI for the scan-result tools (default: next to kubeseek-mcp, else PATH)"),
		lang:        fs.String("lang", "", "language of the scan-result tools' text: ko or en (default: the CLI's choice)"),
		server:      fs.String("server", "", "read scan results from this kubeseek-server (http on 127.0.0.1, or https); kubeseek mcp serve sets it"),
		tools:       fs.String("tools", "", "tool groups to offer: results, siem (default both)"),
	}
}

func (c common) app() (*mcp.App, error) {
	ws, err := filepath.Abs(*c.workspace)
	if err != nil {
		return nil, err
	}
	if *c.lang != "" && *c.lang != "ko" && *c.lang != "en" {
		return nil, fmt.Errorf("--lang must be ko or en")
	}
	cli := *c.kubeseek
	if cli != "" {
		if cli, err = filepath.Abs(cli); err != nil {
			return nil, err
		}
	}
	return mcp.NewApp(mcp.Config{Workspace: ws, DefinitionsDir: *c.definitions, DefaultReport: *c.report, CatalogFile: *c.catalog,
		CLIPath: cli, Lang: *c.lang, Server: *c.server, Tools: splitCSV(*c.tools)})
}

func run(cmd string, argv []string) int {
	c := newCommon(cmd)
	fs := c.fs
	scenario := fs.String("scenario", "", "scenario id")
	path := fs.String("path", "", "path id")
	date := fs.String("date", "", "rule date YYYY-MM-DD")
	grouping := fs.String("grouping", "", "per_signal | any_step")
	scope := fs.Bool("scope", false, "scope to report namespaces")
	denied := fs.Bool("include-denied", false, "also match denied requests")
	nonTrue := fs.Bool("allow-non-true", false, "allow FALSE/UNKNOWN paths")
	bundle := fs.String("bundle", "", "rule bundle JSON")
	patch := fs.String("patch", "", "tuning patch JSON")
	strict := fs.Bool("strict", false, "treat W-SEM as errors")
	targets := fs.String("targets", "", "comma-separated SIEMs")
	elastic := fs.String("elastic", "", "esql | lucene | both")
	profileFlag := fs.String("profile", "", "comma-separated siem=profile")
	events := fs.String("events", "", "audit events JSONL")
	paths := fs.String("paths", "", "comma-separated path ids")
	out := fs.String("out", "", "output directory")
	overwrite := fs.Bool("overwrite", false, "overwrite files")
	status := fs.String("status", "", "TRUE | FALSE | UNKNOWN")
	transport := fs.String("transport", "stdio", "stdio | http")
	listen := fs.String("listen", "127.0.0.1:8765", "http listen address")
	// no default from the environment: the usage text prints defaults
	token := fs.String("token", "", "bearer token for http (prefer env KUBESEEK_MCP_TOKEN or --token-file: arguments show in process lists)")
	tokenFile := fs.String("token-file", "", "read the http bearer token from this file")
	noAuth := fs.Bool("no-auth", false, "serve http without a token (loopback only)")
	tlsCert := fs.String("tls-cert", "", "TLS certificate file for http")
	tlsKey := fs.String("tls-key", "", "TLS private key file for http")
	allowRemote := fs.Bool("allow-remote", false, "allow a non-loopback listen address (token and TLS required)")
	allowPlain := fs.Bool("allow-plaintext", false, "allow a non-loopback listener without TLS (only behind a TLS-terminating proxy)")
	origins := fs.String("allowed-origins", "", "extra allowed Origin values for http")
	interval := fs.String("interval", "", "package schedule, e.g. 10m")
	timespan := fs.String("timespan", "", "sequence window, e.g. 30m")
	baseline := fs.String("baseline", "", "NDJSON audit export used as benign reference (workspace-relative)")
	applySug := fs.Bool("apply-suggestions", false, "replay: also return the tuned bundle")
	inclEvents := fs.Bool("include-events", false, "replay: return synthesized attack events")
	scenarios := fs.String("scenarios", "", "build: only these scenario ids")
	noTune := fs.Bool("no-autotune", false, "build: ship rules without replay tuning suggestions")
	minRecall := fs.Float64("min-recall", 0, "build gate: minimum per-path recall")
	maxNoise := fs.Float64("max-noise", 0, "build gate: maximum benign alerts/day per path after tuning")
	failHigh := fs.Bool("fail-on-high", false, "build gate: fail on high findings (missed primary step, uncovered step)")
	if err := fs.Parse(argv); err != nil {
		return 2
	}
	app, err := c.app()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	defer app.Close()
	logger := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	if cmd == "mcp" {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
		defer stop()
		logger.Info("kubeseek-mcp mcp serve", "version", version.Generator, "transport", *transport, "definitions", *c.definitions, "workspace", *c.workspace,
			"server", *c.server, "tools", *c.tools)
		srv := mcp.NewServer(app, logger)
		switch *transport {
		case "stdio":
			if err := srv.ServeStdio(ctx); err != nil {
				logger.Error("serve", "err", err)
				return 3
			}
			return 0
		case "http":
			hc := httpConfig{Listen: *listen, Token: *token, TokenFile: *tokenFile, NoAuth: *noAuth,
				TLSCert: *tlsCert, TLSKey: *tlsKey, AllowRemote: *allowRemote, AllowPlaintext: *allowPlain}
			fs.Visit(func(f *flag.Flag) { hc.TokenFlag = hc.TokenFlag || f.Name == "token" })
			if !hc.TokenFlag {
				hc.Token = os.Getenv("KUBESEEK_MCP_TOKEN")
			}
			tok, err := hc.check()
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				return 2
			}
			if hc.TokenFlag {
				logger.Warn("--token shows in process lists; prefer env KUBESEEK_MCP_TOKEN or --token-file")
			}
			hs := &http.Server{Addr: *listen, Handler: srv.HTTPHandler(mcp.HTTPOptions{Token: tok, AllowedOrigins: splitCSV(*origins)}),
				ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 60 * time.Second,
				IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 64 << 10}
			go func() { <-ctx.Done(); hs.Close() }()
			scheme := "http"
			if hc.TLSCert != "" {
				scheme = "https"
				hs.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
			}
			logger.Info("listening", "addr", scheme+"://"+*listen+"/mcp", "auth", tok != "")
			if scheme == "https" {
				err = hs.ListenAndServeTLS(hc.TLSCert, hc.TLSKey)
			} else {
				err = hs.ListenAndServe()
			}
			if err != nil && !errors.Is(err, http.ErrServerClosed) {
				logger.Error("serve", "err", err)
				return 3
			}
			return 0
		}
		fmt.Fprintln(os.Stderr, "--transport must be stdio or http")
		return 2
	}

	profMap := map[string]string{}
	for _, kv := range splitCSV(*profileFlag) {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			fmt.Fprintln(os.Stderr, "--profile expects siem=name")
			return 2
		}
		profMap[k] = v
	}
	ruleArgs := func() (map[string]any, error) {
		m := map[string]any{}
		if *bundle != "" {
			b, err := readJSON(*c.workspace, *bundle)
			if err != nil {
				return nil, err
			}
			m["bundle"] = b
			return m, nil
		}
		if fs.NArg() != 1 {
			return nil, errors.New("pass --bundle FILE or exactly one RULE.yml")
		}
		y, err := os.ReadFile(fs.Arg(0))
		if err != nil {
			return nil, err
		}
		m["sigma_yaml"] = string(y)
		return m, nil
	}
	var tool string
	in := map[string]any{}
	switch cmd {
	case "build":
		m, err := mcp.Build(app, mcp.BuildOptions{Out: *out, RuleDate: *date, Report: *c.report, Baseline: *baseline,
			Targets: splitCSV(*targets), Scenarios: splitCSV(*scenarios), Timespan: *timespan, Interval: *interval,
			AllowNonTrue: *nonTrue, NoAutoTune: *noTune,
			Gates: mcp.Gates{MinRecall: *minRecall, MaxNoisePerDay: *maxNoise, FailOnHigh: *failHigh}})
		if err != nil {
			fmt.Fprintln(os.Stderr, "build:", err)
			return 3
		}
		t := m.Totals
		fmt.Printf("built %d/%d paths, %d rules (%d deployed per SIEM), recall %.3f, benign alerts/day %.1f -> %.1f after tuning, %d high findings\n",
			t.PathsBuilt, t.Paths, t.Rules, t.DeployedRules, t.Recall, t.NoisePerDay, t.NoisePerDayTuned, t.HighFindings)
		if rs := m.Runtime; rs != nil {
			fmt.Printf("steps: %d audit, %d runtime, %d blind; runtime: %d rules (%d valid), recall %.3f, benign alerts/day %.1f -> %.1f after tuning, %d Tetragon policies\n",
				t.AuditSteps, t.RuntimeSteps, t.BlindSteps, rs.Summary.Rules, rs.Summary.ValidRules, rs.Summary.Recall, rs.Summary.NoisePerDay, rs.Summary.NoisePerDayTuned, rs.Summary.TracingPolicies)
		}
		if ch := m.Chains; ch != nil {
			c := ch.Summary
			fmt.Printf("workload chains: %d rules (%d valid, %d audit+runtime) on %d/%d mixed paths, %d steps (%d token joins); replayed recall %.3f (%d/%d), decoys fired %d/%d, other alerts %d\n",
				c.Rules, c.ValidRules, c.CrossTelemetry, c.Paths, c.MixedPaths, c.ChainedSteps, c.TokenJoins, c.Recall, c.Detected, c.Instances, c.DecoysFired, c.Decoys, c.OtherAlerts)
		}
		for _, f := range m.GateFailed {
			fmt.Println("GATE:", f)
		}
		if len(m.GateFailed) > 0 {
			return 1
		}
		return 0
	case "replay":
		tool = "kubeseek_replay_attack"
		in["scenario_id"], in["path_id"] = *scenario, *path
		if *bundle != "" {
			b, err := readJSON(*c.workspace, *bundle)
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				return 2
			}
			in["bundle"] = b
		}
		if *baseline != "" {
			in["baseline_path"] = *baseline
		}
		in["apply_suggestions"], in["include_events"], in["allow_non_true"] = *applySug, *inclEvents, *nonTrue
		if *timespan != "" {
			in["timespan"] = *timespan
		}
	case "runtime":
		tool = "kubeseek_runtime_rules"
		if *scenario != "" {
			in["scenario_id"] = *scenario
		}
		if *path != "" {
			in["path_id"] = *path
		}
		if t := splitCSV(*targets); len(t) > 0 {
			in["target_siems"] = t
		}
		if *date != "" {
			in["rule_date"] = *date
		}
		in["no_autotune"], in["include_sigma"] = *noTune, true
	case "coverage":
		tool = "kubeseek_coverage_report"
	case "package":
		tool = "kubeseek_package_rules"
		b, err := readJSON(*c.workspace, *bundle)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
		in["bundle"] = b
		if t := splitCSV(*targets); len(t) > 0 {
			in["targets"] = t
		}
		if *interval != "" {
			in["interval"] = *interval
		}
	case "scenarios":
		tool = "kubeseek_list_scenarios"
		if *status != "" {
			in["status"] = *status
		}
	case "ir":
		tool = "kubeseek_extract_detection_ir"
		in["scenario_id"], in["path_id"] = *scenario, *path
		if t := splitCSV(*targets); len(t) > 0 {
			in["target_siems"] = t
		}
		if len(profMap) > 0 {
			in["profiles"] = profMap
		}
	case "draft":
		tool = "kubeseek_draft_sigma_rule"
		in["scenario_id"], in["path_id"], in["rule_date"] = *scenario, *path, *date
		if *grouping != "" {
			in["grouping"] = *grouping
		}
		if *timespan != "" {
			in["timespan"] = *timespan
		}
		in["scope_to_cluster_context"], in["include_denied"], in["allow_non_true"] = *scope, *denied, *nonTrue
	case "tune":
		tool = "kubeseek_apply_tuning_patch"
		b, err := readJSON(*c.workspace, *bundle)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
		p, err := readJSON(*c.workspace, *patch)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
		in["bundle"], in["patch"] = b, p
	case "validate":
		tool = "kubeseek_validate_sigma_rule"
		if *bundle == "" && fs.NArg() > 1 {
			code := 0
			for _, f := range fs.Args() {
				y, err := os.ReadFile(f)
				if err != nil {
					fmt.Fprintln(os.Stderr, err)
					return 2
				}
				if rc := call(app, tool, map[string]any{"sigma_yaml": string(y), "strict": *strict}); rc > code {
					code = rc
				}
			}
			return code
		}
		m, err := ruleArgs()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
		in = m
		in["strict"] = *strict
		if t := splitCSV(*targets); len(t) > 0 {
			in["target_siems"] = t
		}
	case "test":
		tool = "kubeseek_test_sigma_rule"
		m, err := ruleArgs()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
		in = m
		if *events != "" {
			b, err := os.ReadFile(*events)
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				return 2
			}
			var evs []json.RawMessage
			for _, l := range strings.Split(string(b), "\n") {
				if strings.TrimSpace(l) != "" {
					evs = append(evs, json.RawMessage(l))
				}
			}
			in["events"] = evs
		}
	case "compile":
		tool = "kubeseek_compile_siem_query"
		m, err := ruleArgs()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
		in = m
		if t := splitCSV(*targets); len(t) > 0 {
			in["targets"] = t
		}
		if *elastic != "" {
			in["elastic_language"] = *elastic
		}
		if len(profMap) > 0 {
			in["profiles"] = profMap
		}
	case "policy":
		tool = "kubeseek_generate_audit_policy"
		in["scenario_id"] = *scenario
		if p := splitCSV(*paths); len(p) > 0 {
			in["path_ids"] = p
		}
	case "export":
		tool = "kubeseek_export_rule_bundle"
		b, err := readJSON(*c.workspace, *bundle)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
		in["bundle"], in["output_dir"], in["overwrite"] = b, *out, *overwrite
		if t := splitCSV(*targets); len(t) > 0 {
			in["targets"] = t
		}
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n"+usage, cmd, version.Generator)
		return 2
	}
	return call(app, tool, in)
}

func call(app *mcp.App, tool string, in map[string]any) int {
	b, _ := json.Marshal(in)
	v, err := mcp.CallTool(app, tool, b)
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err != nil {
		var ip interface{ InvalidParams() bool }
		enc.Encode(map[string]any{"error": err.Error()})
		if errors.As(err, &ip) {
			return 2
		}
		if strings.HasPrefix(err.Error(), "E-INTERNAL") {
			return 3
		}
		return 1
	}
	enc.Encode(v)
	if m, ok := v.(interface{ IsValid() bool }); ok && !m.IsValid() {
		return 1
	}
	if strings.Contains(mustJSON(v), `"valid": false`) || strings.Contains(mustJSON(v), `"valid":false`) {
		return 1
	}
	return 0
}

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func readJSON(ws, rel string) (json.RawMessage, error) {
	if rel == "" {
		return nil, errors.New("missing file argument")
	}
	p := rel
	if !filepath.IsAbs(p) {
		p = filepath.Join(ws, rel)
	}
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 64<<20))
	if err != nil {
		return nil, err
	}
	if !json.Valid(b) {
		return nil, fmt.Errorf("%s is not valid JSON", rel)
	}
	return b, nil
}

func splitCSV(s string) []string {
	var out []string
	for _, x := range strings.Split(s, ",") {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}

func runDiff(argv []string) int {
	fs := flag.NewFlagSet("diff", flag.ContinueOnError)
	oldF := fs.String("old", "", "manifest.json of the target branch build")
	newF := fs.String("new", "", "manifest.json of this build")
	out := fs.String("out", "", "write the Markdown scorecard with the diff here")
	allow := fs.Bool("allow-regression", false, "exit 0 even when paths regress")
	if err := fs.Parse(argv); err != nil {
		return 2
	}
	load := func(p string) (*mcp.Manifest, error) {
		b, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		var m mcp.Manifest
		if err := json.Unmarshal(b, &m); err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		if m.Format != mcp.ManifestFormat {
			return nil, fmt.Errorf("%s: not a %s", p, mcp.ManifestFormat)
		}
		return &m, nil
	}
	nm, err := load(*newF)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	var d *mcp.Diff
	if *oldF != "" {
		if _, err := os.Stat(*oldF); err == nil {
			om, err := load(*oldF)
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				return 2
			}
			d = mcp.Compare(om, nm)
		} else {
			fmt.Fprintln(os.Stderr, "no baseline manifest at", *oldF, "- reporting this build only")
		}
	}
	md := mcp.Scorecard(nm, d)
	if *out != "" {
		if err := os.WriteFile(*out, []byte(md), 0o644); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 3
		}
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if d != nil {
		enc.Encode(d)
		if len(d.Regressions) > 0 && !*allow {
			return 1
		}
	} else {
		fmt.Print(md)
	}
	return 0
}

func runESQL(argv []string) int {
	fs := flag.NewFlagSet("esql-check", flag.ContinueOnError)
	dir := fs.String("dir", "", "build output directory (has corpus/ and esql/)")
	es := fs.String("es", os.Getenv("ES_URL"), "Elasticsearch URL")
	strict := fs.Bool("strict", false, "also fail on known multi-valued divergences")
	wait := fs.Duration("wait", 2*time.Minute, "wait this long for the cluster")
	out := fs.String("out", "", "write report JSON here (Markdown next to it)")
	if err := fs.Parse(argv); err != nil {
		return 2
	}
	if *dir == "" || *es == "" {
		fmt.Fprintln(os.Stderr, "--dir and --es are required")
		return 2
	}
	o := esqlcheck.Options{URL: *es, Dir: *dir, Username: os.Getenv("ES_USERNAME"), Password: os.Getenv("ES_PASSWORD"), APIKey: os.Getenv("ES_API_KEY")}
	ctx, cancel := context.WithTimeout(context.Background(), *wait+20*time.Minute)
	defer cancel()
	wctx, wcancel := context.WithTimeout(ctx, *wait)
	err := esqlcheck.WaitReady(wctx, o)
	wcancel()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 3
	}
	rep, err := esqlcheck.Run(ctx, o)
	if err != nil {
		fmt.Fprintln(os.Stderr, "esql-check:", err)
		return 3
	}
	md := esqlcheck.Markdown(rep)
	fmt.Print(md)
	if *out != "" {
		b, _ := json.MarshalIndent(rep, "", "  ")
		if err := os.WriteFile(*out, b, 0o644); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 3
		}
		_ = os.WriteFile(strings.TrimSuffix(*out, filepath.Ext(*out))+".md", []byte(md), 0o644)
	}
	if !rep.OK(*strict) {
		return 1
	}
	return 0
}
