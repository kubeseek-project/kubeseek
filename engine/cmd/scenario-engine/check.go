package main

import (
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
	"github.com/kubeseek-project/kubeseek/engine/internal/catalog"
	"github.com/kubeseek-project/kubeseek/engine/internal/checks"
	"github.com/kubeseek-project/kubeseek/engine/internal/report"
)

// Exit codes of `scenario-engine check` (docs/posture-checks-design.md):
// 0 the checks file was written, 2 an input problem (flags, snapshot,
// supplement, a report of another snapshot, an unknown check or framework
// id, --frameworks with --checks), 1 an engine defect.
const (
	checkExitOK     = 0
	checkExitEngine = 1
	checkExitInput  = 2
)

// cmdCheck runs the posture checks:
//
//	scenario-engine check --snapshot S [--supplement P] [--report R] [--checks ID,...] [--frameworks ID,...] [--custom-checks PATH...] --out F|-
//	scenario-engine check --list [--custom-checks PATH...]
//
// Failing checks do not change the exit code: the results are in the file.
func cmdCheck(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("check")
	snapshot := fs.String("snapshot", "", "snapshot file")
	supplement := fs.String("supplement", "", "supplement file (optional; gives the cluster version)")
	reportPath := fs.String("report", "", "scenario report of the same snapshot (optional; links failing objects to the paths that hold)")
	out := fs.String("out", "", "output checks file, - for stdout")
	list := fs.Bool("list", false, "list the built-in (and --custom-checks) checks and exit")
	var only, frameworks, customChecks multiFlag
	fs.Var(&only, "checks", "check ids or aliases, comma-separated (repeatable; default all)")
	fs.Var(&frameworks, "frameworks", "framework ids whose controls to decide, comma-separated (repeatable; needs every check)")
	fs.Var(&customChecks, "custom-checks", "custom posture checks YAML file or directory (repeatable)")
	if err := fs.Parse(args); err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return checkExitInput
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "error: unexpected argument %q\n", fs.Arg(0))
		return checkExitInput
	}
	// the source lock pins the check catalog with the scenario definitions
	if _, err := catalog.Load(nil); err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return checkExitEngine
	}
	cat, err := checks.LoadCatalog()
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return checkExitEngine
	}
	if err := cat.LoadCustom(customChecks); err != nil {
		fmt.Fprintln(stderr, "error:", err)
		var ce *checks.CustomError
		if errors.As(err, &ce) {
			return checkExitInput
		}
		return checkExitEngine
	}
	if *list {
		if *snapshot != "" || *supplement != "" || *reportPath != "" || *out != "" || len(only) > 0 || len(frameworks) > 0 {
			fmt.Fprintln(stderr, "error: --list takes no other flag (except --custom-checks)")
			return checkExitInput
		}
		b, err := wire.Indented(toWire(cat.List()))
		if err == nil {
			_, err = stdout.Write(b)
		}
		if err != nil {
			fmt.Fprintln(stderr, "error:", err)
			return checkExitEngine
		}
		return checkExitOK
	}
	if *snapshot == "" || *out == "" {
		fmt.Fprintln(stderr, "error: check needs --snapshot and --out (or --list)")
		return checkExitInput
	}
	ids, fids := splitList(only), splitList(frameworks)
	if _, err := cat.Select(ids); err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return checkExitInput
	}
	if _, err := cat.SelectFrameworks(fids); err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return checkExitInput
	}
	if len(ids) > 0 && len(fids) > 0 {
		fmt.Fprintln(stderr, "error: --frameworks needs every check: it cannot be used with --checks")
		return checkExitInput
	}
	ctx, err := observation.LoadContext(*snapshot, *supplement)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		var ie *observation.InputError
		if errors.As(err, &ie) {
			return checkExitInput
		}
		return checkExitEngine
	}
	var links *checks.Links
	if *reportPath != "" {
		stored, err := report.Read(*reportPath)
		if err != nil {
			fmt.Fprintln(stderr, "error: report_invalid:", err)
			return checkExitInput
		}
		links, err = checks.ParseLinks(stored.Doc, wire.SHA256Hex(stored.Raw), ctx.SnapshotSHA, ctx.SupplementSHA)
		if err != nil {
			fmt.Fprintln(stderr, "error:", err)
			return checkExitInput
		}
	}
	res, err := checks.Evaluate(checks.Input{Ctx: ctx, Catalog: cat, Only: ids, EngineVersion: report.EngineID, Links: links, Frameworks: fids})
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		var se *checks.SelectionError
		var fe *checks.FrameworkError
		if errors.As(err, &se) || errors.As(err, &fe) {
			return checkExitInput
		}
		return checkExitEngine
	}
	data, err := checks.Encode(res)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return checkExitEngine
	}
	if *out == "-" {
		_, err = stdout.Write(data)
	} else {
		err = report.WriteAtomic(*out, data, 0o644)
	}
	if err != nil {
		fmt.Fprintln(stderr, "error: checks_write_failed:", err)
		return checkExitEngine
	}
	return checkExitOK
}

// splitList reads repeatable comma-separated flag values.
func splitList(values []string) []string {
	var out []string
	for _, v := range values {
		for _, id := range strings.Split(v, ",") {
			if id = strings.TrimSpace(id); id != "" {
				out = append(out, id)
			}
		}
	}
	return out
}

// toWire turns a typed value into the generic form wire.Indented takes.
func toWire(v checks.List) any {
	entries := []any{}
	for _, e := range v.Checks {
		aliases := []any{}
		for _, a := range e.Aliases {
			aliases = append(aliases, a)
		}
		var level any
		if e.Level != nil {
			level = *e.Level
		}
		entries = append(entries, map[string]any{
			"id": e.ID, "aliases": aliases, "group": e.Group, "level": level, "severity": e.Severity,
		})
	}
	frameworks := []any{}
	for _, f := range v.Frameworks {
		frameworks = append(frameworks, f)
	}
	return map[string]any{
		"format": v.Format, "catalog_sha256": v.CatalogSHA256, "checks": entries, "frameworks": frameworks,
	}
}
