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
// supplement, a report of another snapshot, an unknown check id), 1 an
// engine defect.
const (
	checkExitOK     = 0
	checkExitEngine = 1
	checkExitInput  = 2
)

// cmdCheck runs the posture checks:
//
//	scenario-engine check --snapshot S [--supplement P] [--report R] [--checks ID,...] --out F|-
//	scenario-engine check --list
//
// Failing checks do not change the exit code: the results are in the file.
func cmdCheck(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("check")
	snapshot := fs.String("snapshot", "", "snapshot file")
	supplement := fs.String("supplement", "", "supplement file (optional; gives the cluster version)")
	reportPath := fs.String("report", "", "scenario report of the same snapshot (optional; links failing objects to the paths that hold)")
	out := fs.String("out", "", "output checks file, - for stdout")
	list := fs.Bool("list", false, "list the built-in checks and exit")
	var only multiFlag
	fs.Var(&only, "checks", "check ids or aliases, comma-separated (repeatable; default all)")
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
	if *list {
		if *snapshot != "" || *supplement != "" || *reportPath != "" || *out != "" || len(only) > 0 {
			fmt.Fprintln(stderr, "error: --list takes no other flag")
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
	var ids []string
	for _, v := range only {
		for _, id := range strings.Split(v, ",") {
			if id = strings.TrimSpace(id); id != "" {
				ids = append(ids, id)
			}
		}
	}
	if _, err := cat.Select(ids); err != nil {
		fmt.Fprintln(stderr, "error:", err)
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
	res, err := checks.Evaluate(checks.Input{Ctx: ctx, Catalog: cat, Only: ids, EngineVersion: report.EngineID, Links: links})
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		var se *checks.SelectionError
		if errors.As(err, &se) {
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
