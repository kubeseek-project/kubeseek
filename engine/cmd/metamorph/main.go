// Command metamorph builds metamorphic input variants and checks engine runs
// against them, to test that verdicts scale and generalize.
//
//	metamorph transform --snapshot S [--supplement P] --mode rename|shuffle|partial|version [--collection KEY] [--version V] [--seed X] --out DIR
//	metamorph compare --mode same|rename|partial|nomodel --base BASE.progress.jsonl --variant VAR.progress.jsonl
//	        [--mapping DIR/mapping.json] [--base-connections A.json --variant-connections B.json] [--model general-v1]
//
// compare exits 1 when a relation is violated (review-only findings do not
// fail).
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/kubeseek-project/kubeseek/contracts/wire"
	"github.com/kubeseek-project/kubeseek/engine/internal/metamorph"
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, out, errw io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(errw, "usage: metamorph transform|compare ...")
		return 2
	}
	switch args[0] {
	case "transform":
		return transform(args[1:], out, errw)
	case "compare":
		return compare(args[1:], out, errw)
	}
	fmt.Fprintf(errw, "unknown command %q\n", args[0])
	return 2
}

func transform(args []string, out, errw io.Writer) int {
	fs := flag.NewFlagSet("transform", flag.ContinueOnError)
	fs.SetOutput(errw)
	snap := fs.String("snapshot", "", "")
	sup := fs.String("supplement", "", "")
	mode := fs.String("mode", "", "rename, shuffle, partial or version")
	coll := fs.String("collection", "", "partial: inventory collection key")
	ver := fs.String("version", "", "version: the component version to observe (v1.Y.Z)")
	seed := fs.String("seed", "metamorph-1", "")
	dir := fs.String("out", "", "output directory (created)")
	scale := fs.Int("input-limit-scale", 1, "raise the decode limits for large inputs")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *snap == "" || *dir == "" {
		fmt.Fprintln(errw, "--snapshot and --out are required")
		return 2
	}
	lim := wire.Limits{}
	if *scale > 1 {
		lim = wire.Limits{MaxBytes: int64(*scale) * wire.DefaultMaxBytes, MaxVisits: *scale * wire.DefaultMaxVisits}
	}
	d, err := metamorph.Load(*snap, *sup, lim)
	if err != nil {
		fmt.Fprintln(errw, err)
		return 1
	}
	var mapping *metamorph.Mapping
	switch *mode {
	case "rename":
		mapping, err = metamorph.Rename(d, *seed)
	case "shuffle":
		err = metamorph.Shuffle(d, *seed)
	case "partial":
		err = metamorph.Partial(d, *coll)
	case "version":
		var n int
		n, err = metamorph.Version(d, *ver)
		fmt.Fprintf(out, "rewrote %d version fields to %s\n", n, *ver)
	default:
		err = fmt.Errorf("unknown --mode %q", *mode)
	}
	if err != nil {
		fmt.Fprintln(errw, err)
		return 1
	}
	if err := os.MkdirAll(*dir, 0o755); err != nil {
		fmt.Fprintln(errw, err)
		return 1
	}
	write := func(name string, v any) error {
		b, err := wire.Canonical(v)
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(*dir, name), b, 0o600)
	}
	if err := write("snapshot.json", d.Snapshot); err != nil {
		fmt.Fprintln(errw, err)
		return 1
	}
	if d.Supplement != nil {
		if err := write("supplement.json", d.Supplement); err != nil {
			fmt.Fprintln(errw, err)
			return 1
		}
	}
	if mapping != nil {
		b, _ := json.MarshalIndent(mapping, "", " ")
		if err := os.WriteFile(filepath.Join(*dir, "mapping.json"), b, 0o600); err != nil {
			fmt.Fprintln(errw, err)
			return 1
		}
		fmt.Fprintf(out, "renamed %d names, %d uids\n", len(mapping.Names), len(mapping.UIDs))
	}
	fmt.Fprintf(out, "wrote %s\n", *dir)
	return 0
}

func compare(args []string, out, errw io.Writer) int {
	fs := flag.NewFlagSet("compare", flag.ContinueOnError)
	fs.SetOutput(errw)
	mode := fs.String("mode", "same", "same, rename, partial or nomodel")
	basePath := fs.String("base", "", "base progress log")
	varPath := fs.String("variant", "", "variant progress log")
	mapPath := fs.String("mapping", "", "rename: mapping.json")
	baseConn := fs.String("base-connections", "", "")
	varConn := fs.String("variant-connections", "", "")
	model := fs.String("model", "general-v1", "nomodel: the model run to compare with")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	base, err := metamorph.LoadProgress(*basePath)
	if err != nil {
		fmt.Fprintln(errw, err)
		return 1
	}
	variant, err := metamorph.LoadProgress(*varPath)
	if err != nil {
		fmt.Fprintln(errw, err)
		return 1
	}
	var inv *metamorph.Mapping
	if *mapPath != "" {
		b, err := os.ReadFile(*mapPath)
		if err != nil {
			fmt.Fprintln(errw, err)
			return 1
		}
		var m metamorph.Mapping
		if err := json.Unmarshal(b, &m); err != nil {
			fmt.Fprintln(errw, err)
			return 1
		}
		inv = m.Inverse()
	}
	var findings []metamorph.Finding
	switch *mode {
	case "same", "rename":
		findings = metamorph.CompareSame(base, variant, inv)
	case "partial":
		findings = metamorph.ComparePartial(base, variant)
	case "nomodel":
		findings = metamorph.CompareNoModel(base, variant, *model)
	default:
		fmt.Fprintf(errw, "unknown --mode %q\n", *mode)
		return 2
	}
	if *baseConn != "" && *varConn != "" {
		a, err := metamorph.LoadConnections(*baseConn, nil)
		if err != nil {
			fmt.Fprintln(errw, err)
			return 1
		}
		b, err := metamorph.LoadConnections(*varConn, inv)
		if err != nil {
			fmt.Fprintln(errw, err)
			return 1
		}
		findings = append(findings, metamorph.CompareConnections(a, b)...)
	}
	violations := 0
	for _, f := range findings {
		tag := "VIOLATION"
		if f.Review {
			tag = "review"
		} else {
			violations++
		}
		fmt.Fprintf(out, "%s %s: base %q variant %q (%s)\n", tag, f.Key, f.Base, f.Variant, f.Relation)
	}
	fmt.Fprintf(out, "compared %d base entries, %d variant entries: %d violations, %d review\n",
		len(base), len(variant), violations, len(findings)-violations)
	if violations > 0 {
		return 1
	}
	return 0
}
