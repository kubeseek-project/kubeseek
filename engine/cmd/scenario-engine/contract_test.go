package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/schema"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
	"github.com/kubeseek-project/kubeseek/engine/internal/contract"
)

// reportExtensions are the documented fields the engine adds beyond the
// observed report fields (observed-report-fields.json). Adding a field to a
// report object needs an entry here; other new information goes to existing
// sub-structures, the progress log or <out>.diagnostics.json.
var reportExtensions = map[string][]string{
	// Control plane form,
	// evidence, collection gaps and recommendations; not used for verdicts.
	// The identity chains the true paths connect
	// (contracts/report/identity-chains-v1.json); not used for verdicts
	"report": {"control_plane", "identity_chains"},
}

// allowedReportFields unions the observed report fields per object kind and
// the documented extensions.
func allowedReportFields(t *testing.T) map[string]map[string]bool {
	t.Helper()
	raw, err := contract.File("observed-report-fields.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]map[string]struct {
		Fields map[string]any `json:"fields"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	out := map[string]map[string]bool{}
	for _, src := range doc {
		for kind, o := range src {
			if out[kind] == nil {
				out[kind] = map[string]bool{}
			}
			for f := range o.Fields {
				out[kind][f] = true
			}
		}
	}
	for kind, fs := range reportExtensions {
		if out[kind] == nil {
			out[kind] = map[string]bool{}
		}
		for _, f := range fs {
			out[kind][f] = true
		}
	}
	return out
}

// reportObjects lists the object kinds of a report with their field names
// (the classification of observed-report-fields.json).
func reportObjects(doc map[string]any, add func(kind string, obj map[string]any)) {
	add("report", doc)
	results, _ := doc["results"].([]any)
	for _, d := range results {
		def, _ := d.(map[string]any)
		add("definition", def)
		paths, _ := def["paths"].([]any)
		for _, p := range paths {
			path, _ := p.(map[string]any)
			add("path", path)
			if r, ok := path["result"].(map[string]any); ok {
				add("path_result", r)
			}
			for _, key := range []string{"models", "candidates", "node_groups"} {
				kind := map[string]string{"models": "model", "candidates": "candidate", "node_groups": "node_group"}[key]
				list, _ := path[key].([]any)
				for _, x := range list {
					if o, ok := x.(map[string]any); ok {
						add(kind, o)
					}
				}
			}
		}
	}
	if g, ok := doc["result_graph"].(map[string]any); ok {
		nodes, _ := g["nodes"].(map[string]any)
		for _, n := range nodes {
			if o, ok := n.(map[string]any); ok {
				add("graph_node", o)
			}
		}
	}
}

func checkReportFields(t *testing.T, path string, allowed map[string]map[string]bool) {
	t.Helper()
	v, _, err := wire.ReadFile(path, wire.Limits{MaxBytes: 1 << 30, MaxVisits: 1 << 30})
	if err != nil {
		t.Fatal(err)
	}
	extra := map[string]bool{}
	reportObjects(v.(map[string]any), func(kind string, obj map[string]any) {
		for f := range obj {
			if !allowed[kind][f] {
				extra[kind+"."+f] = true
			}
		}
	})
	if len(extra) > 0 {
		ks := make([]string, 0, len(extra))
		for k := range extra {
			ks = append(ks, k)
		}
		sort.Strings(ks)
		t.Errorf("%s: report fields outside the report contract and the documented extensions: %s", filepath.Base(path), strings.Join(ks, ", "))
	}
}

// The sample's U path lists its U
// lineage in unresolved_candidates and its U model says why in
// diagnostic_sample.unresolved_causes; T and F paths list nothing.
func TestUnresolvedReportStructures(t *testing.T) {
	out := filepath.Join(t.TempDir(), "r.json")
	var o, e bytes.Buffer
	if code := runMain(sampleArgs(t, "--out", out), &o, &e); code != 0 {
		t.Fatalf("run failed: %s", e.String())
	}
	v, _, err := wire.ReadFile(out, wire.Limits{MaxBytes: 1 << 30, MaxVisits: 1 << 30})
	if err != nil {
		t.Fatal(err)
	}
	seenU := false
	for _, d := range v.(map[string]any)["results"].([]any) {
		for _, p := range d.(map[string]any)["paths"].([]any) {
			path := p.(map[string]any)
			uc := path["unresolved_candidates"].([]any)
			val := path["result"].(map[string]any)["value"]
			if val != "UNKNOWN" {
				if len(uc) != 0 {
					t.Errorf("%v path lists unresolved candidates: %v", val, uc)
				}
				continue
			}
			seenU = true
			if len(uc) == 0 {
				t.Fatal("a U path lists its U lineage")
			}
			item := uc[0].(map[string]any)
			for _, k := range []string{"kind", "basis", "status", "reason", "steps_evaluated", "lineages", "model_ids", "value"} {
				if _, ok := item[k]; !ok {
					t.Errorf("unresolved candidate lacks %s: %v", k, item)
				}
			}
			for _, m := range path["models"].([]any) {
				ds, _ := m.(map[string]any)["diagnostic_sample"].(map[string]any)
				uc, _ := ds["unresolved_causes"].(map[string]any)
				if uc == nil || uc["decided_by"] != "INPUT" || len(uc["causes"].([]any)) == 0 {
					t.Errorf("U model causes: %v", ds)
				}
			}
		}
	}
	if !seenU {
		t.Skip("the sample has no U path")
	}
}

// The built-in controller catalog only describes controller behavior the
// paths of KubeSeek-070/071 read: for other paths the report is the same with
// or without it (here the sample's user definitions with their own
// selection).
func TestBuiltinControllerCatalogLeavesSelectedResults(t *testing.T) {
	dir := t.TempDir()
	read := func(name string, extra ...string) map[string]any {
		out := filepath.Join(dir, name+".json")
		var o, e bytes.Buffer
		if code := runMain(sampleArgs(t, append(extra, "--out", out)...), &o, &e); code != 0 {
			t.Fatalf("%s: %s", name, e.String())
		}
		v, _, err := wire.ReadFile(out, wire.Limits{MaxBytes: 1 << 30, MaxVisits: 1 << 30})
		if err != nil {
			t.Fatal(err)
		}
		return v.(map[string]any)
	}
	plain, off := read("plain"), read("off", "--builtin-controller-catalog=false")
	for _, k := range []string{"results", "selection", "result_graph", "summary"} {
		if wire.MustDigest(plain[k]) != wire.MustDigest(off[k]) {
			t.Errorf("%s differs without the built-in controller catalog", k)
		}
	}
}

// The built-in controller catalog is loaded
// and digested by default; --builtin-controller-catalog=false turns it off.
// There is no --extensions flag.
func TestBuiltinControllerCatalogByDefault(t *testing.T) {
	dir := t.TempDir()
	header := func(name string, extra ...string) string {
		out := filepath.Join(dir, name+".json")
		var o, e bytes.Buffer
		if code := runMain(sampleArgs(t, append(extra, "--out", out)...), &o, &e); code != 0 {
			t.Fatalf("%s: %s", name, e.String())
		}
		b, err := os.ReadFile(out + ".progress.jsonl")
		if err != nil {
			t.Fatal(err)
		}
		line, _, _ := strings.Cut(string(b), "\n")
		return line
	}
	if h := header("plain"); !strings.Contains(h, "controller_catalog_builtin_sha256") {
		t.Errorf("default run without the built-in catalog: %s", h)
	}
	var o, e bytes.Buffer
	if code := runMain(sampleArgs(t, "--extensions", "--out", filepath.Join(dir, "x.json")), &o, &e); code == 0 {
		t.Error("--extensions must be an unknown flag")
	}
	if h := header("off", "--builtin-controller-catalog=false"); strings.Contains(h, "controller_catalog") {
		t.Errorf("--builtin-controller-catalog=false still loads it: %s", h)
	}
}

// Parallel definition evaluation (engine/parallel.go): --workers changes
// neither the findings nor the full report, byte for byte.
func TestWorkersLeaveReportBytes(t *testing.T) {
	dir := t.TempDir()
	read := func(name string, extra ...string) []byte {
		out := filepath.Join(dir, name+".json")
		var o, e bytes.Buffer
		if code := runMain(sampleArgs(t, append(extra, "--out", out)...), &o, &e); code != 0 {
			t.Fatalf("%s: %s", name, e.String())
		}
		b, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	for _, mode := range [][]string{{"--report-format", "findings"}, {"--report-format", "full"}} {
		one := read("w1", mode...)
		for _, w := range []string{"2", "4"} {
			if got := read("w"+w, append(mode, "--workers", w)...); !bytes.Equal(one, got) {
				t.Errorf("%v: --workers %s report differs from --workers 1", mode, w)
			}
		}
	}
}

// Every object of a new report carries only the observed report fields
// (observed-report-fields.json) or documented extensions. KUBESEEK_CONTRACT_REPORTS
// adds stored reports to check (path list separator).
func TestReportFieldsWithinContract(t *testing.T) {
	allowed := allowedReportFields(t)
	dir := t.TempDir()
	for _, f := range []string{"findings", "full"} {
		out := filepath.Join(dir, f+".json")
		var o, e bytes.Buffer
		if code := runMain(sampleArgs(t, "--report-format", f, "--out", out), &o, &e); code != 0 {
			t.Fatalf("%s run failed: %s", f, e.String())
		}
		checkReportFields(t, out, allowed)
		checkFixPoints(t, out)
		checkChains(t, out)
	}
	for _, p := range filepath.SplitList(os.Getenv("KUBESEEK_CONTRACT_REPORTS")) {
		if p != "" {
			checkReportFields(t, p, allowed)
			checkFixPoints(t, p)
			checkChains(t, p)
		}
	}
}

// checkChains validates the report's identity_chains against
// contracts/report/identity-chains-v1.json and against the report: edges
// and reach rows name listed states, every RELATION edge names a true path
// whose relations list its (source, target) pair when they list them all,
// and an admin chain runs from its start to the admin.
func checkChains(t *testing.T, path string) {
	t.Helper()
	v, _, err := wire.ReadFile(path, wire.Limits{MaxBytes: 1 << 30, MaxVisits: 1 << 30})
	if err != nil {
		t.Fatal(err)
	}
	doc := v.(map[string]any)
	ic, ok := doc["identity_chains"].(map[string]any)
	if !ok {
		if _, stored := doc["integrity"]; stored && os.Getenv("KUBESEEK_CONTRACT_REPORTS") != "" {
			return // a stored report from before identity chains
		}
		t.Errorf("%s: no identity_chains", filepath.Base(path))
		return
	}
	if err := contract.Validate(schema.SchemaIdentityChains, ic); err != nil {
		t.Errorf("%s: identity_chains: %v", filepath.Base(path), err)
		return
	}
	// the relations of the true paths: pairs, and whether all are listed
	type pathRel struct {
		pairs map[[2]string]bool
		all   bool
	}
	rels := map[string]*pathRel{}
	results, _ := doc["results"].([]any)
	for _, r := range results {
		row, _ := r.(map[string]any)
		paths, _ := row["paths"].([]any)
		for _, p := range paths {
			pm, _ := p.(map[string]any)
			wc, _ := pm["witness_coverage"].(map[string]any)
			rel, _ := wc["relations"].(map[string]any)
			if rel == nil {
				continue
			}
			pr := &pathRel{pairs: map[[2]string]bool{},
				all: fmt.Sprint(rel["listed"]) == fmt.Sprint(rel["total"]) && fmt.Sprint(rel["relation_bound"]) == "0"}
			items, _ := rel["items"].([]any)
			for _, it := range items {
				m := it.(map[string]any)
				label := func(k string) string {
					e, _ := m[k].(map[string]any)
					s, _ := e["label"].(string)
					return s
				}
				pr.pairs[[2]string{label("source"), label("target")}] = true
			}
			rels[fmt.Sprint(row["definition_ref"])+"/"+fmt.Sprint(pm["id"])] = pr
		}
	}
	states := map[string]bool{}
	for _, s := range ic["states"].([]any) {
		states[s.(map[string]any)["id"].(string)] = true
	}
	edges, _ := ic["edges"].([]any)
	for i, e := range edges {
		em := e.(map[string]any)
		if !states[em["from"].(string)] || !states[em["to"].(string)] {
			t.Errorf("%s: edge %d names a state not listed: %v", filepath.Base(path), i, em)
		}
		via := em["via"].(map[string]any)
		from := em["from"].(string)
		if strings.HasPrefix(from, "virtual:") {
			t.Errorf("%s: edge %d leaves a virtual identity, which is not followed", filepath.Base(path), i)
		}
		switch via["kind"] {
		case "SELF_GRANT":
			// a ServiceAccount to its virtual identity, or to the admin
			if !strings.HasPrefix(from, "sa:") || (em["to"] != "admin" && !strings.HasPrefix(em["to"].(string), "virtual:"+strings.TrimPrefix(from, "sa:")+":")) {
				t.Errorf("%s: edge %d: self grant %s -> %s", filepath.Base(path), i, from, em["to"])
			}
			continue
		case "RELATION":
		default:
			continue
		}
		rel := via["relation"].(map[string]any)
		target, _ := rel["target"].(string)
		pair := [2]string{fmt.Sprint(rel["source"]), target}
		shown, all := false, true
		for _, id := range via["path_ids"].([]any) {
			key := fmt.Sprint(via["definition_ref"]) + "/" + fmt.Sprint(id)
			pr := rels[key]
			if pr == nil {
				t.Errorf("%s: edge %d names %s, which has no relations", filepath.Base(path), i, key)
				continue
			}
			shown = shown || pr.pairs[pair]
			all = all && pr.all
		}
		if all && !shown {
			t.Errorf("%s: edge %d: %v lists no relation %v -> %v", filepath.Base(path), i, via["path_ids"], rel["source"], rel["target"])
		}
	}
	for i, r := range ic["reach"].([]any) {
		rm := r.(map[string]any)
		start := rm["start"].(string)
		if !states[start] {
			t.Errorf("%s: reach %d starts at a state not listed: %s", filepath.Base(path), i, start)
		}
		chain, _ := rm["admin_chain"].([]any)
		at := start
		for _, x := range chain {
			n, _ := strconv.Atoi(fmt.Sprint(x))
			if n >= len(edges) {
				t.Errorf("%s: reach %d names edge %d of %d", filepath.Base(path), i, n, len(edges))
				break
			}
			em := edges[n].(map[string]any)
			if em["from"] != at {
				t.Errorf("%s: reach %d: chain breaks at edge %d (%v, at %s)", filepath.Base(path), i, n, em["from"], at)
				break
			}
			at = em["to"].(string)
		}
		if len(chain) > 0 && at != "admin" {
			t.Errorf("%s: reach %d: admin chain ends at %s", filepath.Base(path), i, at)
		}
	}
}

// checkFixPoints validates every path's witness_coverage.fix_points against
// contracts/report/fix-points-v1.json (the action recommendation reads
// them through it).
func checkFixPoints(t *testing.T, path string) {
	t.Helper()
	v, _, err := wire.ReadFile(path, wire.Limits{MaxBytes: 1 << 30, MaxVisits: 1 << 30})
	if err != nil {
		t.Fatal(err)
	}
	results, _ := v.(map[string]any)["results"].([]any)
	for _, r := range results {
		row, _ := r.(map[string]any)
		paths, _ := row["paths"].([]any)
		for _, p := range paths {
			pm, _ := p.(map[string]any)
			wc, _ := pm["witness_coverage"].(map[string]any)
			fp, ok := wc["fix_points"]
			rel, hasRel := wc["relations"]
			if hasRel != ok {
				t.Errorf("%s %v/%v: fix_points %v, relations %v", filepath.Base(path), row["id"], pm["id"], ok, hasRel)
			}
			if !ok {
				continue
			}
			if err := contract.Validate(schema.SchemaFixPoints, fp); err != nil {
				t.Errorf("%s %v/%v: %v", filepath.Base(path), row["id"], pm["id"], err)
			}
			if hasRel {
				if err := checkRelations(fp.(map[string]any), rel.(map[string]any)); err != nil {
					t.Errorf("%s %v/%v: relations: %v", filepath.Base(path), row["id"], pm["id"], err)
				}
			}
		}
	}
}

// checkRelations validates a path's witness_coverage.relations against
// contracts/report/relations-v1.json and against its fix_points: the counts
// agree, and every point it names is listed there.
func checkRelations(fp, rel map[string]any) error {
	if err := contract.Validate(schema.SchemaRelations, rel); err != nil {
		return err
	}
	num := func(v any) int64 {
		n, _ := strconv.ParseInt(fmt.Sprint(v), 10, 64)
		return n
	}
	items, _ := rel["items"].([]any)
	if num(rel["listed"]) != int64(len(items)) || num(rel["listed"]) > num(rel["total"]) {
		return fmt.Errorf("listed %v, %d items, total %v", rel["listed"], len(items), rel["total"])
	}
	if num(rel["untraced_lineages"]) != num(fp["untraced_witnesses"]) || num(rel["unseeded_lineages"]) > num(rel["untraced_lineages"]) {
		return fmt.Errorf("untraced %v / %v, fix_points %v", rel["untraced_lineages"], rel["unseeded_lineages"], fp["untraced_witnesses"])
	}
	pts, _ := fp["points"].([]any)
	var traced int64
	for i, it := range items {
		m := it.(map[string]any)
		for _, p := range m["points"].([]any) {
			if num(p) >= int64(len(pts)) {
				return fmt.Errorf("item %d names point %v of %d", i, p, len(pts))
			}
		}
		traced += num(m["witnesses"])
	}
	if num(rel["listed"]) == num(rel["total"]) && num(rel["relation_bound"]) == 0 && traced < num(fp["witnesses"]) {
		return fmt.Errorf("listed relations hold %d witnesses, fix_points %v", traced, fp["witnesses"])
	}
	return nil
}
