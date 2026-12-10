package report

import (
	"bytes"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

const sampleDir = "../../../validation/sample"

func needSample(t *testing.T) {
	if _, err := os.Stat(sampleDir); err != nil {
		t.Skip("validation/sample not available")
	}
}

// Stored sample reports must be readable and their `results` output must be
// byte-identical to the stored `scenario-engine results` stdout.
func TestStoredSampleReadCompatibility(t *testing.T) {
	needSample(t)
	for _, f := range []string{"findings", "full"} {
		st, err := Read(filepath.Join(sampleDir, f, "report.json"))
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		all, _ := st.AllOutput()
		want, _ := os.ReadFile(filepath.Join(sampleDir, f, "results.all.json"))
		if !bytes.Equal(all, want) {
			t.Errorf("%s: results --report output differs", f)
		}
		one, err := st.DefinitionOutput("user:CUSTOM-900:user")
		if err != nil {
			t.Fatal(err)
		}
		want, _ = os.ReadFile(filepath.Join(sampleDir, f, "results.one.json"))
		if !bytes.Equal(one, want) {
			t.Errorf("%s: results --definition output differs", f)
		}
		// the text summary is a pure projection of the stored report
		txt := Summary(st.Doc, SummaryInputs{FileSHA: st.FileSHA})
		want, _ = os.ReadFile(filepath.Join(sampleDir, f, "report.json.summary.txt"))
		if txt != string(want) {
			t.Errorf("%s: summary differs:\n%s\n---\n%s", f, txt, want)
		}
	}
}

func TestReaderRejectsDamage(t *testing.T) {
	needSample(t)
	raw, _ := os.ReadFile(filepath.Join(sampleDir, "findings", "report.json"))
	dir := t.TempDir()
	cases := map[string]func(map[string]any){
		"seal": func(d map[string]any) { d["snapshot_id"] = "x" },
		"count": func(d map[string]any) {
			d["summary"].(map[string]any)["TRUE"] = wire.NewInt(2)
			_, _ = wire.Seal(d)
		},
		"dangling": func(d map[string]any) {
			res := d["results"].([]any)[0].(map[string]any)["result"].(map[string]any)
			res["details"].(map[string]any)["result_node_id"] = strings.Repeat("0", 64)
			_, _ = wire.Seal(d)
		},
		"ref-mismatch": func(d map[string]any) {
			res := d["results"].([]any)[0].(map[string]any)["result"].(map[string]any)
			res["reason"] = "complete_any"
			_, _ = wire.Seal(d)
		},
	}
	for name, mutate := range cases {
		v, _ := wire.Decode(raw, wire.Limits{})
		doc := v.(map[string]any)
		mutate(doc)
		b, _ := Encode(doc)
		p := filepath.Join(dir, name+".json")
		_ = os.WriteFile(p, b, 0o600)
		if _, err := Read(p); err == nil {
			t.Errorf("%s: damaged report accepted", name)
		}
	}
	p := filepath.Join(dir, "truncated.json")
	_ = os.WriteFile(p, raw[:len(raw)/2], 0o600)
	if _, err := Read(p); err == nil {
		t.Error("truncated report accepted")
	}
}

// shape renders the public structure (keys and JSON types) of a document.
func shape(v any, prefix string, out map[string]string) {
	switch x := v.(type) {
	case map[string]any:
		out[prefix] = "object"
		for k, e := range x {
			// maps keyed by digests or refs are compared by value shape only
			key := k
			if wire.IsDigest(k) || strings.Contains(k, ":") || strings.HasPrefix(k, "p0") {
				key = "*"
			}
			shape(e, prefix+"/"+key, out)
		}
	case []any:
		out[prefix] = "array"
		for _, e := range x {
			shape(e, prefix+"[]", out)
		}
	default:
		add(out, prefix, wire.TypeName(v))
	}
}

// add accumulates the set of JSON types observed at a path.
func add(out map[string]string, k, typ string) {
	cur := out[k]
	if cur == "" {
		out[k] = typ
		return
	}
	parts := strings.Split(cur, "|")
	for _, p := range parts {
		if p == typ {
			return
		}
	}
	parts = append(parts, typ)
	sort.Strings(parts)
	out[k] = strings.Join(parts, "|")
}

func shapeOf(t *testing.T, path string) map[string]string {
	v, _, err := wire.ReadFile(path, wire.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	shape(v, "", out)
	return out
}

// CompareShapes reports public fields present in one document but not the other.
func compareShapes(a, b map[string]string, ignore func(string) bool) []string {
	var diff []string
	for k, v := range a {
		if ignore(k) {
			continue
		}
		if w, ok := b[k]; !ok {
			diff = append(diff, "missing in new: "+k)
		} else if !typesCompatible(v, w) {
			diff = append(diff, "type differs: "+k+" "+v+"/"+w)
		}
	}
	for k := range b {
		if ignore(k) {
			continue
		}
		if _, ok := a[k]; !ok {
			diff = append(diff, "extra in new: "+k)
		}
	}
	sort.Strings(diff)
	return diff
}

// New reports for the sample inputs must expose the same public fields as
// the stored sample reports. Builder-internal analysis payloads and the
// documented implementation extension are excluded.
func TestNewSampleReportShape(t *testing.T) {
	newDir := os.Getenv("KUBESEEK_NEW_SAMPLE_DIR")
	if newDir == "" {
		t.Skip("set KUBESEEK_NEW_SAMPLE_DIR to a directory with new-findings/ and new-full/")
	}
	ignore := func(k string) bool {
		return strings.HasPrefix(k, "/generated_analysis/builder/child_analysis_summary") ||
			k == "/implementation/implemented_operations" || k == "/implementation/implemented_operations[]" ||
			// documented extensions: the control plane section; U lineage diagnostics
			// inside existing sub-structures
			strings.HasPrefix(k, "/control_plane") ||
			strings.HasPrefix(k, "/results[]/paths[]/unresolved_candidates[]") ||
			strings.HasPrefix(k, "/results[]/paths[]/models[]/diagnostic_sample/unresolved_causes") ||
			strings.HasPrefix(k, "/results[]/paths[]/models[]/diagnostic_sample/deciding_leaf")
	}
	for _, f := range []string{"findings", "full"} {
		old := shapeOf(t, filepath.Join(sampleDir, f, "report.json"))
		nw := shapeOf(t, filepath.Join(newDir, "new-"+f, "report.json"))
		if d := compareShapes(old, nw, ignore); len(d) > 0 {
			t.Errorf("%s public field differences:\n%s", f, strings.Join(d, "\n"))
		}
		if _, err := Read(filepath.Join(newDir, "new-"+f, "report.json")); err != nil {
			t.Errorf("%s: new report fails verification: %v", f, err)
		}
	}
}

// typesCompatible accepts null vs. a value (optional digests) and subsets
// (a sample may only exercise one of boolean/"UNKNOWN").
func typesCompatible(a, b string) bool {
	if a == b {
		return true
	}
	as, bs := strings.Split(a, "|"), strings.Split(b, "|")
	sub := func(x, y []string) bool {
		for _, e := range x {
			if e == "null" {
				continue
			}
			found := false
			for _, f := range y {
				if f == e {
					found = true
				}
			}
			if !found {
				return false
			}
		}
		return true
	}
	return sub(as, bs) || sub(bs, as)
}
func TestBundleBudgetCountsProgress(t *testing.T) {
	needSample(t)
	st, err := Read(filepath.Join(sampleDir, "findings", "report.json"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	out := filepath.Join(dir, "report.json")
	f, _ := os.Create(out + ".progress.jsonl")
	if err := f.Truncate(MaxReportBytes - 1000); err != nil { // sparse: near the budget
		t.Fatal(err)
	}
	f.Close()
	if err := Publish(out, st.Doc, SummaryInputs{}); err == nil || !strings.Contains(err.Error(), "report_bundle_too_large") {
		t.Fatalf("bundle including the progress log must exceed the budget, got %v", err)
	}
	if _, err := os.Stat(out); err == nil {
		t.Fatal("no report may be published over budget")
	}
}
