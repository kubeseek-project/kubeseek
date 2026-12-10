package report

import (
	"errors"
	"fmt"

	"github.com/kubeseek-project/kubeseek/contracts/wire"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
)

// MaxReportBytes bounds the stored-report reader.
const MaxReportBytes = 100_000_000

// Stored is a verified stored report.
type Stored struct {
	Doc       map[string]any
	Raw       []byte
	FileSHA   string
	CanonSHA  string
	Integrity string
}

// ErrReport marks invalid stored reports.
var ErrReport = errors.New("report_invalid")

// Read loads and verifies a stored report: seal, graph, references and
// aggregate counts. It never evaluates scenarios.
func Read(path string) (*Stored, error) {
	v, raw, err := wire.ReadFile(path, wire.Limits{MaxBytes: MaxReportBytes, MaxDepth: 256, MaxVisits: 50_000_000})
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrReport, err)
	}
	doc, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%w: not an object", ErrReport)
	}
	if err := Verify(doc); err != nil {
		return nil, err
	}
	iv := doc["integrity"].(map[string]any)["value"].(string)
	return &Stored{Doc: doc, Raw: raw, FileSHA: wire.SHA256Hex(raw), CanonSHA: wire.MustDigest(doc), Integrity: iv}, nil
}

// Verify checks a decoded report document.
func Verify(doc map[string]any) error {
	if doc["format"] != FormatReport {
		return fmt.Errorf("%w: format must be %s", ErrReport, FormatReport)
	}
	if err := wire.VerifySeal(doc); err != nil {
		return fmt.Errorf("%w: %v", ErrReport, err)
	}
	graph, ok := doc["result_graph"].(map[string]any)
	if !ok {
		return fmt.Errorf("%w: result_graph missing", ErrReport)
	}
	if err := evaluate.ValidateGraph(graph); err != nil {
		return fmt.Errorf("%w: %v", ErrReport, err)
	}
	nodes := graph["nodes"].(map[string]any)
	results, ok := doc["results"].([]any)
	if !ok {
		return fmt.Errorf("%w: results missing", ErrReport)
	}
	var refErr error
	forEachRef(results, func(ref map[string]any) {
		if refErr == nil {
			if _, err := evaluate.CheckRef(nodes, ref); err != nil {
				refErr = err
			}
		}
	})
	if refErr != nil {
		return fmt.Errorf("%w: %v", ErrReport, refErr)
	}
	defs := map[string]int{"TRUE": 0, "FALSE": 0, "UNKNOWN": 0}
	paths := map[string]int{"TRUE": 0, "FALSE": 0, "UNKNOWN": 0}
	seen := map[string]bool{}
	for _, r := range results {
		row, _ := r.(map[string]any)
		ref, _ := row["definition_ref"].(string)
		if ref == "" || seen[ref] {
			return fmt.Errorf("%w: missing or duplicate definition_ref %q", ErrReport, ref)
		}
		seen[ref] = true
		defs[bucket(row["result"])]++
		ps, _ := row["paths"].([]any)
		for _, p := range ps {
			pm, _ := p.(map[string]any)
			paths[bucket(pm["result"])]++
		}
	}
	if err := checkCounts(doc["summary"], defs); err != nil {
		return fmt.Errorf("%w: summary %v", ErrReport, err)
	}
	if ps, ok := doc["path_summary"]; ok {
		if err := checkCounts(ps, paths); err != nil {
			return fmt.Errorf("%w: path_summary %v", ErrReport, err)
		}
	}
	return nil
}

func bucket(ref any) string {
	m, _ := ref.(map[string]any)
	v, _ := evaluate.ParseValue(m["value"])
	switch v {
	case evaluate.True:
		return "TRUE"
	case evaluate.False:
		return "FALSE"
	}
	return "UNKNOWN"
}

func checkCounts(v any, want map[string]int) error {
	m, ok := v.(map[string]any)
	if !ok {
		return errors.New("missing")
	}
	total := 0
	for k, n := range want {
		got, _ := wire.AsInt64(m[k])
		if int(got) != n {
			return fmt.Errorf("%s=%d, recomputed %d", k, got, n)
		}
		total += n
	}
	got, _ := wire.AsInt64(m["total"])
	if int(got) != total {
		return fmt.Errorf("total=%d, recomputed %d", got, total)
	}
	return nil
}

// forEachRef visits every result reference object inside v.
func forEachRef(v any, fn func(map[string]any)) {
	switch x := v.(type) {
	case map[string]any:
		if d, ok := x["details"].(map[string]any); ok {
			if _, ok := d["result_node_id"].(string); ok && len(x) == 5 {
				fn(x)
				return
			}
		}
		for _, k := range wire.SortedKeys(x) {
			forEachRef(x[k], fn)
		}
	case []any:
		for _, e := range x {
			forEachRef(e, fn)
		}
	}
}

// AllOutput renders `results --report` output.
func (s *Stored) AllOutput() ([]byte, error) { return wire.Indented(s.Doc) }

// DefinitionOutput renders `results --report --definition REF` output: the
// definition row with the transitive closure of its graph nodes, sealed.
func (s *Stored) DefinitionOutput(ref string) ([]byte, error) {
	results, _ := s.Doc["results"].([]any)
	var row map[string]any
	for _, r := range results {
		m, _ := r.(map[string]any)
		if m["definition_ref"] == ref {
			row = m
		}
	}
	if row == nil {
		return nil, fmt.Errorf("definition_not_found: %s", ref)
	}
	out := wire.Clone(row).(map[string]any)
	nodes := s.Doc["result_graph"].(map[string]any)["nodes"].(map[string]any)
	closure := map[string]any{}
	var add func(id string)
	add = func(id string) {
		if _, ok := closure[id]; ok {
			return
		}
		n := nodes[id]
		closure[id] = n
		forEachRef(n.(map[string]any)["details"], func(r map[string]any) {
			add(r["details"].(map[string]any)["result_node_id"].(string))
		})
	}
	forEachRef(row, func(r map[string]any) { add(r["details"].(map[string]any)["result_node_id"].(string)) })
	out["format"] = FormatDefinition
	out["result_graph"] = map[string]any{"format": "kubeseek.result-graph.v1", "nodes": closure}
	out["source_report_integrity"] = s.Doc["integrity"]
	out["source_report_sha256"] = s.CanonSHA
	out["source_child_analysis_manifest"] = childManifest(s.Doc, ref)
	if _, err := wire.Seal(out); err != nil {
		return nil, err
	}
	return wire.Indented(out)
}

func childManifest(doc map[string]any, ref string) map[string]any {
	ga, _ := doc["generated_analysis"].(map[string]any)
	b, _ := ga["builder"].(map[string]any)
	pick := func(k string) any {
		m, _ := b[k].(map[string]any)
		if v, ok := m[ref]; ok {
			return v
		}
		return map[string]any{}
	}
	out := map[string]any{
		"child_analysis_sha256": pick("child_analysis_sha256"), "child_analysis_summary": pick("child_analysis_summary"),
		"definition_ref": ref, "source_analysis_sha256": doc["analysis_sha256"],
	}
	if _, ok := b["child_analysis_gzip_base64"]; ok {
		out["child_analysis_gzip_base64"] = pick("child_analysis_gzip_base64")
		out["format"] = "kubeseek.configuration-analysis.child-reference.v1"
	} else {
		out["format"] = "kubeseek.configuration-analysis.child-summary-reference.v1"
		out["verification"] = "SUMMARY_NOT_CHILD_PROOF"
	}
	return out
}
