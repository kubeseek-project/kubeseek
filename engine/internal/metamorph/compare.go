package metamorph

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

// Verdict is one path or model result read from a progress log.
type Verdict struct {
	Value  string // T, F, U
	Status string
	Reason string
}

// Verdicts maps "<definition id>/<path id>|<model id or path>" to results.
type Verdicts map[string]Verdict

func letter(v any) string {
	switch x := v.(type) {
	case bool:
		if x {
			return "T"
		}
		return "F"
	case string:
		if x == "UNKNOWN" {
			return "U"
		}
		return x
	}
	return "?"
}

func verdictOf(m map[string]any) Verdict {
	s, _ := m["status"].(string)
	r, _ := m["reason"].(string)
	return Verdict{Value: letter(m["value"]), Status: s, Reason: r}
}

// LoadProgress reads the path_completed rows of a progress log.
func LoadProgress(path string) (Verdicts, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	out := Verdicts{}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<30)
	for sc.Scan() {
		var row map[string]any
		if json.Unmarshal(sc.Bytes(), &row) != nil || row["phase"] != "path_completed" {
			continue
		}
		ref, _ := row["definition_ref"].(string)
		parts := strings.Split(ref, ":")
		if len(parts) < 2 {
			continue
		}
		key := parts[1] + "/" + fmt.Sprint(row["path_id"])
		p, _ := row["path"].(map[string]any)
		if res, ok := p["result"].(map[string]any); ok {
			out[key+"|path"] = verdictOf(res)
		}
		models, _ := p["model_results"].([]any)
		for _, x := range models {
			m, _ := x.(map[string]any)
			res, _ := m["result"].(map[string]any)
			out[key+"|"+fmt.Sprint(m["model_id"])] = verdictOf(res)
		}
	}
	return out, sc.Err()
}

// Finding is one violated relation.
type Finding struct {
	Key      string `json:"key"`
	Base     string `json:"base"`
	Variant  string `json:"variant"`
	Relation string `json:"relation"`
	Review   bool   `json:"review,omitempty"` // allowed but worth a look
}

func (v Verdict) String() string { return v.Value + " " + v.Status + " " + v.Reason }

func sortedKeys[T any](m map[string]T) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}

// CompareSame checks a renamed or reordered variant: every result keeps its
// value and status; reasons are compared after mapping them back (inv may
// be nil).
func CompareSame(base, variant Verdicts, inv *Mapping) []Finding {
	var out []Finding
	for _, k := range sortedKeys(base) {
		b := base[k]
		v, ok := variant[k]
		if !ok {
			out = append(out, Finding{Key: k, Base: b.String(), Variant: "missing", Relation: "same"})
			continue
		}
		reason := v.Reason
		if inv != nil {
			reason, _ = inv.Apply(reason).(string)
		}
		if b.Value != v.Value || b.Status != v.Status || b.Reason != reason {
			out = append(out, Finding{Key: k, Base: b.String(), Variant: v.Value + " " + v.Status + " " + reason, Relation: "same"})
		}
	}
	for _, k := range sortedKeys(variant) {
		if _, ok := base[k]; !ok {
			out = append(out, Finding{Key: k, Base: "missing", Variant: variant[k].String(), Relation: "same"})
		}
	}
	return out
}

// ComparePartial checks a partially collected variant: a decided result may
// become U; no U becomes decided and no decision flips.
func ComparePartial(base, variant Verdicts) []Finding {
	var out []Finding
	for _, k := range sortedKeys(base) {
		b, v := base[k], variant[k]
		if b.Value == v.Value || v.Value == "U" {
			continue
		}
		out = append(out, Finding{Key: k, Base: b.String(), Variant: v.String(), Relation: "partial: only decided->U"})
	}
	return out
}

// CompareNoModel checks a --models NONE run against a model run: without
// assumption models a path can only lose decisions. A NONE decision the
// model run does not share is a violation, except where the model run is U
// (reported for review: a scope gate or plan read may legitimately hold a
// model run back).
func CompareNoModel(model, none Verdicts, modelID string) []Finding {
	var out []Finding
	for _, k := range sortedKeys(none) {
		key, mid, _ := strings.Cut(k, "|")
		if mid != "none" {
			continue
		}
		n := none[k]
		m, ok := model[key+"|"+modelID]
		if !ok || n.Value == "U" || n.Value == m.Value {
			continue
		}
		out = append(out, Finding{Key: key + "|" + modelID, Base: m.String(), Variant: "none: " + n.String(),
			Relation: "nomodel: NONE decides only what the model decides", Review: m.Value == "U"})
	}
	return out
}

// Connections reads the connection objects of a `connections` output as
// canonical JSON per "<path>|<model>".
func LoadConnections(path string, m *Mapping) (map[string]map[string]bool, error) {
	v, _, err := wire.ReadFile(path, wire.Limits{})
	if err != nil {
		return nil, err
	}
	doc, _ := v.(map[string]any)
	paths, _ := doc["paths"].(map[string]any)
	out := map[string]map[string]bool{}
	for pk, x := range paths {
		pm, _ := x.(map[string]any)
		models, _ := pm["models"].(map[string]any)
		for mid, y := range models {
			mm, _ := y.(map[string]any)
			objs, _ := mm["objects"].(map[string]any)
			set := map[string]bool{}
			for _, o := range objs {
				if m != nil {
					o = m.Apply(o)
				}
				set[string(wire.MustCanonical(o))] = true
			}
			out[pk+"|"+mid] = set
		}
	}
	return out, nil
}

// CompareConnections checks that the variant shows the same connection
// objects (after mapping them back) per path and model.
func CompareConnections(base, variant map[string]map[string]bool) []Finding {
	var out []Finding
	keys := map[string]bool{}
	for k := range base {
		keys[k] = true
	}
	for k := range variant {
		keys[k] = true
	}
	for _, k := range sortedKeys(keys) {
		b, v := base[k], variant[k]
		missing, extra := 0, 0
		for o := range b {
			if !v[o] {
				missing++
			}
		}
		for o := range v {
			if !b[o] {
				extra++
			}
		}
		if missing > 0 || extra > 0 {
			out = append(out, Finding{Key: k, Base: fmt.Sprintf("%d connections", len(b)),
				Variant: fmt.Sprintf("%d connections, %d missing, %d extra", len(v), missing, extra), Relation: "same connections"})
		}
	}
	return out
}
