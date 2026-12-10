package sigma

import (
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strconv"

	"github.com/kubeseek-project/kubeseek/mcp/internal/yamlx"
)

// Emit serializes a rule deterministically.
func Emit(r *Rule) string {
	var w yamlx.Writer
	w.Scalar(0, "title", r.Title)
	w.Scalar(0, "id", r.ID)
	w.Scalar(0, "status", r.Status)
	if r.Description != "" {
		w.Folded(0, "description", r.Description)
	}
	list(&w, 0, "references", r.References)
	if r.Author != "" {
		w.Scalar(0, "author", r.Author)
	}
	if r.Date != "" {
		w.Raw(0, "date", r.Date)
	}
	if r.Modified != "" {
		w.Raw(0, "modified", r.Modified)
	}
	list(&w, 0, "tags", r.Tags)
	if c := r.Correlation; c != nil {
		w.Open(0, "correlation")
		w.Scalar(1, "type", c.Type)
		list(&w, 1, "rules", c.Rules)
		list(&w, 1, "group-by", c.GroupBy)
		w.Scalar(1, "timespan", c.Timespan)
		if len(c.Aliases) > 0 {
			w.Open(1, "aliases")
			var as []string
			for a := range c.Aliases {
				as = append(as, a)
			}
			sort.Strings(as)
			for _, a := range as {
				w.Open(2, a)
				// referenced rules in correlation order
				for _, id := range c.Rules {
					if f, ok := c.Aliases[a][id]; ok {
						w.Scalar(3, id, f)
					}
				}
			}
		}
		list(&w, 0, "falsepositives", r.FalsePositives)
		if r.Level != "" {
			w.Scalar(0, "level", r.Level)
		}
		emitLineage(&w, r.KubeSeek)
		return w.String()
	}
	w.Open(0, "logsource")
	if r.Logsource.Category != "" {
		w.Scalar(1, "category", r.Logsource.Category)
	}
	if r.Logsource.Product != "" {
		w.Scalar(1, "product", r.Logsource.Product)
	}
	if r.Logsource.Service != "" {
		w.Scalar(1, "service", r.Logsource.Service)
	}
	if r.Logsource.Definition != "" {
		w.Scalar(1, "definition", r.Logsource.Definition)
	}
	w.Open(0, "detection")
	for _, it := range r.Detection.Items {
		w.Open(1, it.Name)
		for _, m := range it.Matches {
			if len(m.Values) == 1 {
				w.Raw(2, yamlx.Key(m.Key()), valueYAML(m.Values[0]))
				continue
			}
			w.Open(2, m.Key())
			for _, v := range m.Values {
				w.RawItem(3, valueYAML(v))
			}
		}
	}
	w.Scalar(1, "condition", r.Detection.Condition)
	list(&w, 0, "fields", r.Fields)
	list(&w, 0, "falsepositives", r.FalsePositives)
	if r.Level != "" {
		w.Scalar(0, "level", r.Level)
	}
	emitLineage(&w, r.KubeSeek)
	return w.String()
}

func emitLineage(w *yamlx.Writer, k *Lineage) {
	if k != nil {
		w.Open(0, "kubeseek")
		w.Scalar(1, "definition_ref", k.DefinitionRef)
		w.Scalar(1, "scenario_id", k.ScenarioID)
		w.Scalar(1, "path_id", k.PathID)
		list(w, 1, "signal_ids", k.SignalIDs)
		w.Scalar(1, "evaluation_status", k.EvaluationStatus)
		w.Raw(1, "execution_verified", strconv.FormatBool(k.ExecutionVerified))
		w.Scalar(1, "generator_version", k.GeneratorVersion)
		w.Scalar(1, "grouping", k.Grouping)
		w.Raw(1, "scoped", strconv.FormatBool(k.Scoped))
		w.Raw(1, "include_denied", strconv.FormatBool(k.IncludeDenied))
		w.Scalar(1, "mapping_source", k.MappingSource)
		list(w, 1, "subjects", k.Subjects)
	}
}

func list(w *yamlx.Writer, indent int, key string, vals []string) {
	if len(vals) == 0 {
		return
	}
	w.Open(indent, key)
	for _, v := range vals {
		w.Item(indent+1, v)
	}
}

func valueYAML(v Value) string {
	switch v.Kind {
	case VInt:
		return strconv.FormatInt(v.I, 10)
	case VBool:
		return strconv.FormatBool(v.B)
	}
	return yamlx.Quote(v.S)
}

// SHA256 returns the hex digest of s.
func SHA256(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// NamespaceKubeSeek = uuid5(NAMESPACE_URL, "urn:kubeseek:sigma:v1").
const NamespaceKubeSeek = "b4a2b49e-3c3f-5a0a-aba5-b0c457af40bd"

// UUIDv5 computes an RFC 4122 version-5 UUID.
func UUIDv5(namespace, name string) string {
	ns, err := parseUUID(namespace)
	if err != nil {
		panic(err)
	}
	h := sha1.New()
	h.Write(ns)
	h.Write([]byte(name))
	sum := h.Sum(nil)
	u := sum[:16]
	u[6] = (u[6] & 0x0f) | 0x50
	u[8] = (u[8] & 0x3f) | 0x80
	x := hex.EncodeToString(u)
	return x[0:8] + "-" + x[8:12] + "-" + x[12:16] + "-" + x[16:20] + "-" + x[20:32]
}

func parseUUID(s string) ([]byte, error) {
	clean := make([]byte, 0, 32)
	for i := 0; i < len(s); i++ {
		if s[i] != '-' {
			clean = append(clean, s[i])
		}
	}
	if len(clean) != 32 {
		return nil, fmt.Errorf("bad uuid %q", s)
	}
	return hex.DecodeString(string(clean))
}

// IsUUID reports whether s looks like a UUID.
func IsUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i, c := range s {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return false
			}
			continue
		}
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

// RuleID builds the deterministic rule id.
func RuleID(kind, definitionRef, pathID string, signalIDs []string) string {
	ids := SortedUnique(signalIDs)
	name := kind + "|" + definitionRef + "|" + pathID + "|"
	for i, s := range ids {
		if i > 0 {
			name += ","
		}
		name += s
	}
	return UUIDv5(NamespaceKubeSeek, name)
}
