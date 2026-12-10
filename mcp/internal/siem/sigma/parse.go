package sigma

import (
	"fmt"
	"sort"
	"strings"

	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/diag"
	"github.com/kubeseek-project/kubeseek/mcp/internal/yamlx"
)

var knownTopKeys = map[string]bool{
	"title": true, "id": true, "related": true, "status": true, "description": true,
	"references": true, "author": true, "date": true, "modified": true, "tags": true,
	"logsource": true, "detection": true, "fields": true, "falsepositives": true,
	"level": true, "kubeseek": true, "license": true, "name": true, "taxonomy": true, "scope": true,
	"correlation": true, "generate": true,
}

// Parse parses YAML into a Rule. Structural problems are returned as issues;
// the rule is nil only when YAML itself cannot be parsed.
func Parse(src []byte) (*Rule, []diag.Issue) {
	var issues []diag.Issue
	add := func(code, path, msg, sugg string) {
		issues = append(issues, diag.Issue{Code: code, Path: path, Message: msg, Suggestion: sugg})
	}
	root, err := yamlx.Parse(src)
	if err != nil {
		add("E-STR-001", "", err.Error(), "")
		return nil, issues
	}
	if root.Kind != yamlx.MapNode {
		add("E-STR-001", "", "rule must be a YAML mapping", "")
		return nil, issues
	}
	r := &Rule{}
	if c := root.Get("correlation"); c != nil {
		if c.Kind != yamlx.MapNode {
			add("E-STR-001", "correlation", "correlation must be a mapping", "")
		} else {
			cr := &Correlation{Type: c.Get("type").Str(), Timespan: c.Get("timespan").Str()}
			var ok bool
			if cr.Rules, ok = c.Get("rules").Strings(); !ok {
				add("E-STR-001", "correlation.rules", "rules must be a list", "")
			}
			if cr.GroupBy, ok = c.Get("group-by").Strings(); !ok {
				add("E-STR-001", "correlation.group-by", "group-by must be a list", "")
			}
			if al := c.Get("aliases"); al != nil && al.Kind != yamlx.NullNode {
				if al.Kind != yamlx.MapNode {
					add("E-STR-001", "correlation.aliases", "aliases must be a mapping", "")
				} else {
					cr.Aliases = map[string]map[string]string{}
					for _, a := range al.Keys {
						m := al.Map[a]
						if m == nil || m.Kind != yamlx.MapNode {
							add("E-STR-001", "correlation.aliases."+a, "an alias maps rule ids to fields", "")
							continue
						}
						cr.Aliases[a] = map[string]string{}
						for _, id := range m.Keys {
							if !m.Map[id].IsScalar() {
								add("E-STR-001", "correlation.aliases."+a+"."+id, "alias field must be a string", "")
								continue
							}
							cr.Aliases[a][id] = m.Map[id].Str()
						}
					}
				}
			}
			r.Correlation = cr
		}
	}
	str := func(key string) string {
		n := root.Get(key)
		if n == nil || n.Kind == yamlx.NullNode {
			return ""
		}
		if n.Kind != yamlx.ScalarNode {
			add("E-STR-001", key, key+" must be a string", "")
			return ""
		}
		return n.Value
	}
	list := func(key string) []string {
		n := root.Get(key)
		s, ok := n.Strings()
		if !ok {
			add("E-STR-001", key, key+" must be a list of strings", "")
		}
		return s
	}
	r.Title = str("title")
	r.ID = str("id")
	r.Status = str("status")
	r.Description = strings.TrimRight(str("description"), "\n")
	r.References = list("references")
	r.Author = str("author")
	r.Date = str("date")
	r.Modified = str("modified")
	r.Tags = list("tags")
	r.Fields = list("fields")
	r.FalsePositives = list("falsepositives")
	r.Level = str("level")
	for _, k := range root.Keys {
		if !knownTopKeys[k] {
			r.ExtraKeys = append(r.ExtraKeys, k)
		}
	}
	if ls := root.Get("logsource"); ls != nil {
		if ls.Kind != yamlx.MapNode {
			add("E-STR-001", "logsource", "logsource must be a mapping", "")
		} else {
			r.Logsource = Logsource{
				Category: ls.Get("category").Str(), Product: ls.Get("product").Str(),
				Service: ls.Get("service").Str(), Definition: ls.Get("definition").Str(),
			}
		}
	}
	if ks := root.Get("kubeseek"); ks != nil && ks.Kind == yamlx.MapNode {
		r.KubeSeek = parseLineage(ks)
	}
	det := root.Get("detection")
	if det != nil && det.Kind == yamlx.MapNode {
		for _, name := range det.Keys {
			n := det.Map[name]
			if name == "condition" {
				if n.Kind == yamlx.SeqNode {
					add("E-SUB-003", "detection.condition", "condition lists are not supported; join with 'or'", "")
					continue
				}
				r.Detection.Condition = n.Str()
				continue
			}
			if name == "timeframe" {
				add("E-SUB-003", "detection.timeframe", "timeframe is not supported", "use a correlation rule (M3)")
				continue
			}
			item, its := parseItem(name, n)
			issues = append(issues, its...)
			r.Detection.Items = append(r.Detection.Items, item)
		}
	} else if det != nil {
		add("E-STR-001", "detection", "detection must be a mapping", "")
	}
	for _, req := range []struct{ key, val string }{
		{"title", r.Title}, {"id", r.ID}, {"status", r.Status},
	} {
		if req.val == "" {
			add("E-STR-002", req.key, "required key missing: "+req.key, "")
		}
	}
	if r.Correlation != nil {
		if det != nil || root.Get("logsource") != nil {
			add("E-STR-001", "correlation", "a correlation rule has no logsource or detection", "")
		}
		return r, issues
	}
	if root.Get("logsource") == nil {
		add("E-STR-002", "logsource", "required key missing: logsource", "")
	}
	if det == nil {
		add("E-STR-002", "detection", "required key missing: detection", "")
	} else if r.Detection.Condition == "" {
		add("E-STR-002", "detection.condition", "required key missing: detection.condition", "")
	}
	return r, issues
}

func parseLineage(n *yamlx.Node) *Lineage {
	b := func(k string) bool { v, _ := n.Get(k).Bool(); return v }
	sig, _ := n.Get("signal_ids").Strings()
	subj, _ := n.Get("subjects").Strings()
	return &Lineage{
		DefinitionRef:     n.Get("definition_ref").Str(),
		ScenarioID:        n.Get("scenario_id").Str(),
		PathID:            n.Get("path_id").Str(),
		SignalIDs:         sig,
		EvaluationStatus:  n.Get("evaluation_status").Str(),
		ExecutionVerified: b("execution_verified"),
		GeneratorVersion:  n.Get("generator_version").Str(),
		Grouping:          n.Get("grouping").Str(),
		Scoped:            b("scoped"),
		IncludeDenied:     b("include_denied"),
		MappingSource:     n.Get("mapping_source").Str(),
		Subjects:          subj,
	}
}

func parseItem(name string, n *yamlx.Node) (Item, []diag.Issue) {
	var issues []diag.Issue
	add := func(code, path, msg string) {
		issues = append(issues, diag.Issue{Code: code, Path: path, Message: msg})
	}
	it := Item{Name: name}
	base := "detection." + name
	switch n.Kind {
	case yamlx.SeqNode:
		if len(n.Seq) > 0 && n.Seq[0].Kind == yamlx.MapNode {
			add("E-SUB-002", base, "lists of maps are not supported; use one map per item and combine in the condition")
		} else {
			add("E-SUB-002", base, "keyword (field-less) search is not supported")
		}
		return it, issues
	case yamlx.MapNode:
	default:
		add("E-SUB-002", base, "detection item must be a field map")
		return it, issues
	}
	for _, key := range n.Keys {
		parts := strings.Split(key, "|")
		fm := FieldMatch{Field: parts[0], Modifiers: parts[1:]}
		path := base + "." + key
		for _, m := range fm.Modifiers {
			if !SupportedModifiers[m] {
				add("E-SUB-001", path, fmt.Sprintf("modifier %q is not supported", m))
			}
		}
		v := n.Map[key]
		vals, ok := parseValues(v)
		if !ok {
			add("E-FLD-002", path, "values must be scalars or a list of scalars")
			continue
		}
		if len(vals) == 0 {
			add("E-FLD-002", path, "null/empty values are not supported; use '|exists: false'")
			continue
		}
		fm.Values = vals
		it.Matches = append(it.Matches, fm)
	}
	return it, issues
}

func parseValues(n *yamlx.Node) ([]Value, bool) {
	if n == nil || n.Kind == yamlx.NullNode {
		return nil, true
	}
	conv := func(s *yamlx.Node) (Value, bool) {
		if s.Kind != yamlx.ScalarNode {
			return Value{}, false
		}
		if i, ok := s.Int(); ok {
			return I(i), true
		}
		if b, ok := s.Bool(); ok {
			return B(b), true
		}
		return S(s.Value), true
	}
	if n.Kind == yamlx.ScalarNode {
		v, ok := conv(n)
		return []Value{v}, ok
	}
	if n.Kind != yamlx.SeqNode {
		return nil, false
	}
	var out []Value
	for _, c := range n.Seq {
		v, ok := conv(c)
		if !ok {
			return nil, false
		}
		out = append(out, v)
	}
	return out, true
}

// SortedItemNames returns item names sorted (helper for stable checks).
func SortedItemNames(d Detection) []string {
	n := d.Names()
	sort.Strings(n)
	return n
}

// ParseItemNode parses one detection field map (used by the catalog loader).
func ParseItemNode(name string, n *yamlx.Node) (Item, []diag.Issue) { return parseItem(name, n) }
