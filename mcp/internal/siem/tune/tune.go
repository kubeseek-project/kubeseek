// Package tune applies Tuning Patches (kubeseek.tuning-patch.v1).
// The host AI never edits YAML directly: it sends a small list of allowed
// operations, none of which can touch selections, logsource or the rule id.
package tune

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/fields"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/generate"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/sigma"
)

// PatchFormat is the patch format id.
const PatchFormat = "kubeseek.tuning-patch.v1"

// Op is one tuning operation.
type Op struct {
	Op       string   `json:"op"`
	Name     string   `json:"name,omitempty"`
	Field    string   `json:"field,omitempty"`
	Modifier string   `json:"modifier,omitempty"`
	Values   []string `json:"values,omitempty"`
	Target   string   `json:"target,omitempty"`
	Value    string   `json:"value,omitempty"`
	Reason   string   `json:"reason,omitempty"`
}

// Patch is a tuning patch for one rule.
type Patch struct {
	Format         string `json:"format"`
	BaseRuleID     string `json:"base_rule_id"`
	BaseRuleSHA256 string `json:"base_rule_sha256"`
	Ops            []Op   `json:"ops"`
}

// Error is a rejected patch.
type Error struct {
	Code    string `json:"code"`
	OpIndex int    `json:"op_index"`
	Message string `json:"message"`
}

func (e *Error) Error() string { return fmt.Sprintf("%s (op %d): %s", e.Code, e.OpIndex, e.Message) }

var reFilterName = regexp.MustCompile(`^filter_[a-z0-9_]{1,48}$`)
var allowedTagPrefix = []string{"attack.", "cve.", "detection."}

// Apply applies a patch to a bundle rule and returns the updated bundle.
// The whole patch is rejected if any op is invalid.
func Apply(b *generate.Bundle, p Patch) (*generate.Bundle, error) {
	if p.Format != PatchFormat {
		return nil, &Error{Code: "E-PATCH-OP", OpIndex: -1, Message: "format must be " + PatchFormat}
	}
	idx := -1
	for i := range b.Rules {
		if b.Rules[i].RuleID == p.BaseRuleID {
			idx = i
		}
	}
	if idx < 0 {
		return nil, &Error{Code: "E-PATCH-OP", OpIndex: -1, Message: "bundle has no rule " + p.BaseRuleID}
	}
	br := b.Rules[idx]
	if p.BaseRuleSHA256 != br.SHA256 {
		return nil, &Error{Code: "E-PATCH-STALE", OpIndex: -1, Message: "base_rule_sha256 does not match the rule's current sha256 " + br.SHA256}
	}
	r, issues := sigma.Parse([]byte(br.SigmaYAML))
	if r == nil || len(issues) > 0 {
		return nil, &Error{Code: "E-PATCH-OP", OpIndex: -1, Message: "bundle rule does not parse; re-draft it"}
	}
	if len(p.Ops) == 0 || len(p.Ops) > 50 {
		return nil, &Error{Code: "E-PATCH-OP", OpIndex: -1, Message: "a patch needs 1 to 50 ops"}
	}
	for i, op := range p.Ops {
		if err := applyOp(r, op, br); err != nil {
			err.OpIndex = i
			return nil, err
		}
	}
	y := sigma.Emit(r)
	out := *b
	out.Rules = append([]generate.BundleRule(nil), b.Rules...)
	nr := br
	nr.SigmaYAML = y
	nr.SHA256 = sigma.SHA256(y)
	nr.Tuned = true
	pb, _ := json.Marshal(p)
	nr.Patches = append(append([]string(nil), br.Patches...), sigma.SHA256(string(pb)))
	out.Rules[idx] = nr
	return &out, nil
}

func applyOp(r *sigma.Rule, op Op, br generate.BundleRule) *Error {
	bad := func(msg string) *Error { return &Error{Code: "E-PATCH-OP", Message: msg} }
	switch op.Op {
	case "add_filter":
		if !reFilterName.MatchString(op.Name) {
			return bad("filter name must match filter_[a-z0-9_]+")
		}
		if r.Detection.Item(op.Name) != nil {
			return bad("detection item " + op.Name + " already exists")
		}
		f, ok := fields.Lookup(op.Field)
		if !ok || !f.Filterable {
			return bad("field " + op.Field + " cannot be used in filters; allowed: user.username, user.groups, sourceIPs, userAgent, objectRef.namespace, objectRef.name")
		}
		switch op.Modifier {
		case "", "startswith", "endswith", "contains":
		case "cidr":
			if op.Field != "sourceIPs" {
				return bad("cidr only applies to sourceIPs")
			}
		default:
			return bad("modifier must be one of startswith, endswith, contains, cidr")
		}
		if len(op.Values) == 0 || len(op.Values) > 50 {
			return bad("a filter needs 1 to 50 values")
		}
		var vals []sigma.Value
		for _, v := range op.Values {
			if strings.TrimSpace(v) == "" || v == "*" {
				return bad("filter values must be concrete; '*' would disable the rule")
			}
			if sigma.HasControl(v, false) {
				return bad("filter values must not contain control characters")
			}
			vals = append(vals, sigma.S(v))
		}
		fm := sigma.FieldMatch{Field: op.Field, Values: vals}
		if op.Modifier != "" {
			fm.Modifiers = []string{op.Modifier}
		}
		r.Detection.Items = append(r.Detection.Items, sigma.Item{Name: op.Name, Matches: []sigma.FieldMatch{fm}})
		if !strings.Contains(r.Detection.Condition, "not 1 of filter_*") {
			r.Detection.Condition = "(" + r.Detection.Condition + ") and not 1 of filter_*"
		}
	case "apply_scope":
		cands := br.ScopeCandidates[op.Field]
		if len(cands) == 0 {
			return bad("no scope candidates for " + op.Field + " (run with a report so the IR has cluster context)")
		}
		vals := cands
		if len(op.Values) > 0 {
			allowed := map[string]bool{}
			for _, c := range cands {
				allowed[c] = true
			}
			for _, v := range op.Values {
				if !allowed[v] {
					return bad("value " + v + " is not a scope candidate")
				}
			}
			vals = op.Values
		}
		name := "sel_" + strings.ToLower(strings.ReplaceAll(op.Field, ".", "_")) + "_scope"
		if r.Detection.Item(name) != nil {
			return bad("scope for " + op.Field + " already applied")
		}
		var sv []sigma.Value
		for _, v := range vals {
			sv = append(sv, sigma.S(v))
		}
		r.Detection.Items = append(r.Detection.Items, sigma.Item{Name: name, Matches: []sigma.FieldMatch{{Field: op.Field, Values: sv}}})
		r.Detection.Condition = "(" + r.Detection.Condition + ") and " + name
	case "set_text":
		switch op.Target {
		case "title":
			if len(op.Value) == 0 || len([]rune(op.Value)) > 100 {
				return bad("title must be 1-100 characters")
			}
			// SIEM packages put the title on one line (a Splunk stanza
			// header); a line break there would add settings of its own.
			if sigma.HasControl(op.Value, false) {
				return bad("title must be one line without control characters")
			}
			r.Title = op.Value
		case "description":
			if len(op.Value) == 0 || len(op.Value) > 2000 {
				return bad("description must be 1-2000 bytes")
			}
			if sigma.HasControl(op.Value, true) {
				return bad("description must not contain control characters other than line breaks and tabs")
			}
			r.Description = op.Value
		default:
			return bad("set_text target must be title or description")
		}
	case "add_falsepositives":
		if len(op.Values) == 0 {
			return bad("no values")
		}
		for _, v := range op.Values {
			if strings.TrimSpace(v) == "" || sigma.HasControl(v, false) {
				return bad("false positive entries must be non-empty single lines")
			}
		}
		r.FalsePositives = uniq(append(r.FalsePositives, op.Values...))
	case "add_tags":
		for _, t := range op.Values {
			ok := false
			for _, p := range allowedTagPrefix {
				if strings.HasPrefix(t, p) && len(t) > len(p) {
					ok = true
				}
			}
			if !ok {
				return bad("tag " + t + " must start with attack., cve. or detection.")
			}
			if sigma.HasControl(t, false) {
				return bad("tags must not contain control characters")
			}
		}
		r.Tags = uniq(append(r.Tags, op.Values...))
	case "set_level":
		if sigma.LevelRank(op.Value) == 0 {
			return bad("unknown level " + op.Value)
		}
		if sigma.LevelRank(op.Value) > sigma.LevelRank(br.LevelCap) {
			return bad("level " + op.Value + " exceeds the cap " + br.LevelCap)
		}
		r.Level = op.Value
	default:
		return bad("unknown op " + op.Op + "; allowed: add_filter, apply_scope, set_text, add_falsepositives, add_tags, set_level")
	}
	return nil
}

func uniq(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}
