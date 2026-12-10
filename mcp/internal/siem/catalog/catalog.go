// Package catalog loads the enrichment catalog for engine actions.
package catalog

import (
	_ "embed"
	"fmt"
	"os"
	"strings"

	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/definition"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/sigma"
	"github.com/kubeseek-project/kubeseek/mcp/internal/yamlx"
)

//go:embed k8s_audit.yaml
var builtin []byte

// Observability values.
const (
	Detectable    = "DETECTABLE"
	Partial       = "PARTIAL"
	NotObservable = "NOT_OBSERVABLE"
	Unmapped      = "UNMAPPED"
)

// Hint is a tuning hint the host AI can turn into a patch op.
type Hint struct {
	ID          string   `json:"hint_id"`
	Text        string   `json:"text"`
	SuggestedOp string   `json:"suggested_op"`
	Field       string   `json:"field,omitempty"`
	Modifier    string   `json:"modifier,omitempty"`
	Values      []string `json:"values,omitempty"`
}

// NamedMatch is one alternative in any_of.
type NamedMatch struct {
	Name    string
	Matches []sigma.FieldMatch
}

// Entry enriches one engine action or operation.
type Entry struct {
	Name       string
	Title      string
	Level      string
	ExtraVerbs []string
	Defaults   map[string][]string // api_group, resource, subresource, verb
	// Request is the API request to use when the definition's
	// requests.selected is a reference ($bindings.target) rather than a field map.
	Request map[string][]string
	// Observability, when NOT_OBSERVABLE, says the action never reaches the
	// Kubernetes API (container runtime, node, webhook internals).
	Observability string
	// Actor, when set, is the identity that really sends the request (a
	// controller acting on the attacker\'s object), used by the replay.
	Actor              string
	AnyOf              []NamedMatch
	Match              []sigma.FieldMatch // operations with an audit footprint
	Anonymous          bool
	AttackTags         []string
	ScopeFields        []string
	FalsePositives     []string
	TuningHints        []Hint
	Reason             string
	SuggestedTelemetry []string
}

// Catalog is a loaded catalog.
type Catalog struct {
	Version          string
	TelemetryProfile string
	DefaultLevel     string
	SuccessCodes     []int64
	Actions          map[string]*Entry
	Operations       map[string]*Entry
	IdentityChanging map[string]bool
	Raw              []byte
}

// Builtin returns the embedded catalog.
func Builtin() *Catalog {
	c, err := Load(builtin)
	if err != nil {
		panic(fmt.Sprintf("builtin catalog is invalid: %v", err))
	}
	return c
}

// LoadFile loads a catalog override from disk.
func LoadFile(path string) (*Catalog, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Load(b)
}

// Load parses a catalog document.
func Load(src []byte) (*Catalog, error) {
	root, err := yamlx.Parse(src)
	if err != nil {
		return nil, err
	}
	if root.Get("format").Str() != "kubeseek.catalog.v1" {
		return nil, fmt.Errorf("unsupported catalog format %q", root.Get("format").Str())
	}
	c := &Catalog{
		Version:          root.Get("catalog_version").Str(),
		TelemetryProfile: root.Get("telemetry_profile").Str(),
		DefaultLevel:     root.Get("default_level").Str(),
		Actions:          map[string]*Entry{},
		Operations:       map[string]*Entry{},
		IdentityChanging: map[string]bool{},
		Raw:              src,
	}
	ic, _ := root.Get("identity_changing_actions").Strings()
	for _, a := range ic {
		c.IdentityChanging[a] = true
	}
	if c.DefaultLevel == "" {
		c.DefaultLevel = "medium"
	}
	if sc := root.Get("success_codes"); sc != nil {
		for _, n := range sc.Seq {
			v, ok := n.Int()
			if !ok {
				return nil, fmt.Errorf("success_codes must be integers")
			}
			c.SuccessCodes = append(c.SuccessCodes, v)
		}
	}
	for _, sect := range []struct {
		key string
		dst map[string]*Entry
	}{{"actions", c.Actions}, {"operations", c.Operations}} {
		m := root.Get(sect.key)
		if m == nil {
			continue
		}
		for _, name := range m.Keys {
			e, err := parseEntry(name, m.Map[name])
			if err != nil {
				return nil, fmt.Errorf("%s.%s: %w", sect.key, name, err)
			}
			sect.dst[name] = e
		}
	}
	return c, nil
}

func parseEntry(name string, n *yamlx.Node) (*Entry, error) {
	e := &Entry{Name: name, Title: n.Get("title").Str(), Level: n.Get("level").Str(), Reason: n.Get("reason").Str(), Defaults: map[string][]string{}}
	e.ExtraVerbs, _ = n.Get("extra_verbs").Strings()
	e.AttackTags, _ = n.Get("attack_tags").Strings()
	e.ScopeFields, _ = n.Get("scope_fields").Strings()
	e.FalsePositives, _ = n.Get("falsepositives").Strings()
	e.SuggestedTelemetry, _ = n.Get("suggested_telemetry").Strings()
	e.Actor = n.Get("actor").Str()
	if b, ok := n.Get("anonymous").Bool(); ok {
		e.Anonymous = b
	}
	for _, blk := range []struct {
		key string
		dst *map[string][]string
	}{{"defaults", &e.Defaults}, {"request", &e.Request}} {
		d := n.Get(blk.key)
		if d == nil {
			continue
		}
		if *blk.dst == nil {
			*blk.dst = map[string][]string{}
		}
		for _, k := range d.Keys {
			switch k {
			case "api_group", "resource", "subresource", "verb":
			default:
				return nil, fmt.Errorf("unknown %s key %q", blk.key, k)
			}
			v, ok := d.Map[k].Strings()
			if !ok {
				return nil, fmt.Errorf("%s.%s must be a list", blk.key, k)
			}
			(*blk.dst)[k] = v
		}
	}
	if len(e.Request) > 0 && (len(e.Request["resource"]) == 0 || len(e.Request["verb"]) == 0) {
		return nil, fmt.Errorf("request needs resource and verb")
	}
	switch o := n.Get("observability").Str(); o {
	case "":
	case NotObservable:
		if e.Reason == "" {
			return nil, fmt.Errorf("observability NOT_OBSERVABLE needs a reason")
		}
		e.Observability = o
	default:
		return nil, fmt.Errorf("observability must be %s", NotObservable)
	}
	if m := n.Get("match"); m != nil {
		it, issues := sigma.ParseItemNode("match", m)
		if len(issues) > 0 {
			return nil, fmt.Errorf("match: %s", issues[0].Message)
		}
		e.Match = it.Matches
	}
	if any := n.Get("any_of"); any != nil {
		for _, alt := range any.Keys {
			it, issues := sigma.ParseItemNode(alt, any.Map[alt])
			if len(issues) > 0 {
				return nil, fmt.Errorf("any_of %s: %s", alt, issues[0].Message)
			}
			e.AnyOf = append(e.AnyOf, NamedMatch{Name: alt, Matches: it.Matches})
		}
	}
	if hs := n.Get("tuning_hints"); hs != nil {
		for _, h := range hs.Seq {
			vals, _ := h.Get("values").Strings()
			e.TuningHints = append(e.TuningHints, Hint{
				ID: h.Get("id").Str(), Text: h.Get("text").Str(), SuggestedOp: h.Get("suggested_op").Str(),
				Field: h.Get("field").Str(), Modifier: h.Get("modifier").Str(), Values: vals,
			})
		}
	}
	return e, nil
}

// Operation returns the entry for a non-API operation, falling back to "default".
func (c *Catalog) Operation(op string) *Entry {
	if e, ok := c.Operations[op]; ok {
		return e
	}
	if e, ok := c.Operations["default"]; ok {
		return e
	}
	return &Entry{Name: op, Reason: "operation outside the Kubernetes API"}
}

// requestVar marks a request field the catalog's request block supplies.
const requestVar = "$catalog.request"

// RequestFor returns the request to map: the definition's own selection, or,
// when the definition only references one ($bindings.target) or binds the
// whole operation, the catalog's request block. It returns nil when neither
// exists.
func (e *Entry) RequestFor(sel *definition.Request) *definition.Request {
	if e == nil || len(e.Request) == 0 {
		return sel
	}
	// The catalog request also stands in for a selection whose operation is
	// a binding variable with no API fields (run_from_schedule).
	if sel != nil && (sel.HasAPI || !definition.IsVar(sel.Operation)) {
		return sel
	}
	r := &definition.Request{HasAPI: true}
	for k, dst := range map[string]*string{"api_group": &r.APIGroup, "resource": &r.Resource, "subresource": &r.Subresource, "verb": &r.Verb} {
		if len(e.Request[k]) > 0 {
			*dst = requestVar + "." + k
		}
	}
	return r
}

// Default returns the catalog value for a binding variable. A list holding
// only "" means "explicitly none" (for example no subresource): it resolves,
// to no values.
func (e *Entry) Default(key, v string) (vals []string, source string, ok bool) {
	if e == nil {
		return nil, "", false
	}
	vals, source = e.Defaults[key], "catalog-default"
	if strings.HasPrefix(v, requestVar) {
		vals, source = e.Request[key], "catalog-request"
	}
	if len(vals) == 0 {
		return nil, "", false
	}
	if len(vals) == 1 && vals[0] == "" {
		return nil, source + " (none)", true
	}
	return vals, source, true
}
