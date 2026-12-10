// Package runtime turns engine actions that the Kubernetes audit log cannot
// see into runtime detections: Sigma rules over Falco fields, compiled to
// native Falco rules, to Tetragon TracingPolicies that switch on the needed
// kernel events, and to SIEM queries over forwarded Falco alerts. A replay of
// attack variants against a synthetic benign day scores every rule.
package runtime

import (
	_ "embed"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/fields"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/sigma"
	"github.com/kubeseek-project/kubeseek/mcp/internal/yamlx"
)

//go:embed catalog.yaml
var builtin []byte

// Replay event kinds.
const (
	KindPrimary   = "primary"
	KindVariant   = "variant"
	KindNoise     = "noise"
	KindLookalike = "lookalike"
)

// Variant is one way real tooling performs a step.
type Variant struct {
	Name   string         `json:"name"`
	Kind   string         `json:"kind"`
	Fields map[string]any `json:"fields"`
}

// Tetragon lists the kernel hooks an entry needs.
type Tetragon struct {
	FileRead        []string `json:"file_read,omitempty"`
	FileWrite       []string `json:"file_write,omitempty"`
	FileWriteSuffix []string `json:"file_write_suffix,omitempty"`
	ConnectPorts    []int64  `json:"connect_ports,omitempty"`
	Syscalls        []string `json:"syscalls,omitempty"`
}

// Entry is the runtime detection for one engine action.
type Entry struct {
	Action         string
	SameAs         string
	Title          string
	Level          string
	Category       string
	AttackTags     []string
	Detection      sigma.Detection
	FalsePositives []string
	Tetragon       Tetragon
	Attack         []Variant
}

// Template is one kind of benign activity.
type Template struct {
	Name   string
	Kind   string
	PerDay int
	Fields map[string][]any // a value list rotates per event
}

// Catalog is a loaded runtime catalog.
type Catalog struct {
	Version       string
	Actions       map[string]*Entry
	NotObservable map[string]string
	Benign        []Template
	Raw           []byte
}

// Builtin returns the embedded catalog.
func Builtin() *Catalog {
	c, err := Load(builtin)
	if err != nil {
		panic("runtime: builtin catalog: " + err.Error())
	}
	return c
}

// LoadFile loads a catalog from disk.
func LoadFile(path string) (*Catalog, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Load(b)
}

// Load parses and checks a catalog.
func Load(src []byte) (*Catalog, error) {
	root, err := yamlx.Parse(src)
	if err != nil {
		return nil, err
	}
	if f := root.Get("format").Str(); f != "kubeseek.runtime-catalog.v1" {
		return nil, fmt.Errorf("runtime catalog: format must be kubeseek.runtime-catalog.v1, got %q", f)
	}
	c := &Catalog{Version: root.Get("catalog_version").Str(), Actions: map[string]*Entry{}, NotObservable: map[string]string{}, Raw: src}
	if acts := root.Get("actions"); acts != nil {
		for _, name := range acts.Keys {
			e, err := parseEntry(name, acts.Map[name])
			if err != nil {
				return nil, fmt.Errorf("runtime catalog: %s: %w", name, err)
			}
			c.Actions[name] = e
		}
	}
	for name, e := range c.Actions {
		if e.SameAs == "" {
			continue
		}
		base, ok := c.Actions[e.SameAs]
		if !ok || base.SameAs != "" {
			return nil, fmt.Errorf("runtime catalog: %s: same_as %q must name an entry that has its own detection", name, e.SameAs)
		}
		cp := *base
		cp.Action, cp.SameAs = name, e.SameAs
		c.Actions[name] = &cp
	}
	if no := root.Get("not_observable"); no != nil {
		for _, k := range no.Keys {
			c.NotObservable[k] = no.Map[k].Str()
		}
	}
	if bn := root.Get("benign"); bn != nil {
		for i, t := range bn.Seq {
			tp, err := parseTemplate(t)
			if err != nil {
				return nil, fmt.Errorf("runtime catalog: benign[%d]: %w", i, err)
			}
			c.Benign = append(c.Benign, tp)
		}
	}
	return c, nil
}

// Names returns the entry names sorted.
func (c *Catalog) Names() []string {
	var out []string
	for n := range c.Actions {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

func parseEntry(name string, n *yamlx.Node) (*Entry, error) {
	e := &Entry{Action: name, SameAs: n.Get("same_as").Str()}
	if e.SameAs != "" {
		return e, nil
	}
	e.Title, e.Level, e.Category = n.Get("title").Str(), n.Get("level").Str(), n.Get("category").Str()
	if e.Title == "" || e.Level == "" {
		return nil, fmt.Errorf("title and level are required")
	}
	if _, ok := fields.LogsourceTelemetry(e.Category, "linux", "falco"); !ok {
		return nil, fmt.Errorf("category must be one of %s", strings.Join(fields.RuntimeCategories, ", "))
	}
	e.AttackTags, _ = n.Get("attack_tags").Strings()
	e.FalsePositives, _ = n.Get("falsepositives").Strings()
	det := n.Get("detection")
	if det == nil || det.Kind != yamlx.MapNode {
		return nil, fmt.Errorf("detection is required")
	}
	for _, k := range det.Keys {
		if k == "condition" {
			e.Detection.Condition = det.Map[k].Str()
			continue
		}
		it, issues := sigma.ParseItemNode(k, det.Map[k])
		if len(issues) > 0 {
			return nil, fmt.Errorf("detection.%s: %s", k, issues[0].Message)
		}
		for _, m := range it.Matches {
			f, ok := fields.Lookup(m.Field)
			if !ok || f.Tel() != fields.Runtime {
				return nil, fmt.Errorf("detection.%s: %s is not a runtime field", k, m.Field)
			}
		}
		e.Detection.Items = append(e.Detection.Items, it)
	}
	if e.Detection.Condition == "" {
		return nil, fmt.Errorf("detection.condition is required")
	}
	if t := n.Get("tetragon"); t != nil {
		e.Tetragon.FileRead, _ = t.Get("file_read").Strings()
		e.Tetragon.FileWrite, _ = t.Get("file_write").Strings()
		e.Tetragon.FileWriteSuffix, _ = t.Get("file_write_suffix").Strings()
		e.Tetragon.Syscalls, _ = t.Get("syscalls").Strings()
		if p := t.Get("connect_ports"); p != nil {
			for _, x := range p.Seq {
				v, ok := x.Int()
				if !ok || v <= 0 || v > 65535 {
					return nil, fmt.Errorf("tetragon.connect_ports must be port numbers")
				}
				e.Tetragon.ConnectPorts = append(e.Tetragon.ConnectPorts, v)
			}
		}
		for _, s := range e.Tetragon.Syscalls {
			if !strings.HasPrefix(s, "sys_") {
				return nil, fmt.Errorf("tetragon.syscalls must be sys_* names")
			}
		}
	}
	if a := n.Get("attack"); a != nil {
		for i, v := range a.Seq {
			vr := Variant{Name: v.Get("name").Str(), Kind: v.Get("kind").Str(), Fields: map[string]any{}}
			if vr.Kind != KindPrimary && vr.Kind != KindVariant {
				return nil, fmt.Errorf("attack[%d].kind must be primary or variant", i)
			}
			fs := v.Get("fields")
			if fs == nil || fs.Kind != yamlx.MapNode {
				return nil, fmt.Errorf("attack[%d].fields is required", i)
			}
			for _, k := range fs.Keys {
				val, err := scalar(k, fs.Map[k])
				if err != nil {
					return nil, fmt.Errorf("attack[%d]: %w", i, err)
				}
				vr.Fields[k] = val
			}
			e.Attack = append(e.Attack, vr)
		}
	}
	if len(e.Attack) == 0 {
		return nil, fmt.Errorf("at least one attack variant is required")
	}
	return e, nil
}

func parseTemplate(t *yamlx.Node) (Template, error) {
	tp := Template{Name: t.Get("name").Str(), Kind: t.Get("kind").Str(), Fields: map[string][]any{}}
	if tp.Kind != KindNoise && tp.Kind != KindLookalike {
		return tp, fmt.Errorf("kind must be noise or lookalike")
	}
	n, ok := t.Get("per_day").Int()
	if !ok || n <= 0 || n > 100000 {
		return tp, fmt.Errorf("per_day must be 1..100000")
	}
	tp.PerDay = int(n)
	fs := t.Get("fields")
	if fs == nil || fs.Kind != yamlx.MapNode {
		return tp, fmt.Errorf("fields is required")
	}
	for _, k := range fs.Keys {
		v := fs.Map[k]
		if v.Kind == yamlx.SeqNode {
			for _, x := range v.Seq {
				val, err := scalar(k, x)
				if err != nil {
					return tp, err
				}
				tp.Fields[k] = append(tp.Fields[k], val)
			}
			continue
		}
		val, err := scalar(k, v)
		if err != nil {
			return tp, err
		}
		tp.Fields[k] = []any{val}
	}
	return tp, nil
}

// scalar reads a field value with the field's type.
func scalar(field string, n *yamlx.Node) (any, error) {
	f, ok := fields.Lookup(field)
	if !ok || f.Tel() != fields.Runtime {
		return nil, fmt.Errorf("%s is not a runtime field", field)
	}
	if n == nil || !n.IsScalar() {
		return nil, fmt.Errorf("%s must be a scalar", field)
	}
	switch f.Type {
	case fields.Int:
		v, ok := n.Int()
		if !ok {
			return nil, fmt.Errorf("%s must be an integer", field)
		}
		return v, nil
	case fields.Bool:
		v, ok := n.Bool()
		if !ok {
			return nil, fmt.Errorf("%s must be true or false", field)
		}
		return v, nil
	}
	return n.Str(), nil
}
