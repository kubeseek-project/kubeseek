package checks

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"

	ch "github.com/kubeseek-project/kubeseek/contracts/checks"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
	"github.com/kubeseek-project/kubeseek/engine/internal/catalog"
	"github.com/kubeseek-project/kubeseek/engine/internal/contract"
)

// MappingFormat is the format of a framework mapping
// (scenarios/checks/mappings/<id>.yaml).
const MappingFormat = "kubeseek.checks-mapping.v1"

// MappingSchema is the schema of a framework mapping (scenarios/schemas).
const MappingSchema = "checks-mapping-v1.json"

// Mapping is every control of one framework with the checks linked to it
// (docs/posture-checks-design.md 5.6). The engine decides each control's
// result from its checks; a control with none is NOT_ASSESSED.
type Mapping struct {
	Format  string  `json:"format"`
	ID      string  `json:"id"`
	Version string  `json:"version"`
	Title   ch.Text `json:"title"`
	Source  struct {
		Name   string `json:"name"`
		Issued string `json:"issued"`
		URL    string `json:"url,omitempty"`
	} `json:"source"`
	Controls []MappingControl `json:"controls"`
	// SHA256 is the digest of the mapping file bytes (mapping_sha256).
	SHA256 string `json:"-"`
}

// MappingControl is one control and the checks linked to it.
type MappingControl struct {
	ID     string   `json:"id"`
	Title  ch.Text  `json:"title"`
	Checks []string `json:"checks"`
}

// FrameworkError is a --frameworks entry that cannot be used (an input
// error).
type FrameworkError struct{ Msg string }

func (e *FrameworkError) Error() string { return e.Msg }

// ParseMapping reads mapping YAML of framework id and checks it against the
// schema and the catalog.
func ParseMapping(id string, raw []byte, c *Catalog) (*Mapping, error) {
	v, err := catalog.DecodeYAML(raw)
	if err != nil {
		return nil, fmt.Errorf("mapping %s: %w", id, err)
	}
	if err := contract.Validate(MappingSchema, v); err != nil {
		return nil, fmt.Errorf("mapping %s: %w", id, err)
	}
	b, err := wire.Canonical(v)
	if err != nil {
		return nil, fmt.Errorf("mapping %s: %w", id, err)
	}
	var m Mapping
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("mapping %s: %w", id, err)
	}
	if m.ID != id {
		return nil, fmt.Errorf("mapping %s: the file holds framework %s", id, m.ID)
	}
	seen := map[string]bool{}
	for _, ctl := range m.Controls {
		if seen[ctl.ID] {
			return nil, fmt.Errorf("mapping %s: control %s listed twice", id, ctl.ID)
		}
		seen[ctl.ID] = true
		for _, cid := range ctl.Checks {
			// a link names the check by its id: an alias would change
			// meaning when the alias moves
			if d := c.Lookup(cid); d == nil || d.ID != cid {
				return nil, fmt.Errorf("mapping %s: control %s links %s, which is not a check id", id, ctl.ID, cid)
			}
		}
	}
	m.SHA256 = wire.SHA256Hex(raw)
	return &m, nil
}

// loadMappings reads the built-in mappings into the catalog.
func (c *Catalog) loadMappings() error {
	raw, err := contract.CheckMappings()
	if err != nil {
		return fmt.Errorf("check mappings: %w", err)
	}
	c.mappings = map[string]*Mapping{}
	for id, b := range raw {
		m, err := ParseMapping(id, b, c)
		if err != nil {
			return err
		}
		c.mappings[id] = m
	}
	return nil
}

// Frameworks returns the ids of the frameworks the checks map to, sorted.
func (c *Catalog) Frameworks() []string {
	out := []string{}
	for id := range c.mappings {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// SelectFrameworks resolves --frameworks ids, without repeats, in the
// order given.
func (c *Catalog) SelectFrameworks(ids []string) ([]*Mapping, error) {
	var out []*Mapping
	seen := map[string]bool{}
	for _, id := range ids {
		m := c.mappings[id]
		if m == nil {
			return nil, &FrameworkError{Msg: fmt.Sprintf("unknown framework: %s (known: %v)", id, c.Frameworks())}
		}
		if !seen[id] {
			seen[id] = true
			out = append(out, m)
		}
	}
	return out, nil
}

// frameworkOf decides every control of m from the results of its checks
// and records the links on the checks (mappings).
func frameworkOf(m *Mapping, checks []ch.Check) ch.Framework {
	byID := map[string]*ch.Check{}
	for i := range checks {
		byID[checks[i].ID] = &checks[i]
	}
	f := ch.Framework{ID: m.ID, Version: m.Version, Title: m.Title, MappingSHA256: m.SHA256, Controls: []ch.Control{}}
	for _, ctl := range m.Controls {
		var results []string
		for _, id := range ctl.Checks {
			c := byID[id]
			results = append(results, c.Result)
			c.Mappings[m.ID] = append(c.Mappings[m.ID], ctl.ID)
		}
		r := ch.ControlResult(results)
		switch r {
		case ch.Pass:
			f.Summary.Pass++
		case ch.Fail:
			f.Summary.Fail++
		case ch.Unknown:
			f.Summary.Unknown++
		case ch.NotApplicable:
			f.Summary.NotApplicable++
		case ch.NotAssessed:
			f.Summary.NotAssessed++
		}
		f.Controls = append(f.Controls, ch.Control{ID: ctl.ID, Title: ctl.Title, Result: r, Checks: append([]string{}, ctl.Checks...)})
	}
	return f
}
