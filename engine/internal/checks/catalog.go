// Package checks judges the posture checks (docs/posture-checks-design.md)
// of a snapshot and builds checks.json (contracts/checks). The catalog of
// checks and their screen texts is scenarios/checks/catalog.yaml; every
// catalog id has one judge function here (judges), and nothing else.
//
// Only this package judges: the CLI, the server and the dashboard read the
// results. The path verdict code does not read the fields only the checks
// read (engine/docs/input-contract.md 2.10).
package checks

import (
	"bytes"
	"encoding/json"
	"fmt"

	ch "github.com/kubeseek-project/kubeseek/contracts/checks"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
	"github.com/kubeseek-project/kubeseek/engine/internal/catalog"
	"github.com/kubeseek-project/kubeseek/engine/internal/contract"
)

// CatalogFormat is the format of the check catalog.
const CatalogFormat = "kubeseek.checks-catalog.v1"

// CatalogSchema is the schema of the check catalog (scenarios/schemas).
const CatalogSchema = "checks-catalog-v1.json"

// Def is one check of the catalog.
type Def struct {
	ID          string      `json:"id"`
	Aliases     []string    `json:"aliases"`
	Group       string      `json:"group"`
	Level       *string     `json:"level"`
	Severity    string      `json:"severity"`
	Target      []string    `json:"target"`
	Title       ch.Text     `json:"title"`
	Description ch.Text     `json:"description"`
	Remediation ch.Text     `json:"remediation"`
	Basis       []ch.Basis  `json:"basis"`
	Custom      *CustomRule `json:"-"`
}

// Catalog is the loaded check catalog.
type Catalog struct {
	Format string    `json:"format"`
	Labels ch.Labels `json:"labels"`
	Checks []Def     `json:"checks"`
	// SHA256 is the digest of the catalog file bytes (catalog_sha256).
	SHA256 string `json:"-"`

	byID     map[string]*Def     // ids and aliases
	mappings map[string]*Mapping // framework id -> mapping (LoadCatalog)
}

// LoadCatalog reads the built-in catalog and framework mappings (pinned by
// the source lock, which catalog.Load verifies).
func LoadCatalog() (*Catalog, error) {
	raw, err := contract.CheckCatalog()
	if err != nil {
		return nil, fmt.Errorf("check catalog missing: %w", err)
	}
	c, err := ParseCatalog(raw)
	if err != nil {
		return nil, err
	}
	if err := c.loadMappings(); err != nil {
		return nil, err
	}
	return c, nil
}

// ParseCatalog reads catalog YAML and checks it against the schema and the
// judges.
func ParseCatalog(raw []byte) (*Catalog, error) {
	v, err := catalog.DecodeYAML(raw)
	if err != nil {
		return nil, fmt.Errorf("check catalog: %w", err)
	}
	if err := contract.Validate(CatalogSchema, v); err != nil {
		return nil, fmt.Errorf("check catalog: %w", err)
	}
	b, err := wire.Canonical(v)
	if err != nil {
		return nil, fmt.Errorf("check catalog: %w", err)
	}
	var c Catalog
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("check catalog: %w", err)
	}
	c.SHA256 = wire.SHA256Hex(raw)
	if err := c.index(); err != nil {
		return nil, fmt.Errorf("check catalog: %w", err)
	}
	return &c, nil
}

func (c *Catalog) index() error {
	c.byID = map[string]*Def{}
	for i := range c.Checks {
		d := &c.Checks[i]
		if c.byID[d.ID] != nil {
			return fmt.Errorf("check %s listed twice", d.ID)
		}
		c.byID[d.ID] = d
	}
	for i := range c.Checks {
		d := &c.Checks[i]
		for _, a := range d.Aliases {
			if c.byID[a] != nil {
				return fmt.Errorf("check %s: alias %s is already a check id or alias", d.ID, a)
			}
			c.byID[a] = d
		}
		if _, ok := c.Labels.Groups[d.Group]; !ok {
			return fmt.Errorf("check %s: group %s has no label", d.ID, d.Group)
		}
		pss := false
		for _, b := range d.Basis {
			if b.Source == "pss" {
				pss = true
			}
		}
		if pss != (d.Level != nil) {
			return fmt.Errorf("check %s: level is set exactly for checks based on PSS", d.ID)
		}
		// a Pod check has a Pod judge; any other target an object judge
		// and a collection
		pod := len(d.Target) == 1 && d.Target[0] == "Pod"
		switch {
		case judges[d.ID] == nil && objectJudges[d.ID] == nil:
			return fmt.Errorf("check %s: no judge", d.ID)
		case pod != (judges[d.ID] != nil):
			return fmt.Errorf("check %s: target %v does not fit its judge", d.ID, d.Target)
		}
		for _, k := range d.Target {
			if !pod && targetCollections[k] == "" {
				return fmt.Errorf("check %s: target %s is not an object kind", d.ID, k)
			}
		}
	}
	for _, m := range []map[string]bool{keys(judges), keys(objectJudges)} {
		for id := range m {
			if d := c.byID[id]; d == nil || d.ID != id {
				return fmt.Errorf("judge %s: not in the catalog", id)
			}
		}
	}
	for _, code := range reasonCodes {
		if _, ok := c.Labels.Reasons[code]; !ok {
			return fmt.Errorf("reason %s has no label", code)
		}
	}
	return nil
}

func keys[V any](m map[string]V) map[string]bool {
	out := make(map[string]bool, len(m))
	for k := range m {
		out[k] = true
	}
	return out
}

// Lookup returns the check of an id or alias.
func (c *Catalog) Lookup(id string) *Def { return c.byID[id] }

// ListEntry is one check of `scenario-engine check --list`.
type ListEntry struct {
	ID       string   `json:"id"`
	Aliases  []string `json:"aliases"`
	Group    string   `json:"group"`
	Level    *string  `json:"level"`
	Severity string   `json:"severity"`
}

// List is the output of `scenario-engine check --list`: the built-in
// checks and the frameworks a run can map them to (--frameworks).
type List struct {
	Format        string      `json:"format"`
	CatalogSHA256 string      `json:"catalog_sha256"`
	Checks        []ListEntry `json:"checks"`
	Frameworks    []string    `json:"frameworks"`
}

// ListFormat is the format of the --list output.
const ListFormat = "kubeseek.checks-list.v1"

// List returns the --list document.
func (c *Catalog) List() List {
	l := List{Format: ListFormat, CatalogSHA256: c.SHA256, Checks: []ListEntry{}, Frameworks: c.Frameworks()}
	for _, d := range c.Checks {
		l.Checks = append(l.Checks, ListEntry{ID: d.ID, Aliases: append([]string{}, d.Aliases...), Group: d.Group, Level: d.Level, Severity: d.Severity})
	}
	return l
}
