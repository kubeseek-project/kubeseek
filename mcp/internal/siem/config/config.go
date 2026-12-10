// Package config reads the optional workspace file .kubeseek/siem.yaml:
// default targets and profiles, SIEM source overrides, package
// schedule and organisation-wide baseline filters.
package config

import (
	"fmt"
	"regexp"

	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/fields"
	"github.com/kubeseek-project/kubeseek/mcp/internal/yamlx"
)

// Path is the workspace-relative config location.
const Path = ".kubeseek/siem.yaml"

// Filter is a baseline filter applied to every draft.
type Filter struct {
	Name     string   `json:"name"`
	Field    string   `json:"field"`
	Modifier string   `json:"modifier,omitempty"`
	Values   []string `json:"values"`
	Reason   string   `json:"reason,omitempty"`
}

// Config is the parsed file.
type Config struct {
	Targets         []string                     `json:"targets,omitempty"`
	Grouping        string                       `json:"grouping,omitempty"`
	ElasticLanguage string                       `json:"elastic_language,omitempty"`
	Profiles        map[string]string            `json:"profiles,omitempty"`
	Sources         map[string]map[string]string `json:"sources,omitempty"`
	Interval        string                       `json:"interval,omitempty"`
	Filters         []Filter                     `json:"baseline_filters,omitempty"`
}

var reName = regexp.MustCompile(`^filter_[a-z0-9_]{1,48}$`)
var reDur = regexp.MustCompile(`^[1-9][0-9]{0,3}[mhd]$`)

// Parse parses and checks the config.
func Parse(b []byte) (*Config, error) {
	n, err := yamlx.Parse(b)
	if err != nil {
		return nil, err
	}
	if f := n.Get("format").Str(); f != "kubeseek.siem-config.v1" {
		return nil, fmt.Errorf("%s: format must be kubeseek.siem-config.v1", Path)
	}
	c := &Config{Profiles: map[string]string{}, Sources: map[string]map[string]string{}}
	d := n.Get("defaults")
	c.Targets, _ = d.Get("targets").Strings()
	c.Grouping = d.Get("grouping").Str()
	c.ElasticLanguage = d.Get("elastic_language").Str()
	if p := n.Get("profiles"); p != nil {
		for _, k := range p.Keys {
			c.Profiles[k] = p.Map[k].Str()
		}
	}
	if s := n.Get("sources"); s != nil {
		for _, k := range s.Keys {
			m := map[string]string{}
			for _, kk := range s.Map[k].Keys {
				m[kk] = s.Map[k].Map[kk].Str()
			}
			c.Sources[k] = m
		}
	}
	c.Interval = n.Get("schedule").Get("interval").Str()
	if c.Interval != "" && !reDur.MatchString(c.Interval) {
		return nil, fmt.Errorf("schedule.interval must look like 10m, 1h or 1d")
	}
	if fs := n.Get("baseline_filters"); fs != nil {
		for i, f := range fs.Seq {
			vals, _ := f.Get("values").Strings()
			flt := Filter{Name: f.Get("name").Str(), Field: f.Get("field").Str(), Modifier: f.Get("modifier").Str(), Values: vals, Reason: f.Get("reason").Str()}
			if !reName.MatchString(flt.Name) {
				return nil, fmt.Errorf("baseline_filters[%d]: name must match filter_[a-z0-9_]+", i)
			}
			if fd, ok := fields.Lookup(flt.Field); !ok || !fd.Filterable {
				return nil, fmt.Errorf("baseline_filters[%d]: field %q cannot be filtered", i, flt.Field)
			}
			if len(vals) == 0 {
				return nil, fmt.Errorf("baseline_filters[%d]: values are required", i)
			}
			c.Filters = append(c.Filters, flt)
		}
	}
	return c, nil
}
