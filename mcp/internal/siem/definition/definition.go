// Package definition reads the scenario engine's own artifacts:
// scenario definitions (the scenarios module's definitions/*.yaml, schema
// 2.2/2.4) and scenario reports (kubeseek.scenario-report.v1).
//
// Only the keys the SIEM generator needs are interpreted: id, info, every
// action's requests.selected, paths.alternatives[].steps[].use and
// references.mitre_mappings. Everything else is ignored, so the adapter keeps
// working while the engine contract grows.
package definition

import (
	"fmt"
	"io/fs"
	"os"
	"sort"
	"strings"
	"sync"

	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/sigma"
	"github.com/kubeseek-project/kubeseek/mcp/internal/yamlx"
	"github.com/kubeseek-project/kubeseek/scenarios"
)

// Request is an action's requests.selected. A field that starts with "$" is
// a binding variable the engine resolves per candidate.
type Request struct {
	APIGroup    string `json:"api_group,omitempty"`
	Resource    string `json:"resource,omitempty"`
	Subresource string `json:"subresource,omitempty"`
	Verb        string `json:"verb,omitempty"`
	Namespace   string `json:"namespace,omitempty"`
	Name        string `json:"name,omitempty"`
	Operation   string `json:"operation,omitempty"`
	HasAPI      bool   `json:"-"`
}

// IsVar reports whether a request field is a binding variable.
func IsVar(s string) bool { return strings.HasPrefix(s, "$") }

// Action is one action definition.
type Action struct {
	Name           string   `json:"name"`
	Title          string   `json:"title"`
	SourceRelation string   `json:"source_relation,omitempty"`
	Selected       *Request `json:"selected,omitempty"`
	// IdentityInputs are the action's inputs of type Identity: the
	// subject the step acts as, which the engine records in the step's
	// resolved_inputs.
	IdentityInputs []string `json:"-"`
}

// Step is one path step.
type Step struct {
	ID  string `json:"id"`
	Use string `json:"use"`
}

// Path is one alternative path.
type Path struct {
	ID    string `json:"path_id"`
	Steps []Step `json:"steps"`
}

// Definition is a scenario definition.
type Definition struct {
	ID            string             `json:"scenario_id"`
	ScenarioNo    string             `json:"scenario_no"`
	SchemaVersion string             `json:"schema_version"`
	Name          string             `json:"name"`
	NameEN        string             `json:"name_en"`
	Actions       map[string]*Action `json:"-"`
	Paths         []Path             `json:"paths"`
	Mitre         []string           `json:"mitre"`
	File          string             `json:"file"`
	SHA256        string             `json:"scenario_file_sha256"`
}

// Path returns a path by id.
func (d *Definition) Path(id string) (*Path, bool) {
	for i := range d.Paths {
		if d.Paths[i].ID == id {
			return &d.Paths[i], true
		}
	}
	return nil, false
}

// Title returns the English name when present.
func (d *Definition) Title() string {
	if d.NameEN != "" {
		return d.NameEN
	}
	return d.Name
}

// Parse reads one definition document.
func Parse(b []byte, file string) (*Definition, error) {
	n, err := yamlx.Parse(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	if t := n.Get("type").Str(); t != "" && t != "scenario" {
		return nil, fmt.Errorf("%s: type %q is not a scenario", file, t)
	}
	d := &Definition{
		ID:            n.Get("id").Str(),
		ScenarioNo:    n.Get("scenario_no").Str(),
		SchemaVersion: n.Get("schema_version").Str(),
		Name:          n.Get("info").Get("name").Str(),
		NameEN:        n.Get("info").Get("name_en").Str(),
		Actions:       map[string]*Action{},
		File:          file,
		SHA256:        sigma.SHA256(string(b)),
	}
	if d.ID == "" {
		return nil, fmt.Errorf("%s: id is required", file)
	}
	if acts := n.Get("actions"); acts != nil && acts.Kind == yamlx.MapNode {
		for _, name := range acts.Keys {
			a := acts.Map[name]
			act := &Action{Name: name, Title: a.Get("name").Str(), SourceRelation: a.Get("source_relation").Str()}
			if sel := a.Get("requests").Get("selected"); sel != nil && sel.Kind == yamlx.MapNode {
				r := &Request{
					APIGroup: sel.Get("api_group").Str(), Resource: sel.Get("resource").Str(),
					Subresource: sel.Get("subresource").Str(), Verb: sel.Get("verb").Str(),
					Namespace: sel.Get("namespace").Str(), Name: sel.Get("name").Str(),
					Operation: sel.Get("operation").Str(),
				}
				r.HasAPI = sel.Get("resource") != nil && sel.Get("verb") != nil
				act.Selected = r
			}
			if in := a.Get("inputs"); in != nil && in.Kind == yamlx.MapNode {
				for _, k := range in.Keys {
					if in.Map[k].Get("type").Str() == "Identity" {
						act.IdentityInputs = append(act.IdentityInputs, k)
					}
				}
			}
			d.Actions[name] = act
		}
	}
	alts := n.Get("paths").Get("alternatives")
	if alts == nil || alts.Kind != yamlx.SeqNode {
		return nil, fmt.Errorf("%s: paths.alternatives must be a list", file)
	}
	for _, p := range alts.Seq {
		pa := Path{ID: p.Get("id").Str()}
		if pa.ID == "" {
			return nil, fmt.Errorf("%s: path without id", file)
		}
		for _, s := range p.Get("steps").Seq {
			st := Step{ID: s.Get("id").Str(), Use: s.Get("use").Str()}
			if st.Use == "" {
				return nil, fmt.Errorf("%s: path %s step %s has no 'use'", file, pa.ID, st.ID)
			}
			if _, ok := d.Actions[st.Use]; !ok {
				return nil, fmt.Errorf("%s: path %s step %s uses undefined action %q", file, pa.ID, st.ID, st.Use)
			}
			pa.Steps = append(pa.Steps, st)
		}
		d.Paths = append(d.Paths, pa)
	}
	if mm := n.Get("references").Get("mitre_mappings"); mm != nil {
		for _, m := range mm.Seq {
			if id := m.Get("id").Str(); id != "" && m.Get("status").Str() != "REJECTED" {
				d.Mitre = append(d.Mitre, id)
			}
		}
	}
	return d, nil
}

// Source provides definitions.
type Source interface {
	List() ([]*Definition, error)
	Get(id string) (*Definition, error)
}

// FS reads definitions from a file system: the product definitions built
// into the scenarios module (Builtin) or a directory given on the command
// line (NewDir). Parsed definitions are cached by file name.
type FS struct {
	fsys  fs.FS
	label string
	mu    sync.Mutex
	cache map[string]*Definition
}

// NewFS returns a source over fsys; label names it in errors.
func NewFS(fsys fs.FS, label string) *FS {
	return &FS{fsys: fsys, label: label, cache: map[string]*Definition{}}
}

// NewDir returns a source over a definitions directory on disk.
func NewDir(root string) *FS { return NewFS(os.DirFS(root), root) }

// Builtin returns the product definitions embedded in the scenarios module,
// the same files the engine and the action recommendation read.
func Builtin() *FS {
	sub, err := fs.Sub(scenarios.Files(), "definitions")
	if err != nil {
		panic(err) // the embed pattern guarantees the directory
	}
	return NewFS(sub, "the built-in definitions")
}

func (d *FS) files() ([]string, error) {
	m, err := fs.Glob(d.fsys, "*.yaml")
	if err != nil {
		return nil, err
	}
	sort.Strings(m)
	return m, nil
}

func (d *FS) load(name string) (*Definition, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if def, ok := d.cache[name]; ok {
		return def, nil
	}
	b, err := fs.ReadFile(d.fsys, name)
	if err != nil {
		return nil, err
	}
	def, err := Parse(b, name)
	if err != nil {
		return nil, err
	}
	d.cache[name] = def
	return def, nil
}

// List implements Source.
func (d *FS) List() ([]*Definition, error) {
	names, err := d.files()
	if err != nil {
		return nil, err
	}
	if len(names) == 0 {
		return nil, fmt.Errorf("no *.yaml definitions in %s", d.label)
	}
	var out []*Definition
	for _, f := range names {
		def, err := d.load(f)
		if err != nil {
			return nil, err
		}
		out = append(out, def)
	}
	return out, nil
}

// Get implements Source.
func (d *FS) Get(id string) (*Definition, error) {
	if strings.ContainsAny(id, `/\`) || strings.Contains(id, "..") {
		return nil, fmt.Errorf("invalid scenario id %q", id)
	}
	if _, err := fs.Stat(d.fsys, id+".yaml"); err == nil {
		return d.load(id + ".yaml")
	}
	all, err := d.List()
	if err != nil {
		return nil, err
	}
	for _, def := range all {
		if def.ID == id || def.ScenarioNo == id {
			return def, nil
		}
	}
	return nil, fmt.Errorf("scenario %q not found in %s", id, d.label)
}
