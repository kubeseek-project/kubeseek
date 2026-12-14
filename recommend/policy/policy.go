// Package policy loads the recommender's policy tables: the scenario impact
// grades (impact.yaml) and the path likelihood levels (likelihood.yaml),
// which together give the path risk of the risk criterion, and the
// remediation procedures (procedures.yaml, ease criterion). The tables are embedded; a file given
// on the command line replaces the embedded copy.
package policy

import (
	_ "embed"
	"errors"
	"fmt"
	"os"
	"sort"

	"go.yaml.in/yaml/v3"

	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

//go:embed impact.yaml
var impactYAML []byte

//go:embed procedures.yaml
var proceduresYAML []byte

//go:embed likelihood.yaml
var likelihoodYAML []byte

// ---- impact ----

// ImpactClass is one impact kind with its score.
type ImpactClass struct {
	Key      string `yaml:"key" json:"key"`
	Score    int    `yaml:"score" json:"score"`
	Severity string `yaml:"severity" json:"severity"`
	Label    string `yaml:"label" json:"label"`
}

// ImpactRow is the approved grade of one scenario definition.
type ImpactRow struct {
	ID             string `yaml:"id"`
	DefinitionRef  string `yaml:"definition_ref"`
	ScenarioSHA256 string `yaml:"scenario_sha256"`
	FileSHA256     string `yaml:"scenario_file_sha256"`
	Class          string `yaml:"class"`
	Score          int    `yaml:"score"`
	Basis          string `yaml:"basis"`
	Review         string `yaml:"review"`
}

// Impact is the scenario impact table.
type Impact struct {
	SHA256        string
	Format        string        `yaml:"format"`
	PolicyVersion string        `yaml:"policy_version"`
	Status        string        `yaml:"status"`
	Approved      string        `yaml:"approved"`
	Classes       []ImpactClass `yaml:"classes"`
	Scenarios     []ImpactRow   `yaml:"scenarios"`

	classes map[string]ImpactClass
	rows    map[string]ImpactRow
}

// Grade lookup outcomes.
const (
	GradeOK               = "OK"
	GradeTableNotApproved = "impact_table_not_approved"
	GradeNotInTable       = "scenario_not_in_impact_table"
	GradeUnapproved       = "unapproved_definition"
)

// Grade is the impact of one scenario, or why it has none.
type Grade struct {
	Status   string
	Class    string
	Score    int
	Severity string
	Label    string
}

// LoadImpact reads the impact table from path, or the embedded table when
// path is "".
func LoadImpact(path string) (*Impact, error) {
	raw, err := readOr(path, impactYAML)
	if err != nil {
		return nil, err
	}
	im := &Impact{}
	if err := yaml.Unmarshal(raw, im); err != nil {
		return nil, fmt.Errorf("impact_policy_invalid: %w", err)
	}
	im.SHA256 = wire.SHA256Hex(raw)
	if im.Format != "kubeseek.recommend.impact.v1" {
		return nil, fmt.Errorf("impact_policy_invalid: format %q", im.Format)
	}
	im.classes = map[string]ImpactClass{}
	for _, c := range im.Classes {
		if c.Key == "" || im.classes[c.Key].Key != "" {
			return nil, fmt.Errorf("impact_policy_invalid: class %q missing or duplicated", c.Key)
		}
		im.classes[c.Key] = c
	}
	im.rows = map[string]ImpactRow{}
	for _, r := range im.Scenarios {
		if r.ID == "" || r.DefinitionRef == "" || r.ScenarioSHA256 == "" {
			return nil, fmt.Errorf("impact_policy_invalid: scenario row %q lacks id/definition_ref/scenario_sha256", r.ID)
		}
		c, ok := im.classes[r.Class]
		if !ok {
			return nil, fmt.Errorf("impact_policy_invalid: scenario %s has unknown class %q", r.ID, r.Class)
		}
		if r.Score != c.Score {
			return nil, fmt.Errorf("impact_policy_invalid: scenario %s score %d differs from class %s score %d", r.ID, r.Score, r.Class, c.Score)
		}
		if _, dup := im.rows[r.DefinitionRef]; dup {
			return nil, fmt.Errorf("impact_policy_invalid: duplicate definition_ref %s", r.DefinitionRef)
		}
		im.rows[r.DefinitionRef] = r
	}
	return im, nil
}

// Grade returns the approved grade of a scenario definition. The row is
// pinned by definition_ref and scenario_sha256: a changed definition is
// unapproved until the table is reviewed again.
func (im *Impact) Grade(definitionRef, scenarioSHA string) Grade {
	if im.Status != "APPROVED" {
		return Grade{Status: GradeTableNotApproved}
	}
	r, ok := im.rows[definitionRef]
	if !ok {
		return Grade{Status: GradeNotInTable}
	}
	if r.ScenarioSHA256 != scenarioSHA {
		return Grade{Status: GradeUnapproved}
	}
	c := im.classes[r.Class]
	return Grade{Status: GradeOK, Class: r.Class, Score: r.Score, Severity: c.Severity, Label: c.Label}
}

// ---- likelihood ----

// Entry classes of the likelihood table; the table must give each a level.
const (
	EntryExternal      = "external_unauthenticated"
	EntryExposedPod    = "exposed_pod"
	EntryClusterPod    = "cluster_pod"
	EntryControlPlane  = "control_plane_pod"
	EntryNodeCred      = "node_credential"
	EntryUnresolved    = "unresolved_credential"
	LikelihoodCombine  = "IMPACT_TIMES_LIKELIHOOD"
	LikelihoodNotApprv = "likelihood_table_not_approved"
)

// EntryClasses are the entry classes in table order.
var EntryClasses = []string{EntryExternal, EntryExposedPod, EntryClusterPod, EntryControlPlane, EntryNodeCred, EntryUnresolved}

// EntryLevel is the level of one entry class.
type EntryLevel struct {
	Class string `yaml:"class"`
	Level int    `yaml:"level"`
	Label string `yaml:"label"`
}

// Band maps counts up to Max (inclusive) to a level; the last band has no Max.
type Band struct {
	Max   *int `yaml:"max"`
	Level int  `yaml:"level"`
}

// LevelBand maps a likelihood score up to Max to a level name.
type LevelBand struct {
	Max   *int   `yaml:"max"`
	Level string `yaml:"level"`
}

// Likelihood is the path likelihood table.
type Likelihood struct {
	SHA256        string
	Format        string            `yaml:"format"`
	PolicyVersion string            `yaml:"policy_version"`
	Status        string            `yaml:"status"`
	Approved      string            `yaml:"approved"`
	Combine       string            `yaml:"combine"`
	Entry         []EntryLevel      `yaml:"entry"`
	Steps         []Band            `yaml:"steps"`
	Assumptions   []Band            `yaml:"assumptions"`
	Levels        []LevelBand       `yaml:"levels"`
	Decisions     map[string]string `yaml:"review_decisions"`

	entry map[string]EntryLevel
}

// LoadLikelihood reads the likelihood table from path, or the embedded one
// when path is "".
func LoadLikelihood(path string) (*Likelihood, error) {
	raw, err := readOr(path, likelihoodYAML)
	if err != nil {
		return nil, err
	}
	l := &Likelihood{}
	if err := yaml.Unmarshal(raw, l); err != nil {
		return nil, fmt.Errorf("likelihood_policy_invalid: %w", err)
	}
	l.SHA256 = wire.SHA256Hex(raw)
	if l.Format != "kubeseek.recommend.likelihood.v1" {
		return nil, fmt.Errorf("likelihood_policy_invalid: format %q", l.Format)
	}
	if l.Combine != LikelihoodCombine {
		return nil, fmt.Errorf("likelihood_policy_invalid: combine %q, want %s", l.Combine, LikelihoodCombine)
	}
	l.entry = map[string]EntryLevel{}
	for _, e := range l.Entry {
		if !validLevel(e.Level) || l.entry[e.Class].Class != "" {
			return nil, fmt.Errorf("likelihood_policy_invalid: entry class %q duplicated or level %d not 1..3", e.Class, e.Level)
		}
		l.entry[e.Class] = e
	}
	for _, c := range EntryClasses {
		if _, ok := l.entry[c]; !ok {
			return nil, fmt.Errorf("likelihood_policy_invalid: entry class %s has no level", c)
		}
	}
	if len(l.entry) != len(EntryClasses) {
		return nil, errors.New("likelihood_policy_invalid: unknown entry class")
	}
	for name, bands := range map[string][]Band{"steps": l.Steps, "assumptions": l.Assumptions} {
		if err := checkBands(len(bands), func(i int) *int { return bands[i].Max }); err != nil {
			return nil, fmt.Errorf("likelihood_policy_invalid: %s %w", name, err)
		}
		for _, b := range bands {
			if !validLevel(b.Level) {
				return nil, fmt.Errorf("likelihood_policy_invalid: %s level %d not 1..3", name, b.Level)
			}
		}
	}
	if err := checkBands(len(l.Levels), func(i int) *int { return l.Levels[i].Max }); err != nil {
		return nil, fmt.Errorf("likelihood_policy_invalid: levels %w", err)
	}
	for _, b := range l.Levels {
		if b.Level == "" {
			return nil, errors.New("likelihood_policy_invalid: levels entry without a name")
		}
	}
	return l, nil
}

func validLevel(n int) bool { return n >= 1 && n <= 3 }

// checkBands: maxima strictly increase and only the last band has none.
func checkBands(n int, max func(int) *int) error {
	if n == 0 {
		return errors.New("has no bands")
	}
	prev := -1
	for i := 0; i < n; i++ {
		m := max(i)
		if i == n-1 {
			if m != nil {
				return errors.New("last band must have no max")
			}
			break
		}
		if m == nil || *m <= prev {
			return errors.New("band maxima must be given and increase")
		}
		prev = *m
	}
	return nil
}

// EntryOf returns the level of an entry class.
func (l *Likelihood) EntryOf(class string) EntryLevel { return l.entry[class] }

// StepsLevel and AssumptionsLevel map a count to its level.
func (l *Likelihood) StepsLevel(n int) int       { return bandLevel(l.Steps, n) }
func (l *Likelihood) AssumptionsLevel(n int) int { return bandLevel(l.Assumptions, n) }

func bandLevel(bands []Band, n int) int {
	for _, b := range bands {
		if b.Max == nil || n <= *b.Max {
			return b.Level
		}
	}
	return bands[len(bands)-1].Level
}

// LevelName names a likelihood score.
func (l *Likelihood) LevelName(score int) string {
	for _, b := range l.Levels {
		if b.Max == nil || score <= *b.Max {
			return b.Level
		}
	}
	return l.Levels[len(l.Levels)-1].Level
}

// Usable reports whether the table is approved and may be used.
func (l *Likelihood) Usable() bool { return l != nil && l.Status == "APPROVED" }

// ---- procedures ----

// Mode is one way of applying a family's change to one object.
type Mode struct {
	Operation string   `yaml:"operation" json:"operation"`
	Rollout   bool     `yaml:"rollout" json:"rollout"`
	Apply     []string `yaml:"apply" json:"apply"`
	Verify    []string `yaml:"verify" json:"verify"`
	Recover   []string `yaml:"recover" json:"recover"`
	Note      string   `yaml:"note" json:"note,omitempty"`
}

// Steps is the number of steps of one object in this mode.
func (m Mode) Steps() int { return len(m.Apply) + len(m.Verify) + len(m.Recover) }

// Family is the procedure set of one remediation family.
type Family struct {
	Label string          `yaml:"label"`
	Modes map[string]Mode `yaml:"modes"`
}

// Procedures is the procedure table.
type Procedures struct {
	SHA256        string
	Format        string            `yaml:"format"`
	PolicyVersion string            `yaml:"policy_version"`
	Steps         map[string]string `yaml:"steps"`
	Families      map[string]Family `yaml:"families"`
}

// LoadProcedures reads the procedure table from path, or the embedded one
// when path is "".
func LoadProcedures(path string) (*Procedures, error) {
	raw, err := readOr(path, proceduresYAML)
	if err != nil {
		return nil, err
	}
	p := &Procedures{}
	if err := yaml.Unmarshal(raw, p); err != nil {
		return nil, fmt.Errorf("procedures_policy_invalid: %w", err)
	}
	p.SHA256 = wire.SHA256Hex(raw)
	if p.Format != "kubeseek.recommend.procedures.v1" {
		return nil, fmt.Errorf("procedures_policy_invalid: format %q", p.Format)
	}
	names := make([]string, 0, len(p.Families))
	for n := range p.Families {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		f := p.Families[n]
		if len(f.Modes) == 0 {
			return nil, fmt.Errorf("procedures_policy_invalid: family %s has no modes", n)
		}
		for mn, m := range f.Modes {
			switch m.Operation {
			case "UPDATE", "DELETE", "CREATE", "HOST_FILE", "CLOUD_API":
			default:
				return nil, fmt.Errorf("procedures_policy_invalid: %s/%s operation %q", n, mn, m.Operation)
			}
			if len(m.Apply) == 0 {
				return nil, fmt.Errorf("procedures_policy_invalid: %s/%s has no apply step", n, mn)
			}
			for _, s := range append(append(append([]string{}, m.Apply...), m.Verify...), m.Recover...) {
				if _, ok := p.Steps[s]; !ok {
					return nil, fmt.Errorf("procedures_policy_invalid: %s/%s step %q is not defined", n, mn, s)
				}
			}
		}
	}
	return p, nil
}

// Mode returns the procedure of a family in a mode.
func (p *Procedures) Mode(family, mode string) (Mode, bool) {
	f, ok := p.Families[family]
	if !ok {
		return Mode{}, false
	}
	m, ok := f.Modes[mode]
	return m, ok
}

func readOr(path string, embedded []byte) ([]byte, error) {
	if path == "" {
		if len(embedded) == 0 {
			return nil, errors.New("policy_missing: embedded table is empty")
		}
		return embedded, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("policy_unreadable: %w", err)
	}
	return raw, nil
}
