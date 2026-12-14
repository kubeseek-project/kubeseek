package policy

import (
	_ "embed"
	"fmt"

	"go.yaml.in/yaml/v3"

	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

//go:embed setting-impact.yaml
var settingImpactYAML []byte

// Unclassified is the class of a setting the table gives no score.
const Unclassified = "UNCLASSIFIED"

// RequestSpec is a set of (verb, group, resource) an RBAC rule may allow.
type RequestSpec struct {
	Verbs     []string `yaml:"verbs"`
	Groups    []string `yaml:"groups"`
	Resources []string `yaml:"resources"`
}

// DocRef is the official Kubernetes documentation section a row is taken
// from: a references.k8s key and the section's anchor.
type DocRef struct {
	Doc    string `yaml:"doc"`
	Anchor string `yaml:"anchor"`
}

// Basis is what a row rests on, shown beside the grade and never scored:
// the Kubernetes documentation section (none for a row of its own) and the
// CIS Kubernetes Benchmark recommendations on the same risk.
type Basis struct {
	Ref *DocRef  `yaml:"ref"`
	CIS []string `yaml:"cis"`
}

// RBACRow is one RBAC row of the setting table.
type RBACRow struct {
	ID          string `yaml:"id"`
	Doc         string `yaml:"doc"`
	Basis       `yaml:",inline"`
	Requests    []RequestSpec   `yaml:"requests"`
	AllOf       [][]RequestSpec `yaml:"all_of"`
	WildcardAll bool            `yaml:"wildcard_all"`
	Names       string          `yaml:"names"` // any | unnamed | named
	// Class applies at cluster scope; NamespaceClass, when set, at
	// namespace scope; PSAUnblockedClass where privileged Pods are not
	// blocked.
	Class             string `yaml:"class"`
	NamespaceClass    string `yaml:"namespace_class"`
	PSAUnblockedClass string `yaml:"psa_unblocked_class"`
	ClusterScoped     bool   `yaml:"cluster_scoped"`
}

// HostPathSpec matches a host path mount.
type HostPathSpec struct {
	Mode  string   `yaml:"mode"` // write | read | any
	Paths []string `yaml:"paths"`
}

// SettingRow is one host access or node setting row.
type SettingRow struct {
	ID                string `yaml:"id"`
	Doc               string `yaml:"doc"`
	Basis             `yaml:",inline"`
	Settings          []string      `yaml:"settings"`
	Capabilities      []string      `yaml:"capabilities"`
	CapabilitiesOther bool          `yaml:"capabilities_other"`
	WithPod           string        `yaml:"with_pod"`
	HostPath          *HostPathSpec `yaml:"host_path"`
	Class             string        `yaml:"class"`
}

// SettingImpact is the setting → impact class table of the risk criterion.
type SettingImpact struct {
	SHA256              string
	Format              string            `yaml:"format"`
	PolicyVersion       string            `yaml:"policy_version"`
	Status              string            `yaml:"status"`
	Approved            string            `yaml:"approved"`
	ImpactPolicyVersion string            `yaml:"impact_policy_version"`
	Order               []string          `yaml:"order"`
	Decisions           map[string]string `yaml:"review_decisions"`
	PSALabel            string            `yaml:"psa_label"`
	PSABlocking         []string          `yaml:"psa_blocking_levels"`
	RBAC                []RBACRow         `yaml:"rbac"`
	Workload            []SettingRow      `yaml:"workload"`
	Node                []SettingRow      `yaml:"node"`
	// Cloud: cloud provider settings outside the Kubernetes API (an IAM
	// role's trust policy).
	Cloud []SettingRow `yaml:"cloud"`
	Token struct {
		ID    string `yaml:"id"`
		Doc   string `yaml:"doc"`
		Basis `yaml:",inline"`
	} `yaml:"token"`
	References struct {
		K8s map[string]struct {
			Title string `yaml:"title"`
			URL   string `yaml:"url"`
		} `yaml:"k8s"`
		CIS struct {
			Benchmark string            `yaml:"benchmark"`
			Items     map[string]string `yaml:"items"`
		} `yaml:"cis"`
	} `yaml:"references"`

	scores map[string]int
	labels map[string]string
}

// LoadSettingImpact reads the setting table from path, or the embedded one
// when path is "". The classes and scores are the impact table's: a class
// the impact table does not have is an error.
func LoadSettingImpact(path string, im *Impact) (*SettingImpact, error) {
	raw, err := readOr(path, settingImpactYAML)
	if err != nil {
		return nil, err
	}
	s := &SettingImpact{}
	if err := yaml.Unmarshal(raw, s); err != nil {
		return nil, fmt.Errorf("setting_impact_policy_invalid: %w", err)
	}
	s.SHA256 = wire.SHA256Hex(raw)
	if s.Format != "kubeseek.recommend.setting-impact.v1" {
		return nil, fmt.Errorf("setting_impact_policy_invalid: format %q", s.Format)
	}
	// the scores are read from the loaded impact table (pinned in the output
	// apart); impact_policy_version records the table the rows were written for
	if s.ImpactPolicyVersion == "" {
		return nil, fmt.Errorf("setting_impact_policy_invalid: impact_policy_version is required")
	}
	if s.PSALabel == "" || len(s.PSABlocking) == 0 {
		return nil, fmt.Errorf("setting_impact_policy_invalid: psa_label and psa_blocking_levels are required")
	}
	if s.Token.ID == "" {
		return nil, fmt.Errorf("setting_impact_policy_invalid: token row has no id")
	}
	s.scores = map[string]int{}
	s.labels = map[string]string{}
	for _, c := range im.Classes {
		s.scores[c.Key] = c.Score
		s.labels[c.Key] = c.Label
	}
	basis := func(id string, b Basis) error {
		if b.Ref != nil {
			if _, ok := s.References.K8s[b.Ref.Doc]; !ok || b.Ref.Anchor == "" {
				return fmt.Errorf("setting_impact_policy_invalid: %s ref %q#%q is not a references.k8s document with an anchor", id, b.Ref.Doc, b.Ref.Anchor)
			}
		}
		for _, c := range b.CIS {
			if _, ok := s.References.CIS.Items[c]; !ok {
				return fmt.Errorf("setting_impact_policy_invalid: %s cis %q is not in references.cis.items", id, c)
			}
		}
		return nil
	}
	if err := basis(s.Token.ID, s.Token.Basis); err != nil {
		return nil, err
	}
	class := func(id, c string, optional bool) error {
		if c == "" && optional {
			return nil
		}
		if _, ok := s.scores[c]; !ok && c != Unclassified {
			return fmt.Errorf("setting_impact_policy_invalid: %s class %q is not in the impact table", id, c)
		}
		return nil
	}
	seen := map[string]bool{}
	for _, r := range s.RBAC {
		if r.ID == "" || seen[r.ID] {
			return nil, fmt.Errorf("setting_impact_policy_invalid: rbac row %q missing or duplicated", r.ID)
		}
		seen[r.ID] = true
		if err := basis(r.ID, r.Basis); err != nil {
			return nil, err
		}
		n := 0
		if len(r.Requests) > 0 {
			n++
		}
		if len(r.AllOf) > 0 {
			n++
		}
		if r.WildcardAll {
			n++
		}
		if n != 1 {
			return nil, fmt.Errorf("setting_impact_policy_invalid: %s needs exactly one of requests, all_of, wildcard_all", r.ID)
		}
		switch r.Names {
		case "", "any", "named", "unnamed":
		default:
			return nil, fmt.Errorf("setting_impact_policy_invalid: %s names %q", r.ID, r.Names)
		}
		for _, c := range []struct {
			v   string
			opt bool
		}{{r.Class, false}, {r.NamespaceClass, true}, {r.PSAUnblockedClass, true}} {
			if err := class(r.ID, c.v, c.opt); err != nil {
				return nil, err
			}
		}
	}
	for _, rows := range [][]SettingRow{s.Workload, s.Node, s.Cloud} {
		for _, r := range rows {
			n := 0
			if len(r.Settings) > 0 {
				n++
			}
			if len(r.Capabilities) > 0 || r.CapabilitiesOther {
				n++
			}
			if r.HostPath != nil {
				n++
				switch r.HostPath.Mode {
				case "write", "read", "any":
				default:
					return nil, fmt.Errorf("setting_impact_policy_invalid: %s host_path mode %q", r.ID, r.HostPath.Mode)
				}
			}
			if err := basis(r.ID, r.Basis); err != nil {
				return nil, err
			}
			if r.ID == "" || n != 1 {
				return nil, fmt.Errorf("setting_impact_policy_invalid: setting row %q needs an id and exactly one of settings, capabilities, host_path", r.ID)
			}
			if err := class(r.ID, r.Class, false); err != nil {
				return nil, err
			}
		}
	}
	return s, nil
}

// Score is the impact score of a class (0 for UNCLASSIFIED).
func (s *SettingImpact) Score(class string) int { return s.scores[class] }

// RowBasis is the basis of one row as the output shows it.
type RowBasis struct {
	Doc string `json:"doc"`
	// Source is the documentation the row is taken from: its references.k8s
	// key (RBAC, PSS), or OWN for a row of the table's own.
	Source string   `json:"source"`
	Title  string   `json:"title,omitempty"`
	URL    string   `json:"url,omitempty"`
	CIS    []string `json:"cis"`
}

// References are the table's bases for the output: every row's basis, the
// CIS recommendations they cite, and the impact classes' names.
type References struct {
	Rows         map[string]RowBasis `json:"rows"`
	CISBenchmark string              `json:"cis_benchmark"`
	CIS          map[string]string   `json:"cis"`
	ClassLabels  map[string]string   `json:"class_labels"`
}

// Refs gives the bases of the table's rows. A row id used twice (W-02)
// keeps its first doc and joins the CIS numbers.
func (s *SettingImpact) Refs() References {
	out := References{Rows: map[string]RowBasis{}, CISBenchmark: s.References.CIS.Benchmark, CIS: map[string]string{}, ClassLabels: map[string]string{}}
	for k, v := range s.References.CIS.Items {
		out.CIS[k] = v
	}
	for k, v := range s.labels {
		out.ClassLabels[k] = v
	}
	add := func(id, doc string, b Basis) {
		rb, ok := out.Rows[id]
		if !ok {
			rb = RowBasis{Doc: doc, Source: "OWN", CIS: []string{}}
			if b.Ref != nil {
				d := s.References.K8s[b.Ref.Doc]
				rb.Source, rb.Title, rb.URL = b.Ref.Doc, d.Title, d.URL+"#"+b.Ref.Anchor
			}
		}
		for _, c := range b.CIS {
			dup := false
			for _, x := range rb.CIS {
				dup = dup || x == c
			}
			if !dup {
				rb.CIS = append(rb.CIS, c)
			}
		}
		out.Rows[id] = rb
	}
	for _, r := range s.RBAC {
		add(r.ID, r.Doc, r.Basis)
	}
	for _, rows := range [][]SettingRow{s.Workload, s.Node, s.Cloud} {
		for _, r := range rows {
			add(r.ID, r.Doc, r.Basis)
		}
	}
	add(s.Token.ID, s.Token.Doc, s.Token.Basis)
	return out
}

// Usable reports whether the table is approved.
func (s *SettingImpact) Usable() bool { return s != nil && s.Status == "APPROVED" }
