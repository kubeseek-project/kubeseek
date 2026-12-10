// Package exceptions reads the risk acceptance file (kubeseek.exceptions.v1,
// format in cli/README.md) and applies it to the paths of an engine digest
// after judgment. It never changes a verdict: a TRUE path stays TRUE and is
// marked accepted, partially accepted or open. The CLI and the server use
// this one package so both mark the same paths the same way.
package exceptions

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"

	"github.com/kubeseek-project/kubeseek/contracts/schema"
)

// Format is the format of an exceptions file.
const Format = "kubeseek.exceptions.v1"

// MaxFileBytes bounds an exceptions file.
const MaxFileBytes = 4 << 20

// MaxReason is the longest reason, in characters.
const MaxReason = 2000

// Ref is a condition on one object of a connection: every non-empty field
// must equal the object's.
type Ref struct {
	Kind      string `json:"kind,omitempty" yaml:"kind,omitempty"`
	Namespace string `json:"namespace,omitempty" yaml:"namespace,omitempty"`
	Name      string `json:"name,omitempty" yaml:"name,omitempty"`
}

// Match narrows an exception to the connections of a path whose source, any
// via ServiceAccount and target meet every given condition.
type Match struct {
	Source *Ref `json:"source,omitempty" yaml:"source,omitempty"`
	Via    *Ref `json:"via,omitempty" yaml:"via,omitempty"`
	Target *Ref `json:"target,omitempty" yaml:"target,omitempty"`
}

// Exception accepts the risk of one scenario's paths, or of some of their
// connections, until it expires.
type Exception struct {
	ID       string `json:"id" yaml:"id"`
	Scenario string `json:"scenario" yaml:"scenario"`
	// Path empty: every path of the scenario
	Path string `json:"path,omitempty" yaml:"path,omitempty"`
	// Match nil: the whole path
	Match   *Match `json:"match,omitempty" yaml:"match,omitempty"`
	Cluster string `json:"cluster,omitempty" yaml:"cluster,omitempty"`
	Reason  string `json:"reason" yaml:"reason"`
	Owner   string `json:"owner,omitempty" yaml:"owner,omitempty"`
	Expires string `json:"expires" yaml:"expires"`

	expiry time.Time
}

// Expiry is the instant the exception stops applying: the end of the day
// (UTC) for a date, the time itself for an RFC 3339 time.
func (e *Exception) Expiry() time.Time { return e.expiry }

// Make is an exception kept elsewhere than in a file (the server's store),
// for Apply. Check its match with Match.Check first.
func Make(id, scenario, path string, m *Match, reason string, expires time.Time) Exception {
	return Exception{ID: id, Scenario: scenario, Path: path, Match: m, Reason: reason,
		Expires: expires.UTC().Format(time.RFC3339), expiry: expires}
}

// Check applies the rules of report/exceptions-v1.json to a match given
// outside a file: at least one of source, via, target, each with at least
// one field of 1 to 253 characters.
func (m *Match) Check() error {
	if m == nil {
		return nil
	}
	if m.Source == nil && m.Via == nil && m.Target == nil {
		return fmt.Errorf("match needs source, via or target")
	}
	for _, r := range []struct {
		name string
		ref  *Ref
	}{{"source", m.Source}, {"via", m.Via}, {"target", m.Target}} {
		if r.ref == nil {
			continue
		}
		if r.ref.Kind == "" && r.ref.Namespace == "" && r.ref.Name == "" {
			return fmt.Errorf("match.%s needs kind, namespace or name", r.name)
		}
		for _, v := range []string{r.ref.Kind, r.ref.Namespace, r.ref.Name} {
			if utf8.RuneCountInString(v) > 253 {
				return fmt.Errorf("match.%s: a value is longer than 253 characters", r.name)
			}
		}
	}
	return nil
}

// Set is a parsed exceptions file.
type Set struct {
	Format     string      `json:"format" yaml:"format"`
	Exceptions []Exception `json:"exceptions" yaml:"exceptions"`
	// SHA256 is the hash of the file bytes (exports record it).
	SHA256 string `json:"-" yaml:"-"`
}

// Parse reads an exceptions file, YAML or JSON, and checks it: the schema
// (report/exceptions-v1.json), unique ids, a reason that is not blank and
// a valid expiry. An exception that has expired is not an error; Apply
// reports it.
func Parse(data []byte) (*Set, error) {
	if len(data) > MaxFileBytes {
		return nil, fmt.Errorf("exceptions file is larger than %d bytes", MaxFileBytes)
	}
	sum := sha256.Sum256(data)
	doc, err := decode(data)
	if err != nil {
		return nil, err
	}
	if err := schema.Validate(schema.SchemaExceptions, doc); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		return nil, err
	}
	var s Set
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	for i := range s.Exceptions {
		e := &s.Exceptions[i]
		if seen[e.ID] {
			return nil, fmt.Errorf("exception %s: id used twice", e.ID)
		}
		seen[e.ID] = true
		if strings.TrimSpace(e.Reason) == "" || utf8.RuneCountInString(e.Reason) > MaxReason {
			return nil, fmt.Errorf("exception %s: reason is required, at most %d characters", e.ID, MaxReason)
		}
		t, err := parseExpiry(e.Expires)
		if err != nil {
			return nil, fmt.Errorf("exception %s: expires: %v", e.ID, err)
		}
		e.expiry = t
	}
	s.SHA256 = hex.EncodeToString(sum[:])
	return &s, nil
}

// Scenarios are the scenario IDs the exceptions name, sorted.
func (s *Set) Scenarios() []string {
	m := map[string]bool{}
	for _, e := range s.Exceptions {
		m[e.Scenario] = true
	}
	out := make([]string, 0, len(m))
	for id := range m {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// decode reads JSON (a document that starts with '{') or YAML into a plain
// value. YAML aliases are refused so a small file cannot expand.
func decode(data []byte) (any, error) {
	t := bytes.TrimSpace(bytes.TrimPrefix(data, []byte("\xef\xbb\xbf")))
	if len(t) == 0 {
		return nil, fmt.Errorf("exceptions file is empty")
	}
	if t[0] == '{' {
		var v any
		dec := json.NewDecoder(bytes.NewReader(t))
		dec.UseNumber()
		if err := dec.Decode(&v); err != nil {
			return nil, fmt.Errorf("exceptions file: %v", err)
		}
		if dec.More() {
			return nil, fmt.Errorf("exceptions file: more than one JSON value")
		}
		return v, nil
	}
	var n yaml.Node
	if err := yaml.Unmarshal(t, &n); err != nil {
		return nil, fmt.Errorf("exceptions file: %v", err)
	}
	if len(n.Content) != 1 {
		return nil, fmt.Errorf("exceptions file: one YAML document expected")
	}
	return plain(n.Content[0])
}

// plain converts a YAML node to the value JSON would give: scalars stay
// strings unless YAML resolves them to an int, float, bool or null, so a
// date such as 2027-03-31 stays the text it was written as.
func plain(n *yaml.Node) (any, error) {
	switch n.Kind {
	case yaml.AliasNode:
		return nil, fmt.Errorf("exceptions file line %d: YAML aliases are not allowed", n.Line)
	case yaml.MappingNode:
		m := make(map[string]any, len(n.Content)/2)
		for i := 0; i+1 < len(n.Content); i += 2 {
			k := n.Content[i]
			if k.Kind != yaml.ScalarNode {
				return nil, fmt.Errorf("exceptions file line %d: keys must be text", k.Line)
			}
			if _, dup := m[k.Value]; dup {
				return nil, fmt.Errorf("exceptions file line %d: key %s twice", k.Line, k.Value)
			}
			v, err := plain(n.Content[i+1])
			if err != nil {
				return nil, err
			}
			m[k.Value] = v
		}
		return m, nil
	case yaml.SequenceNode:
		out := make([]any, 0, len(n.Content))
		for _, c := range n.Content {
			v, err := plain(c)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		return out, nil
	case yaml.ScalarNode:
		switch n.ShortTag() {
		case "!!int", "!!float":
			return json.Number(n.Value), nil
		case "!!bool":
			var b bool
			if err := n.Decode(&b); err != nil {
				return nil, err
			}
			return b, nil
		case "!!null":
			return nil, nil
		}
		return n.Value, nil
	}
	return nil, fmt.Errorf("exceptions file line %d: unsupported YAML", n.Line)
}

func parseExpiry(s string) (time.Time, error) {
	if len(s) == len("2006-01-02") {
		d, err := time.Parse("2006-01-02", s)
		if err != nil {
			return time.Time{}, err
		}
		return d.Add(24 * time.Hour), nil
	}
	return time.Parse(time.RFC3339, s)
}
