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

// Exception accepts, until it expires, the risk of one scenario's paths or
// of some of their connections (a path exception, Scenario set), or the
// failures of one posture check on some or all of its objects (a check
// exception, Check set). Exactly one of Scenario and Check is set. Both
// kinds write their narrowing under the key "match": Match for a path
// exception, Object for a check exception.
type Exception struct {
	ID       string
	Scenario string
	// Check is the posture check ID or one of its aliases
	Check string
	// Path empty: every path of the scenario. Path exceptions only.
	Path string
	// Match nil: the whole path. Path exceptions only.
	Match *Match
	// Object nil: every object of the check. Check exceptions only.
	Object  *Ref
	Cluster string
	Reason  string
	Owner   string
	Expires string

	expiry time.Time
}

// IsCheck reports whether the exception is about a posture check.
func (e *Exception) IsCheck() bool { return e.Check != "" }

// exceptionWire is an exception as the file writes it.
type exceptionWire struct {
	ID       string          `json:"id"`
	Scenario string          `json:"scenario,omitempty"`
	Check    string          `json:"check,omitempty"`
	Path     string          `json:"path,omitempty"`
	Match    json.RawMessage `json:"match,omitempty"`
	Cluster  string          `json:"cluster,omitempty"`
	Reason   string          `json:"reason"`
	Owner    string          `json:"owner,omitempty"`
	Expires  string          `json:"expires"`
}

// MarshalJSON writes the exception in the file format.
func (e Exception) MarshalJSON() ([]byte, error) {
	w := exceptionWire{ID: e.ID, Scenario: e.Scenario, Check: e.Check, Path: e.Path,
		Cluster: e.Cluster, Reason: e.Reason, Owner: e.Owner, Expires: e.Expires}
	var m any
	switch {
	case e.Check != "" && e.Object != nil:
		m = e.Object
	case e.Check == "" && e.Match != nil:
		m = e.Match
	}
	if m != nil {
		b, err := json.Marshal(m)
		if err != nil {
			return nil, err
		}
		w.Match = b
	}
	return json.Marshal(w)
}

// UnmarshalJSON reads an exception in the file format: the match is a
// connection match for a path exception and an object for a check one.
func (e *Exception) UnmarshalJSON(data []byte) error {
	var w exceptionWire
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&w); err != nil {
		return err
	}
	*e = Exception{ID: w.ID, Scenario: w.Scenario, Check: w.Check, Path: w.Path,
		Cluster: w.Cluster, Reason: w.Reason, Owner: w.Owner, Expires: w.Expires}
	if len(w.Match) == 0 || string(w.Match) == "null" {
		return nil
	}
	md := json.NewDecoder(bytes.NewReader(w.Match))
	md.DisallowUnknownFields()
	if w.Check != "" {
		e.Object = &Ref{}
		return md.Decode(e.Object)
	}
	e.Match = &Match{}
	return md.Decode(e.Match)
}

// Expiry is the instant the exception stops applying: the end of the day
// (UTC) for a date, the time itself for an RFC 3339 time.
func (e *Exception) Expiry() time.Time { return e.expiry }

// Make is a path exception kept elsewhere than in a file (the server's
// store), for Apply. Check its match with Match.Check first.
func Make(id, scenario, path string, m *Match, reason string, expires time.Time) Exception {
	return Exception{ID: id, Scenario: scenario, Path: path, Match: m, Reason: reason,
		Expires: expires.UTC().Format(time.RFC3339), expiry: expires}
}

// MakeCheck is a check exception kept elsewhere than in a file, for
// ApplyChecks. object nil covers every object of the check; check a given
// one with Ref.Check first.
func MakeCheck(id, check string, object *Ref, reason string, expires time.Time) Exception {
	return Exception{ID: id, Check: check, Object: object, Reason: reason,
		Expires: expires.UTC().Format(time.RFC3339), expiry: expires}
}

// Check applies the rules of report/exceptions-v1.json to an object given
// outside a file: at least one of kind, namespace, name, each of 1 to 253
// characters.
func (r *Ref) Check() error {
	if r == nil {
		return nil
	}
	if r.Kind == "" && r.Namespace == "" && r.Name == "" {
		return fmt.Errorf("match needs kind, namespace or name")
	}
	for _, v := range []string{r.Kind, r.Namespace, r.Name} {
		if utf8.RuneCountInString(v) > 253 {
			return fmt.Errorf("match: a value is longer than 253 characters")
		}
	}
	return nil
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
	if err := checkKinds(doc); err != nil {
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

// KindError is an exception that is neither clearly a path exception nor a
// check exception: it names both a scenario and a check, neither, or a path
// next to a check. The schema refuses the same, in less plain words.
type KindError struct {
	Exception string
	// Both: scenario and check; Neither: no scenario, no check; CheckPath:
	// a path in a check exception
	Problem string
}

// Problems of a KindError.
const (
	KindBoth      = "both"
	KindNeither   = "neither"
	KindCheckPath = "check_path"
)

func (e *KindError) Error() string {
	switch e.Problem {
	case KindBoth:
		return fmt.Sprintf("exception %s: give scenario or check, not both", e.Exception)
	case KindNeither:
		return fmt.Sprintf("exception %s: give scenario or check", e.Exception)
	}
	return fmt.Sprintf("exception %s: path is for scenario exceptions", e.Exception)
}

// checkKinds finds a KindError before the schema does.
func checkKinds(doc any) error {
	m, _ := doc.(map[string]any)
	list, _ := m["exceptions"].([]any)
	for _, item := range list {
		x, ok := item.(map[string]any)
		if !ok {
			continue
		}
		id, _ := x["id"].(string)
		_, scenario := x["scenario"]
		_, check := x["check"]
		_, path := x["path"]
		switch {
		case scenario && check:
			return &KindError{Exception: id, Problem: KindBoth}
		case !scenario && !check:
			return &KindError{Exception: id, Problem: KindNeither}
		case check && path:
			return &KindError{Exception: id, Problem: KindCheckPath}
		}
	}
	return nil
}

// Scenarios are the scenario IDs the path exceptions name, sorted.
func (s *Set) Scenarios() []string {
	m := map[string]bool{}
	for _, e := range s.Exceptions {
		if !e.IsCheck() {
			m[e.Scenario] = true
		}
	}
	return sortedKeys(m)
}

// Checks are the check IDs and aliases the check exceptions name, sorted.
func (s *Set) Checks() []string {
	m := map[string]bool{}
	for _, e := range s.Exceptions {
		if e.IsCheck() {
			m[e.Check] = true
		}
	}
	return sortedKeys(m)
}

func sortedKeys(m map[string]bool) []string {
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
