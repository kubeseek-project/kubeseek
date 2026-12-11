// Package checks reads the posture check results (checks.json, format
// kubeseek.checks.v1, schema report/checks-results-v1.json) that
// scenario-engine check writes. The engine judges; this package only checks
// that a file keeps the contract, so the CLI and the server read it the same
// way. It never decides a result.
package checks

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"

	"github.com/kubeseek-project/kubeseek/contracts/schema"
)

// Format is the schema value of a checks file.
const Format = "kubeseek.checks.v1"

// MaxFileBytes bounds a checks file. Pod checks list every owner, so a
// large cluster makes a file of tens of MB.
const MaxFileBytes = 512 << 20

// Results of checks, objects and framework controls.
const (
	Pass          = "PASS"
	Fail          = "FAIL"
	Unknown       = "UNKNOWN"
	NotApplicable = "NOT_APPLICABLE"
	// NotAssessed is a control no check is linked to: the tool does not judge it.
	NotAssessed = "NOT_ASSESSED"
)

// Value states of evidence.
const (
	Observed     = "OBSERVED"
	Absent       = "ABSENT"
	Withheld     = "WITHHELD"
	NotCollected = "NOT_COLLECTED"
)

// Text is screen text in Korean and English.
type Text struct {
	Ko string `json:"ko"`
	En string `json:"en"`
}

// Pick returns the text in lang ("ko" or "en"), the other language when
// that one is empty.
func (t Text) Pick(lang string) string {
	a, b := t.En, t.Ko
	if lang == "ko" {
		a, b = t.Ko, t.En
	}
	if a != "" {
		return a
	}
	return b
}

// Labels are the screen names of groups and reason codes.
type Labels struct {
	Groups  map[string]Text `json:"groups"`
	Reasons map[string]Text `json:"reasons"`
}

// CheckTally counts checks by result.
type CheckTally struct {
	Pass          int `json:"pass"`
	Fail          int `json:"fail"`
	Unknown       int `json:"unknown"`
	NotApplicable int `json:"not_applicable"`
}

// ObjectTally counts objects (or check × object pairs) by result.
type ObjectTally struct {
	Pass    int `json:"pass"`
	Fail    int `json:"fail"`
	Unknown int `json:"unknown"`
}

// Summary counts the whole file.
type Summary struct {
	Checks  CheckTally  `json:"checks"`
	Objects ObjectTally `json:"objects"`
}

// Basis is where a check comes from.
type Basis struct {
	Source  string `json:"source"`
	Control string `json:"control,omitempty"`
	Section string `json:"section,omitempty"`
	URL     string `json:"url,omitempty"`
}

// Pods counts the Pods judged under an owner.
type Pods struct {
	Total int `json:"total"`
	Fail  int `json:"fail"`
}

// Evidence is one projected field the engine read.
type Evidence struct {
	Container  *string `json:"container"`
	Field      string  `json:"field"`
	Observed   any     `json:"observed"`
	ValueState string  `json:"value_state"`
}

// Object is one target of a check: a top-level owner, or a Namespace,
// Role, Service and so on.
type Object struct {
	UID            string     `json:"uid"`
	Kind           string     `json:"kind"`
	Namespace      *string    `json:"namespace"`
	Name           string     `json:"name"`
	Result         string     `json:"result"`
	Reason         *string    `json:"reason"`
	Pods           *Pods      `json:"pods"`
	FromTemplate   bool       `json:"from_template"`
	Infrastructure *string    `json:"infrastructure"`
	Evidence       []Evidence `json:"evidence"`
	Paths          []string   `json:"paths"`
}

// Check is one posture check and its objects.
type Check struct {
	ID          string              `json:"id"`
	Aliases     []string            `json:"aliases"`
	Title       Text                `json:"title"`
	Description Text                `json:"description"`
	Remediation Text                `json:"remediation"`
	Group       string              `json:"group"`
	Level       *string             `json:"level"`
	Severity    string              `json:"severity"`
	Basis       []Basis             `json:"basis"`
	Result      string              `json:"result"`
	Reason      *string             `json:"reason"`
	Counts      ObjectTally         `json:"counts"`
	Objects     []Object            `json:"objects"`
	Mappings    map[string][]string `json:"mappings"`
}

// FrameworkTally counts the controls of a framework by result.
type FrameworkTally struct {
	Pass          int `json:"pass"`
	Fail          int `json:"fail"`
	Unknown       int `json:"unknown"`
	NotApplicable int `json:"not_applicable"`
	NotAssessed   int `json:"not_assessed"`
}

// Control is one control of a framework and the checks linked to it.
type Control struct {
	ID     string   `json:"id"`
	Title  Text     `json:"title"`
	Result string   `json:"result"`
	Checks []string `json:"checks"`
}

// Framework is the control results of one selected framework.
type Framework struct {
	ID            string         `json:"id"`
	Version       string         `json:"version"`
	Title         Text           `json:"title"`
	MappingSHA256 string         `json:"mapping_sha256"`
	Summary       FrameworkTally `json:"summary"`
	Controls      []Control      `json:"controls"`
}

// Results is a checks file.
type Results struct {
	Schema           string      `json:"schema"`
	EngineVersion    string      `json:"engine_version"`
	SnapshotSHA256   string      `json:"snapshot_sha256"`
	SupplementSHA256 *string     `json:"supplement_sha256"`
	ReportSHA256     *string     `json:"report_sha256"`
	ClusterVersion   *string     `json:"cluster_version"`
	PSSVersion       *string     `json:"pss_version"`
	CatalogSHA256    string      `json:"catalog_sha256"`
	Labels           Labels      `json:"labels"`
	Summary          Summary     `json:"summary"`
	Checks           []Check     `json:"checks"`
	Frameworks       []Framework `json:"frameworks"`

	// SHA256 is the hash of the file bytes.
	SHA256 string `json:"-"`
}

// Parse reads a checks file and checks it: the schema, then the rules
// CheckReferences states.
func Parse(data []byte) (*Results, error) {
	if len(data) > MaxFileBytes {
		return nil, fmt.Errorf("checks file is larger than %d bytes", MaxFileBytes)
	}
	sum := sha256.Sum256(data)
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var doc any
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("checks file: %w", err)
	}
	if dec.More() {
		return nil, fmt.Errorf("checks file: data after the JSON document")
	}
	if m, ok := doc.(map[string]any); ok && m["schema"] != Format {
		return nil, fmt.Errorf("checks file: unsupported schema %v", m["schema"])
	}
	if err := schema.Validate(schema.SchemaChecks, doc); err != nil {
		return nil, err
	}
	var r Results
	strict := json.NewDecoder(bytes.NewReader(data))
	strict.DisallowUnknownFields()
	if err := strict.Decode(&r); err != nil {
		return nil, fmt.Errorf("checks file: %w", err)
	}
	if err := CheckReferences(&r); err != nil {
		return nil, err
	}
	r.SHA256 = hex.EncodeToString(sum[:])
	return &r, nil
}

// CheckResult is the rule of a check's result from its objects: FAIL when
// one object fails, else UNKNOWN when one is unknown, else PASS when there
// are objects. With no objects it is NOT_APPLICABLE, or UNKNOWN when the
// engine could not list the targets; ok is false only for an empty list,
// where both are allowed. A check whose objects all pass may also be
// UNKNOWN when the engine could not list every target (CheckReferences).
func CheckResult(objects []Object) (result string, ok bool) {
	t := tallyObjects(objects)
	switch {
	case t.Fail > 0:
		return Fail, true
	case t.Unknown > 0:
		return Unknown, true
	case t.Pass > 0:
		return Pass, true
	}
	return "", false
}

// ControlResult is the rule of a control's result from the results of its
// linked checks: NOT_ASSESSED with none, FAIL when one fails, else UNKNOWN
// when one is unknown, else NOT_APPLICABLE when all are, else PASS.
func ControlResult(checkResults []string) string {
	if len(checkResults) == 0 {
		return NotAssessed
	}
	var fail, unknown bool
	allNA := true
	for _, r := range checkResults {
		switch r {
		case Fail:
			fail = true
		case Unknown:
			unknown = true
		}
		if r != NotApplicable {
			allNA = false
		}
	}
	switch {
	case fail:
		return Fail
	case unknown:
		return Unknown
	case allNA:
		return NotApplicable
	}
	return Pass
}

func tallyObjects(objects []Object) ObjectTally {
	var t ObjectTally
	for _, o := range objects {
		switch o.Result {
		case Pass:
			t.Pass++
		case Fail:
			t.Fail++
		case Unknown:
			t.Unknown++
		}
	}
	return t
}

// CheckReferences checks the rules of a checks file the schema cannot state.
func CheckReferences(r *Results) error {
	ids := map[string]*Check{}
	for i := range r.Checks {
		c := &r.Checks[i]
		if ids[c.ID] != nil {
			return fmt.Errorf("check %s: listed twice", c.ID)
		}
		ids[c.ID] = c
	}
	aliasOf := map[string]string{}
	var sum Summary
	for i := range r.Checks {
		c := &r.Checks[i]
		for _, a := range c.Aliases {
			if ids[a] != nil {
				return fmt.Errorf("check %s: alias %s is the id of a check", c.ID, a)
			}
			if other, dup := aliasOf[a]; dup {
				return fmt.Errorf("check %s: alias %s is also an alias of %s", c.ID, a, other)
			}
			aliasOf[a] = c.ID
		}
		if err := checkOne(r, c); err != nil {
			return fmt.Errorf("check %s: %w", c.ID, err)
		}
		switch c.Result {
		case Pass:
			sum.Checks.Pass++
		case Fail:
			sum.Checks.Fail++
		case Unknown:
			sum.Checks.Unknown++
		case NotApplicable:
			sum.Checks.NotApplicable++
		}
		sum.Objects.Pass += c.Counts.Pass
		sum.Objects.Fail += c.Counts.Fail
		sum.Objects.Unknown += c.Counts.Unknown
	}
	if sum != r.Summary {
		return fmt.Errorf("summary %+v does not match the checks %+v", r.Summary, sum)
	}
	seenFw := map[string]bool{}
	for i := range r.Frameworks {
		f := &r.Frameworks[i]
		if seenFw[f.ID] {
			return fmt.Errorf("framework %s: listed twice", f.ID)
		}
		seenFw[f.ID] = true
		if err := checkFramework(f, ids); err != nil {
			return fmt.Errorf("framework %s: %w", f.ID, err)
		}
	}
	return nil
}

func checkOne(r *Results, c *Check) error {
	if _, ok := r.Labels.Groups[c.Group]; !ok {
		return fmt.Errorf("group %s has no label", c.Group)
	}
	pss := false
	for _, b := range c.Basis {
		if b.Source == "pss" {
			pss = true
		}
	}
	if pss != (c.Level != nil) {
		return fmt.Errorf("level is set exactly for checks based on PSS")
	}
	if t := tallyObjects(c.Objects); t != c.Counts {
		return fmt.Errorf("counts %+v do not match the objects %+v", c.Counts, t)
	}
	// all listed objects pass, but the engine could not list every target
	// (an incomplete collection): the check is UNKNOWN, its reason says why
	targetsUnknown := c.Result == Unknown && c.Counts.Fail == 0 && c.Counts.Unknown == 0
	if want, ok := CheckResult(c.Objects); ok && want != c.Result && !targetsUnknown {
		return fmt.Errorf("result %s, the objects give %s", c.Result, want)
	} else if !ok && c.Result != NotApplicable && c.Result != Unknown {
		return fmt.Errorf("result %s with no objects", c.Result)
	}
	needReason := c.Result == Unknown || c.Result == NotApplicable
	if (c.Reason != nil) != needReason {
		return fmt.Errorf("reason is set exactly when the result is UNKNOWN or NOT_APPLICABLE")
	}
	if c.Reason != nil {
		if _, ok := r.Labels.Reasons[*c.Reason]; !ok {
			return fmt.Errorf("reason %s has no label", *c.Reason)
		}
	}
	seen := map[string]bool{}
	for _, o := range c.Objects {
		if seen[o.UID] {
			return fmt.Errorf("object %s listed twice", o.UID)
		}
		seen[o.UID] = true
		if (o.Reason != nil) != (o.Result == Unknown) {
			return fmt.Errorf("object %s: reason is set exactly when the result is UNKNOWN", o.UID)
		}
		if o.Reason != nil {
			if _, ok := r.Labels.Reasons[*o.Reason]; !ok {
				return fmt.Errorf("object %s: reason %s has no label", o.UID, *o.Reason)
			}
		}
		if o.Pods != nil && o.Pods.Fail > o.Pods.Total {
			return fmt.Errorf("object %s: more failing Pods than Pods", o.UID)
		}
		if o.FromTemplate && o.Pods != nil {
			return fmt.Errorf("object %s: judged from the template, so it has no Pods", o.UID)
		}
		if len(o.Paths) > 0 && o.Result != Fail {
			return fmt.Errorf("object %s: paths are only on failing objects", o.UID)
		}
		if len(o.Paths) > 0 && r.ReportSHA256 == nil {
			return fmt.Errorf("object %s: paths without a linked report", o.UID)
		}
	}
	return nil
}

func checkFramework(f *Framework, ids map[string]*Check) error {
	var t FrameworkTally
	seen := map[string]bool{}
	linked := map[string][]string{}
	for _, ctl := range f.Controls {
		if seen[ctl.ID] {
			return fmt.Errorf("control %s listed twice", ctl.ID)
		}
		seen[ctl.ID] = true
		var results []string
		for _, id := range ctl.Checks {
			c := ids[id]
			if c == nil {
				return fmt.Errorf("control %s: no check %s", ctl.ID, id)
			}
			results = append(results, c.Result)
			linked[id] = append(linked[id], ctl.ID)
		}
		if want := ControlResult(results); want != ctl.Result {
			return fmt.Errorf("control %s: result %s, its checks give %s", ctl.ID, ctl.Result, want)
		}
		switch ctl.Result {
		case Pass:
			t.Pass++
		case Fail:
			t.Fail++
		case Unknown:
			t.Unknown++
		case NotApplicable:
			t.NotApplicable++
		case NotAssessed:
			t.NotAssessed++
		}
	}
	if t != f.Summary {
		return fmt.Errorf("summary %+v does not match the controls %+v", f.Summary, t)
	}
	for id, c := range ids {
		if !sameSet(c.Mappings[f.ID], linked[id]) {
			return fmt.Errorf("check %s: mappings %v, the controls list it under %v", id, c.Mappings[f.ID], linked[id])
		}
	}
	return nil
}

func sameSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	x := append([]string(nil), a...)
	y := append([]string(nil), b...)
	sort.Strings(x)
	sort.Strings(y)
	for i := range x {
		if x[i] != y[i] {
			return false
		}
	}
	return true
}
