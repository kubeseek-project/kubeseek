// Package evaluate holds the three-valued result model, the ALL/ANY
// reducers and the content-addressed result graph. It never writes files.
package evaluate

import (
	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

// Value is the internal truth value (one byte: Result packs it with Keep).
type Value int8

const (
	Unknown Value = iota
	True
	False
)

// Wire encodes a value: JSON true, false or the string "UNKNOWN". This is
// the only place where the internal enum meets the external encoding.
func (v Value) Wire() any {
	switch v {
	case True:
		return true
	case False:
		return false
	}
	return "UNKNOWN"
}

// Letter returns T/F/U.
func (v Value) Letter() string {
	switch v {
	case True:
		return "T"
	case False:
		return "F"
	}
	return "U"
}

// ParseValue decodes an external value. ok is false for malformed values.
func ParseValue(v any) (Value, bool) {
	switch x := v.(type) {
	case bool:
		if x {
			return True, true
		}
		return False, true
	case string:
		if x == "UNKNOWN" {
			return Unknown, true
		}
	}
	return Unknown, false
}

// Statuses.
const (
	StatusEvaluated         = "EVALUATED"
	StatusOK                = "OK"
	StatusEngineUnsupported = "ENGINE_UNSUPPORTED"
	StatusInputMissing      = "INPUT_MISSING"
	StatusResourceLimit     = "RESOURCE_LIMIT"
	StatusInputInvalid      = "INPUT_INVALID"
	StatusLinkPending       = "LINK_PENDING"
	StatusNotApplicable     = "NOT_APPLICABLE"
)

var unresolvedStatuses = map[string]bool{
	StatusEngineUnsupported: true, StatusInputMissing: true, StatusResourceLimit: true,
	StatusInputInvalid: true, StatusLinkPending: true,
}

// Result is one evaluated condition, operation or aggregate.
type Result struct {
	Value Value
	// Keep publishes the operand list even in projected (findings) graphs.
	// (Next to Value: the two share one word, and Result stays in the
	// 192-byte allocation class with Enablers; there are millions of results.)
	Keep     bool
	Status   string
	Reason   string
	Evidence []any
	Details  map[string]any
	// Operands are the child results of an aggregate, in evaluation order.
	Operands []*Result
	// NotEvaluated lists operands skipped after a decisive child.
	NotEvaluated []any
	// Assumptions records approved assumptions used to reach the value.
	Assumptions []string
	// DependsOn, when set on an operation result, names the only arguments
	// (or dotted argument fields) the decision used; the engine's
	// refutation cover narrows to them. Never serialized.
	DependsOn []string
	// Enablers name the observed cluster settings a true leaf rests on (fix
	// points). Never serialized: the result graph,
	// node ids and digests do not see them. One pointer, shared by every
	// result with the same settings and request (never changed once set).
	Enablers *Enablers

	nodeID string
}

// Enablers is the list a result's Enablers points to.
type Enablers struct{ List []*Enabler }

// EnablerList returns the result's enablers (nil when it has none).
func (r *Result) EnablerList() []*Enabler {
	if r == nil || r.Enablers == nil {
		return nil
	}
	return r.Enablers.List
}

// Enabler is one observed cluster setting a true result rests on: changing
// it makes that result false (all of Objects must change). Key identifies
// the setting across results (the same binding set grants many requests).
type Enabler struct {
	Kind    string           // RBAC_GRANT, ...
	Key     string           // Kind and the objects, stable across results
	Objects []map[string]any // the objects to change, in key order
	Detail  map[string]any   // what in them enables the result
	Request string           // the request or condition the result decided
	Fix     string           // the change that removes the setting
}

// Leaf builds an operation result.
func Leaf(v Value, status, reason string, details map[string]any, evidence ...any) *Result {
	if details == nil {
		details = map[string]any{}
	}
	if evidence == nil {
		evidence = []any{}
	}
	return &Result{Value: v, Status: status, Reason: reason, Details: details, Evidence: evidence}
}

// Decided builds an EVALUATED boolean leaf.
func Decided(b bool, reason string, details map[string]any, evidence ...any) *Result {
	v := False
	if b {
		v = True
	}
	return Leaf(v, StatusEvaluated, reason, details, evidence...)
}

// Unresolved builds an UNKNOWN leaf with a status and reason.
func Unresolved(status, reason string, details map[string]any, evidence ...any) *Result {
	return Leaf(Unknown, status, reason, details, evidence...)
}

// Normalize enforces the decisiveness rules: a boolean with an unresolved
// status is unknown, and an UNKNOWN can never be EVALUATED/OK.
func Normalize(r *Result) *Result {
	if r == nil {
		return Unresolved(StatusEngineUnsupported, "missing_result", nil)
	}
	if r.Value != Unknown && unresolvedStatuses[r.Status] {
		c := *r
		c.Value = Unknown
		return &c
	}
	if r.Value == Unknown && (r.Status == "" || r.Status == StatusEvaluated || r.Status == StatusOK) {
		c := *r
		c.Status = StatusEngineUnsupported
		if c.Reason == "" {
			c.Reason = "unknown_without_status"
		}
		return &c
	}
	if r.Value != Unknown && r.Status == "" {
		c := *r
		c.Status = StatusEvaluated
		return &c
	}
	return r
}

// Decisive reports whether the result is a definite boolean.
func (r *Result) Decisive() bool { return r.Value != Unknown }

// Body renders the node body without operand expansion (used for refs).
func (r *Result) publicStatus() string {
	if r.Status == StatusLinkPending {
		return StatusInputMissing
	}
	return r.Status
}

// Clone returns a shallow copy without a cached node id.
func (r *Result) Clone() *Result {
	c := *r
	c.nodeID = ""
	return &c
}

// WithoutOperands drops the child structure, keeping value/status/reason.
func (r *Result) WithoutOperands() *Result {
	c := *r
	c.Operands = nil
	c.NotEvaluated = nil
	c.nodeID = ""
	c.Details = map[string]any{}
	for k, v := range r.Details {
		if k != "operands" && k != "not_evaluated_operands" {
			c.Details[k] = v
		}
	}
	return &c
}

func evidenceList(r *Result) []any {
	if r.Evidence == nil {
		return []any{}
	}
	return r.Evidence
}

var _ = wire.Digest
