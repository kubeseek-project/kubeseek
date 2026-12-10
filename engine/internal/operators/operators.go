// Package operators implements the public DSL operations. Each operation
// receives fully resolved arguments and returns a three-valued result. An
// operation that cannot decide reports why; it never guesses.
package operators

import (
	"fmt"
	"sort"
	"strings"
	"sync"

	"github.com/kubeseek-project/kubeseek/contracts/wire"
	"github.com/kubeseek-project/kubeseek/engine/internal/contract"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
)

// Missing marks an argument whose reference could not be resolved.
type Missing struct {
	Ref    string
	Status string
	Reason string
}

// Env gives operations read access to the run context and the active model.
type Env interface {
	ModelID() string
	ContextSHA() string
	StateID(state any) string
}

// Func is one operation implementation.
type Func func(env Env, args map[string]any) *evaluate.Result

var (
	mu       sync.RWMutex
	registry = map[string]Func{}
)

// Register installs an implementation (used by operation groups' init).
func Register(name string, f Func) {
	mu.Lock()
	defer mu.Unlock()
	registry[name] = f
}

var (
	advertisedOnce sync.Once
	advertised     []string
)

// Advertised returns the public dispatch list (82 names) from the contract.
func Advertised() []string {
	advertisedOnce.Do(func() {
		raw, err := contract.File("operations.json")
		if err != nil {
			return
		}
		v, err := wire.Decode(raw, wire.Limits{})
		if err != nil {
			return
		}
		for _, n := range v.(map[string]any)["advertised_operations"].([]any) {
			advertised = append(advertised, n.(string))
		}
		sort.Strings(advertised)
	})
	return append([]string(nil), advertised...)
}

// IsAdvertised reports whether name is part of the public dispatch list.
func IsAdvertised(name string) bool {
	for _, n := range Advertised() {
		if n == name {
			return true
		}
	}
	return false
}

// Call dispatches an operation. Unknown names are ENGINE_UNSUPPORTED; an
// advertised operation without an implementation for the given input is
// also ENGINE_UNSUPPORTED with a specific reason.
func Call(env Env, name string, args map[string]any) *evaluate.Result {
	mu.RLock()
	f := registry[name]
	mu.RUnlock()
	if f == nil {
		if IsAdvertised(name) {
			return evaluate.Unresolved(evaluate.StatusEngineUnsupported, "operation_not_implemented:"+name, nil)
		}
		return evaluate.Unresolved(evaluate.StatusEngineUnsupported, "unsupported_operation:"+name, nil)
	}
	if !handlesMissing[name] {
		if m, ok := firstMissing(args); ok {
			reason := m.Reason
			if reason == "" {
				reason = "argument_unresolved"
			}
			if reason == "reference_unresolved" {
				reason += ":" + m.Ref
			}
			return evaluate.Unresolved(statusOr(m.Status), reason, map[string]any{"argument": m.Ref})
		}
	}
	return evaluate.Normalize(runStateGate(args, engineAssumptionGate(env, f(env, args))))
}

// runStateGate: an observed execution whose container is not known
// to run cannot make a check true; a false result stands, since a
// container that does not run cannot do more than one that does.
func runStateGate(args map[string]any, r *evaluate.Result) *evaluate.Result {
	if r == nil || r.Value != evaluate.True {
		return r
	}
	for _, k := range wire.SortedKeys(args) {
		if ex, ok := args[k].(map[string]any); ok && ex["observed"] == "UNRESOLVED" {
			return evaluate.Unresolved(evaluate.StatusInputMissing, "execution_run_state_not_observed", map[string]any{"argument": k})
		}
	}
	return r
}

// engineAssumptionGate withholds results that
// rely on the uncollected-policy-extension assumption: by Kubernetes
// semantics an uncollected policy API may hold objects, so the gap stays
// undecided. When the model plan approves PlaneAssumption for the path and
// model (no deny), an allowed result stands with the assumption recorded; a
// denied one stays undecided, since an admin-tier policy (AdminNetworkPolicy
// Allow, a Calico policy of lower order) may allow what NetworkPolicy denies.
func engineAssumptionGate(env Env, r *evaluate.Result) *evaluate.Result {
	if r == nil || r.Value == evaluate.Unknown {
		return r
	}
	relies := false
	for _, a := range r.Assumptions {
		if a == PlaneAssumption {
			relies = true
			break
		}
	}
	if !relies {
		return r
	}
	reason := "network_policy_extension_not_collected"
	if ce, ok := env.(CoreEnv); ok && ce.CoreDefault(PlaneAssumption) {
		if r.Value == evaluate.True {
			return r
		}
		reason = "network_policy_extension_may_allow"
	}
	if g, _ := r.Details["policy_extension_gap"].(string); g != "" {
		reason += ":" + g
	}
	return evaluate.Unresolved(evaluate.StatusInputMissing, reason, r.Details)
}

// handlesMissing lists operations that interpret unresolved arguments
// themselves (for example to report which nested field is missing).
var handlesMissing = map[string]bool{"field.compare": true}

// RegisterMissingAware installs an implementation that receives Missing
// arguments instead of the generic INPUT_MISSING short cut.
func RegisterMissingAware(name string, f Func) {
	Register(name, f)
	mu.Lock()
	handlesMissing[name] = true
	mu.Unlock()
}

func statusOr(s string) string {
	if s == "" {
		return evaluate.StatusInputMissing
	}
	return s
}

// firstMissing finds an unresolved argument (top level or nested), in
// sorted key order so the reason is deterministic.
// MissingDecides reports whether a call of operation name with an
// unresolved argument is UNKNOWN whatever the other arguments are (the
// operation does not handle unresolved arguments itself).
func MissingDecides(name string) bool {
	mu.RLock()
	f := registry[name]
	mu.RUnlock()
	return f != nil && !handlesMissing[name]
}

// RowTest describes an operation that can be true only through one row
// argument and the model plan's approved core assumptions: whatever the
// other arguments, the state and the inventory are, the operation is true
// only when Possible holds for the row bound to Arg (approved answers whether
// the model plan approves a core assumption kind for the path). Call's
// generic gates only turn a true result into an unresolved one.
type RowTest struct {
	Arg      string
	Possible func(row map[string]any, approved func(kind string) bool) bool
}

var rowTests = map[string]RowTest{}

func registerRowTest(name string, t RowTest) {
	mu.Lock()
	rowTests[name] = t
	mu.Unlock()
}

// RowTestOf returns the row test of an operation (false when it has none).
func RowTestOf(name string) (RowTest, bool) {
	mu.RLock()
	defer mu.RUnlock()
	t, ok := rowTests[name]
	return t, ok
}

// HasMissing reports whether a value holds an unresolved part.
func HasMissing(v any) bool {
	_, ok := firstMissing(v)
	return ok
}

func firstMissing(v any) (Missing, bool) {
	switch x := v.(type) {
	case Missing:
		return x, true
	case map[string]any:
		for _, k := range wire.SortedKeys(x) {
			if m, ok := firstMissing(x[k]); ok {
				return m, true
			}
		}
	case []any:
		for _, e := range x {
			if m, ok := firstMissing(e); ok {
				return m, true
			}
		}
	}
	return Missing{}, false
}

// Implemented returns the names with a registered implementation.
func Implemented() []string {
	mu.RLock()
	defer mu.RUnlock()
	var out []string
	for k := range registry {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// ---- field.compare ------------------------------------------------------

func init() { Register("field.compare", fieldCompare) }

const (
	unknownMarker = "$kubeseek_unknown"
	partialMarker = "$kubeseek_partial"
)

// Lookup walks a dotted path through objects. It reports whether the value
// was observed: a $kubeseek_unknown/$kubeseek_partial ancestor means the
// child was not read.
func Lookup(obj any, path string) (val any, found bool, unobserved bool) {
	cur := obj
	if path == "" {
		return cur, true, isMarker(cur)
	}
	for _, part := range strings.Split(path, ".") {
		if isMarker(cur) {
			return nil, false, true
		}
		m, ok := cur.(map[string]any)
		if !ok {
			return nil, false, false
		}
		cur, ok = m[part]
		if !ok {
			return nil, false, false
		}
	}
	if isMarker(cur) {
		return nil, false, true
	}
	return cur, true, false
}

func isMarker(v any) bool {
	m, ok := v.(map[string]any)
	if !ok {
		return false
	}
	return m[unknownMarker] == true || m[partialMarker] == true
}

func fieldCompare(env Env, args map[string]any) *evaluate.Result {
	field, _ := args["field"].(string)
	op, _ := args["op"].(string)
	if field == "" || op == "" {
		return evaluate.Unresolved(evaluate.StatusInputInvalid, "field_compare_arguments_invalid", nil)
	}
	if m, ok := args["object"].(Missing); ok {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "object_unresolved:"+m.Ref, nil)
	}
	got, found, unobserved := Lookup(args["object"], field)
	if unobserved || !found {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "field_missing:"+field, nil)
	}
	want := args["value"]
	var ok bool
	switch op {
	case "eq":
		ok = wire.Equal(got, want)
	case "ne":
		ok = !wire.Equal(got, want)
	case "in":
		list, isList := want.([]any)
		if !isList {
			return evaluate.Unresolved(evaluate.StatusInputInvalid, "field_compare_in_requires_list", nil)
		}
		for _, w := range list {
			if wire.Equal(got, w) {
				ok = true
			}
		}
	case "exists":
		ok = true
	default:
		return evaluate.Unresolved(evaluate.StatusEngineUnsupported, fmt.Sprintf("field_compare_operator_unsupported:%s", op), nil)
	}
	return evaluate.Decided(ok, "field_compare_"+op, map[string]any{"field": field, "operator": op})
}
