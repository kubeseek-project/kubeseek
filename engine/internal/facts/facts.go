// Package facts produces the binding sources of the scenario DSL
// (`context.*`, `facts.*`, `resources.*`) from the immutable observation
// context and a (possibly hypothetical) state. Producers only derive rows
// and completeness; they never decide verdicts. Each producer's comment
// states the source it implements and the rule it applies.
package facts

import (
	"sort"
	"strings"
	"sync"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

// State is an observed or hypothetical cluster state.
type State struct {
	ID           string
	Hypothetical bool
	InputDigest  string
	// Applied lists the hypothetical requests applied on top of the
	// observed state, oldest first. It is visible only to the candidate
	// and model that created it.
	Applied []map[string]any
	// Parent is the state this one was derived from (nil for the observed
	// state): derived views (RBAC) are built from the parent's view plus
	// the requests after len(Parent.Applied).
	Parent *State
}

// Wire renders the state reference.
func (s State) Wire() map[string]any {
	return map[string]any{"hypothetical": s.Hypothetical, "input_digest": s.InputDigest, "state_id": s.ID}
}

// Observed returns the initial state of a context.
func Observed(oc *observation.Context) State {
	return State{ID: oc.InitialStateID(), InputDigest: oc.ContextSHA}
}

// Derive returns the hypothetical state after applying requests.
func (s State) Derive(label string, requests []map[string]any) State {
	parent := s
	applied := append(append([]map[string]any(nil), s.Applied...), requests...)
	reqs := make([]any, len(requests))
	for i, r := range requests {
		reqs[i] = r
	}
	return State{
		ID:           "hypothetical:" + wire.MustDigest(map[string]any{"base": s.ID, "label": label, "requests": reqs}),
		Hypothetical: true, InputDigest: s.InputDigest, Applied: applied, Parent: &parent,
	}
}

// Result is the output of one producer call.
type Result struct {
	Rows     []map[string]any
	Complete bool
	Status   string // when incomplete: INPUT_MISSING, ENGINE_UNSUPPORTED, ...
	Reason   string
}

// Incomplete builds an incomplete result.
func Incomplete(status, reason string, rows ...map[string]any) Result {
	return Result{Rows: rows, Status: status, Reason: reason}
}

// Complete builds a complete result.
func Complete(rows ...map[string]any) Result {
	if rows == nil {
		rows = []map[string]any{}
	}
	return Result{Rows: rows, Complete: true}
}

// Env is the producer environment.
type Env struct {
	Ctx   *observation.Context
	Index *Index
	State State
	Model string
	// Requests are the resolved requests of the current step (for sources
	// bound to `state: after`).
	Requests map[string]any
	// Hints are the resolved equality filters of the binding (field ->
	// value). Producers may use them to bound generation; completeness is
	// then relative to the hinted range.
	Hints map[string]any
}

// Producer derives the rows of one source.
type Producer func(env *Env) Result

var (
	mu        sync.RWMutex
	producers = map[string]Producer{}
)

// Register installs a producer for a source name.
func Register(name string, p Producer) {
	mu.Lock()
	defer mu.Unlock()
	producers[name] = p
}

// Produce evaluates a source. Unknown sources are incomplete with an
// explicit reason.
func Produce(env *Env, name string) Result {
	mu.RLock()
	p := producers[name]
	mu.RUnlock()
	if p == nil {
		if strings.HasPrefix(name, "resources.") {
			return resourcesOf(env, strings.TrimPrefix(name, "resources."))
		}
		return Incomplete("INPUT_MISSING", "source_producer_not_implemented:"+name)
	}
	r := p(env)
	// safety net: no source is complete over a hypothetical state whose
	// requests are not fully resolved
	if r.Complete && env.State.Hypothetical {
		for _, req := range env.State.Applied {
			if hasUnresolved(req) {
				r.Complete, r.Status, r.Reason = false, "INPUT_MISSING", "hypothetical_request_unresolved"
				break
			}
		}
	}
	return r
}

// Overlay is a hypothetical state's change to the rows of a source
// over the observed state: the state's rows are the observed rows in their
// order, each row whose Key is in Changed replaced by that row (nil:
// removed), then the Created rows. A source that offers it lets a binding
// over a state derived from many sibling states narrow the shared observed
// rows instead of building every state's rows anew.
type Overlay struct {
	Key      func(row map[string]any) string
	Changed  map[string]map[string]any
	Created  []map[string]any
	Complete bool
	Status   string
	Reason   string
}

var overlays = map[string]func(env *Env) Overlay{}

// hintFree lists the sources whose producer does not read Env.Hints: one
// row set per state, whatever a binding's filters. The engine gives them no
// hints, so it keeps one cached row set per state (otherwise every changed
// subject would hold its own copy of the observed memberships, which
// dominates memory on large inputs).
var hintFree = map[string]bool{"facts.rbac_memberships": true, "facts.rbac_roles": true}

// HintFree reports whether a source's producer reads no hints.
func HintFree(name string) bool { return hintFree[name] }

// stateFree lists sources whose producer reads the observed context only
// (never env.State): a hypothetical state has the observed rows, and only
// its completeness may differ (Produce's safety net). The engine then shares
// the observed rows among hypothetical states instead of building one copy
// per state (facts.events: every Event, per state after a role change).
var stateFree = map[string]bool{"facts.host_files": true, "facts.events": true}

// StateFree reports whether a source's rows are the same in every state.
func StateFree(name string) bool { return stateFree[name] }

// HasUnresolved reports an unresolved value inside a request (the check
// of Produce's safety net).
func HasUnresolved(v any) bool { return hasUnresolved(v) }

// HasOverlay reports whether a source offers an overlay.
func HasOverlay(name string) bool { return overlays[name] != nil }

// ProduceOverlay returns the overlay of a source for a hypothetical state,
// with the completeness Produce gives the state's rows.
func ProduceOverlay(env *Env, name string) (Overlay, bool) {
	p := overlays[name]
	if p == nil || !env.State.Hypothetical {
		return Overlay{}, false
	}
	ov := p(env)
	if ov.Complete {
		for _, req := range env.State.Applied {
			if hasUnresolved(req) {
				ov.Complete, ov.Status, ov.Reason = false, "INPUT_MISSING", "hypothetical_request_unresolved"
				break
			}
		}
	}
	return ov, true
}

// Empty reports whether the overlay changes nothing (Key may then be nil).
func (ov Overlay) Empty() bool { return len(ov.Changed) == 0 && len(ov.Created) == 0 }

// Apply returns a row as the state holds it (ok false: the state removed
// it).
func (ov Overlay) Apply(r map[string]any) (map[string]any, bool) {
	if len(ov.Changed) == 0 {
		return r, true
	}
	if nr, ch := ov.Changed[ov.Key(r)]; ch {
		return nr, nr != nil
	}
	return r, true
}

// Merge applies the overlay to the observed rows of its source. An empty
// overlay returns the observed rows themselves (callers do not change a
// row set).
func (ov Overlay) Merge(observed []map[string]any) []map[string]any {
	if ov.Empty() {
		return observed
	}
	out := make([]map[string]any, 0, len(observed)+len(ov.Created))
	for _, r := range observed {
		if nr, ok := ov.Apply(r); ok {
			out = append(out, nr)
		}
	}
	return append(out, ov.Created...)
}

// HasProducer reports whether a source has a producer.
func HasProducer(name string) bool {
	if strings.HasPrefix(name, "resources.") {
		return true
	}
	mu.RLock()
	defer mu.RUnlock()
	return producers[name] != nil
}

// Implemented lists registered producers.
func Implemented() []string {
	mu.RLock()
	defer mu.RUnlock()
	var out []string
	for k := range producers {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// ---- inventory index -------------------------------------------------------

// Index is a read-only view of the inventory grouped by kind.
type Index struct {
	ctx    *observation.Context
	byKind map[string][]*observation.Resource
	byNS   map[string]map[string][]*observation.Resource // kind -> ns -> rows
	// collections: the snapshot's collection keys, sorted
	collections []string

	// cloudMu guards the cloud identity memos (cloudidentity.go).
	cloudMu        sync.Mutex
	trustOnly      map[string][]CloudIdentityBinding // "ns/name" -> trust-only bindings
	roleAnnotators map[string][]string               // role ARN -> annotated subjects

	// hostFilesOnce builds facts.host_files once per context (hostfiles.go):
	// the source reads the observed context only, and a host file target
	// lookup would otherwise rebuild every row (the Pod token files) per call.
	hostFilesOnce  sync.Once
	hostFilesRes   Result
	hostFilesByUID map[string]map[string]any
}

var (
	indexMu sync.Mutex
	indexes = map[*observation.Context]*Index{}
)

// IndexOf returns (and caches) the index of a context.
func IndexOf(oc *observation.Context) *Index {
	indexMu.Lock()
	defer indexMu.Unlock()
	if ix := indexes[oc]; ix != nil {
		return ix
	}
	ix := &Index{ctx: oc, byKind: map[string][]*observation.Resource{}, byNS: map[string]map[string][]*observation.Resource{}}
	for _, r := range oc.Snapshot.Resources {
		ix.byKind[r.Ref.Kind] = append(ix.byKind[r.Ref.Kind], r)
		if ix.byNS[r.Ref.Kind] == nil {
			ix.byNS[r.Ref.Kind] = map[string][]*observation.Resource{}
		}
		ix.byNS[r.Ref.Kind][r.Ref.Namespace] = append(ix.byNS[r.Ref.Kind][r.Ref.Namespace], r)
	}
	for _, list := range ix.byKind {
		sort.Slice(list, func(i, j int) bool { return list[i].Ref.UID < list[j].Ref.UID })
	}
	for k := range oc.Snapshot.Collections {
		ix.collections = append(ix.collections, k)
	}
	sort.Strings(ix.collections)
	indexes[oc] = ix
	return ix
}

// Kind returns all observed objects of a kind, ordered by UID.
func (ix *Index) Kind(kind string) []*observation.Resource { return ix.byKind[kind] }

// InNamespace returns objects of a kind in one namespace.
func (ix *Index) InNamespace(kind, ns string) []*observation.Resource { return ix.byNS[kind][ns] }

// Find locates an object by kind/namespace/name.
func (ix *Index) Find(kind, ns, name string) *observation.Resource {
	for _, r := range ix.byNS[kind][ns] {
		if r.Ref.Name == name {
			return r
		}
	}
	return nil
}

// Context returns the observation context the index was built from.
func (ix *Index) Context() *observation.Context { return ix.ctx }

// CollectionComplete reports whether every collection of the kind is
// COMPLETE (keys look like K8S::<group>::<Kind>).
func (ix *Index) CollectionComplete(kind string) (bool, string) {
	found := false
	// in key order: with several incomplete collections of the kind, the
	// reason is the same in every run (cached reasons keep the first one)
	for _, k := range ix.collections {
		c := ix.ctx.Snapshot.Collections[k]
		if strings.HasSuffix(k, "::"+kind) {
			found = true
			if ok, r := c.Decided(func() int { return ix.ctx.Snapshot.ObjectsOf(k) }); !ok {
				return false, "collection_incomplete:" + kind + ":" + r
			}
		}
	}
	if !found {
		return false, "collection_not_observed:" + kind
	}
	return true, ""
}

// Ref renders a resource reference row.
func Ref(r *observation.Resource) map[string]any { return r.Ref.Wire() }

// resourcesOf implements `resources.<Kind>`. In a hypothetical state the
// objects the state created are part of the kind (KubeSeek-011 issues a
// token for the ServiceAccount it created); they carry the
// attacker_defined and hypothetical markers.
func resourcesOf(env *Env, kind string) Result {
	ix := env.Index
	var rows []map[string]any
	objs, complete := kindInState(env, kind)
	observed := len(ix.Kind(kind)) // kindInState lists the observed objects first
	for i, r := range objs {
		row := ResourceRow(r)
		if i >= observed {
			row["attacker_defined"], row["hypothetical"] = true, true
		}
		rows = append(rows, row)
	}
	if ok, why := ix.CollectionComplete(kind); !ok {
		return Incomplete("INPUT_MISSING", why, rows...)
	}
	if !complete {
		return Incomplete("INPUT_MISSING", "hypothetical_state_not_modeled", rows...)
	}
	return Complete(rows...)
}

// ResourceRow renders an inventory object as a binding row.
func ResourceRow(r *observation.Resource) map[string]any {
	row := map[string]any{"resource_ref": Ref(r), "resource_version": r.ResourceVersion}
	if r.Labels != nil {
		row["labels"] = r.Labels
	} else {
		row["labels"] = map[string]any{}
	}
	if r.Properties != nil {
		row["properties"] = r.Properties
	}
	return row
}
