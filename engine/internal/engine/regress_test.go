package engine

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kubeseek-project/kubeseek/engine/internal/catalog"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
	"github.com/kubeseek-project/kubeseek/engine/internal/operators"
)

// twoStepYAML has step s01 bound to an unavailable fact source and step
// s02 whose own requirement is decisively false.
const twoStepYAML = `schema_version: '2.2'
type: scenario
id: CUSTOM-950
scenario_no: CUSTOM-950
engine_contract: kubeseek-scenario-engine/2.2-explicit-actions
info:
  name: regress
input: {}
entry:
  inputs: {}
bindings: {}
states:
  current:
    source: snapshot
conditions: []
actions:
  bound:
    source_relation: REL-000
    name: bound
    inputs:
      state:
        type: State
    bindings:
      target:
        from: facts.unavailable_source
        state: before
        select: EACH
    requests:
      selected: {}
    states:
      before:
        from: $inputs.state
      after:
        same_as: before
    checks: {}
    requires:
      check: field.compare
      with:
        field: configured
        object: $bindings.target
        op: eq
        value: true
    outputs:
      state: $states.after
      effect_target: null
    confirmation_requires:
      result: x
    confirmation_correlation:
      result: x
  denied:
    source_relation: REL-001
    name: denied
    inputs:
      state:
        type: State
    bindings: {}
    requests:
      selected: {}
    states:
      before:
        from: $inputs.state
      after:
        same_as: before
    checks: {}
    requires:
      check: field.compare
      with:
        field: configured
        object:
          configured: false
          state: $inputs.state
        op: eq
        value: true
    outputs:
      state: $states.after
      effect_target: null
    confirmation_requires:
      result: x
    confirmation_correlation:
      result: x
paths:
  combine: ANY
  step_combine: ALL
  on_predecessor_unknown: PROPAGATE_UNKNOWN
  alternatives:
  - id: p001
    sequence:
    - REL-000
    steps:
    - id: s01
      use: bound
      with:
        state: $states.current
    - id: s02
      use: denied
      with:
        state: $states.current
        nested:
          state: $states.current
    links: []
    entry_inputs: []
    entry_requirements: []
    requires:
      input_available: []
    confirmation:
      result: x
flow: {}
goal:
  effect: X
  potential:
    expression:
      any:
      - path_result: p001
evaluation: {}
references: {}
runtime:
  adapter: kubeseek.scenarios.runtime/0.1
  analysis_binding: snapshot_sha256
  execution_verified: false
  input: kubeseek.snapshot.v1
  unsupported: UNKNOWN
`

func loadTwoStep(t *testing.T) (*catalog.Catalog, *catalog.Selection) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "CUSTOM-950.yaml"), []byte(twoStepYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	cat, err := catalog.Load([]string{dir})
	if err != nil || len(cat.Diagnostics) > 0 {
		t.Fatalf("catalog: %v %+v", err, cat.Diagnostics)
	}
	sp := filepath.Join(dir, "sel.json")
	_ = os.WriteFile(sp, []byte(`{"mode":"KEYS","keys":[{"definition_ref":"user:CUSTOM-950:user","path_id":"p001"}]}`), 0o600)
	sel, err := cat.ResolveSelection(sp)
	if err != nil {
		t.Fatal(err)
	}
	return cat, sel
}

func TestUnresolvedBindingDoesNotMaskLaterRejection(t *testing.T) {
	oc, _, _ := setup(t, map[string]string{})
	cat, sel := loadTwoStep(t)
	r := run(t, oc, cat, sel, []ModelProfile{{ID: "none", Kind: "NONE"}}, 4)
	p := r.Definitions[0].Paths[0]
	if p.Result.Value != evaluate.False {
		t.Fatalf("a later decisive rejection must give F, got %s (%s)", p.Result.Value.Letter(), p.Result.Reason)
	}
	steps := p.Models[0].Candidates[0].Steps
	if len(steps) != 2 || steps[0].Result.Status != evaluate.StatusInputMissing || steps[1].Result.Value != evaluate.False {
		t.Fatalf("each step must keep its own result: %+v", steps)
	}
	// nested path-level $states.current resolves to the observed state
	nested, _ := steps[1].ResolvedInputs["nested"].(map[string]any)
	st, _ := nested["state"].(map[string]any)
	if !strings.HasPrefix(st["state_id"].(string), "current:") {
		t.Fatalf("nested $states.current unresolved: %v", steps[1].ResolvedInputs["nested"])
	}
}

func TestTimeoutReason(t *testing.T) {
	oc, cat, sel := setup(t, map[string]string{"CUSTOM-960": objFalse})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	pe := &pathEval{ctx: ctx, oc: oc, def: cat.ByRef["user:CUSTOM-960:user"], model: ModelProfile{ID: "none"}, opt: Options{MaxCandidates: 4, Started: time.Now()}}
	pe.path, _ = pe.def.Path("p001")
	mr := pe.evaluate()
	if mr.Result.Value != evaluate.Unknown || mr.Result.Status != evaluate.StatusResourceLimit {
		t.Fatalf("time limit must be RESOURCE_LIMIT, got %s %s", mr.Result.Value.Letter(), mr.Result.Status)
	}
	_ = sel
}

// A `value:` binding is its expression's value (an authorized proposal
// passed in as an input), not a fact source: it neither branches nor reads
// a producer (an empty source would give source_producer_not_implemented).
func TestValueBinding(t *testing.T) {
	oc, cat, _ := setup(t, map[string]string{"CUSTOM-960": objFalse})
	pe := &pathEval{ctx: context.Background(), oc: oc, def: cat.ByRef["user:CUSTOM-960:user"], model: ModelProfile{ID: "none"}, opt: Options{MaxCandidates: 4}}
	pe.path, _ = pe.def.Path("p001")
	c := &candidateRun{e: pe, choices: map[string]any{}, stepOut: map[string]map[string]any{}}
	proposal := map[string]any{"name": "web", "target_ref": map[string]any{"kind": "Namespace", "name": "app"}}
	s := &actionScope{c: c, stepID: "s01", action: "a", doc: map[string]any{},
		inputs:      map[string]any{"authorized_proposal": proposal},
		states:      map[string]any{"before": pe.currentState()},
		bindingDecl: map[string]any{"proposal": map[string]any{"value": "$inputs.authorized_proposal"}},
		reqDecl:     map[string]any{}, inProgress: map[string]bool{}, bindings: map[string]any{}, requests: map[string]any{},
		checks: map[string]*evaluate.Result{}}
	got := s.resolve("$bindings.proposal.name")
	if got != "web" {
		t.Fatalf("value binding: %#v", got)
	}
	if len(c.siblings) != 0 {
		t.Fatalf("a value binding does not branch: %d siblings", len(c.siblings))
	}
}

// copy_of overrides with dotted keys set the nested field of a copy and
// leave the copied value alone (KubeSeek-034·038 `body.metadata.namespace`).
func TestCopyOfDottedOverride(t *testing.T) {
	base := map[string]any{"namespace": "a", "body": map[string]any{"metadata": map[string]any{"namespace": "a", "name": "p"}}}
	out := map[string]any{}
	for k, v := range base {
		out[k] = v
	}
	setOverride(out, "namespace", "b")
	setOverride(out, "body.metadata.namespace", "b")
	if out["namespace"] != "b" || get(out, "body", "metadata", "namespace") != "b" || get(out, "body", "metadata", "name") != "p" {
		t.Fatalf("override: %v", out)
	}
	if _, flat := out["body.metadata.namespace"]; flat {
		t.Fatal("a dotted key is a path, not a top-level field")
	}
	if get(base, "body", "metadata", "namespace") != "a" {
		t.Fatal("the copied value must not change")
	}
	marked := map[string]any{"body": missing("$bindings.x", "y")}
	setOverride(marked, "body.metadata.namespace", "b")
	if _, still := marked["body"].(operators.Missing); !still {
		t.Fatalf("an unresolved body stays unresolved: %#v", marked["body"])
	}
}

// NOT of a result reached through an approved assumption is undecided
// (otherwise KubeSeek-045 s01 `not: admission_allowed_followup_before` under
// the VULNERABLE model's ASSUMED_ADMISSION_ALLOW would be a proof of
// impossibility).
func TestNegateAssumedResult(t *testing.T) {
	assumed := evaluate.Decided(true, "vap_assumed_allow", nil)
	assumed.Assumptions = []string{"ASSUMED_ADMISSION_ALLOW"}
	if r := negate(assumed); r.Value != evaluate.Unknown || !strings.HasPrefix(r.Reason, "negated_assumed_result:") || len(r.Assumptions) != 0 {
		t.Fatalf("negated assumption: %s %s %v", r.Value.Letter(), r.Reason, r.Assumptions)
	}
	if r := negate(evaluate.Decided(true, "x", nil)); r.Value != evaluate.False {
		t.Fatalf("observed T negates to F: %s", r.Value.Letter())
	}
	if r := negate(evaluate.Decided(false, "x", nil)); r.Value != evaluate.True {
		t.Fatalf("observed F negates to T: %s", r.Value.Letter())
	}
	if r := negate(evaluate.Unresolved(evaluate.StatusInputMissing, "x", nil)); r.Value != evaluate.Unknown {
		t.Fatalf("U stays U: %s", r.Value.Letter())
	}
}

// TestAfterStateKeepsUnresolvedWholeRequest: a request that is itself an
// unresolved reference still changes the after state; it must stay in the
// state as an unresolved marker, so that the fact sources' safety net
// keeps every domain over that state incomplete (never an empty-domain F).
func TestAfterStateKeepsUnresolvedWholeRequest(t *testing.T) {
	oc, cat, _ := setup(t, map[string]string{"CUSTOM-960": objFalse})
	pe := &pathEval{ctx: context.Background(), oc: oc, def: cat.ByRef["user:CUSTOM-960:user"], model: ModelProfile{ID: "none"}, opt: Options{MaxCandidates: 4}}
	pe.path, _ = pe.def.Path("p001")
	c := &candidateRun{e: pe, choices: map[string]any{}, stepOut: map[string]map[string]any{}}
	s := &actionScope{c: c, stepID: "s01", action: "a",
		doc:      map[string]any{"states": map[string]any{"after": map[string]any{"base": "before", "apply_requests": []any{"$requests.build", "$requests.run"}}}},
		states:   map[string]any{"before": pe.currentState()},
		requests: map[string]any{"build": missing("$bindings.s01.proposal.build_request", "x"), "run": map[string]any{"verb": "create", "resource": "pods"}},
		reqDecl:  map[string]any{}, inProgress: map[string]bool{}, bindings: map[string]any{}, checks: map[string]*evaluate.Result{}}
	s.ensureAfter()
	st, ok := s.states["after"].(StateRef)
	if !ok {
		t.Fatalf("after state not derived: %#v", s.states["after"])
	}
	if len(st.Applied) != 2 {
		t.Fatalf("both requests must be applied, got %d", len(st.Applied))
	}
	if _, marked := st.Applied[0]["$unresolved"]; !marked {
		t.Fatalf("the unresolved request must stay as a marker: %#v", st.Applied[0])
	}
}
