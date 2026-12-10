package main

import (
	"fmt"
	"strconv"
)

// templateYAML returns a minimal schema-2.2 definition with one path whose
// single step compares a public boolean field.
func templateYAML(id, name string) string {
	q := strconv.Quote
	return fmt.Sprintf(`schema_version: '2.2'
type: scenario
id: %s
scenario_no: %s
engine_contract: kubeseek-scenario-engine/2.2-explicit-actions
info:
  name: %s
input:
  analysis_mode: DECLARATIVE_CONFIGURATION
  required_fields: {}
entry:
  inputs: {}
bindings: {}
states:
  current:
    source: snapshot
conditions: []
actions:
  inspect:
    source_relation: REL-000
    name: %s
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
          configured: true
        op: eq
        value: true
    outputs:
      state: $states.after
      effect_target: null
    confirmation_requires:
      check: observation.matches_action
      with:
        evidence: $observations.action_results
        request: $requests.selected
    confirmation_correlation:
      check: observation.matches_action
      with:
        evidence: $observations.action_results
        request: $requests.selected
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
      use: inspect
      with:
        state: $states.current
    links: []
    entry_inputs: []
    entry_requirements: []
    requires:
      input_available: []
    confirmation:
      check: observation.matches_chain
      with:
        evidence: $observations.path_results
        requests:
        - $s01.requests.selected
flow:
  hypothetical_state_is_execution_evidence: false
  live_cluster_writes: false
goal:
  effect: CONFIGURATION_CHECK
  potential:
    expression:
      any:
      - path_result: p001
evaluation: {}
references: {}
provenance:
  source: USER_DEFINITION
revision_validation:
  status: NOT_RUN
validation:
  status: NOT_RUN
runtime:
  adapter: kubeseek.scenarios.runtime/0.1
  analysis_binding: snapshot_sha256
  execution_verified: false
  input: kubeseek.snapshot.v1
  unsupported: UNKNOWN
`, q(id), q(id), q(name), q(name))
}
