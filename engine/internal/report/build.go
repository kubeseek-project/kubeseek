// Package report builds, seals, publishes and reads scenario reports in the
// findings/full formats, plus their Korean text summaries.
package report

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"sort"

	"github.com/kubeseek-project/kubeseek/contracts/wire"
	"github.com/kubeseek-project/kubeseek/engine/internal/catalog"
	"github.com/kubeseek-project/kubeseek/engine/internal/engine"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
	"github.com/kubeseek-project/kubeseek/engine/internal/operators"
)

// Identification of this implementation in reports.
const (
	EngineID         = "kubeseek.go-scenario-engine.rewrite.v1"
	BuilderID        = "kubeseek.go-configuration-builder.rewrite.v1"
	DetailFindings   = "FINDINGS"
	FormatReport     = "kubeseek.scenario-report.v1"
	FormatDefinition = "kubeseek.scenario-definition-result.v1"
)

// Meta carries run-level facts recorded in the report.
type Meta struct {
	Detail          string // FINDINGS or FULL
	ExecutionKind   string
	EvaluationMode  string
	Selection       *catalog.Selection
	Catalog         *catalog.Catalog
	ModelPlanDigest string // "" with --models NONE
	ModelPlanUsed   bool
	NativeHelperSHA string
	SearchPolicy    string
	CloudPaths      *catalog.CloudPathsDecision
	// AssumptionsUsed is computed by Build: whether any result relied on a
	// model assumption (the plan counts as applied only then).
	AssumptionsUsed bool
}

// Build renders the sealed report document.
func Build(run *engine.Run, m Meta) (map[string]any, error) {
	full := m.Detail != DetailFindings
	g := evaluate.NewGraph(full)
	oc := run.Context
	m.AssumptionsUsed = assumptionsUsed(run)
	analysis, childSHA := buildAnalysis(run, m, full)
	analysisSHA := wire.MustDigest(analysis)
	var results []any
	pathT, pathF, pathU := 0, 0, 0
	defT, defF, defU := 0, 0, 0
	rb := newRelBudget(run, maxRelationBytes)
	for _, dr := range run.Definitions {
		d := dr.Selected.Definition
		var paths []any
		for _, pr := range dr.Paths {
			switch pr.Result.Value {
			case evaluate.True:
				pathT++
			case evaluate.False:
				pathF++
			default:
				pathU++
			}
			paths = append(paths, pathRow(g, pr, childSHA[d.Ref][pr.Decl.ID], full, oc.ContextSHA, rb))
		}
		switch dr.Result.Value {
		case evaluate.True:
			defT++
		case evaluate.False:
			defF++
		default:
			defU++
		}
		var pathEvidence any
		if dr.Result.Value == evaluate.True {
			pathEvidence = "POTENTIAL"
		}
		ids := []any{}
		for _, p := range dr.Selected.PathIDs {
			ids = append(ids, p)
		}
		row := map[string]any{
			"analysis_sha256": analysisSHA, "assumptions": usedAssumptions(dr.Result),
			"context_sha256": oc.ContextSHA, "definition_ref": d.Ref, "engine": EngineID,
			"execution_verified": false, "historical_validation": map[string]any{"status": "NOT_RUN"},
			"id": d.ID, "name": d.Name, "path_evidence": pathEvidence,
			"path_selection_complete": dr.Selected.Complete(), "paths": paths,
			"result": g.Ref(dr.Result), "scenario_file_sha256": d.FileSHA256, "scenario_no": d.ScenarioNo,
			"scenario_sha256": d.SHA256, "scope": "CONFIGURATION_INFERENCE", "selected_path_ids": ids,
			"snapshot_sha256": oc.SnapshotSHA, "supplement_sha256": oc.SupplementSHAValue(),
			"verdict_scope": dr.VerdictScope,
		}
		if d.Profile != "" {
			row["definition_profile"] = d.Profile
		}
		results = append(results, row)
	}
	if results == nil {
		results = []any{}
	}
	reg := []any{}
	for _, dg := range m.Catalog.Diagnostics {
		reg = append(reg, dg.Wire())
	}
	cp := controlPlaneSection(oc)
	if m.CloudPaths != nil {
		cp["cloud_paths"] = m.CloudPaths.Wire()
	}
	doc := map[string]any{
		"analysis_sha256": analysisSHA, "context_sha256": oc.ContextSHA, "control_plane": cp,
		"evaluation_mode": m.EvaluationMode, "execution_kind": m.ExecutionKind, "execution_verified": false,
		"format": FormatReport, "generated_analysis": analysis, "identity_chains": chainsWire(engine.BuildChains(run)),
		"implementation": implementation(m),
		"path_summary":   map[string]any{"TRUE": pathT, "FALSE": pathF, "UNKNOWN": pathU, "total": pathT + pathF + pathU},
		"result_graph":   g.Wire(),
		"results":        results, "scenario_registration": reg, "selection": m.Selection.Doc,
		"snapshot_id": oc.Snapshot.ID, "snapshot_sha256": oc.SnapshotSHA,
		"summary":           map[string]any{"TRUE": defT, "FALSE": defF, "UNKNOWN": defU, "total": defT + defF + defU},
		"supplement_sha256": oc.SupplementSHAValue(),
	}
	if !full {
		doc["report_detail"] = DetailFindings
	}
	if _, err := wire.Seal(doc); err != nil {
		return nil, err
	}
	return doc, nil
}

func implementation(m Meta) map[string]any {
	adv := []any{}
	for _, n := range operators.Advertised() {
		adv = append(adv, n)
	}
	impl := []any{}
	for _, n := range operators.Implemented() {
		impl = append(impl, n)
	}
	return map[string]any{
		"baseline_model_plan_applied": m.ModelPlanUsed && m.AssumptionsUsed, "baseline_model_plan_loaded": m.ModelPlanUsed,
		"engine": EngineID, "execution_confirmation": "UNSUPPORTED", "full_baseline_acceptance": "NOT_RUN",
		"native_configuration_builder": BuilderID,
		"scenario_schema_validation":   "FULL_JSON_SCHEMA_AND_SEMANTIC_REFERENCES",
		"snapshot_schema_validation":   "COLLECTOR_SNAPSHOT_V1_FULL_JSON_SCHEMA_AND_SEMANTIC_BINDING",
		"status":                       "PARTIAL_NATIVE_IMPLEMENTATION",
		"supported_operation_dispatch": adv,
		"implemented_operations":       impl,
	}
}

func usedAssumptions(r *evaluate.Result) map[string]any {
	out := map[string]any{}
	for _, a := range r.Assumptions {
		out[a] = true
	}
	return out
}

func coverage(status string, reasons []string) map[string]any {
	rs := []any{}
	for _, r := range reasons {
		rs = append(rs, r)
	}
	return map[string]any{"reasons": rs, "status": status}
}

type modelCoverage struct {
	witnessStatus  string
	witnessReasons []string
	relStatus      string
	relReasons     []string
	unresolvedRel  int
	retained       int
}

func coverageOf(mr *engine.ModelRun) modelCoverage {
	c := modelCoverage{witnessStatus: "COMPLETE", relStatus: "COMPLETE"}
	for _, cand := range mr.Candidates {
		if cand.Witness() {
			c.retained++
		}
	}
	var gaps []string
	if mr.DroppedWitnesses > 0 {
		gaps = append(gaps, "evidence_retention_budget")
	}
	if mr.UnresolvedCount > 0 {
		gaps = append(gaps, "candidate_unresolved")
	}
	if mr.BudgetExhausted {
		gaps = append(gaps, "candidate_budget_exhausted")
	}
	if len(gaps) > 0 {
		c.witnessStatus, c.witnessReasons = "PARTIAL", gaps
		c.relStatus, c.relReasons = "PARTIAL", append([]string(nil), gaps...)
	}
	if c.retained > 0 {
		c.relStatus = "PARTIAL"
		c.relReasons = append([]string{"relationship_equivalence_unproven"}, c.relReasons...)
		c.unresolvedRel = distinctRelationships(mr)
	}
	return c
}

func distinctRelationships(mr *engine.ModelRun) int {
	seen := map[string]bool{}
	for _, c := range mr.Candidates {
		if c.Witness() {
			seen[c.RelationshipID] = true
		}
	}
	return len(seen)
}

func pathRow(g *evaluate.Graph, pr *engine.PathRun, childSHA string, full bool, ctxSHA string, rb *relBudget) map[string]any {
	var models []any
	cands := []any{}
	pathW, pathR := map[string]bool{}, map[string]bool{}
	var wReasons, rReasons []string
	wStatus, rStatus := "COMPLETE", "COMPLETE"
	for _, mr := range pr.Models {
		cov := coverageOf(mr)
		if cov.witnessStatus != "COMPLETE" {
			wStatus = "PARTIAL"
		}
		if cov.relStatus != "COMPLETE" {
			rStatus = "PARTIAL"
		}
		wReasons = union(wReasons, cov.witnessReasons, pathW)
		rReasons = union(rReasons, cov.relReasons, pathR)
		row := map[string]any{
			"attempts": mr.Attempts, "enumeration_complete": mr.EnumerationComplete,
			"model_profile": mr.Profile.Wire(), "result": g.Ref(mr.Result),
			"relationship_coverage": map[string]any{
				"reasons": strs(cov.relReasons), "status": cov.relStatus, "unresolved_assignments": cov.unresolvedRel,
			},
			"witness_coverage": map[string]any{
				"duplicate_variants": mr.DuplicateWitnesses, "reasons": strs(cov.witnessReasons), "retained": cov.retained,
				"retained_emission_members": 0, "status": cov.witnessStatus,
			},
		}
		if full {
			if mr.Dropped > 0 {
				row["diagnostic_coverage"] = coverage("PARTIAL", []string{"evidence_retention_budget"})
			} else {
				row["diagnostic_coverage"] = coverage("COMPLETE", nil)
			}
		} else {
			var sample map[string]any
			if cov.retained == 0 && len(mr.Candidates) > 0 {
				sample = diagnosticSample(mr.Candidates[0], ctxSHA)
			}
			if uc := unresolvedCauses(mr); uc != nil {
				// why the model is U, inside the sample
				if sample == nil {
					sample = map[string]any{"kind": "UNRESOLVED_CAUSE_SUMMARY", "context_sha256": ctxSHA}
				}
				sample["unresolved_causes"] = uc
			}
			if sample != nil {
				row["diagnostic_sample"] = sample
			}
		}
		models = append(models, row)
		for _, c := range mr.Candidates {
			if full || c.Witness() {
				cands = append(cands, candidateRow(g, c))
			}
		}
	}
	row := map[string]any{
		"analysis_sha256": childSHA, "assumptions": usedAssumptions(pr.Result), "attempts": pr.Attempts,
		"candidates": cands, "enumeration_complete": pr.EnumerationComplete, "id": pr.Decl.ID,
		"models": models, "node_groups": []any{},
		"relationship_coverage": coverage(rStatus, rReasons), "result": g.Ref(pr.Result),
		"stopped_on_witness": pr.StoppedOnWitness, "unresolved_candidates": unresolvedCandidates(pr),
		"witness_coverage": coverage(wStatus, wReasons),
	}
	if plan := pr.Fixes; plan != nil {
		row["witness_coverage"].(map[string]any)["fix_points"] = fixPlanWire(plan, pr)
	}
	if rel := pr.Relations; rel != nil {
		row["witness_coverage"].(map[string]any)["relations"] = relationsWire(rel, pr, rb)
	}
	if full {
		dropped := false
		for _, mr := range pr.Models {
			if mr.Dropped > 0 {
				dropped = true
			}
		}
		if dropped {
			row["diagnostic_coverage"] = coverage("PARTIAL", []string{"evidence_retention_budget"})
		} else {
			row["diagnostic_coverage"] = coverage("COMPLETE", nil)
		}
	}
	return row
}

func union(acc, add []string, seen map[string]bool) []string {
	for _, a := range add {
		if !seen[a] {
			seen[a] = true
			acc = append(acc, a)
		}
	}
	return acc
}

func strs(s []string) []any {
	out := []any{}
	for _, x := range s {
		out = append(out, x)
	}
	return out
}

func candidateRow(g *evaluate.Graph, c *engine.Candidate) map[string]any {
	var calcs []any
	for _, k := range c.Calcs {
		calcs = append(calcs, map[string]any{
			"arguments_sha256": k.ArgsSHA, "operation": k.Operation, "result": g.Ref(k.Result),
			"scope": k.Scope, "state_id": k.StateID,
		})
	}
	if calcs == nil {
		calcs = []any{}
	}
	var steps []any
	for _, s := range c.Steps {
		st := map[string]any{
			"action": s.Action, "checks": map[string]any{}, "resolved_inputs": s.ResolvedInputs,
			"result": g.Ref(s.Result), "step": s.Step,
		}
		if c.Witness() {
			st["request_status"] = "SELECTED_NOT_MATERIALIZED"
		}
		steps = append(steps, st)
	}
	if steps == nil {
		steps = []any{}
	}
	confirmation := evaluate.Unresolved(evaluate.StatusEngineUnsupported, "execution_confirmation_not_requested", nil)
	row := map[string]any{
		"assumption_uses": assumptionUses(c.Result), "choices": wireChoices(c.Choices), "lineage_id": c.LineageID,
		"model_profile": c.Model.Short(), "result": g.Ref(c.Result),
		"trace": map[string]any{"calculations": calcs, "confirmation_result": g.Ref(confirmation), "steps": steps},
	}
	if c.Witness() {
		row["relationship_id"] = c.RelationshipID
		row["relationship_key_status"] = "CONSERVATIVE_ASSIGNMENT"
		row["witness_variant_count"] = 1
	}
	return row
}

func assumptionUses(r *evaluate.Result) []any {
	out := []any{}
	for _, a := range r.Assumptions {
		out = append(out, map[string]any{"assumption": a, "kind": "APPROVED_MODEL_ASSUMPTION"})
	}
	return out
}

func wireChoices(ch map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range ch {
		out[k] = v
	}
	return out
}

func diagnosticSample(c *engine.Candidate, ctxSHA string) map[string]any {
	var step *engine.StepTrace
	for i := range c.Steps {
		if c.Steps[i].Result.Value != evaluate.True {
			step = &c.Steps[i]
			break
		}
	}
	if step == nil && len(c.Steps) > 0 {
		step = &c.Steps[0]
	}
	out := map[string]any{
		"candidate_value": c.Result.Value.Wire(), "choices_sha256": wire.MustDigest(wireChoices(c.Choices)),
		"context_sha256": ctxSHA, "kind": "FIRST_OBSERVED_CANDIDATE_SAMPLE",
	}
	if step != nil {
		note := "LEAF"
		if len(step.Result.Operands) > 0 {
			note = "AGGREGATE"
		}
		out["action"] = step.Action
		out["step"] = step.Step
		out["observed_reason"] = step.Result.Reason
		out["observed_status"] = publicStatus(step.Result.Status)
		out["operand_note"] = note
		out["step_result"] = map[string]any{"reason": step.Result.Reason, "status": publicStatus(step.Result.Status), "value": step.Result.Value.Wire()}
		if note == "AGGREGATE" {
			out["deciding_leaf"] = decidingLeaf(step.Result)
		}
	} else {
		out["observed_reason"] = c.Result.Reason
		out["observed_status"] = publicStatus(c.Result.Status)
		if len(c.Result.Operands) > 0 {
			out["deciding_leaf"] = decidingLeaf(c.Result)
		}
	}
	return out
}

// decidingLeaf: the check that decided an aggregate result —
// for F the first false operand, otherwise the last operand that is not T,
// followed to a leaf — with its scalar details (subject, request, object),
// so that a findings report keeps a decisive basis for an F without
// retained evidence.
func decidingLeaf(r *evaluate.Result) map[string]any {
	for depth := 0; len(r.Operands) > 0 && depth < 64; depth++ {
		var next *evaluate.Result
		if r.Value == evaluate.False {
			for _, o := range r.Operands {
				if o != nil && o.Value == evaluate.False {
					next = o
					break
				}
			}
		}
		if next == nil {
			for i := len(r.Operands) - 1; i >= 0; i-- {
				if o := r.Operands[i]; o != nil && o.Value != evaluate.True {
					next = o
					break
				}
			}
		}
		if next == nil {
			break
		}
		r = next
	}
	out := map[string]any{"reason": r.Reason, "status": publicStatus(r.Status), "value": r.Value.Wire()}
	details := map[string]any{}
	for k, v := range r.Details {
		switch v.(type) {
		case string, bool, int, int64, float64:
			details[k] = v
		}
	}
	if len(details) > 0 {
		out["details"] = details
	}
	return out
}

func publicStatus(s string) string {
	if s == evaluate.StatusLinkPending {
		return evaluate.StatusInputMissing
	}
	return s
}

// buildAnalysis renders generated_analysis and returns child digests.
func buildAnalysis(run *engine.Run, m Meta, full bool) (map[string]any, map[string]map[string]string) {
	childSHA := map[string]map[string]string{}
	shaTree := map[string]any{}
	summaryTree := map[string]any{}
	gzTree := map[string]any{}
	selected := map[string]any{}
	failures := environmentFailures(run)
	for _, dr := range run.Definitions {
		d := dr.Selected.Definition
		childSHA[d.Ref] = map[string]string{}
		shas, sums, gzs := map[string]any{}, map[string]any{}, map[string]any{}
		ids := []any{}
		for _, pid := range dr.Selected.PathIDs {
			ids = append(ids, pid)
			child := childAnalysis(run, d, pid, failures, m)
			canon := wire.MustCanonical(child)
			sha := wire.SHA256Hex(canon)
			childSHA[d.Ref][pid] = sha
			shas[pid] = sha
			startPool := child["configuration_start_pools"].(map[string]any)
			pools := []any{}
			for _, id := range wire.SortedKeys(startPool) {
				p := startPool[id].(map[string]any)
				items := p["items"].([]any)
				pools = append(pools, map[string]any{
					"complete": p["complete"], "count": len(items), "items_sha256": wire.MustDigest(items),
					"pool_id": id, "reason": p["reason"],
				})
			}
			sum := map[string]any{
				"assumptions": map[string]any{}, "environment_derivation_failures": failures,
				"model_condition_ids": []any{}, "proposal_count": 0, "proposal_truncated": false,
			}
			if !full {
				sum["action_proposal_coverage"] = map[string]any{}
				sum["proposal_counts_by_action"] = map[string]any{}
				sum["proposal_order_sha256"] = wire.MustDigest([]any{})
				sum["start_pools"] = pools
			}
			sums[pid] = sum
			if full {
				gzs[pid] = gzipBase64(canon)
			}
		}
		shaTree[d.Ref], summaryTree[d.Ref], selected[d.Ref] = shas, sums, ids
		if full {
			gzTree[d.Ref] = gzs
		}
	}
	builder := map[string]any{
		"child_analysis_sha256": shaTree, "child_analysis_summary": summaryTree,
		"execution_verified": false, "scope": "PER_SELECTED_PATH", "selected_definition_paths": selected,
		"selection_mode": m.Selection.Mode, "selection_sha256": wire.MustDigest(m.Selection.Doc), "version": BuilderID,
	}
	format := "kubeseek.configuration-analysis.scoped-summary.v1"
	if full {
		builder["child_analysis_gzip_base64"] = gzTree
		builder["child_payload"] = "GZIP_BASE64_EXACT_JSON"
		format = "kubeseek.configuration-analysis.scoped-manifest.v1"
	} else {
		builder["child_payload"] = "DIGEST_AND_SUMMARY"
		builder["summary_verification"] = "SUMMARY_NOT_CHILD_PROOF"
	}
	return map[string]any{
		"assumptions": map[string]any{}, "builder": builder, "format": format,
		"search_policy": m.SearchPolicy, "snapshot_sha256": run.Context.SnapshotSHA,
	}, childSHA
}

func gzipBase64(b []byte) string {
	var buf bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	_, _ = zw.Write(b)
	_ = zw.Close()
	return base64.StdEncoding.EncodeToString(buf.Bytes())
}

// environmentFailures records environment facts the builder could not
// derive from the inputs (e.g. no observed Kubernetes version).
func environmentFailures(run *engine.Run) []any {
	out := []any{}
	if _, ok := APIServerVersion(run); !ok {
		out = append(out, map[string]any{"output": "assumptions.admission_profile", "reason": "api_version_not_collected", "status": "INPUT_MISSING"})
	}
	return out
}

// APIServerVersion returns the observed API server version, if collected.
func APIServerVersion(run *engine.Run) (string, bool) {
	sup := run.Context.Supplement
	if sup == nil {
		return "", false
	}
	meta, _ := sup.Doc["api_metadata"].(map[string]any)
	kv, _ := meta["kubernetes_version"].(map[string]any)
	if kv["state"] != "PRESENT" {
		return "", false
	}
	val, _ := kv["value"].(map[string]any)
	v, ok := val["gitVersion"].(string)
	return v, ok && v != ""
}

func childAnalysis(run *engine.Run, d *catalog.Definition, pid string, failures []any, m Meta) map[string]any {
	decl, _ := d.Path(pid)
	entry, _ := decl.Doc["entry_inputs"].([]any)
	var items []any
	complete := true
	reason := ""
	if len(entry) == 0 {
		items = []any{map[string]any{"assumption": map[string]any{"condition": "definition_requires_no_external_entry", "kind": "NO_EXTERNAL_START"}}}
	} else {
		items = []any{}
		complete = false
		reason = "entry_sources_not_bound"
	}
	pool := map[string]any{"complete": complete, "entry_sources": []any{}, "items": items, "reason": reason}
	poolID := wire.MustDigest(map[string]any{"context_sha256": run.Context.ContextSHA, "definition_ref": d.Ref, "path_id": pid, "pool": pool})
	var derivations []any
	for _, f := range failures {
		fm := f.(map[string]any)
		derivations = append(derivations, map[string]any{
			"basis": "PUBLIC_API_ADMISSION_OPTIONS", "output": fm["output"],
			"result": map[string]any{"details": map[string]any{}, "evidence": []any{}, "reason": fm["reason"], "status": fm["status"], "value": "UNKNOWN"},
		})
	}
	if derivations == nil {
		derivations = []any{}
	}
	return map[string]any{
		"format": "kubeseek.configuration-analysis.child.v1", "action_proposal_coverage": map[string]any{},
		"action_proposals": []any{}, "assumptions": map[string]any{},
		"builder": map[string]any{
			"context_sha256": run.Context.ContextSHA, "environment_derivations": derivations,
			"execution_verified": false, "proposal_count": 0, "proposal_truncated": false,
			"selected_definition_paths": map[string]any{d.Ref: []any{pid}}, "version": BuilderID,
		},
		"configuration_start_pools": map[string]any{poolID: pool},
		"configuration_starts":      map[string]any{d.Ref: map[string]any{pid: map[string]any{"pool_id": poolID}}},
		"search_policy":             m.SearchPolicy, "snapshot_sha256": run.Context.SnapshotSHA,
	}
}

// sortedStrings returns a sorted copy.
func sortedStrings(in []string) []string {
	out := append([]string(nil), in...)
	sort.Strings(out)
	return out
}

func assumptionsUsed(run *engine.Run) bool {
	for _, d := range run.Definitions {
		for _, p := range d.Paths {
			if p.Result != nil && len(p.Result.Assumptions) > 0 {
				return true
			}
			for _, m := range p.Models {
				if m.Result != nil && len(m.Result.Assumptions) > 0 {
					return true
				}
				for _, c := range m.Candidates {
					if len(c.Result.Assumptions) > 0 {
						return true
					}
				}
			}
		}
	}
	return false
}
