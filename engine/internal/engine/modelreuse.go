package engine

import (
	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

// Model reuse.
//
// A path is evaluated under each model of the run. The models differ only
// where an operation asks which model is active (ModelKind, ModelID,
// CoreKeyCount) or asks for an approved core assumption (CoreDefault); the
// scope gates and the facts are the same for GENERAL and VULNERABLE. When
// the evaluation under one model asked for no model kind and every core
// assumption it asked for is approved alike under the next model, and the
// path shares its step prefixes with the same paths under both models,
// the evaluation under the next model would make the same calls with the
// same answers: its run is the first one relabeled.

// modelReads records the model-dependent answers an evaluation used.
type modelReads struct {
	kind bool            // the model kind itself (or the model id) was read
	core map[string]bool // core assumption kinds asked for
}

func (r *modelReads) merge(o *modelReads) {
	if o == nil {
		return
	}
	r.kind = r.kind || o.kind
	for k := range o.core {
		if r.core == nil {
			r.core = map[string]bool{}
		}
		r.core[k] = true
	}
}

func (e *pathEval) noteKind() {
	if e.reads == nil {
		e.reads = &modelReads{}
	}
	e.reads.kind = true
}

func (e *pathEval) noteCore(kind string) {
	if kind == "" {
		return
	}
	if e.reads == nil {
		e.reads = &modelReads{}
	}
	if e.reads.core == nil {
		e.reads.core = map[string]bool{}
	}
	e.reads.core[kind] = true
}

// reusableFor reports whether the run of e (finished) is also the run under
// model m.
func (e *pathEval) reusableFor(m ModelProfile, mr *ModelRun) bool {
	if e.opt.NoModelReuse || mr.Canceled {
		return false
	}
	active := func(k string) bool { return k == "GENERAL" || k == "VULNERABLE" }
	if !active(e.model.Kind) || !active(m.Kind) {
		return false
	}
	if e.reads != nil && e.reads.kind {
		return false
	}
	if e.reads != nil && len(e.reads.core) > 0 {
		if plan := e.opt.ModelPlan.For(e.def.Namespace); plan != nil {
			a := plan.CoreDefaults(e.def.ID, e.path.ID, e.model.Kind)
			b := plan.CoreDefaults(e.def.ID, e.path.ID, m.Kind)
			for k := range e.reads.core {
				if a[k] != b[k] {
					return false
				}
			}
		}
	}
	// prefix sharing is decided per model (the prefix signature holds the
	// core defaults of each member): the groups must be the same
	if e.share != nil && !e.opt.NoPrefixSharing {
		o := &pathEval{ctx: e.ctx, oc: e.oc, def: e.def, path: e.path, model: m, opt: e.opt, share: e.share, selected: e.selected}
		steps, _ := e.path.Doc["steps"].([]any)
		for k := 1; k <= len(steps); k++ {
			if !sameMembers(e.group(k), o.group(k)) {
				return false
			}
		}
	}
	return true
}

func sameMembers(a, b []*pathEval) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].path.ID != b[i].path.ID {
			return false
		}
	}
	return true
}

// relabel returns the run under model m: the same values, counts and
// traces, with the model and the lineage ids of m.
func (e *pathEval) relabel(mr *ModelRun, m ModelProfile) *ModelRun {
	out := *mr
	out.Profile = m
	out.Candidates = make([]*Candidate, len(mr.Candidates))
	for i, c := range mr.Candidates {
		cp := *c
		cp.Model = m
		cp.LineageID = wire.MustDigest(map[string]any{
			"definition_ref": e.def.Ref, "path_id": e.path.ID, "model_id": m.ID,
			"choices": c.Choices, "index": c.Index, "context_sha256": e.oc.ContextSHA,
		})
		out.Candidates[i] = &cp
	}
	out.ReusedFrom = mr.Profile.ID
	return &out
}
