package engine

import (
	"sort"

	"github.com/kubeseek-project/kubeseek/contracts/wire"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
	"github.com/kubeseek-project/kubeseek/engine/internal/operators"
)

// RBAC refutation classes (the start capability gate's reasoning applied
// to every step).
//
// The value-equivalence class of a false check is keyed by the step,
// the check and every argument it decided on, so two requests that differ
// only in namespace or name are separate classes and each costs an
// attempt. When the request shape (verb, group, resource, subresource) is
// denied to the subject in every namespace and for every name of the
// step's before state — operators.RBACDeniedEverywhere: complete RBAC view,
// no unapplied hypothetical change or unresolved aggregation, no rule of
// any binding of the subject that may match (resourceNames-restricted rules
// count as matching), no other authorizer that may allow it — the namespace
// and the name cannot change the decision. Such denials share one class
//
//	(subject user, groups and ServiceAccount, verb, group, resource,
//	 subresource, before-state id)
//
// The before-state id is the digest of the observed base and every
// hypothetical request applied by earlier steps (bindings, roles,
// namespaces the attacker created), so a class never spans states.
//
// The step capability gate (stepRefutation) is the same denial for every
// request shape the step can form; its F joins the class
//
//	(action, subject, before-state id)
//
// A class only changes the attempt count: every candidate is still
// evaluated in full, so a candidate in a class is F by its own evaluation
// and no T or U candidate is ever skipped or relabelled.

func subjectClassKey(subj operators.Subject) map[string]any {
	groups := append([]string(nil), subj.Groups...)
	sort.Strings(groups)
	gs := make([]any, len(groups))
	for i, g := range groups {
		gs[i] = g
	}
	return map[string]any{"user": subj.User, "groups": gs, "sa_namespace": subj.SANS, "sa_name": subj.SAName, "anonymous": subj.Anonymous}
}

// rbacDeniedClass returns the class key of a false rbac.allowed call, or
// "" when the denial depends on the namespace or name (or the widening is
// off).
func (c *candidateRun) rbacDeniedClass(args map[string]any) string {
	if c.e.opt.NoRBACClassWidening {
		return ""
	}
	st, ok := args["state"].(StateRef)
	if !ok {
		return ""
	}
	subj, ok := operators.SubjectOf(args["subject"])
	if !ok {
		return ""
	}
	req, ok := operators.RequestOf(args["request"])
	if !ok {
		return ""
	}
	if !operators.RBACDeniedEverywhere(c.e.oc, st, subj, req) {
		return ""
	}
	return wire.MustDigest(map[string]any{"class": "rbac_denied_every_namespace_and_name", "subject": subjectClassKey(subj),
		"verb": req.Verb, "api_group": req.APIGroup, "resource": req.Resource, "subresource": req.Subresource, "state_id": st.ID})
}

// classifyStepRefutation registers a step-gate F as a refutation class.
func (c *candidateRun) classifyStepRefutation(s *actionScope, res *evaluate.Result) {
	if c.e.opt.NoRBACClassWidening || res == nil || res.Value != evaluate.False {
		return
	}
	g := c.e.stepGateFor(s.action)
	subj, ok := operators.SubjectOf(g.subjectValue(s))
	if !ok {
		return
	}
	st, ok := s.states["before"].(StateRef)
	if !ok {
		return
	}
	if c.checkReads == nil {
		c.checkReads = map[*evaluate.Result]map[string]string{}
	}
	if c.checkKeys == nil {
		c.checkKeys = map[*evaluate.Result]string{}
	}
	// no choice reads: the refutation is not a cover pattern, only
	// a class for the attempt count
	c.checkReads[res] = map[string]string{}
	c.checkKeys[res] = wire.MustDigest(map[string]any{"class": "step_capability_not_held", "action": s.action,
		"subject": subjectClassKey(subj), "state_id": st.ID})
}
