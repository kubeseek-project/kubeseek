package operators

import (
	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
)

func init() {
	Register("controller.public_fields_valid", cleanupPublicFieldsValid)
	Register("controller.cleanup_target_selected", cleanupTargetSelected)
	Register("controller.cleanup_delete_authorized", cleanupDeleteAuthorized)
	Register("controller.cleanup_delete_admitted", cleanupDeleteAdmitted)
	Register("controller.cleanup_delete_possible", cleanupDeletePossible)
}

// The five operations judge one controller cleanup: the
// operator changes public fields of a target (a controller_cleanup proposal), a
// kube-controller-manager cleanup controller selects the target, sends a
// delete with its own identity, the delete is admitted and removes the
// object. They take the method argument shape (operator, source, target,
// proposal, requests, before_state, after_state); only proposal and the
// states are read. No built-in definition calls them.

func cleanupProposal(env Env, args map[string]any) (map[string]any, *observation.Resource, *evaluate.Result) {
	prop, _ := args["proposal"].(map[string]any)
	if prop == nil || str(prop["action"]) != "controller_cleanup" {
		return nil, nil, evaluate.Unresolved(evaluate.StatusInputInvalid, "cleanup_proposal_invalid", nil)
	}
	ref, _ := prop["target_ref"].(map[string]any)
	obj := facts.IndexOf(ctxOf(env)).Find(str(ref["kind"]), str(ref["namespace"]), str(ref["name"]))
	if obj == nil || (str(ref["uid"]) != "" && obj.Ref.UID != str(ref["uid"])) {
		return prop, nil, evaluate.Unresolved(evaluate.StatusInputMissing, "cleanup_target_not_observed", nil)
	}
	return prop, obj, nil
}

// cleanupPublicFieldsValid: the API server accepts the field change.
// garbage-collector: every owner reference names apiVersion, kind, name and
// uid, at most one is the controller, and a cluster-scoped dependent names
// only cluster-scoped owner kinds (a namespaced owner of a cluster-scoped
// dependent is unresolvable: the garbage collector never deletes it). An
// owner kind whose scope is unknown leaves it undecided. blockOwnerDeletion
// true would need the OwnerReferencesPermissionEnforcement check (U).
// ttl-after-finished: the target is a Job and ttlSecondsAfterFinished a
// non-negative integer.
func cleanupPublicFieldsValid(env Env, args map[string]any) *evaluate.Result {
	prop, obj, r := cleanupProposal(env, args)
	if r != nil {
		return r
	}
	switch str(prop["controller"]) {
	case facts.GarbageCollector:
		refs := asList(get(prop, "body", "metadata", "ownerReferences"))
		if len(refs) == 0 {
			return evaluate.Decided(false, "no_owner_reference", nil)
		}
		controllers := 0
		for _, o := range refs {
			om, _ := o.(map[string]any)
			for _, k := range []string{"apiVersion", "kind", "name", "uid"} {
				if str(om[k]) == "" {
					return evaluate.Decided(false, "owner_reference_field_missing:"+k, nil)
				}
			}
			if om["controller"] == true {
				controllers++
			}
			if om["blockOwnerDeletion"] == true {
				return evaluate.Unresolved(evaluate.StatusEngineUnsupported, "block_owner_deletion_permission_not_modelled", nil)
			}
			if facts.ClusterScopedKinds[obj.Ref.Kind] && !facts.ClusterScopedKinds[str(om["kind"])] {
				if isNamespacedKind(str(om["kind"])) {
					return evaluate.Decided(false, "namespaced_owner_of_cluster_scoped_dependent", nil)
				}
				return evaluate.Unresolved(evaluate.StatusInputMissing, "owner_kind_scope_unknown:"+str(om["kind"]), nil)
			}
		}
		if controllers > 1 {
			return evaluate.Decided(false, "more_than_one_controller_owner", nil)
		}
		return evaluate.Decided(true, "owner_references_valid", nil)
	case facts.TTLAfterFinished:
		if obj.Ref.Kind != "Job" {
			return evaluate.Decided(false, "ttl_after_finished_applies_to_jobs_only", nil)
		}
		if n, ok := numberOf(get(prop, "body", "spec", "ttlSecondsAfterFinished")); !ok || n < 0 {
			return evaluate.Decided(false, "ttl_seconds_after_finished_invalid", nil)
		}
		return evaluate.Decided(true, "ttl_seconds_after_finished_valid", nil)
	}
	return evaluate.Unresolved(evaluate.StatusEngineUnsupported, "cleanup_controller_not_modelled:"+str(prop["controller"]), nil)
}

var namespacedKinds = map[string]bool{"ConfigMap": true, "Secret": true, "Pod": true, "Service": true, "ServiceAccount": true,
	"Deployment": true, "ReplicaSet": true, "StatefulSet": true, "DaemonSet": true, "Job": true, "CronJob": true,
	"Role": true, "RoleBinding": true, "PersistentVolumeClaim": true, "Endpoints": true, "EndpointSlice": true,
	"Lease": true, "NetworkPolicy": true, "Ingress": true, "Event": true}

func isNamespacedKind(k string) bool { return namespacedKinds[k] }

// cleanupTargetSelected: after the change the controller selects the
// target. garbage-collector (enabled in --controllers): every owner
// reference is absent — no observed object of that kind and name (in the
// dependent's namespace for a namespaced owner) carries its uid; a present
// owner keeps the dependent (F); an incompletely collected owner kind
// decides nothing. ttl-after-finished (enabled): the Job has finished
// (Complete or Failed condition True); an unfinished Job is deleted only
// once it finishes, which is not observable (U).
func cleanupTargetSelected(env Env, args map[string]any) *evaluate.Result {
	prop, obj, r := cleanupProposal(env, args)
	if r != nil {
		return r
	}
	oc := ctxOf(env)
	ix := facts.IndexOf(oc)
	switch str(prop["controller"]) {
	case facts.GarbageCollector:
		switch v, why := controllerEnabled(oc, "garbage-collector-controller", "garbagecollector"); v {
		case evaluate.False:
			return evaluate.Decided(false, "garbage_collector_disabled", nil)
		case evaluate.Unknown:
			return evaluate.Unresolved(evaluate.StatusInputMissing, "garbage_collector_state_not_observed:"+why, nil)
		}
		for _, o := range asList(get(prop, "body", "metadata", "ownerReferences")) {
			om, _ := o.(map[string]any)
			kind, name, uid := str(om["kind"]), str(om["name"]), str(om["uid"])
			ns := ""
			if !facts.ClusterScopedKinds[kind] {
				ns = obj.Ref.Namespace
			}
			if owner := ix.Find(kind, ns, name); owner != nil && owner.Ref.UID == uid {
				return evaluate.Decided(false, "owner_present:"+kind+"/"+name, nil)
			}
			if ok, why := ix.CollectionComplete(kind); !ok {
				return evaluate.Unresolved(evaluate.StatusInputMissing, "owner_kind_not_collected:"+kind+":"+why, nil)
			}
		}
		return evaluate.Decided(true, "all_owners_absent_dependent_collected", map[string]any{"target": obj.Ref.Wire()})
	case facts.TTLAfterFinished:
		switch v, why := controllerEnabled(oc, "ttl-after-finished-controller", "ttl-after-finished"); v {
		case evaluate.False:
			return evaluate.Decided(false, "ttl_after_finished_controller_disabled", nil)
		case evaluate.Unknown:
			return evaluate.Unresolved(evaluate.StatusInputMissing, "ttl_after_finished_controller_state_not_observed:"+why, nil)
		}
		for _, c := range asList(get(obj.Properties, "status", "conditions")) {
			cm, _ := c.(map[string]any)
			if (str(cm["type"]) == "Complete" || str(cm["type"]) == "Failed") && str(cm["status"]) == "True" {
				return evaluate.Decided(true, "finished_job_expires", map[string]any{"condition": cm["type"]})
			}
		}
		return evaluate.Unresolved(evaluate.StatusInputMissing, "job_not_finished", nil)
	}
	return evaluate.Unresolved(evaluate.StatusEngineUnsupported, "cleanup_controller_not_modelled:"+str(prop["controller"]), nil)
}

// cleanupRequest is the controller's delete of the target.
func cleanupRequest(prop map[string]any) (Request, map[string]any) {
	cr, _ := prop["cleanup_request"].(map[string]any)
	return Request{Verb: "delete", APIGroup: str(cr["api_group"]), Resource: str(cr["resource"]),
		Namespace: str(cr["namespace"]), Name: str(cr["name"])}, cr
}

// cleanupDeleteAuthorized: the controller's own identity (its
// kube-system ServiceAccount with --use-service-account-credentials, else
// the kube-controller-manager identity) may delete the target under the
// observed authorizers.
func cleanupDeleteAuthorized(env Env, args map[string]any) *evaluate.Result {
	prop, _, r := cleanupProposal(env, args)
	if r != nil {
		return r
	}
	oc := ctxOf(env)
	id := facts.ControllerIdentity(&facts.Env{Ctx: oc, Index: facts.IndexOf(oc)}, str(prop["controller_serviceaccount"]))
	if id == nil {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "controller_identity_not_observed", nil)
	}
	subj, ok := SubjectOf(id)
	if !ok {
		return evaluate.Unresolved(evaluate.StatusInputInvalid, "controller_identity_invalid", nil)
	}
	st, _ := stateOf(args, "after_state")
	req, _ := cleanupRequest(prop)
	return authorize(env, st, subj, req, "cleanup_delete")
}

// cleanupDeleteAdmitted: the controller's DELETE passes the observed
// admission chain — ValidatingAdmissionPolicies matching DELETE and the
// admission webhooks called for it; a state that changed admission
// configuration is undecided.
func cleanupDeleteAdmitted(env Env, args map[string]any) *evaluate.Result {
	prop, _, r := cleanupProposal(env, args)
	if r != nil {
		return r
	}
	st, _ := args["after_state"].(facts.State)
	if changed := admissionObjectChanged(st); changed != "" {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "admission_configuration_changed_in_state:"+changed, nil)
	}
	_, cr := cleanupRequest(prop)
	req := map[string]any{"verb": "delete", "api_group": cr["api_group"], "api_version": cr["api_version"],
		"resource": cr["resource"], "subresource": "", "namespace": cr["namespace"], "name": cr["name"], "attacker_body": false}
	ix := facts.IndexOf(ctxOf(env))
	res := evaluate.All([]evaluate.Lazy{
		{Eval: func() *evaluate.Result { return vapCheck(env, ix, req) }},
		{Eval: func() *evaluate.Result { return webhookCheck(ix, st, req) }},
	})
	if res.Value == evaluate.True {
		res.Reason = "cleanup_delete_admitted"
	}
	return res
}

// cleanupDeletePossible: the controller's delete removes the target
// (as resource.deletion_possible: finalizers, an object already being
// deleted).
func cleanupDeletePossible(env Env, args map[string]any) *evaluate.Result {
	prop, obj, r := cleanupProposal(env, args)
	if r != nil {
		return r
	}
	_, cr := cleanupRequest(prop)
	return resourceDeletionPossible(env, map[string]any{"target": map[string]any{"resource_ref": obj.Ref.Wire()},
		"request": map[string]any{"verb": "delete", "target": cr["target"]}})
}
