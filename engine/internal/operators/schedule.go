package operators

import (
	"strings"

	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
)

func init() {
	Register("schedule.configured", scheduleConfigured)
	Register("schedule.definition_survives", scheduleSurvives)
}

// scheduleConfigured: the schedule definition will run its template: not
// suspended, a schedule the API server accepts and the CronJob controller
// parses (cronschedule.go) that names an existing day, and a loadable time
// zone.
// scheduleDef returns the schedule definition: either the row itself or
// the `definition` of a step output {resource_ref, template, creator,
// definition}.
func scheduleDef(v any) map[string]any {
	sch, _ := v.(map[string]any)
	if d, ok := sch["definition"].(map[string]any); ok {
		return d
	}
	return sch
}

func scheduleConfigured(env Env, args map[string]any) *evaluate.Result {
	sch := scheduleDef(args["schedule"])
	if sch == nil {
		return evaluate.Unresolved(evaluate.StatusInputInvalid, "schedule_argument_invalid", nil)
	}
	if sch["suspend"] == true {
		return evaluate.Decided(false, "schedule_suspended", nil)
	}
	s := str(sch["schedule"])
	if s == "" {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "schedule_expression_missing", nil)
	}
	d := map[string]any{"schedule": s}
	// the schedule as the API server validates it and the CronJob
	// controller runs it (cronschedule.go)
	if tz, ok := sch["time_zone"]; ok && tz != nil {
		d["time_zone"] = tz
		if err := checkCronTimeZone(str(tz)); err != nil {
			d["error"] = err.Error()
			return evaluate.Decided(false, "schedule_time_zone_invalid", d)
		}
	}
	// a schedule a request creates may not carry a TZ prefix (only one the
	// object already had may stay on update)
	if (sch["hypothetical"] == true || sch["attacker_defined"] == true) && strings.Contains(s, "TZ") {
		return evaluate.Decided(false, "schedule_tz_prefix_rejected", d)
	}
	parsed, err := parseCronSchedule(s)
	if err != nil {
		d["error"] = err.Error()
		return evaluate.Decided(false, "schedule_expression_invalid", d)
	}
	if !parsed.fires() {
		return evaluate.Decided(false, "schedule_never_fires", d)
	}
	return evaluate.Decided(true, "schedule_configured", d)
}

// scheduleSurvives: the schedule definition (a CronJob) exists in the
// evaluated state and nothing removes it before it fires:
//   - a delete of it, or of its namespace, among the state's requests: F;
//   - not in the state (complete CronJob collection): F, unknown otherwise;
//   - being deleted (deletionTimestamp), or its namespace terminating: F;
//   - owner references none of which names an existing owner (same UID):
//     the garbage collector deletes it, F (an owner deleted by the state's
//     requests depends on the propagation policy: unknown).
//
// A definition the candidate's own request created has no owners unless
// its body names them, and exists in its state.
func scheduleSurvives(env Env, args map[string]any) *evaluate.Result {
	sch := scheduleDef(args["schedule"])
	if sch == nil {
		return evaluate.Unresolved(evaluate.StatusInputInvalid, "schedule_argument_invalid", nil)
	}
	outer, _ := args["schedule"].(map[string]any)
	ref, _ := outer["resource_ref"].(map[string]any)
	if ref == nil {
		ref, _ = sch["resource_ref"].(map[string]any)
	}
	if ref == nil || str(ref["kind"]) != "CronJob" {
		// the attacker's schedule parameter names no object yet
		return evaluate.Unresolved(evaluate.StatusInputInvalid, "schedule_definition_not_an_object", nil)
	}
	st, ok := stateOf(args, "state")
	if !ok {
		return evaluate.Unresolved(evaluate.StatusInputInvalid, "state_argument_invalid", nil)
	}
	ns, name := str(ref["namespace"]), str(ref["name"])
	d := map[string]any{"schedule_ref": ref}
	oc := ctxOf(env)
	ix := facts.IndexOf(oc)
	fe := &facts.Env{Ctx: oc, Index: ix, State: st}
	deleted := func(resource, group, rns, rname string) bool {
		return facts.DeletedInState(fe, resource, group, rns, rname)
	}
	if deleted("cronjobs", "batch", ns, name) {
		return evaluate.Decided(false, "schedule_definition_deleted", d)
	}
	if deleted("namespaces", "", "", ns) {
		return evaluate.Decided(false, "schedule_namespace_deleted", d)
	}
	obj, known := facts.FindInState(fe, ref)
	if obj == nil {
		if known {
			return evaluate.Decided(false, "schedule_definition_absent", d)
		}
		return evaluate.Unresolved(evaluate.StatusInputMissing, "schedule_definition_not_known", d)
	}
	if get(obj.Properties, "metadata", "deletionTimestamp") != nil {
		return evaluate.Decided(false, "schedule_definition_terminating", d)
	}
	if n := ix.Find("Namespace", "", ns); n != nil &&
		(str(get(n.Properties, "status", "phase")) == "Terminating" || get(n.Properties, "metadata", "deletionTimestamp") != nil) {
		return evaluate.Decided(false, "schedule_namespace_terminating", d)
	}
	owners := asList(get(obj.Properties, "metadata", "ownerReferences"))
	if len(owners) > 0 {
		present := false
		for _, o := range owners {
			om, _ := o.(map[string]any)
			kind, oname, uid := str(om["kind"]), str(om["name"]), str(om["uid"])
			ons := ""
			if !facts.ClusterScopedKinds[kind] {
				ons = ns
			}
			if deleted(strings.ToLower(kind)+"s", ownerGroup(str(om["apiVersion"])), ons, oname) {
				// the delete's propagation policy decides the dependent
				return evaluate.Unresolved(evaluate.StatusInputMissing, "schedule_owner_deleted_in_state:"+kind+"/"+oname, d)
			}
			if owner := ix.Find(kind, ons, oname); owner != nil && (uid == "" || owner.Ref.UID == uid) {
				present = true
				d["owner"] = owner.Ref.Wire()
				break
			}
			if done, why := ix.CollectionComplete(kind); !done {
				return evaluate.Unresolved(evaluate.StatusInputMissing, "schedule_owner_kind_not_collected:"+kind+":"+why, d)
			}
		}
		if !present {
			switch v, why := controllerEnabled(oc, "garbage-collector-controller", "garbagecollector"); v {
			case evaluate.True:
				return evaluate.Decided(false, "schedule_owner_absent_garbage_collected", d)
			case evaluate.Unknown:
				return evaluate.Unresolved(evaluate.StatusInputMissing, "garbage_collector_state_not_observed:"+why, d)
			}
		}
	}
	if sch["hypothetical"] == true {
		return evaluate.Decided(true, "schedule_created_in_candidate_state", d)
	}
	return evaluate.Decided(true, "schedule_definition_present", d)
}

// ownerGroup is the group of an owner reference's apiVersion ("" for core).
func ownerGroup(apiVersion string) string {
	if g, _, found := strings.Cut(apiVersion, "/"); found {
		return g
	}
	return ""
}
