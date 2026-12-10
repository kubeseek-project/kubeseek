package operators

import (
	"strconv"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
)

func init() {
	Register("scheduling.allowed", schedulingAllowed)
	Register("execution.controlled", executionControlled)
	Register("flow.same_resource", flowSameResource)
	Register("execution.recreation_possible", recreationPossible)
	Register("flow.same_node", flowSameNode)
}

// flowSameResource: both references denote the same object.
func flowSameResource(env Env, args map[string]any) *evaluate.Result {
	l, r := refOf(args["left"]), refOf(args["right"])
	if l == nil || r == nil {
		return evaluate.Unresolved(evaluate.StatusInputInvalid, "reference_argument_invalid", nil)
	}
	return evaluate.Decided(SameRefLoose(l, r), "same_resource", nil)
}

// flowSameNode: both references denote the same Node.
func flowSameNode(env Env, args map[string]any) *evaluate.Result {
	l, r := nodeRefOf(args["left_node_ref"]), nodeRefOf(args["right_node_ref"])
	if l == nil || r == nil {
		return evaluate.Unresolved(evaluate.StatusInputInvalid, "node_argument_invalid", nil)
	}
	if str(l["name"]) == "" || str(r["name"]) == "" {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "node_name_unresolved", nil)
	}
	return evaluate.Decided(str(l["name"]) == str(r["name"]), "same_node", nil)
}

func nodeRefOf(v any) map[string]any {
	m, ok := v.(map[string]any)
	if !ok {
		return nil
	}
	if n, ok := m["node_ref"].(map[string]any); ok {
		return n
	}
	return refOf(m)
}

// schedulingAllowed: the proposal's pod can run on every listed
// node. Attacker-defined pods may pin a node and tolerate all taints, so
// placement depends on the node being observed and Ready, and on the
// pod's own node constraints matching the node labels.
func schedulingAllowed(env Env, args map[string]any) *evaluate.Result {
	oc := ctxOf(env)
	fenv := &facts.Env{Ctx: oc, Index: facts.IndexOf(oc)}
	nodes, ok := args["nodes"].([]any)
	if !ok {
		if one, ok := args["nodes"].(map[string]any); ok {
			nodes = []any{one}
			// a ResourceSet<Node> row (context.target_node_sets) lists its
			// members: the pod must run on every member
			if members, isSet := one["resource_refs"].([]any); isSet {
				nodes = members
			}
		} else {
			return evaluate.Unresolved(evaluate.StatusInputInvalid, "nodes_argument_invalid", nil)
		}
	}
	prop, _ := args["proposal"].(map[string]any)
	body, _ := prop["body"].(map[string]any)
	resource := str(prop["resource"])
	if resource == "" {
		resource = str(get(prop, "request", "resource"))
	}
	if resource == "" {
		resource = resourceOfBodyKind[str(body["kind"])]
	}
	spec, _ := podSpecOf(body, resource)
	ns := str(prop["namespace"])
	if ns == "" {
		ns = str(get(body, "metadata", "namespace"))
	}
	// an observed controller template keeps its own tolerations; a pod the
	// attacker defines may carry any toleration it likes
	attackerSpec := args["template_observed"] != true
	stateEnv := &facts.Env{Ctx: oc, Index: fenv.Index}
	if st, ok := args["state"].(facts.State); ok {
		stateEnv.State = st
	} else {
		stateEnv.State = facts.Observed(oc)
	}
	var ops []evaluate.Lazy
	for _, n := range nodes {
		ref := refOf(n)
		if ref == nil {
			return evaluate.Unresolved(evaluate.StatusInputInvalid, "node_argument_invalid", nil)
		}
		name := str(ref["name"])
		ops = append(ops, evaluate.Lazy{Eval: func() *evaluate.Result {
			r := placementOnNode(env, oc, fenv, spec, name, attackerSpec)
			if r.Value == evaluate.False {
				return r
			}
			if v := volumeTopologyFit(stateEnv, prop, ns, spec, name); v != nil {
				if v.Value == evaluate.False || r.Value == evaluate.True {
					return v
				}
			}
			return r
		}})
	}
	return evaluate.All(ops)
}

// volumeTopologyFit (scheduler VolumeBinding): a Pod's claims must
// exist; a claim bound to a PersistentVolume with node affinity (a local
// or zonal volume) pins the Pod to the nodes that affinity selects. Claims
// and volumes are looked up among those the proposal's own requests create,
// then in the state. nil when nothing restricts the node; an unbound claim
// or an unobserved claim or volume is undecided.
func volumeTopologyFit(env *facts.Env, prop map[string]any, ns string, spec map[string]any, node string) *evaluate.Result {
	ix := env.Index
	d := map[string]any{"node": node}
	// objects the proposal's request sequence creates (a PV, a PVC and the
	// Pod in one chain)
	created := func(resource, name string) map[string]any {
		kind := map[string]string{"persistentvolumeclaims": "PersistentVolumeClaim", "persistentvolumes": "PersistentVolume"}[resource]
		if bodies, ok := prop["bodies"].(map[string]any); ok {
			for _, k := range sortedMapKeys(bodies) {
				b, _ := bodies[k].(map[string]any)
				if str(b["kind"]) == kind && str(get(b, "metadata", "name")) == name {
					return b
				}
			}
		}
		for _, r := range asList(prop["request_sequence"]) {
			rm, _ := r.(map[string]any)
			if str(rm["resource"]) != resource || str(rm["verb"]) != "create" {
				continue
			}
			body, _ := rm["body"].(map[string]any)
			if n := str(get(body, "metadata", "name")); n == name || str(rm["name"]) == name {
				return body
			}
		}
		return nil
	}
	lookup := func(kind, resource, namespace, name string) (map[string]any, bool) {
		if b := created(resource, name); b != nil {
			return b, true
		}
		r, known := facts.FindInState(env, map[string]any{"kind": kind, "namespace": namespace, "name": name})
		if r == nil {
			return nil, known
		}
		return r.Properties, true
	}
	for _, v := range asList(spec["volumes"]) {
		vm, _ := v.(map[string]any)
		claim := str(get(vm, "persistentVolumeClaim", "claimName"))
		if claim == "" {
			continue
		}
		pvc, known := lookup("PersistentVolumeClaim", "persistentvolumeclaims", ns, claim)
		if pvc == nil {
			if known && ns != "" {
				d["claim"] = claim
				return evaluate.Decided(false, "persistentvolumeclaim_not_found", d)
			}
			return evaluate.Unresolved(evaluate.StatusInputMissing, "persistentvolumeclaim_not_observed", d)
		}
		pvName := str(get(pvc, "spec", "volumeName"))
		if pvName == "" {
			return evaluate.Unresolved(evaluate.StatusInputMissing, "persistentvolumeclaim_unbound", d)
		}
		pv, _ := lookup("PersistentVolume", "persistentvolumes", "", pvName)
		if pv == nil {
			return evaluate.Unresolved(evaluate.StatusInputMissing, "persistentvolume_not_observed", d)
		}
		terms, ok := get(pv, "spec", "nodeAffinity", "required", "nodeSelectorTerms").([]any)
		if !ok {
			continue
		}
		n := ix.Find("Node", "", node)
		if n == nil {
			return evaluate.Unresolved(evaluate.StatusInputMissing, "node_not_observed", d)
		}
		labels := map[string]string{}
		for k, x := range n.Labels {
			labels[k] = str(x)
		}
		match, known := nodeSelectorTermsMatch(terms, labels, node)
		if !known {
			return evaluate.Unresolved(evaluate.StatusEngineUnsupported, "volume_node_affinity_not_evaluable", d)
		}
		if !match {
			d["volume"] = pvName
			return evaluate.Decided(false, "volume_node_affinity_conflict", d)
		}
	}
	return nil
}

// placementOnNode decides whether a pod spec can
// run on a node by the scheduler's and the kubelet's admission filters:
//   - nodeName pins the pod: another node is F; the scheduler is bypassed
//     (cordon and NoSchedule taints do not apply) but the kubelet still
//     checks the node selector, required node affinity and NoExecute taints;
//   - nodeSelector and required node affinity (matchExpressions,
//     matchFields metadata.name) must match the node;
//   - every NoSchedule/NoExecute taint must be tolerated; a cordoned node
//     (spec.unschedulable) needs the node.kubernetes.io/unschedulable
//     toleration. An attacker-defined pod may carry any toleration (no
//     default admission plugin restricts them; an enabled
//     PodTolerationRestriction leaves it undecided); an observed template
//     keeps its own;
//   - required inter-pod (anti-)affinity and DoNotSchedule topology spread
//     depend on other pods' placement: undecided;
//   - Ready=True; a node that is not Ready may still run pods (a live
//     kubelet with an unready network runs static and hostNetwork pods), so
//     it is undecided rather than refuted.
//
// Node resource fit is checked last (nodeResourcesFit).
func placementOnNode(env Env, oc *observation.Context, fenv *facts.Env, spec map[string]any, name string, attackerSpec bool) *evaluate.Result {
	d := map[string]any{"node": name}
	if spec != nil {
		if nn := str(spec["nodeName"]); nn != "" && nn != name {
			return evaluate.Decided(false, "node_name_pinned_elsewhere", d)
		}
	}
	switch facts.NodeReady(fenv, name) {
	case "True":
	case "":
		return evaluate.Unresolved(evaluate.StatusInputMissing, "node_ready_condition_not_observed", d)
	default:
		return evaluate.Unresolved(evaluate.StatusInputMissing, "node_not_ready", d)
	}
	node := fenv.Index.Find("Node", "", name)
	if spec == nil {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "pod_spec_unresolved", d)
	}
	if node == nil {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "node_not_observed", d)
	}
	// a placement field captured only in part (an unknown marker) is
	// neither a constraint nor its absence
	for _, f := range []string{"nodeSelector", "affinity", "tolerations"} {
		if containsUnknown(spec[f]) {
			return evaluate.Unresolved(evaluate.StatusInputMissing, "pod_placement_field_not_observed:"+f, d)
		}
	}
	labels := map[string]string{}
	for k, v := range node.Labels {
		labels[k] = str(v)
	}
	if sel, ok := spec["nodeSelector"].(map[string]any); ok {
		for k, v := range sel {
			if lv, has := labels[k]; !has || lv != str(v) {
				return evaluate.Decided(false, "node_selector_mismatch", d)
			}
		}
	}
	if terms, ok := get(spec, "affinity", "nodeAffinity", "requiredDuringSchedulingIgnoredDuringExecution", "nodeSelectorTerms").([]any); ok {
		match, known := nodeSelectorTermsMatch(terms, labels, name)
		if !known {
			return evaluate.Unresolved(evaluate.StatusEngineUnsupported, "node_affinity_not_evaluable", d)
		}
		if !match {
			return evaluate.Decided(false, "required_node_affinity_mismatch", d)
		}
	}
	pinned := str(spec["nodeName"]) != ""
	var untolerated []string
	// taints and cordon are captured in the supplement (the inventory
	// projection of a Node carries no spec)
	taints, taintsKnown := observedField(node, "spec.taints")
	unsched, unschedKnown := observedField(node, "spec.unschedulable")
	if (!taintsKnown || !unschedKnown) && !attackerSpec {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "node_taints_not_observed", d)
	}
	for _, t := range asList(taints) {
		tm, _ := t.(map[string]any)
		effect := str(tm["effect"])
		if effect == "PreferNoSchedule" || (pinned && effect == "NoSchedule") {
			continue
		}
		if !tolerated(spec, tm) {
			untolerated = append(untolerated, str(tm["key"])+":"+effect)
		}
	}
	if unsched == true && !pinned {
		cordon := map[string]any{"key": "node.kubernetes.io/unschedulable", "effect": "NoSchedule"}
		if !tolerated(spec, cordon) {
			untolerated = append(untolerated, "node.kubernetes.io/unschedulable:NoSchedule(cordoned)")
		}
	}
	if len(untolerated) > 0 {
		d["taints"] = strList(untolerated)
		if !attackerSpec {
			return evaluate.Decided(false, "node_taints_not_tolerated", d)
		}
		if on, _, _ := facts.AdmissionPluginEnabled(oc, "PodTolerationRestriction", false); on {
			return evaluate.Unresolved(evaluate.StatusInputMissing, "toleration_restriction_enabled", d)
		}
		d["basis"] = "ATTACKER_ADDS_TOLERATIONS"
	}
	if hasRequiredPodPlacement(spec) {
		return evaluate.Unresolved(evaluate.StatusEngineUnsupported, "inter_pod_placement_constraints_not_evaluated", d)
	}
	// NodeResourcesFit
	if fit := nodeResourcesFit(env, fenv.Index, node, spec, attackerSpec); fit.Value != evaluate.True {
		return fit
	}
	return evaluate.Decided(true, "node_schedulable", d)
}

// tolerated reports whether a pod's tolerations tolerate a taint
// (Kubernetes ToleratesTaint: an empty key with Exists matches every taint;
// an empty effect matches every effect; Equal compares the value).
func tolerated(spec map[string]any, taint map[string]any) bool {
	for _, t := range asList(spec["tolerations"]) {
		tm, _ := t.(map[string]any)
		if e := str(tm["effect"]); e != "" && e != str(taint["effect"]) {
			continue
		}
		key, op := str(tm["key"]), str(tm["operator"])
		if key == "" {
			if op == "Exists" {
				return true
			}
			continue
		}
		if key != str(taint["key"]) {
			continue
		}
		switch op {
		case "Exists":
			return true
		case "", "Equal":
			if str(tm["value"]) == str(taint["value"]) {
				return true
			}
		}
	}
	return false
}

// nodeSelectorTermsMatch: the terms are ORed, each term's requirements
// ANDed (an empty term matches nothing). known is false for an operator the
// engine does not evaluate.
func nodeSelectorTermsMatch(terms []any, labels map[string]string, nodeName string) (match, known bool) {
	for _, t := range terms {
		tm, _ := t.(map[string]any)
		exprs, fields := asList(tm["matchExpressions"]), asList(tm["matchFields"])
		if len(exprs) == 0 && len(fields) == 0 {
			continue
		}
		ok := true
		for _, e := range exprs {
			em, _ := e.(map[string]any)
			v, has := labels[str(em["key"])]
			m, k := requirementMatches(str(em["operator"]), v, has, strs(em["values"]))
			if !k {
				return false, false
			}
			ok = ok && m
		}
		for _, f := range fields {
			fm, _ := f.(map[string]any)
			if str(fm["key"]) != "metadata.name" {
				return false, false
			}
			m, k := requirementMatches(str(fm["operator"]), nodeName, true, strs(fm["values"]))
			if !k {
				return false, false
			}
			ok = ok && m
		}
		if ok {
			return true, true
		}
	}
	return false, true
}

func requirementMatches(op, v string, has bool, values []string) (match, known bool) {
	in := func() bool {
		for _, x := range values {
			if x == v {
				return true
			}
		}
		return false
	}
	switch op {
	case "In":
		return has && in(), true
	case "NotIn":
		return !has || !in(), true
	case "Exists":
		return has, true
	case "DoesNotExist":
		return !has, true
	case "Gt", "Lt":
		if !has || len(values) != 1 {
			return false, true
		}
		a, err1 := strconv.ParseInt(v, 10, 64)
		b, err2 := strconv.ParseInt(values[0], 10, 64)
		if err1 != nil || err2 != nil {
			return false, true
		}
		if op == "Gt" {
			return a > b, true
		}
		return a < b, true
	}
	return false, false
}

// hasRequiredPodPlacement: required inter-pod (anti-)affinity or a
// DoNotSchedule topology spread constraint.
func hasRequiredPodPlacement(spec map[string]any) bool {
	for _, k := range []string{"podAffinity", "podAntiAffinity"} {
		if len(asList(get(spec, "affinity", k, "requiredDuringSchedulingIgnoredDuringExecution"))) > 0 {
			return true
		}
	}
	for _, c := range asList(spec["topologySpreadConstraints"]) {
		if cm, _ := c.(map[string]any); str(cm["whenUnsatisfiable"]) != "ScheduleAnyway" {
			return true
		}
	}
	return false
}

// resourceOfBodyKind maps a Pod-creating object's kind to its resource.
var resourceOfBodyKind = map[string]string{"Pod": "pods", "Deployment": "deployments", "DaemonSet": "daemonsets",
	"StatefulSet": "statefulsets", "ReplicaSet": "replicasets", "Job": "jobs", "CronJob": "cronjobs",
	"ReplicationController": "replicationcontrollers"}

func strList(l []string) []any {
	out := make([]any, len(l))
	for i, s := range l {
		out[i] = s
	}
	return out
}

// executionControlled: the attacker controls the code of the
// execution — it was created from an attacker-defined pod spec, or it is
// an observed container the proposal executes into.
func executionControlled(env Env, args map[string]any) *evaluate.Result {
	exec, ok := args["execution"].(map[string]any)
	if !ok {
		return evaluate.Unresolved(evaluate.StatusInputInvalid, "execution_argument_invalid", nil)
	}
	if exec["attacker_defined"] == true {
		return evaluate.Decided(true, "execution_from_attacker_spec", map[string]any{"basis": "ATTACKER_DEFINED_POD_SPEC"})
	}
	prop, _ := args["proposal"].(map[string]any)
	if exec["observed"] == true && prop != nil {
		runs := str(prop["subresource"]) == "exec" || str(prop["action"]) == "run_via_node_proxy" || str(prop["action"]) == "run_via_anonymous_kubelet"
		if runs && SameRefLoose(refOf(prop["target_ref"]), refOf(exec["pod_ref"])) {
			return evaluate.Decided(true, "execution_via_"+str(prop["action"]), nil)
		}
		if runs {
			return evaluate.Decided(false, "proposal_targets_other_execution", nil)
		}
	}
	return evaluate.Unresolved(evaluate.StatusEngineUnsupported, "execution_control_model_not_implemented", nil)
}

// SameRefLoose compares kind/namespace/name (and UID when both carry it).
func SameRefLoose(a, b map[string]any) bool {
	if a == nil || b == nil {
		return false
	}
	if str(a["kind"]) != str(b["kind"]) || str(a["namespace"]) != str(b["namespace"]) || str(a["name"]) != str(b["name"]) {
		return false
	}
	ua, ub := str(a["uid"]), str(b["uid"])
	return ua == "" || ub == "" || ua == ub
}

// recreationPossible: the controller replaces running pods after a pod
// template change (Kubernetes controller semantics):
// Deployment unless paused; DaemonSet/StatefulSet unless OnDelete;
// CronJob at its next run; ReplicaSet/ReplicationController never replace
// existing pods on template change; Job templates are immutable.
func recreationPossible(env Env, args map[string]any) *evaluate.Result {
	w, _ := args["workload"].(map[string]any)
	if w == nil {
		return evaluate.Unresolved(evaluate.StatusInputInvalid, "workload_argument_invalid", nil)
	}
	kind := str(w["kind"])
	d := map[string]any{"kind": kind}
	// replicas: the API default is 1 when the field is absent from an
	// observed spec; a projection without it decides nothing
	replicas := func() (int64, bool) {
		if n, ok := numberOf(w["replicas"]); ok {
			return n, true
		}
		if w["spec_observed"] == false {
			return 0, false // a projection without the field
		}
		return 1, true // absent from an observed spec: the API default
	}
	switch kind {
	case "Deployment":
		if w["paused"] == true {
			return evaluate.Decided(false, "deployment_paused", d)
		}
		n, ok := replicas()
		switch {
		case !ok:
			return evaluate.Unresolved(evaluate.StatusInputMissing, "replicas_not_observed", d)
		case n == 0:
			return evaluate.Decided(false, "no_replicas_to_replace", d)
		}
		return evaluate.Decided(true, "deployment_rollout_replaces_pods", d)
	case "DaemonSet", "StatefulSet":
		if str(w["update_strategy"]) == "OnDelete" {
			return evaluate.Decided(false, "ondelete_update_strategy", d)
		}
		if kind == "StatefulSet" {
			n, ok := replicas()
			switch {
			case !ok:
				return evaluate.Unresolved(evaluate.StatusInputMissing, "replicas_not_observed", d)
			case n == 0:
				return evaluate.Decided(false, "no_replicas_to_replace", d)
			}
			// RollingUpdate replaces only ordinals >= partition
			if p, pok := numberOf(w["partition"]); pok && p >= n {
				d["partition"], d["replicas"] = p, n
				return evaluate.Decided(false, "rolling_update_partition_covers_all_replicas", d)
			}
		}
		return evaluate.Decided(true, "rolling_update_replaces_pods", d)
	case "CronJob":
		// a suspended CronJob starts no Job. The template change
		// itself may set spec.suspend (a merge patch that names it, or a full
		// update, where an absent field is the API default false): the
		// effective value after the request decides
		suspend, specKnown := w["suspend"], w["spec_observed"] != false
		if req, ok := args["request"].(map[string]any); ok {
			spec, _ := get(req, "body", "spec").(map[string]any)
			switch str(req["verb"]) {
			case "update":
				suspend, specKnown = spec["suspend"], true
				if suspend == nil {
					suspend = false
				}
			case "patch":
				if v, has := spec["suspend"]; has {
					suspend, specKnown = v, true
				}
			}
			if suspend != w["suspend"] {
				d["suspend_after_request"] = suspend
			}
		}
		switch {
		case suspend == true:
			return evaluate.Decided(false, "cronjob_suspended", d)
		case suspend == nil && !specKnown:
			return evaluate.Unresolved(evaluate.StatusInputMissing, "cronjob_suspend_not_observed", d)
		}
		return evaluate.Decided(true, "next_scheduled_job_uses_template", d)
	case "ReplicaSet", "ReplicationController":
		return evaluate.Decided(false, "template_change_does_not_replace_pods", d)
	case "Job":
		return evaluate.Decided(false, "job_template_immutable", d)
	}
	return evaluate.Unresolved(evaluate.StatusEngineUnsupported, "workload_kind_not_modeled:"+kind, d)
}
