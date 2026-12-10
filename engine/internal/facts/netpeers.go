package facts

import (
	"strconv"
	"strings"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
)

func init() {
	Register("facts.network_peer_selectors", networkPeerSelectors)
	Register("facts.admission_webhooks", admissionWebhooks)
	Register("facts.events", events)
	Register("facts.admission_scope_targets", admissionScopeTargets)
	generators["change_admission_scope"] = changeAdmissionScope
	Register("context.workload_requests", workloadRequests)
}

// admissionScopeTargets: the objects that decide which requests an
// admission control applies to — Namespaces (Pod Security labels),
// ValidatingAdmissionPolicies and their bindings, webhook configurations.
func admissionScopeTargets(env *Env) Result {
	var rows []map[string]any
	complete, reason := true, ""
	for _, k := range []struct{ kind, group, resource string }{
		{"Namespace", "", "namespaces"},
		{"ValidatingAdmissionPolicy", "admissionregistration.k8s.io", "validatingadmissionpolicies"},
		{"ValidatingAdmissionPolicyBinding", "admissionregistration.k8s.io", "validatingadmissionpolicybindings"},
		{"ValidatingWebhookConfiguration", "admissionregistration.k8s.io", "validatingwebhookconfigurations"},
		{"MutatingWebhookConfiguration", "admissionregistration.k8s.io", "mutatingwebhookconfigurations"},
	} {
		if ok, why := env.Index.CollectionComplete(k.kind); !ok {
			complete, reason = false, why
		}
		for _, o := range env.Index.Kind(k.kind) {
			rows = append(rows, map[string]any{"kind": "AdmissionScopeTarget", "resource_ref": o.Ref.Wire(),
				"api_group": k.group, "resource": k.resource, "namespace": o.Ref.Namespace})
		}
	}
	if !complete {
		return Incomplete("INPUT_MISSING", reason, rows...)
	}
	return Complete(rows...)
}

// changeAdmissionScope: narrow an admission control's scope so a later
// workload request escapes it. A Namespace's Pod Security enforcement is
// relaxed by a label patch (enforce=privileged) or an update that drops the
// enforce label; a policy, binding or webhook configuration is patched,
// updated or deleted (its effect on later requests is not modelled, so
// admission after such a change stays undecided). The follow-up
// request is the path's next workload request.
func changeAdmissionScope(env *Env, target map[string]any) Result {
	var rows []map[string]any
	base := func(v string, body map[string]any, patchType string) map[string]any {
		return map[string]any{"action": "change_admission_scope", "target_ref": target, "verb": v, "body": body,
			"options": map[string]any{}, "user_agent": "kubeseek-proposal", "followup_request_id": "next-workload-request",
			"patch_type": patchType}
	}
	if strOf(target["kind"]) == "Namespace" {
		rows = append(rows, base("patch", map[string]any{"metadata": map[string]any{"labels": map[string]any{
			"pod-security.kubernetes.io/enforce": "privileged"}}}, "application/merge-patch+json"))
		if ns, _ := findInState(env, map[string]any{"kind": "Namespace", "name": strOf(target["name"])}); ns != nil {
			labels := map[string]any{}
			for k, v := range ns.Labels {
				if k != "pod-security.kubernetes.io/enforce" && k != "pod-security.kubernetes.io/enforce-version" {
					labels[k] = v
				}
			}
			rows = append(rows, base("update", map[string]any{"apiVersion": "v1", "kind": "Namespace",
				"metadata": map[string]any{"name": ns.Ref.Name, "labels": labels}}, ""))
		}
		return Complete(rows...)
	}
	for _, v := range []string{"patch", "update", "delete"} {
		pt := ""
		if v == "patch" {
			pt = "application/merge-patch+json"
		}
		rows = append(rows, base(v, map[string]any{}, pt))
	}
	return Complete(rows...)
}

// workloadRequests: the workload requests a path's next step would
// send after an admission scope change — the privileged workload proposals
// of every observed namespace, as requests tagged with the
// follow-up id the change proposals carry.
func workloadRequests(env *Env) Result {
	hint, declared := env.Hints["$inputs.operator"]
	if !declared {
		// a step without an operator input intercepts the requests other
		// subjects send
		return controllerPodRequests(env)
	}
	op, _ := hint.(map[string]any)
	if op == nil {
		return Incomplete("INPUT_MISSING", "followup_request_subject_unbound")
	}
	var rows []map[string]any
	complete, reason := env.Index.CollectionComplete("Namespace")
	for _, ns := range env.Index.Kind("Namespace") {
		res := createPrivileged(env, ns.Ref.Wire())
		if !res.Complete {
			complete, reason = false, res.Reason
		}
		for _, p := range res.Rows {
			rows = append(rows, map[string]any{"request_id": "next-workload-request", "subject": op, "target": ns.Ref.Wire(),
				"api_group": p["api_group"], "resource": p["resource"], "subresource": "", "verb": "create",
				"namespace": ns.Ref.Name, "name": p["name"], "body": p["body"], "serviceaccount_ref": p["serviceaccount_ref"]})
		}
	}
	if !complete {
		return Incomplete("INPUT_MISSING", reason, rows...)
	}
	return Complete(rows...)
}

// events: the observed Event objects (core and events.k8s.io).
func events(env *Env) Result {
	var rows []map[string]any
	for _, e := range env.Index.Kind("Event") {
		group := ""
		if strings.HasPrefix(e.Ref.APIVersion, "events.k8s.io/") {
			group = "events.k8s.io"
		}
		rows = append(rows, map[string]any{"kind": "Event", "resource_ref": e.Ref.Wire(), "api_group": group,
			"namespace": e.Ref.Namespace, "regarding": get(e.Properties, "regarding"), "involved_object": get(e.Properties, "involvedObject")})
	}
	if ok, why := env.Index.CollectionComplete("Event"); !ok {
		return Incomplete("INPUT_MISSING", why, rows...)
	}
	return Complete(rows...)
}

// admissionWebhooks: one row per webhook of the observed
// Validating/MutatingWebhookConfigurations.
func admissionWebhooks(env *Env) Result {
	var rows []map[string]any
	complete, reason := true, ""
	for _, kind := range []string{"ValidatingWebhookConfiguration", "MutatingWebhookConfiguration"} {
		if ok, why := env.Index.CollectionComplete(kind); !ok {
			complete, reason = false, why
		}
		for _, w := range env.Index.Kind(kind) {
			hooks, _ := get(w.Properties, "webhooks").([]any)
			for i, h := range hooks {
				hm, _ := h.(map[string]any)
				rows = append(rows, map[string]any{"kind": "AdmissionWebhook", "configuration_ref": w.Ref.Wire(),
					"resource_ref": w.Ref.Wire(), "webhook_index": int64(i), "name": hm["name"],
					"client_config": hm["clientConfig"], "rules": hm["rules"], "failure_policy": hm["failurePolicy"],
					"namespace_selector": hm["namespaceSelector"], "object_selector": hm["objectSelector"],
					"match_conditions": hm["matchConditions"],
					"mutating":         kind == "MutatingWebhookConfiguration"})
			}
		}
	}
	if !complete {
		return Incomplete("INPUT_MISSING", reason, rows...)
	}
	return Complete(rows...)
}

// UnrestrictedIngressName names the synthetic peer selector of a
// destination no ingress policy isolates: every source may connect.
const UnrestrictedIngressName = "unrestricted-ingress"

// networkPeerSelectors: one row per selector peer (podSelector and/or
// namespaceSelector) of a NetworkPolicy ingress rule, plus the synthetic
// unrestricted row.
func networkPeerSelectors(env *Env) Result {
	var rows []map[string]any
	for _, np := range env.Index.Kind("NetworkPolicy") {
		rows = append(rows, peerRows(env, np)...)
	}
	rows = append(rows, unrestrictedPeer(env))
	if ok, why := env.Index.CollectionComplete("NetworkPolicy"); !ok {
		return Incomplete("INPUT_MISSING", why, rows...)
	}
	return Complete(rows...)
}

func unrestrictedPeer(env *Env) map[string]any {
	return map[string]any{"kind": "NetworkPeerSelector", "unrestricted": true,
		"resource_ref": map[string]any{"cluster_id": env.Ctx.Snapshot.ClusterID, "apiVersion": "kubeseek.io/v1",
			"kind": "NetworkPeerSelector", "namespace": "", "name": UnrestrictedIngressName, "uid": ""}}
}

func peerRows(env *Env, np *observation.Resource) []map[string]any {
	spec, _ := get(np.Properties, "spec").(map[string]any)
	if !policyHasType(spec, "Ingress") {
		return nil
	}
	var rows []map[string]any
	ingress, _ := spec["ingress"].([]any)
	mk := func(i, j int, rm map[string]any) map[string]any {
		id := np.Ref.Name + "/ingress/" + strconv.Itoa(i) + "/from/" + strconv.Itoa(j)
		return map[string]any{"kind": "NetworkPeerSelector",
			"resource_ref": map[string]any{"cluster_id": env.Ctx.Snapshot.ClusterID, "apiVersion": "kubeseek.io/v1",
				"kind": "NetworkPeerSelector", "namespace": np.Ref.Namespace, "name": id, "uid": np.Ref.UID + ":" + strconv.Itoa(i) + ":" + strconv.Itoa(j)},
			"policy_ref": np.Ref.Wire(), "policy_namespace": np.Ref.Namespace,
			"policy_pod_selector": spec["podSelector"], "ports": rm["ports"]}
	}
	for i, r := range ingress {
		rm, _ := r.(map[string]any)
		from, _ := rm["from"].([]any)
		if len(from) == 0 {
			// A rule without peers admits every source on its ports;
			// empty namespace and pod selectors match every Pod everywhere
			row := mk(i, -1, rm)
			row["namespace_selector"], row["pod_selector"] = map[string]any{}, map[string]any{}
			row["all_sources"] = true
			rows = append(rows, row)
			continue
		}
		for j, p := range from {
			pm, _ := p.(map[string]any)
			row := mk(i, j, rm)
			if pm["podSelector"] == nil && pm["namespaceSelector"] == nil {
				// An ipBlock peer may cover Pod addresses (CNI-defined);
				// the source's membership stays undecided, not refuted
				if b, ok := pm["ipBlock"]; ok {
					row["ip_block"] = b
					rows = append(rows, row)
				}
				continue
			}
			if s, ok := pm["podSelector"]; ok {
				row["pod_selector"] = s
			}
			if s, ok := pm["namespaceSelector"]; ok {
				row["namespace_selector"] = s
			}
			rows = append(rows, row)
		}
	}
	return rows
}

func policyHasType(spec map[string]any, t string) bool {
	types, _ := spec["policyTypes"].([]any)
	if len(types) == 0 {
		if t == "Ingress" {
			return true
		}
		_, ok := spec["egress"]
		return ok
	}
	for _, x := range types {
		if strOf(x) == t {
			return true
		}
	}
	return false
}

// LabelsMatch evaluates a Kubernetes label selector (matchLabels and
// matchExpressions); a nil selector matches nothing, an empty one all.
func LabelsMatch(sel map[string]any, labels map[string]any) bool {
	if sel == nil {
		return false
	}
	ml, _ := sel["matchLabels"].(map[string]any)
	for k, v := range ml {
		if labels[k] != v {
			return false
		}
	}
	exprs, _ := sel["matchExpressions"].([]any)
	for _, e := range exprs {
		em, _ := e.(map[string]any)
		key := strOf(em["key"])
		val, present := labels[key]
		vals, _ := em["values"].([]any)
		in := false
		for _, x := range vals {
			if present && x == val {
				in = true
			}
		}
		switch strOf(em["operator"]) {
		case "In":
			if !in {
				return false
			}
		case "NotIn":
			if in {
				return false
			}
		case "Exists":
			if !present {
				return false
			}
		case "DoesNotExist":
			if present {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// ingressSelectorsFor returns the peer selector rows of the ingress
// policies that select the pod; isolated=false when none selects it.
func ingressSelectorsFor(env *Env, pod *observation.Resource) (rows []map[string]any, isolated bool) {
	for _, np := range env.Index.InNamespace("NetworkPolicy", pod.Ref.Namespace) {
		spec, _ := get(np.Properties, "spec").(map[string]any)
		sel, _ := spec["podSelector"].(map[string]any)
		if !policyHasType(spec, "Ingress") || !LabelsMatch(sel, pod.Labels) {
			continue
		}
		isolated = true
		rows = append(rows, peerRows(env, np)...)
	}
	return rows, isolated
}
