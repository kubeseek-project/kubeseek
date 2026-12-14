package operators

import (
	"sort"
	"strings"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
)

func init() { Register("admission.allowed", admissionAllowed) }

// ModelEnv tells operations which model profile is active.
type ModelEnv interface {
	ModelKind() string // NONE, GENERAL, VULNERABLE
}

// CoreEnv exposes the approved core assumptions of the path and model.
type CoreEnv interface {
	CoreDefault(kind string) bool
}

// CoreCountEnv reports how many core assumption kinds the model plan
// approves for the path under the active model.
type CoreCountEnv interface {
	CoreKeyCount() int
}

// MaxCoreAssumptions is the per-path limit of core assumptions.
const MaxCoreAssumptions = 2

// assumed returns a decided result backed by an approved core assumption,
// or nil when the model does not approve it.
func assumed(env Env, kind, reason string, details map[string]any) *evaluate.Result {
	ce, ok := env.(CoreEnv)
	if !ok || !ce.CoreDefault(kind) {
		return nil
	}
	if details == nil {
		details = map[string]any{}
	}
	details["basis"] = "MODEL_CORE_DEFAULT:" + kind
	r := evaluate.Decided(true, reason, details)
	r.Assumptions = []string{kind}
	return r
}

// AssumedAdmissionAllow is the model plan
// scope gate under which a matching ValidatingAdmissionPolicy whose CEL is
// not collected is taken to allow; a denial decided from published
// validations still wins (the callers decide that first).
const AssumedAdmissionAllow = "ASSUMED_ADMISSION_ALLOW"

// admissionAllowAssumed returns the allow a path's model plan approves for
// uncollected policy CEL (scope gate, or a core default of the same name),
// recorded as an assumption; nil when not approved.
func admissionAllowAssumed(env Env, reason string, details map[string]any) *evaluate.Result {
	if r := assumed(env, AssumedAdmissionAllow, reason, details); r != nil {
		return r
	}
	if !gate(env, AssumedAdmissionAllow) {
		return nil
	}
	if details == nil {
		details = map[string]any{}
	}
	details["basis"] = "SCOPE_GATE:" + AssumedAdmissionAllow
	r := evaluate.Decided(true, reason, details)
	r.Assumptions = []string{AssumedAdmissionAllow}
	return r
}

// coreAssumptionsInUse counts the core assumption kinds the model plan
// approves for the path that can apply in this cluster: the policy
// extension assumption (PlaneAssumption) applies only where a served policy
// extension is not collected, so elsewhere it takes no slot of the limit.
func coreAssumptionsInUse(env Env, oc *observation.Context) int {
	cc, ok := env.(CoreCountEnv)
	if !ok {
		return 0
	}
	n := cc.CoreKeyCount()
	if ce, ok := env.(CoreEnv); ok && ce.CoreDefault(PlaneAssumption) && planeOf(oc).gap == "" {
		n--
	}
	return n
}

func modelKind(env Env) string {
	if m, ok := env.(ModelEnv); ok {
		return m.ModelKind()
	}
	return "NONE"
}

// ModelActiveEnv tells whether a configuration model (GENERAL or
// VULNERABLE) is active without telling which: an answer the two models
// share does not make the evaluation depend on the model.
type ModelActiveEnv interface {
	ModelActive() bool
}

func modelActive(env Env) bool {
	if m, ok := env.(ModelActiveEnv); ok {
		return m.ModelActive()
	}
	k := modelKind(env)
	return k == "GENERAL" || k == "VULNERABLE"
}

var mutatingVerbs = map[string]bool{"create": true, "update": true, "patch": true}

// admissionAllowed evaluates the observed admission chain for a
// request: Pod Security Admission levels, ValidatingAdmissionPolicies,
// MutatingAdmissionPolicies and admission webhooks. Unobserved CEL is assumed to allow only under a
// configuration model (ASSUMED_ADMISSION_ALLOW); matching webhooks are
// never assumed (OPAQUE_ADMISSION_GATE).
func admissionAllowed(env Env, args map[string]any) *evaluate.Result {
	req, ok := args["request"].(map[string]any)
	if !ok {
		return evaluate.Unresolved(evaluate.StatusInputInvalid, "request_argument_invalid", nil)
	}
	verb := str(req["verb"])
	// admission runs for CREATE, UPDATE, DELETE and CONNECT (exec, attach,
	// portforward and proxy are create/get requests on a subresource): a
	// delete passes NodeRestriction, ValidatingAdmissionPolicies and
	// webhooks registered for DELETE; reads are not admitted. Pod Security,
	// LimitRanger and ResourceQuota below apply only to the bodies of creates
	// and updates.
	if !mutatingVerbs[verb] && !(verb == "delete" || verb == "deletecollection") && requestOperation(req) != "CONNECT" {
		return evaluate.Decided(true, "admission_not_applicable_to_verb", map[string]any{"verb": verb})
	}
	oc := ctxOf(env)
	ix := facts.IndexOf(oc)
	ns := str(req["namespace"])
	body, _ := req["body"].(map[string]any)
	var ops []evaluate.Lazy

	// NamespaceLifecycle (on by default) rejects new objects in a
	// namespace that is being deleted
	if verb == "create" && ns != "" && str(req["resource"]) != "namespaces" {
		st, _ := args["state"].(facts.State)
		if !namespaceChangedInState(st, ns) {
			if n := ix.Find("Namespace", "", ns); n != nil && namespaceTerminating(n) {
				return evaluate.Decided(false, "namespace_terminating", map[string]any{"namespace": ns, "plugin": "NamespaceLifecycle"})
			}
		}
	}
	// object validation of a privileged container (--allow-privileged)
	if verb == "create" || verb == "update" || verb == "patch" {
		if spec, ok := podSpecOf(body, str(req["resource"])); ok && privilegedContainer(spec) {
			ops = append(ops, evaluate.Lazy{Eval: func() *evaluate.Result { return allowPrivilegedCheck(oc) }})
		}
	}
	// NodeRestriction: a node identity's Pod writes
	subj, ok := SubjectOf(req["subject"])
	if !ok {
		subj, ok = SubjectOf(args["actor"])
	}
	if node, isNode := nodeNameOfSubject(subj); ok && isNode {
		if str(req["resource"]) == "serviceaccounts" && str(req["subresource"]) == "token" && str(req["api_group"]) == "" && verb == "create" {
			ops = append(ops, evaluate.Lazy{Eval: func() *evaluate.Result {
				return nodeRestrictionServiceAccountToken(env, oc, ix, node, req, args)
			}})
		} else {
			ops = append(ops, evaluate.Lazy{Eval: func() *evaluate.Result { return nodeRestriction(env, oc, ix, node, req) }})
		}
	}

	// Pod Security Admission
	if spec, ok := podSpecOf(body, str(req["resource"])); ok && ns != "" {
		st, _ := args["state"].(facts.State)
		creator := podCreator(oc, ix, req)
		spec = specWithAnnotations(spec, podAnnotationsOf(body, str(req["resource"])))
		workload := str(req["resource"]) != "pods"
		ops = append(ops, evaluate.Lazy{Eval: func() *evaluate.Result {
			r := psaCheckFor(env, ix, st, ns, spec, creator)
			// Pod Security enforces on Pods only: a workload object is admitted
			// (with a warning) and the Pods its controller creates are
			// rejected. The engine has no separate step for the controller's
			// Pod creation, so the workload step carries that rejection,
			// labelled as such.
			if workload && r.Value == evaluate.False {
				r.Reason = "psa_rejects_pods_of_workload:" + r.Reason
				if r.Details == nil {
					r.Details = map[string]any{}
				}
				r.Details["enforced_on"] = "pods_created_by_controller"
			}
			return r
		}})
	}
	// LimitRanger and ResourceQuota on creates. The attacker
	// writes the body when the request's subject is the acting identity.
	if verb == "create" && ns != "" {
		actor, aok := SubjectOf(args["actor"])
		attacker := aok && ok && actor.User != "" && actor.User == subj.User
		spec, isPod := podSpecOf(body, str(req["resource"]))
		workload := isPod && str(req["resource"]) != "pods"
		label := func(r *evaluate.Result) *evaluate.Result {
			if workload && r.Value == evaluate.False {
				r.Reason = "rejects_pods_of_workload:" + r.Reason
				if r.Details == nil {
					r.Details = map[string]any{}
				}
				r.Details["enforced_on"] = "pods_created_by_controller"
			}
			return r
		}
		ops = append(ops, evaluate.Lazy{Eval: func() *evaluate.Result {
			if !isPod {
				return quotaAdmission(env, ix, req, nil, attacker)
			}
			podSpec := spec
			attacker := attacker && req["attacker_body"] != false
			if attacker {
				// the attacker also chooses the resources it states
				chosen, ok := attackerResourceChoice(ix, ns, spec)
				if !ok {
					return evaluate.Unresolved(evaluate.StatusInputMissing, "limitrange_not_evaluable", nil)
				}
				podSpec = chosen
			}
			defaulted, violation, known := applyLimitRanges(ix, ns, podSpec)
			switch {
			case !known:
				return evaluate.Unresolved(evaluate.StatusInputMissing, "limitrange_not_evaluable", nil)
			case violation != "":
				return label(evaluate.Decided(false, violation, nil))
			}
			if workload {
				// the workload object itself is counted by count/<resource>
				// quotas; its controller's Pods by the Pod quotas
				if r := quotaAdmission(env, ix, req, nil, attacker); r.Value != evaluate.True {
					return r
				}
				podReq := map[string]any{"verb": "create", "api_group": "", "resource": "pods", "namespace": ns}
				return label(quotaAdmission(env, ix, podReq, defaulted, attacker))
			}
			return quotaAdmission(env, ix, req, defaulted, attacker)
		}})
	}
	// a state that changed admission configuration objects (policies,
	// bindings, webhook configurations) is not modelled: the observed
	// configuration no longer decides
	st, _ := args["state"].(facts.State)
	if changed := admissionObjectChanged(st); changed != "" {
		ops = append(ops, evaluate.Lazy{Eval: func() *evaluate.Result {
			return evaluate.Unresolved(evaluate.StatusInputMissing, "admission_configuration_changed_in_state:"+changed, nil)
		}})
	} else {
		if ns != "" && namespaceChangedInState(st, ns) {
			// policies select on the namespace's labels in this state
			cp := make(map[string]any, len(req)+1)
			for k, v := range req {
				cp[k] = v
			}
			cp["namespace_changed_in_state"] = true
			req = cp
		}
		// ValidatingAdmissionPolicy (CEL)
		ops = append(ops, evaluate.Lazy{Eval: func() *evaluate.Result { return vapCheck(env, ix, req) }})
		// admission webhooks
		ops = append(ops, evaluate.Lazy{Eval: func() *evaluate.Result { return webhookCheck(ix, st, req) }})
		// MutatingAdmissionPolicies (mutating phase)
		ops = append(ops, evaluate.Lazy{Eval: func() *evaluate.Result { return mapCheck(env, ix, st, req) }})
		// the controllers' own creates for a workload (ReplicaSet, Job,
		// Pod) pass policies and webhooks too, with the controller as the
		// requester; the workload runs only if they are admitted
		if mutatingVerbs[verb] && verb != "delete" {
			for _, child := range facts.ChildRequests(&facts.Env{Ctx: oc, Index: ix, State: st}, req) {
				child := child
				if req["namespace_changed_in_state"] == true {
					child["namespace_changed_in_state"] = true
				}
				label := func(r *evaluate.Result) *evaluate.Result {
					if r.Value != evaluate.True {
						if r.Value == evaluate.False {
							r.Reason = "rejects_" + str(child["resource"]) + "_created_by_controller:" + r.Reason
						}
						if r.Details == nil {
							r.Details = map[string]any{}
						}
						r.Details["enforced_on"] = str(child["resource"]) + "_created_by_controller"
						r.Details["controller"] = child["controller"]
					}
					return r
				}
				ops = append(ops, evaluate.Lazy{Eval: func() *evaluate.Result { return label(vapCheck(env, ix, child)) }})
				ops = append(ops, evaluate.Lazy{Eval: func() *evaluate.Result { return label(webhookCheck(ix, st, child)) }})
				ops = append(ops, evaluate.Lazy{Eval: func() *evaluate.Result { return label(mapCheck(env, ix, st, child)) }})
			}
		}
	}
	r := evaluate.All(ops)
	if r.Value == evaluate.True {
		r.Reason = "admission_allowed"
	}
	return r
}

// namespaceTerminating: the namespace is being deleted (status.phase
// Terminating or a deletionTimestamp).
func namespaceTerminating(n *observation.Resource) bool {
	return str(get(n.Properties, "status", "phase")) == "Terminating" || get(n.Properties, "metadata", "deletionTimestamp") != nil
}

// namespaceChangedInState: a request applied to the state writes the
// namespace object (its labels may differ from the observed ones).
func namespaceChangedInState(st facts.State, ns string) bool {
	for _, a := range st.Applied {
		if str(a["resource"]) == "namespaces" && str(a["name"]) == ns && str(a["api_group"]) == "" {
			switch str(a["verb"]) {
			case "create", "update", "patch":
				return true
			}
		}
	}
	return false
}

// nodeNameOfSubject returns the node of a system:node:<name> identity in the
// system:nodes group.
func nodeNameOfSubject(s Subject) (string, bool) {
	name, ok := strings.CutPrefix(s.User, "system:node:")
	if !ok || name == "" {
		return "", false
	}
	for _, g := range s.Groups {
		if g == "system:nodes" {
			return name, true
		}
	}
	return "", false
}

// nodeRestriction follows the NodeRestriction admission plugin for Pod
// writes by a node identity: a node may create only mirror Pods (annotation
// kubernetes.io/config.mirror) bound to itself, owned by its Node object and
// referencing no ServiceAccount, Secret, ConfigMap, claim or ResourceClaim,
// and may delete, update the status of and evict only Pods bound to itself;
// any other Pod write is forbidden, CONNECT is not handled. Other resources
// are not modelled here (T for this check). Undecided when the plugin's
// state is not observed; NodeRestriction is off by default.
func nodeRestriction(env Env, oc *observation.Context, ix *facts.Index, node string, req map[string]any) *evaluate.Result {
	return withAdmissionPlugin(env, oc, "NodeRestriction", false, func(ps pluginState) *evaluate.Result {
		return nodeRestrictionWith(oc, ix, node, req, ps)
	})
}

func nodeRestrictionWith(oc *observation.Context, ix *facts.Index, node string, req map[string]any, ps pluginState) *evaluate.Result {
	res := str(req["resource"])
	if (res != "pods" && res != "nodes") || str(req["api_group"]) != "" {
		return evaluate.Decided(true, "node_restriction_not_modelled_for_resource", nil)
	}
	on, known, why := ps.on, ps.known, ps.why
	if !known {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "node_restriction_not_observed:"+why, nil)
	}
	if !on {
		return evaluate.Decided(true, "node_restriction_disabled", nil)
	}
	d := map[string]any{"node": node}
	verb, sub := str(req["verb"]), str(req["subresource"])
	op := requestOperation(req)
	if res == "nodes" {
		return nodeRestrictionNode(node, req, op, d)
	}
	// noderestriction admission (v1.36.6): the plugin handles CREATE,
	// UPDATE and DELETE only — CONNECT (exec, attach, port-forward) is not
	// its concern; for Pods it allows creating mirror Pods, deleting Pods
	// bound to the node, updating their status and evicting them, and
	// forbids every other Pod write and subresource
	if op == "CONNECT" {
		return evaluate.Decided(true, "node_restriction_not_applicable_to_connect", d)
	}
	boundHere := func() *evaluate.Result {
		pod := ix.Find("Pod", str(req["namespace"]), str(req["name"]))
		if pod == nil {
			return evaluate.Unresolved(evaluate.StatusInputMissing, "node_restriction_target_pod_not_observed", d)
		}
		if str(get(pod.Properties, "spec", "nodeName")) != node {
			return evaluate.Decided(false, "node_restriction_pod_bound_elsewhere", d)
		}
		return evaluate.Decided(true, "node_restriction_pod_on_node", d)
	}
	switch {
	case sub == "" && verb == "create":
		body, _ := req["body"].(map[string]any)
		if _, mirror := get(body, "metadata", "annotations", "kubernetes.io/config.mirror").(string); !mirror {
			return evaluate.Decided(false, "node_restriction_rejects_non_mirror_pod", d)
		}
		spec, _ := body["spec"].(map[string]any)
		if str(spec["nodeName"]) != node {
			return evaluate.Decided(false, "node_restriction_mirror_pod_bound_elsewhere", d)
		}
		// exactly one controller owner reference to this Node (by UID),
		// without blockOwnerDeletion
		owners, _ := get(body, "metadata", "ownerReferences").([]any)
		if len(owners) != 1 {
			return evaluate.Decided(false, "node_restriction_mirror_pod_owner_reference_not_node", d)
		}
		o, _ := owners[0].(map[string]any)
		if str(o["apiVersion"]) != "v1" || str(o["kind"]) != "Node" || str(o["name"]) != node || o["controller"] != true ||
			o["blockOwnerDeletion"] == true {
			return evaluate.Decided(false, "node_restriction_mirror_pod_owner_reference_not_node", d)
		}
		if n := ix.Find("Node", "", node); n == nil {
			return evaluate.Unresolved(evaluate.StatusInputMissing, "node_restriction_node_uid_not_observed", d)
		} else if str(o["uid"]) != n.Ref.UID {
			return evaluate.Decided(false, "node_restriction_mirror_pod_node_uid_mismatch", d)
		}
		if sa := str(spec["serviceAccountName"]); sa != "" {
			return evaluate.Decided(false, "node_restriction_mirror_pod_references_serviceaccount", d)
		}
		if ref := staticAPIReference(spec); ref != "" {
			d["reference"] = ref
			return evaluate.Decided(false, "node_restriction_mirror_pod_references_api_object", d)
		}
		return evaluate.Decided(true, "node_restriction_mirror_pod_allowed", d)
	case sub == "" && (verb == "delete" || verb == "deletecollection"):
		return boundHere()
	case sub == "status" && (verb == "update" || verb == "patch"):
		return boundHere()
	case sub == "eviction" && verb == "create":
		return boundHere()
	}
	d["operation"], d["subresource"] = op, sub
	return evaluate.Decided(false, "node_restriction_forbids_pod_write", d)
}

// nodeRestrictionNode (noderestriction admitNode v1.36.6): a
// node writes only its own Node object; an update must not change its
// taints, ownerReferences or restricted labels (node-restriction.kubernetes.io/
// and other kubernetes.io/, k8s.io/ labels outside the kubelet's set);
// spec.unschedulable (cordon) is allowed.
func nodeRestrictionNode(node string, req map[string]any, op string, d map[string]any) *evaluate.Result {
	if op == "CONNECT" {
		return evaluate.Decided(true, "node_restriction_not_applicable_to_connect", d)
	}
	if name := str(req["name"]); name != node {
		d["target_node"] = name
		return evaluate.Decided(false, "node_restriction_other_node", d)
	}
	if op != "UPDATE" {
		return evaluate.Decided(true, "node_restriction_own_node", d)
	}
	body, _ := req["body"].(map[string]any)
	spec, _ := get(body, "spec").(map[string]any)
	if _, has := spec["taints"]; has {
		return evaluate.Decided(false, "node_restriction_taint_change_forbidden", d)
	}
	md, _ := get(body, "metadata").(map[string]any)
	if _, has := md["ownerReferences"]; has {
		return evaluate.Decided(false, "node_restriction_owner_reference_change_forbidden", d)
	}
	if labels, ok := get(body, "metadata", "labels").(map[string]any); ok {
		for k := range labels {
			if restrictedNodeLabel(k) {
				d["label"] = k
				return evaluate.Decided(false, "node_restriction_label_forbidden", d)
			}
		}
	}
	return evaluate.Decided(true, "node_restriction_own_node", d)
}

// kubeletNodeLabels are the kubernetes.io labels a kubelet may set on its
// own Node (kubelet's allowed label set).
var kubeletNodeLabels = map[string]bool{
	"kubernetes.io/hostname": true, "kubernetes.io/arch": true, "kubernetes.io/os": true,
	"beta.kubernetes.io/arch": true, "beta.kubernetes.io/os": true, "beta.kubernetes.io/instance-type": true,
	"node.kubernetes.io/instance-type": true, "failure-domain.beta.kubernetes.io/region": true,
	"failure-domain.beta.kubernetes.io/zone": true, "topology.kubernetes.io/region": true, "topology.kubernetes.io/zone": true,
	"node.kubernetes.io/windows-build": true,
}

func restrictedNodeLabel(k string) bool {
	prefix, _, ok := strings.Cut(k, "/")
	if !ok {
		return false
	}
	if prefix == "node-restriction.kubernetes.io" || strings.HasSuffix(prefix, ".node-restriction.kubernetes.io") {
		return true
	}
	if prefix == "kubernetes.io" || strings.HasSuffix(prefix, ".kubernetes.io") || prefix == "k8s.io" || strings.HasSuffix(prefix, ".k8s.io") {
		return !kubeletNodeLabels[k] && !strings.HasPrefix(k, "kubelet.kubernetes.io/") && !strings.HasPrefix(k, "node.kubernetes.io/")
	}
	return false
}

// podSpecOf extracts the pod spec a request body would create.
func podSpecOf(body map[string]any, resource string) (map[string]any, bool) {
	if body == nil {
		return nil, false
	}
	spec, _ := body["spec"].(map[string]any)
	switch resource {
	case "pods":
		return spec, spec != nil
	case "cronjobs":
		jt, _ := spec["jobTemplate"].(map[string]any)
		js, _ := jt["spec"].(map[string]any)
		t, _ := js["template"].(map[string]any)
		ps, _ := t["spec"].(map[string]any)
		return ps, ps != nil
	case "deployments", "daemonsets", "statefulsets", "replicasets", "jobs", "replicationcontrollers":
		t, _ := spec["template"].(map[string]any)
		ps, _ := t["spec"].(map[string]any)
		return ps, ps != nil
	}
	return nil, false
}

// psaCheck applies the enforce level of the namespace (baseline and
// restricted controls on the fields an attacker-chosen spec can set).
func psaCheck(ix *facts.Index, ns string, spec map[string]any) *evaluate.Result {
	return psaCheckIn(ix, facts.State{}, ns, spec)
}

// psaCheckIn evaluates Pod Security without a model (as --models NONE) and
// without a known Pod creator.
func psaCheckIn(ix *facts.Index, st facts.State, ns string, spec map[string]any) *evaluate.Result {
	return psaCheckFor(nil, ix, st, ns, spec, "")
}

// psaCheckFor applies the enforce level of the namespace as the evaluated
// state has it: hypothetical patches/updates of the Namespace's
// labels change the level, a deleted namespace admits nothing, a label
// change the state cannot resolve leaves the level unknown.
func psaCheckFor(env Env, ix *facts.Index, st facts.State, ns string, spec map[string]any, creator string) *evaluate.Result {
	n := ix.Find("Namespace", "", ns)
	if n == nil {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "namespace_not_observed:"+ns, nil)
	}
	level := str(n.Labels["pod-security.kubernetes.io/enforce"])
	version := str(n.Labels["pod-security.kubernetes.io/enforce-version"])
	for _, req := range st.Applied {
		if str(req["resource"]) != "namespaces" || str(req["name"]) != ns || str(req["api_group"]) != "" {
			continue
		}
		switch str(req["verb"]) {
		case "delete":
			return evaluate.Decided(false, "namespace_deleted_in_state", map[string]any{"namespace": ns})
		case "patch", "update":
			labels, ok := get(req, "body", "metadata", "labels").(map[string]any)
			if !ok {
				if str(req["verb"]) == "update" || hasUnresolvedValue(req["body"]) {
					return evaluate.Unresolved(evaluate.StatusInputMissing, "namespace_labels_in_state_unresolved", nil)
				}
				continue // a patch that does not touch labels
			}
			v, has := labels["pod-security.kubernetes.io/enforce"]
			switch {
			case !has && str(req["verb"]) == "update":
				level = "" // an update replaces the label set
			case !has:
			case v == nil:
				level = ""
			default:
				s, isStr := v.(string)
				if !isStr {
					return evaluate.Unresolved(evaluate.StatusInputMissing, "namespace_labels_in_state_unresolved", nil)
				}
				level = s
			}
			vv, vhas := labels["pod-security.kubernetes.io/enforce-version"]
			switch {
			case !vhas && str(req["verb"]) == "update", vhas && vv == nil:
				version = ""
			case vhas:
				version = str(vv)
			}
		}
	}
	// the policy version the namespace enforces (enforce-version, the
	// cluster's own version when unset or "latest"); the checks below that
	// changed across versions read it
	spec = withPSAVersion(spec, psaPolicyMinor(ix, version))
	switch level {
	case "", "privileged", "baseline", "restricted":
	default:
		// an unparsable level label is evaluated as restricted (PSA
		// PolicyToEvaluate falls back to the most restrictive policy)
		level = "restricted"
	}
	return psaDecide(env, ix.Context(), level, ns, spec, creator)
}

// psaPolicyVersion carries the enforced policy's minor version (1.x) into
// the Pod Security checks on a copy of the spec; -1 when not observed.
const psaPolicyVersion = "__kubeseek_psa_minor"

func withPSAVersion(spec map[string]any, minor int) map[string]any {
	if spec == nil {
		return nil
	}
	out := make(map[string]any, len(spec)+1)
	for k, v := range spec {
		out[k] = v
	}
	out[psaPolicyVersion] = minor
	return out
}

// psaPolicyMinor resolves an enforce-version label: "vX.Y" names the
// policy version; unset or "latest" is the API server's own version.
func psaPolicyMinor(ix *facts.Index, label string) int {
	v := label
	if v == "" || v == "latest" {
		gv, ok := facts.APIServerVersion(&facts.Env{Ctx: ix.Context(), Index: ix})
		if !ok {
			return -1
		}
		v = gv
	}
	v = strings.TrimPrefix(v, "v")
	parts := strings.Split(v, ".")
	if len(parts) < 2 || parts[0] != "1" {
		return -1
	}
	n := 0
	for _, ch := range parts[1] {
		if ch < '0' || ch > '9' {
			break
		}
		n = n*10 + int(ch-'0')
	}
	return n
}

// podAnnotationsOf returns the annotations of the Pod a request body creates
// (the Pod's own, or the workload template's).
func podAnnotationsOf(body map[string]any, resource string) map[string]any {
	var md any
	switch resource {
	case "pods":
		md = get(body, "metadata", "annotations")
	case "cronjobs":
		md = get(body, "spec", "jobTemplate", "spec", "template", "metadata", "annotations")
	default:
		md = get(body, "spec", "template", "metadata", "annotations")
	}
	m, _ := md.(map[string]any)
	return m
}

// psaPodAnnotations carries Pod annotations into the Pod Security checks
// (AppArmor annotations) on a copy of the spec.
const psaPodAnnotations = "__kubeseek_pod_annotations"

func specWithAnnotations(spec, ann map[string]any) map[string]any {
	if spec == nil || len(ann) == 0 {
		return spec
	}
	out := make(map[string]any, len(spec)+1)
	for k, v := range spec {
		out[k] = v
	}
	out[psaPodAnnotations] = ann
	return out
}

// psaDecide applies the namespace's enforce level with the PodSecurity
// configuration state. When the configuration's default level
// and exemptions are not collected, a matching dry-run probe decides;
// otherwise the active model's assumption does:
// NONE leaves it undecided, GENERAL takes the Kubernetes default
// configuration (no exemptions, unlabelled namespaces privileged; recorded
// as PSA_CONFIGURATION_DEFAULT), VULNERABLE assumes the request is exempt
// (PSA_EXEMPTION) unless the path already uses the maximum of two core
// assumptions, in which case it stays undecided.
func psaDecide(env Env, oc *observation.Context, level, ns string, spec map[string]any, creator string) *evaluate.Result {
	cfg := psaConfiguration(oc)
	if cfg == psaPluginDisabled {
		return evaluate.Decided(true, "pod_security_admission_disabled", map[string]any{"namespace": ns})
	}
	if level == "privileged" {
		return evaluate.Decided(true, "psa_privileged", map[string]any{"namespace": ns, "level": level})
	}
	runtimeClass := str(spec["runtimeClassName"])
	d := map[string]any{"namespace": ns, "level": level, "configuration": string(cfg)}
	if cfg == psaConfigObserved {
		return psaDecideConfigured(oc, level, ns, spec, creator, runtimeClass, d)
	}
	if level == "" {
		// an unlabelled namespace gets the configuration's default level
		if cfg == psaConfigDefault {
			return evaluate.Decided(true, "psa_unset_default_privileged", d)
		}
		if p, ok := oc.FindAdmissionProbe(ns, runtimeClass, creator); ok && p.EnforceLabel == "" {
			switch {
			case p.Result == observation.ProbeAllowed:
				d["probe"] = p.String()
				return evaluate.Decided(true, "psa_default_level_admits_privileged_probe", d)
			case p.Result == observation.ProbeDenied && p.DeniedBy == "PodSecurity":
				d["probe"] = p.String()
				if len(psaViolations(spec, "baseline")) > 0 {
					return evaluate.Decided(false, "psa_default_level_denied_probe", d)
				}
				return evaluate.Unresolved(evaluate.StatusInputMissing, "psa_default_level_unknown", d)
			}
		}
		if modelActive(env) {
			r := evaluate.Decided(true, "psa_unset_default_privileged_assumed", d)
			r.Assumptions = []string{PSAConfigurationDefault}
			return r
		}
		return evaluate.Unresolved(evaluate.StatusInputMissing, "pod_security_configuration_not_collected", d)
	}
	v := psaViolations(spec, level)
	if len(v) == 0 {
		return evaluate.Decided(true, "psa_"+level+"_allowed", map[string]any{"namespace": ns, "level": level})
	}
	onlyVersionDependent := true
	for _, x := range v {
		if !strings.HasPrefix(x, psaVersionDependent) {
			onlyVersionDependent = false
		}
	}
	if onlyVersionDependent {
		d["violations"] = strsAny(v)
		return evaluate.Unresolved(evaluate.StatusInputMissing, "psa_policy_version_not_observed", d)
	}
	vs := make([]any, len(v))
	for i, x := range v {
		vs[i] = x
	}
	d["violations"] = vs
	if cfg == psaConfigDefault {
		return evaluate.Decided(false, "psa_"+level+"_denied", d)
	}
	// the default level and exemptions (user, namespace, RuntimeClass) are
	// not collected
	if p, ok := oc.FindAdmissionProbe(ns, runtimeClass, creator); ok && p.EnforceLabel == level {
		d["probe"] = p.String()
		switch {
		case p.Result == observation.ProbeAllowed:
			return evaluate.Decided(true, "psa_exemption_observed_by_probe", d)
		case p.Result == observation.ProbeDenied && p.DeniedBy == "PodSecurity":
			return evaluate.Decided(false, "psa_"+level+"_denied_probe", d)
		}
	}
	d["creator"] = creator
	switch modelKind(env) {
	case "GENERAL":
		r := evaluate.Decided(false, "psa_"+level+"_denied_assumed_no_exemption", d)
		r.Assumptions = []string{PSAConfigurationDefault}
		return r
	case "VULNERABLE":
		if n := coreAssumptionsInUse(env, oc); n >= MaxCoreAssumptions {
			d["core_assumptions"] = n
			return evaluate.Unresolved(evaluate.StatusInputMissing, "psa_exemption_assumption_exceeds_core_limit", d)
		}
		r := evaluate.Decided(true, "psa_exemption_assumed", d)
		r.Assumptions = []string{PSAExemption}
		return r
	}
	return evaluate.Unresolved(evaluate.StatusInputMissing, "pod_security_exemptions_not_collected", d)
}

// psaDecideConfigured applies a collected PodSecurity configuration:
// an exempt request is admitted without evaluation (namespace, RuntimeClass,
// or the requesting user — the controller's identity for the Pods a
// workload makes); an unlabelled namespace gets the configured default
// level and version.
func psaDecideConfigured(oc *observation.Context, level, ns string, spec map[string]any, creator, runtimeClass string, d map[string]any) *evaluate.Result {
	ix := facts.IndexOf(oc)
	cfg, _, _ := facts.PodSecurityConfiguration(&facts.Env{Ctx: oc, Index: ix})
	switch {
	case contains(cfg.Namespaces, ns):
		return evaluate.Decided(true, "psa_exempt_namespace", d)
	case runtimeClass != "" && contains(cfg.Runtimes, runtimeClass):
		return evaluate.Decided(true, "psa_exempt_runtimeclass", d)
	case creator != "" && contains(cfg.Usernames, creator):
		return evaluate.Decided(true, "psa_exempt_username", d)
	}
	if level == "" {
		level = cfg.DefaultEnforce
		if _, has := spec[psaPolicyVersion]; has && cfg.DefaultVersion != "" {
			spec = withPSAVersion(spec, psaPolicyMinor(ix, cfg.DefaultVersion))
		}
		d["level"], d["level_from"] = level, "configuration_default"
	}
	switch level {
	case "privileged":
		return evaluate.Decided(true, "psa_privileged", d)
	case "baseline", "restricted":
	default:
		level = "restricted"
	}
	v := psaViolations(spec, level)
	if len(v) == 0 {
		return evaluate.Decided(true, "psa_"+level+"_allowed", d)
	}
	d["violations"] = strsAny(v)
	if creator == "" && len(cfg.Usernames) > 0 {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "psa_exempt_username_requester_unknown", d)
	}
	onlyVersionDependent := true
	for _, x := range v {
		if !strings.HasPrefix(x, psaVersionDependent) {
			onlyVersionDependent = false
		}
	}
	if onlyVersionDependent {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "psa_policy_version_not_observed", d)
	}
	return evaluate.Decided(false, "psa_"+level+"_denied", d)
}

// Assumptions for an uncollected PodSecurity configuration.
const (
	PSAConfigurationDefault = "PSA_CONFIGURATION_DEFAULT"
	PSAExemption            = "PSA_EXEMPTION"
)

// podCreator is the username that creates the Pod a request leads to: the
// requester for pods, the workload controller's identity for workloads (""
// when it is not observed).
func podCreator(oc *observation.Context, ix *facts.Index, req map[string]any) string {
	controller := map[string]string{"deployments": "replicaset-controller", "replicasets": "replicaset-controller",
		"daemonsets": "daemon-set-controller", "statefulsets": "statefulset-controller", "jobs": "job-controller",
		"cronjobs": "job-controller", "replicationcontrollers": "replication-controller"}[str(req["resource"])]
	if controller == "" {
		s, _ := SubjectOf(req["subject"])
		return s.User
	}
	id := facts.ControllerIdentity(&facts.Env{Ctx: oc, Index: ix}, controller)
	return str(id["username"])
}

type psaConfig string

const (
	// the API server options show no --admission-control-config-file: the
	// PodSecurity defaults apply (unlabelled namespaces privileged, no
	// exemptions)
	psaConfigDefault psaConfig = "OBSERVED_NO_CONFIGURATION_FILE"
	// a configuration file is referenced but its content is not collected
	// (default levels and exemptions unknown)
	psaConfigFileUncollected psaConfig = "CONFIGURATION_FILE_NOT_COLLECTED"
	// the PodSecurity plugin is observed disabled
	psaPluginDisabled psaConfig = "PLUGIN_DISABLED"
	// the API server options are not observed: Kubernetes defaults are used
	psaConfigUnobserved psaConfig = "API_SERVER_OPTIONS_NOT_OBSERVED"
	// the configuration file's PodSecurity defaults and exemptions are
	// collected
	psaConfigObserved psaConfig = "CONFIGURATION_FILE_OBSERVED"
)

// PodSecurityConfigurationState reports the PodSecurity configuration state
// (the psaConfig values) for reports.
func PodSecurityConfigurationState(oc *observation.Context) string {
	return string(psaConfiguration(oc))
}

// PodSecurityConfigurationDecisive reports whether the configuration is
// observed well enough to decide Pod Security without probes or assumptions.
func PodSecurityConfigurationDecisive(oc *observation.Context) bool {
	c := psaConfiguration(oc)
	return c == psaConfigDefault || c == psaPluginDisabled || c == psaConfigObserved
}

// AuthorizationModesObserved reports whether the API server's authorizer
// chain is observed.
func AuthorizationModesObserved(oc *observation.Context) bool {
	_, ok := authorizationModes(oc)
	return ok
}

// psaConfiguration reads the PodSecurity admission configuration state from
// the captured kube-apiserver options. PodSecurity is on by default.
func psaConfiguration(oc *observation.Context) psaConfig {
	if oc == nil {
		return psaConfigUnobserved
	}
	if on, known, _ := facts.AdmissionPluginEnabled(oc, "PodSecurity", true); known && !on {
		return psaPluginDisabled
	}
	opts, ok, _ := facts.OptionsOf(oc, facts.APIServer)
	if !ok {
		return psaConfigUnobserved
	}
	switch opts.State("admission-control-config-file") {
	case "ABSENT_IN_API":
		return psaConfigDefault
	case "PRESENT":
		// the file's content decides when it is collected
		if _, ok, _ := facts.PodSecurityConfiguration(&facts.Env{Ctx: oc, Index: facts.IndexOf(oc)}); ok {
			return psaConfigObserved
		}
		return psaConfigFileUncollected
	}
	return psaConfigUnobserved
}

var baselineCaps = map[string]bool{"AUDIT_WRITE": true, "CHOWN": true, "DAC_OVERRIDE": true, "FOWNER": true, "FSETID": true,
	"KILL": true, "MKNOD": true, "NET_BIND_SERVICE": true, "SETFCAP": true, "SETGID": true, "SETPCAP": true, "SETUID": true, "SYS_CHROOT": true}

var restrictedVolumes = map[string]bool{"configMap": true, "csi": true, "downwardAPI": true, "emptyDir": true, "ephemeral": true,
	"persistentVolumeClaim": true, "projected": true, "secret": true}

func containersOf(spec map[string]any) []map[string]any {
	var out []map[string]any
	for _, k := range []string{"initContainers", "containers", "ephemeralContainers"} {
		if l, ok := spec[k].([]any); ok {
			for _, c := range l {
				if m, ok := c.(map[string]any); ok {
					out = append(out, m)
				}
			}
		}
	}
	return out
}

// psaViolations returns the violated Pod Security Standards controls.
func psaViolations(spec map[string]any, level string) []string {
	v := psaViolationsRaw(spec, level)
	minor, known := spec[psaPolicyVersion].(int)
	if !known {
		return v // no version context (callers outside the namespace check)
	}
	var out []string
	for _, x := range v {
		switch {
		// user namespaces (pod-security-admission, versions >= 1.35): a
		// Pod with hostUsers: false may run as root and set any procMount
		case spec["hostUsers"] == false && (x == "run_as_user" || x == "run_as_non_root" || x == "proc_mount"):
			switch {
			case minor >= 35:
				continue
			case minor < 0:
				out = append(out, psaVersionDependent+x)
				continue
			}
		// probe and lifecycle hosts are checked from policy version 1.34
		case x == "host_probes_lifecycle":
			switch {
			case minor >= 0 && minor < 34:
				continue
			case minor < 0:
				out = append(out, psaVersionDependent+x)
				continue
			}
		}
		out = append(out, x)
	}
	return out
}

// probeOrLifecycleHost: a probe or lifecycle handler of the container sets
// a host (httpGet.host or tcpSocket.host).
func probeOrLifecycleHost(c map[string]any) bool {
	for _, p := range []string{"livenessProbe", "readinessProbe", "startupProbe"} {
		if str(get(c, p, "httpGet", "host")) != "" || str(get(c, p, "tcpSocket", "host")) != "" {
			return true
		}
	}
	for _, h := range []string{"postStart", "preStop"} {
		if str(get(c, "lifecycle", h, "httpGet", "host")) != "" || str(get(c, "lifecycle", h, "tcpSocket", "host")) != "" {
			return true
		}
	}
	return false
}

// psaVersionDependent prefixes a violation that holds only below the
// policy version that relaxes it, when that version is not observed.
const psaVersionDependent = "version_dependent:"

func psaViolationsRaw(spec map[string]any, level string) []string {
	var v []string
	psc, _ := spec["securityContext"].(map[string]any)
	for _, f := range []string{"hostNetwork", "hostPID", "hostIPC"} {
		if spec[f] == true {
			v = append(v, "host_namespaces:"+f)
		}
	}
	if vols, ok := spec["volumes"].([]any); ok {
		for _, x := range vols {
			vm, _ := x.(map[string]any)
			if vm["hostPath"] != nil {
				v = append(v, "host_path_volumes")
			}
			if level == "restricted" {
				ok, sourced := false, false
				for k := range vm {
					if k != "name" {
						sourced = true
						if restrictedVolumes[k] {
							ok = true
						}
					}
				}
				// a volume without a source is defaulted to emptyDir before
				// admission
				if sourced && !ok {
					v = append(v, "restricted_volume_types")
				}
			}
		}
	}
	if seccompUnconfined(psc) {
		v = append(v, "seccomp")
	}
	// baseline: Windows HostProcess, AppArmor, SELinux, sysctls
	if get(psc, "windowsOptions", "hostProcess") == true {
		v = append(v, "host_process")
	}
	if appArmorUnconfined(psc) {
		v = append(v, "apparmor")
	}
	if ann, ok := spec[psaPodAnnotations].(map[string]any); ok {
		for k, a := range ann {
			if strings.HasPrefix(k, "container.apparmor.security.beta.kubernetes.io/") {
				if s := str(a); s != "runtime/default" && !strings.HasPrefix(s, "localhost/") {
					v = append(v, "apparmor_annotation")
				}
			}
		}
	}
	if seLinuxForbidden(psc) {
		v = append(v, "selinux")
	}
	for _, s := range asList(psc["sysctls"]) {
		if sm, _ := s.(map[string]any); !safeSysctls[str(sm["name"])] {
			v = append(v, "sysctls:"+str(sm["name"]))
		}
	}
	if level == "restricted" && runAsRoot(psc) {
		v = append(v, "run_as_user")
	}
	podNonRoot := psc["runAsNonRoot"] == true
	for _, c := range containersOf(spec) {
		sc, _ := c["securityContext"].(map[string]any)
		if sc["privileged"] == true {
			v = append(v, "privileged")
		}
		if get(sc, "windowsOptions", "hostProcess") == true {
			v = append(v, "host_process")
		}
		if appArmorUnconfined(sc) {
			v = append(v, "apparmor")
		}
		if seLinuxForbidden(sc) {
			v = append(v, "selinux")
		}
		if level == "restricted" && runAsRoot(sc) {
			v = append(v, "run_as_user")
		}
		if ports, ok := c["ports"].([]any); ok {
			for _, p := range ports {
				pm, _ := p.(map[string]any)
				// baseline allows an unset or zero hostPort
				if n, ok := numberOf(pm["hostPort"]); (ok && n != 0) || (!ok && pm["hostPort"] != nil) {
					v = append(v, "host_ports")
				}
			}
		}
		caps, _ := sc["capabilities"].(map[string]any)
		for _, a := range strs(caps["add"]) {
			if !baselineCaps[a] && !(level == "restricted" && a == "NET_BIND_SERVICE") {
				v = append(v, "capabilities:"+a)
			} else if level == "restricted" && a != "NET_BIND_SERVICE" {
				v = append(v, "restricted_capabilities:"+a)
			}
		}
		if pm := str(sc["procMount"]); pm != "" && pm != "Default" {
			v = append(v, "proc_mount")
		}
		if probeOrLifecycleHost(c) {
			v = append(v, "host_probes_lifecycle") // baseline from 1.34
		}
		if seccompUnconfined(sc) {
			v = append(v, "seccomp")
		}
		if level == "restricted" {
			if sc["allowPrivilegeEscalation"] != false {
				v = append(v, "allow_privilege_escalation")
			}
			if !has(strs(caps["drop"]), "ALL") {
				v = append(v, "capabilities_drop_all")
			}
			if !(sc["runAsNonRoot"] == true || (sc["runAsNonRoot"] == nil && podNonRoot)) {
				v = append(v, "run_as_non_root")
			}
			if !seccompSet(sc) && !seccompSet(psc) {
				v = append(v, "seccomp_profile_required")
			}
		}
	}
	return v
}

// safeSysctls are the sysctls Pod Security baseline allows (as of 1.32,
// the earliest version the engine supports is 1.33).
var safeSysctls = map[string]bool{"kernel.shm_rmid_forced": true, "net.ipv4.ip_local_port_range": true,
	"net.ipv4.ip_unprivileged_port_start": true, "net.ipv4.tcp_syncookies": true, "net.ipv4.ping_group_range": true,
	"net.ipv4.ip_local_reserved_ports": true, "net.ipv4.tcp_keepalive_time": true, "net.ipv4.tcp_fin_timeout": true,
	"net.ipv4.tcp_keepalive_intvl": true, "net.ipv4.tcp_keepalive_probes": true, "net.ipv4.tcp_rmem": true, "net.ipv4.tcp_wmem": true}

// appArmorUnconfined: an appArmorProfile other than RuntimeDefault or
// Localhost.
func appArmorUnconfined(sc map[string]any) bool {
	t := str(get(sc, "appArmorProfile", "type"))
	return t != "" && t != "RuntimeDefault" && t != "Localhost"
}

// seLinuxForbidden: baseline forbids a custom SELinux user or role and any
// type outside the container types.
func seLinuxForbidden(sc map[string]any) bool {
	o, _ := sc["seLinuxOptions"].(map[string]any)
	if o == nil {
		return false
	}
	if str(o["user"]) != "" || str(o["role"]) != "" {
		return true
	}
	switch str(o["type"]) {
	case "", "container_t", "container_init_t", "container_kvm_t", "container_engine_t":
		return false
	}
	return true
}

// runAsRoot: restricted forbids runAsUser 0.
func runAsRoot(sc map[string]any) bool {
	n, ok := numberOf(sc["runAsUser"])
	return ok && n == 0
}

func seccompUnconfined(sc map[string]any) bool {
	sp, _ := sc["seccompProfile"].(map[string]any)
	return str(sp["type"]) == "Unconfined"
}

func seccompSet(sc map[string]any) bool {
	sp, _ := sc["seccompProfile"].(map[string]any)
	t := str(sp["type"])
	return t == "RuntimeDefault" || t == "Localhost"
}

// vapCheck: ValidatingAdmissionPolicy bindings that may match the request.
// Their CEL is not part of the collected public fields; under a
// configuration model the policy is assumed to allow (ASSUMED_ADMISSION_
// ALLOW), otherwise the result stays unresolved.
func vapCheck(env Env, ix *facts.Index, req map[string]any) *evaluate.Result {
	ok, why := ix.CollectionComplete("ValidatingAdmissionPolicyBinding")
	if !ok {
		return evaluate.Unresolved(evaluate.StatusInputMissing, why, nil)
	}
	var matching []any
	var bindings []*observation.Resource
	for _, b := range ix.Kind("ValidatingAdmissionPolicyBinding") {
		// a binding whose observed validationActions lack Deny only
		// warns or audits; it never rejects the request
		if bindingMayMatch(ix, b, req) && !bindingWithoutDeny(b) {
			matching = append(matching, b.Ref.Wire())
			bindings = append(bindings, b)
		}
	}
	if len(matching) == 0 {
		return evaluate.Decided(true, "vap_no_matching_binding", nil)
	}
	// an explicit denial decided from the published validations wins over
	// the possibility assumption
	var bridged []string
	var open []any
	for _, b := range bindings {
		d := vapDecisiveDeny(ix, b, req)
		if d == nil {
			if !vapDecisiveAllow(ix, b, req) {
				open = append(open, b.Ref.Wire())
			}
			continue
		}
		if d == nil {
			continue
		}
		// a denial of an attacker-chosen body is decisive only when the
		// failing expression reads nothing the attacker chooses — another
		// choice of those fields could satisfy it
		// every request a path sends carries a body its proposal generator
		// chose; a caller marks a fully observed body with attacker_body=false
		if req["attacker_body"] != false {
			if paths := attackerChoosable(d["reads"]); len(paths) > 0 {
				d["attacker_choosable_reads"] = strsAny(paths)
				if a := assumed(env, AttackerSpecAdmissible, "attacker_spec_admissible_assumed", d); a != nil {
					bridged = append(bridged, AttackerSpecAdmissible)
					continue
				}
				return evaluate.Unresolved(evaluate.StatusInputMissing, "vap_denial_on_attacker_choosable_fields", d)
			}
		}
		return evaluate.Decided(false, "vap_validation_denied", d)
	}
	if len(open) == 0 {
		r := evaluate.Decided(true, "vap_validations_allow", map[string]any{"bindings": matching})
		r.Assumptions = bridged
		return r
	}
	// validations the engine could not evaluate allow only under the
	// model plan's approval for the path, never by the model kind alone
	r := admissionAllowAssumed(env, "vap_assumed_allow", map[string]any{"bindings": open})
	if r == nil {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "vap_cel_not_evaluated", map[string]any{"bindings": open})
	}
	r.Assumptions = append(r.Assumptions, bridged...)
	return r
}

// bindingWithoutDeny: the binding's observed validationActions hold no Deny
// (Warn/Audit only). An unobserved action list is not proof.
func bindingWithoutDeny(b *observation.Resource) bool {
	bs := objectSpec(b, "scenarioCELInput", "scenarioPolicyWriteSource")
	acts, ok := bs["validationActions"].([]any)
	if !ok || len(acts) == 0 {
		return false
	}
	for _, a := range acts {
		if s, ok := a.(string); !ok || s == "Deny" {
			return false
		}
	}
	return true
}

// vapDecisiveAllow: the binding's policy is fully published, takes no
// parameters, and on the requested object either one match condition is
// false (the policy does not apply) or every validation is true. Only
// creates are decided (the admitted old object of other verbs is not
// modeled); an expression the evaluator cannot decide leaves it open.
func vapDecisiveAllow(ix *facts.Index, b *observation.Resource, req map[string]any) bool {
	body, old, ok := admittedObjects(ix, req)
	if !ok {
		return false
	}
	bs := objectSpec(b, "scenarioCELInput", "scenarioPolicyWriteSource")
	if bs == nil || bs["paramRef"] != nil {
		return false
	}
	p := ix.Find("ValidatingAdmissionPolicy", "", str(bs["policyName"]))
	if p == nil {
		return false
	}
	ps := publishedPolicySpec(p)
	if ps == nil || ps["paramKind"] != nil {
		return false
	}
	env := vapCELEnvFor(ps, req, body, old)
	if mcs, ok := ps["matchConditions"].([]any); ok {
		for _, mc := range mcs {
			if src, ok := mapOf(mc)["expression"].(string); ok && celEval(src, env) == false {
				return true
			}
		}
	} else if ps["matchConditions"] != nil {
		return false
	}
	vals, ok := ps["validations"].([]any)
	if !ok {
		return false
	}
	for _, v := range vals {
		src, ok := mapOf(v)["expression"].(string)
		if !ok || celEval(src, env) != true {
			return false
		}
	}
	return true
}

// vapCELEnv binds a create request's object, its request attributes
// (celRequest: caller, kind, resource) and the policy's variables.
func vapCELEnv(ps map[string]any, req map[string]any) *celEnv {
	body, _ := req["body"].(map[string]any)
	return vapCELEnvFor(ps, req, body, nil)
}

// vapCELEnvFor binds the admitted object and old object of a request
// (admittedObjects).
func vapCELEnvFor(ps, req, object, oldObject map[string]any) *celEnv {
	var old any
	if oldObject != nil {
		old = oldObject
	}
	env := &celEnv{
		roots: map[string]any{
			"object":    object,
			"oldObject": old,
			"request":   celRequest(req),
		},
		variables: map[string]*celNode{}, cache: map[string]any{}, active: map[string]bool{},
	}
	if vars, ok := ps["variables"].([]any); ok {
		for _, v := range vars {
			vm, _ := v.(map[string]any)
			name := str(vm["name"])
			if src, ok := vm["expression"].(string); ok {
				if n, err := celParse(src); err == nil {
					env.variables[name] = n
					continue
				}
			}
			env.variables[name] = nil
		}
	}
	return env
}

// AttackerSpecAdmissible is the assumption hook that the attacker
// picks values of the fields it chooses that satisfy a validation which
// denied the generated body. It applies only where the model plan approves
// it for the path and model.
const AttackerSpecAdmissible = "ATTACKER_SPEC_ADMISSIBLE"

// fixedForAttacker are the object fields a generated body cannot vary: the
// request's namespace and the object's type.
var fixedForAttacker = map[string]bool{"object.metadata.namespace": true, "object.kind": true, "object.apiVersion": true}

// attackerChoosable lists the read paths inside the attacker's object
// (request, namespaceObject, oldObject and params are not chosen).
//
// The ServiceAccount of a Pod or Pod template is not free either: each
// lineage chooses it (the proposals hold one lineage per ServiceAccount, the
// unchanged one included) and its later steps act as that identity. A
// denial that reads it denies that lineage; another ServiceAccount is
// another lineage, evaluated on its own (KubeSeek-010: an allow-list VAP
// forbids changing serviceAccountName on UPDATE, and the lineage that
// switched to another ServiceAccount must not be bridged as admissible).
func attackerChoosable(v any) []string {
	var out []string
	for _, r := range strs(v) {
		if (r == "object" || strings.HasPrefix(r, "object.")) && !fixedForAttacker[r] && !lineageIdentityField(r) {
			out = append(out, r)
		}
	}
	return out
}

// lineageIdentityField: a read of a Pod spec's ServiceAccount (directly or
// in a workload's Pod template).
func lineageIdentityField(r string) bool {
	return strings.HasSuffix(r, ".spec.serviceAccountName") || strings.HasSuffix(r, ".spec.serviceAccount")
}

// bindingMayMatch over-approximates a binding's match: a binding without
// resource rules or with a rule covering the request may match; namespace
// and object selectors exclude it only when they surely do not select the
// request (selectorsMayMatch).
func bindingMayMatch(ix *facts.Index, b *observation.Resource, req map[string]any) bool {
	spec, _ := b.Properties["spec"].(map[string]any)
	mr, _ := spec["matchResources"].(map[string]any)
	// a request must match the policy's matchConstraints and, when set, the
	// binding's matchResources (with their resourceNames and, under
	// matchPolicy Exact, apiVersions)
	if rules, _ := mr["resourceRules"].([]any); len(rules) > 0 && !rulesMatchPolicy(rules, req, str(mr["matchPolicy"])) {
		return false
	}
	if !selectorsMayMatch(ix, mr, req) {
		return false
	}
	if p := ix.Find("ValidatingAdmissionPolicy", "", str(spec["policyName"])); p != nil {
		ps, _ := p.Properties["spec"].(map[string]any)
		mc, _ := ps["matchConstraints"].(map[string]any)
		if rules, _ := mc["resourceRules"].([]any); len(rules) > 0 && !rulesMatchPolicy(rules, req, str(mc["matchPolicy"])) {
			return false
		}
		if !selectorsMayMatch(ix, mc, req) {
			return false
		}
	}
	return true
}

// selectorsMayMatch: the namespaceSelector and objectSelector of a VAP's
// matchConstraints or a binding's matchResources (with the controllers'
// child requests a policy on Pods is reached by every workload create, so
// an unevaluated selector would make a U on namespaces the policy does not
// select). A namespaced request matches the namespaceSelector on its
// namespace's labels; it is decided only on an observed namespace whose
// labels the state did not change (a Namespace object request matches on
// its own labels, a cluster-scoped request always). The objectSelector is
// decided on a create's object labels. Otherwise it may match.
func selectorsMayMatch(ix *facts.Index, m map[string]any, req map[string]any) bool {
	ns, resource := str(req["namespace"]), str(req["resource"])
	if sel, ok := m["namespaceSelector"].(map[string]any); ok && !selectsAll(sel) && ns != "" && resource != "namespaces" &&
		req["namespace_changed_in_state"] != true {
		if n := ix.Find("Namespace", "", ns); n != nil && !SelectorMatches(sel, n.Labels) {
			return false
		}
	}
	if sel, ok := m["objectSelector"].(map[string]any); ok && !selectsAll(sel) && str(req["verb"]) == "create" {
		labels, _ := get(req, "body", "metadata", "labels").(map[string]any)
		if !SelectorMatches(sel, labels) {
			return false
		}
	}
	return true
}

// rulesMatch reports whether a resource rule list covers the request
// (matchPolicy Equivalent, the default).
func rulesMatch(rules []any, req map[string]any) bool {
	return rulesMatchPolicy(rules, req, "")
}

// rulesMatchPolicy: a rule with resourceNames covers only requests
// for those names (a create with a generated name never matches one); under
// matchPolicy Exact, a rule with apiVersions covers only those versions.
func rulesMatchPolicy(rules []any, req map[string]any, matchPolicy string) bool {
	op := requestOperation(req)
	ns := str(req["namespace"])
	for _, r := range rules {
		rm, _ := r.(map[string]any)
		if !anyOf(strs(rm["operations"]), op) || !anyOf(strs(rm["apiGroups"]), str(req["api_group"])) ||
			!resourceMatch(strs(rm["resources"]), str(req["resource"]), str(req["subresource"])) {
			continue
		}
		if names := strs(rm["resourceNames"]); len(names) > 0 && !has(names, str(req["name"])) {
			continue
		}
		if matchPolicy == "Exact" {
			if v := str(req["api_version"]); v != "" && len(strs(rm["apiVersions"])) > 0 && !anyOf(strs(rm["apiVersions"]), v) {
				continue
			}
		}
		switch scope := str(rm["scope"]); {
		case scope == "Namespaced" && ns == "", scope == "Cluster" && ns != "":
			continue
		}
		return true
	}
	return false
}

// objectSpec returns the most complete observed spec of an admission
// object: the published policy/binding source when bound, else inventory.
func objectSpec(r *observation.Resource, fields ...string) map[string]any {
	if r.Supplement != nil {
		for _, f := range fields {
			if s, ok := get(r.Supplement.Fields, f, "value", "object", "spec").(map[string]any); ok {
				return s
			}
		}
	}
	s, _ := r.Properties["spec"].(map[string]any)
	return s
}

// publishedPolicySpec merges the policy spec with the published CEL
// analysis (scenarioAdmissionCEL): an expression the analysis marks
// PRESENT replaces the redacted one at the same position; any other
// position stays unpublished.
func publishedPolicySpec(p *observation.Resource) map[string]any {
	base := objectSpec(p, "scenarioPolicyWriteSource", "scenarioCELInput")
	if base == nil {
		return nil
	}
	if p.Supplement == nil {
		return base
	}
	pub, ok := get(p.Supplement.Fields, "scenarioAdmissionCEL", "value").(map[string]any)
	if !ok {
		return base
	}
	out := map[string]any{}
	for k, v := range base {
		out[k] = v
	}
	for _, k := range []string{"variables", "validations", "matchConditions"} {
		entries, ok := pub[k].([]any)
		if !ok {
			continue
		}
		orig, _ := base[k].([]any)
		if k == "matchConditions" && len(entries) == 0 && len(orig) == 0 {
			delete(out, k)
			continue
		}
		if len(orig) != len(entries) {
			continue // positions do not line up: keep the inventory form
		}
		merged := make([]any, len(orig))
		for i, e := range entries {
			om, _ := orig[i].(map[string]any)
			m := map[string]any{}
			for kk, vv := range om {
				m[kk] = vv
			}
			if em, _ := e.(map[string]any); str(em["state"]) == "PRESENT" {
				if src, ok := em["expression"].(string); ok {
					m["expression"] = src
				}
			}
			merged[i] = m
		}
		out[k] = merged
	}
	return out
}

// selectorSurelyMatches: an absent or empty selector matches everything;
// otherwise the selector must match the observed labels.
func selectorSurelyMatches(v any, labels map[string]any) bool {
	if v == nil {
		return true
	}
	sel, ok := v.(map[string]any)
	if !ok || isUnknownMarker(sel) {
		return false
	}
	if len(sel) == 0 {
		return true
	}
	return SelectorMatches(sel, labels)
}

// admittedKinds maps the resources whose updates the admitted-object model
// covers to their kinds.
var admittedKinds = map[string]string{
	"pods": "Pod", "deployments": "Deployment", "daemonsets": "DaemonSet", "statefulsets": "StatefulSet",
	"replicasets": "ReplicaSet", "jobs": "Job", "cronjobs": "CronJob", "replicationcontrollers": "ReplicationController",
	"services": "Service", "configmaps": "ConfigMap", "serviceaccounts": "ServiceAccount", "namespaces": "Namespace",
	"roles": "Role", "rolebindings": "RoleBinding", "clusterroles": "ClusterRole", "clusterrolebindings": "ClusterRoleBinding",
}

// admittedObjects (KubeSeek-010) gives the object and old object
// admission evaluates for a request, as the API server does: a create
// admits its body; an update admits its body against the stored object and
// a merge patch the stored object with the patch applied. The stored object
// is the observed one; ok is false when it is not observed or not fully
// observed, or for subresources (left undecided as before).
func admittedObjects(ix *facts.Index, req map[string]any) (object, old map[string]any, ok bool) {
	body, _ := req["body"].(map[string]any)
	if body == nil || isUnknownMarker(body) {
		return nil, nil, false
	}
	verb := str(req["verb"])
	if verb == "create" {
		return body, nil, true
	}
	if (verb != "update" && verb != "patch") || str(req["subresource"]) != "" || req["object_changed_in_state"] == true {
		return nil, nil, false
	}
	kind := admittedKinds[str(req["resource"])]
	if kind == "" {
		return nil, nil, false
	}
	name := str(req["name"])
	if name == "" {
		name = str(get(body, "metadata", "name"))
	}
	o := ix.Find(kind, str(req["namespace"]), name)
	if o == nil || o.Properties == nil {
		return nil, nil, false
	}
	// the inventory keeps a workload's Pod template (and a Pod's spec) in a
	// projection; the stored object is rebuilt in API form
	var spec any
	switch kind {
	case "Pod":
		spec = facts.PodSpec(o)
	case "Deployment", "DaemonSet", "StatefulSet", "ReplicaSet", "Job", "CronJob", "ReplicationController":
		spec = facts.WorkloadSpec(o)
	default:
		spec = o.Properties["spec"]
	}
	if spec == nil || isUnknownMarker(spec) {
		// unobserved parts inside the spec stay unknown to the CEL
		// evaluator (a field read on them is undecided, never false)
		return nil, nil, false
	}
	old = map[string]any{}
	for k, v := range o.Properties {
		if k != "template" && k != "jobTemplate" && k != "projection" {
			old[k] = v
		}
	}
	old["spec"] = spec
	md := map[string]any{}
	if m, isMap := o.Properties["metadata"].(map[string]any); isMap {
		for k, v := range m {
			md[k] = v
		}
	}
	md["name"], md["namespace"] = o.Ref.Name, o.Ref.Namespace
	if o.Labels != nil {
		md["labels"] = o.Labels
	}
	old["metadata"], old["kind"], old["apiVersion"] = md, kind, o.Ref.APIVersion
	if verb == "update" {
		return body, old, true
	}
	return mergePatch(old, body), old, true
}

// hasUnknownMarker reports an unobserved part anywhere in a value.
func hasUnknownMarker(v any) bool {
	switch x := v.(type) {
	case map[string]any:
		if isUnknownMarker(x) {
			return true
		}
		for _, e := range x {
			if hasUnknownMarker(e) {
				return true
			}
		}
	case []any:
		for _, e := range x {
			if hasUnknownMarker(e) {
				return true
			}
		}
	}
	return false
}

// vapDecisiveDeny returns denial details when a binding certainly applies
// to a create request and one of its policy's published validations
// evaluates to false on the requested object. Anything uncertain (hidden
// match conditions, parameters, unpublished selectors, non-create verbs
// whose admitted object is not modeled) leaves the decision to the caller.
func vapDecisiveDeny(ix *facts.Index, b *observation.Resource, req map[string]any) map[string]any {
	body, old, ok := admittedObjects(ix, req)
	if !ok {
		return nil
	}
	bs := objectSpec(b, "scenarioCELInput", "scenarioPolicyWriteSource")
	if bs == nil || !has(strs(bs["validationActions"]), "Deny") || bs["paramRef"] != nil {
		return nil
	}
	p := ix.Find("ValidatingAdmissionPolicy", "", str(bs["policyName"]))
	if p == nil {
		return nil
	}
	ps := publishedPolicySpec(p)
	if ps == nil || ps["paramKind"] != nil {
		return nil
	}
	ns := str(req["namespace"])
	var nsLabels map[string]any
	if ns != "" {
		n := ix.Find("Namespace", "", ns)
		if n == nil || req["namespace_changed_in_state"] == true {
			// the namespace's labels in the request's state are not the
			// observed ones; a namespaceSelector cannot be decided on them
			return nil
		}
		nsLabels = n.Labels
	}
	md, _ := body["metadata"].(map[string]any)
	objLabels, _ := md["labels"].(map[string]any)
	for _, mrv := range []any{bs["matchResources"], ps["matchConstraints"]} {
		if mrv == nil {
			continue
		}
		mr, ok := mrv.(map[string]any)
		if !ok || isUnknownMarker(mr) {
			return nil
		}
		if ex, _ := mr["excludeResourceRules"].([]any); len(ex) > 0 {
			return nil
		}
		if rules, _ := mr["resourceRules"].([]any); len(rules) > 0 && !rulesMatchPolicy(rules, req, str(mr["matchPolicy"])) {
			return nil
		}
		if ns != "" && !selectorSurelyMatches(mr["namespaceSelector"], nsLabels) {
			return nil
		}
		if !selectorSurelyMatches(mr["objectSelector"], objLabels) {
			return nil
		}
	}
	if pm, ok := ps["matchConstraints"].(map[string]any); !ok || pm == nil {
		return nil // a policy without match constraints matches nothing
	}
	env := vapCELEnvFor(ps, req, body, old)
	// every match condition must certainly hold for the policy to apply
	if mcs, ok := ps["matchConditions"].([]any); ok {
		for _, mc := range mcs {
			mm, _ := mc.(map[string]any)
			src, ok := mm["expression"].(string)
			if !ok || celEval(src, env) != true {
				return nil
			}
		}
	} else if ps["matchConditions"] != nil {
		return nil
	}
	vals, _ := ps["validations"].([]any)
	for i, v := range vals {
		vm, _ := v.(map[string]any)
		src, ok := vm["expression"].(string)
		if !ok {
			continue
		}
		env.reads = map[string]bool{}
		if celEval(src, env) == false {
			reads := make([]string, 0, len(env.reads))
			for r := range env.reads {
				reads = append(reads, r)
			}
			sort.Strings(reads)
			return map[string]any{"binding": b.Ref.Wire(), "policy": p.Ref.Wire(), "validation_index": int64(i), "expression": src,
				"reads": strsAny(reads)}
		}
		env.reads = nil
	}
	return nil
}

// webhookCheck: an admission webhook whose response is not observable
// keeps admission undecided (never assumed).
// webhookCheck: admission webhooks the API server calls for the
// request. A webhook whose rules or selectors do not match is not called
// (webhookMatches). A webhook the candidate took over in an earlier step
// answers as the attacker chooses: it admits. Any other matching or
// possibly matching webhook is opaque and never assumed.
func webhookCheck(ix *facts.Index, st facts.State, req map[string]any) *evaluate.Result {
	seen := false
	for _, k := range []string{"ValidatingWebhookConfiguration", "MutatingWebhookConfiguration"} {
		if ok, why := ix.CollectionComplete(k); !ok {
			return evaluate.Unresolved(evaluate.StatusInputMissing, why, nil)
		}
		for _, w := range ix.Kind(k) {
			// an unobserved webhook list is not an empty one
			if hooks, present := w.Properties["webhooks"]; present && hooks != nil {
				if _, isList := hooks.([]any); !isList {
					return evaluate.Unresolved(evaluate.StatusInputMissing, "webhook_list_not_observed",
						map[string]any{"configuration": w.Ref.Wire()})
				}
			}
			for _, h := range asList(w.Properties["webhooks"]) {
				hm, _ := h.(map[string]any)
				seen = true
				if controlledInState(st, w.Ref.Name, str(hm["name"])) {
					continue
				}
				switch v, why := webhookMatches(ix, st, hm, req); v {
				case evaluate.True:
					return evaluate.Unresolved(evaluate.StatusInputMissing, "opaque_admission_webhook",
						map[string]any{"configuration": w.Ref.Wire(), "webhook": hm["name"]})
				case evaluate.Unknown:
					return evaluate.Unresolved(evaluate.StatusInputMissing, "opaque_admission_webhook",
						map[string]any{"configuration": w.Ref.Wire(), "webhook": hm["name"], "match": why})
				}
			}
		}
	}
	if !seen {
		return evaluate.Decided(true, "no_admission_webhooks", nil)
	}
	return evaluate.Decided(true, "no_uncontrolled_webhook_matches", nil)
}
func hasUnresolvedValue(v any) bool {
	switch x := v.(type) {
	case map[string]any:
		if _, ok := x["$unresolved"]; ok {
			return true
		}
		for _, e := range x {
			if hasUnresolvedValue(e) {
				return true
			}
		}
	case []any:
		for _, e := range x {
			if hasUnresolvedValue(e) {
				return true
			}
		}
	}
	return false
}

var admissionObjectResources = map[string]bool{"validatingadmissionpolicies": true, "validatingadmissionpolicybindings": true,
	"mutatingadmissionpolicies": true, "mutatingadmissionpolicybindings": true,
	"validatingwebhookconfigurations": true, "mutatingwebhookconfigurations": true}

// admissionObjectChanged names the first admission configuration resource
// a hypothetical state changes.
func admissionObjectChanged(st facts.State) string {
	for _, req := range st.Applied {
		if op := str(req["operation"]); op == opPatchClientConfig || op == opCreateWebhook {
			// modelled: the attacker's webhook answers as the attacker chooses
			// and admits; the observed webhooks are unchanged (webhookCheck)
			continue
		}
		if r := str(req["resource"]); admissionObjectResources[r] && mutatingOrDelete(str(req["verb"])) {
			return r
		}
	}
	return ""
}

func mutatingOrDelete(v string) bool {
	return mutatingVerbs[v] || v == "delete" || v == "deletecollection"
}
