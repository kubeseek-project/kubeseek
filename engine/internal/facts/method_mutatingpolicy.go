package facts

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

// ControllerIdentity is the API identity a kube-controller-manager
// controller sends requests with: its own ServiceAccount in kube-system when
// --use-service-account-credentials is true, otherwise the
// kube-controller-manager's identity. nil when the option is not observed.
func ControllerIdentity(env *Env, controller string) map[string]any {
	opts, ok, _ := OptionsOf(env.Ctx, ControllerManager)
	if !ok {
		return nil
	}
	cid := env.Ctx.Snapshot.ClusterID
	useSA := false
	switch opts.State("use-service-account-credentials") {
	case "PRESENT":
		v := opts.Options["use-service-account-credentials"]
		useSA = v == true || strOf(v) == "true"
	case "ABSENT_IN_API":
	default:
		return nil
	}
	auth := map[string]any{"kind": "CONTROLLER_CREDENTIALS", "state": "STANDARD", "controller": controller}
	if useSA {
		sa := env.Index.Find("ServiceAccount", "kube-system", controller)
		return ServiceAccountIdentity(cid, "kube-system", controller, sa, auth)
	}
	return map[string]any{"kind": "User", "resource_ref": map[string]any{"cluster_id": cid, "apiVersion": "rbac.authorization.k8s.io/v1",
		"kind": "User", "namespace": "", "name": "system:kube-controller-manager", "uid": ""},
		"username": "system:kube-controller-manager", "groups": []any{"system:authenticated"}, "authentication": auth}
}

// mutatingPolicyRequests: mutate a later Pod create request with a
// MutatingAdmissionPolicy. The intercepted requests are the workload
// controllers' Pod creates; the requester is the controller's
// identity (ControllerIdentity). For the operator and source, one candidate
// per intercepted request and
//   - new_binding: a new policy (matchConstraints: Pod CREATE in the
//     request's namespace) and a new binding naming it;
//   - active_policy: per observed policy an observed binding already names
//     (binding.spec.policyName), policy_verb patch|update replacing its
//     mutations and constraints; the binding stays as observed.
//
// The mutation adds the injected container (ApplyConfiguration merges
// containers by name). bodies carries policy, binding, the intercepted Pod
// and the mutated Pod.
func mutatingPolicyRequests(env *Env) Result {
	variant := strOf(env.Hints["variant"])
	op, _ := env.Hints["operator_ref"].(map[string]any)
	src, _ := env.Hints["source_ref"].(map[string]any)
	if op == nil || src == nil || variant == "" {
		return Incomplete("INPUT_MISSING", "method_request_range_unbounded")
	}
	if variant != "new_binding" && variant != "active_policy" {
		return Incomplete("ENGINE_UNSUPPORTED", "method_variant_not_implemented:mutating_policy/"+variant)
	}
	cid := env.Ctx.Snapshot.ClusterID
	reqs := controllerPodRequests(env)
	type policyTarget struct {
		name    string
		binding map[string]any
		ref     map[string]any
	}
	var actives []policyTarget
	complete, reason := false, reqs.Reason // future requests are open
	if variant == "active_policy" {
		for _, k := range []string{"MutatingAdmissionPolicy", "MutatingAdmissionPolicyBinding"} {
			if ok, why := env.Index.CollectionComplete(k); !ok {
				reason = why
			}
		}
		for _, p := range env.Index.Kind("MutatingAdmissionPolicy") {
			for _, b := range env.Index.Kind("MutatingAdmissionPolicyBinding") {
				if strOf(get(b.Properties, "spec", "policyName")) == p.Ref.Name {
					actives = append(actives, policyTarget{p.Ref.Name, map[string]any{"apiVersion": b.Ref.APIVersion,
						"kind": b.Ref.Kind, "metadata": map[string]any{"name": b.Ref.Name}, "spec": get(b.Properties, "spec")}, p.Ref.Wire()})
				}
			}
		}
	}
	var rows []map[string]any
	for _, r := range reqs.Rows {
		ctl := strOf(get(r, "subject", "controller"))
		requester := ControllerIdentity(env, ctl)
		if requester == nil {
			requester = map[string]any{"$unresolved": "controller_identity_not_observed:" + ctl}
		}
		ns := strOf(r["namespace"])
		pod, _ := r["body"].(map[string]any)
		podRef := map[string]any{"cluster_id": cid, "apiVersion": "v1", "kind": "Pod", "namespace": ns,
			"name": strOf(get(pod, "metadata", "generateName")), "uid": ""}
		emit := func(verb string, policy, binding map[string]any, policyRef map[string]any, bindingRef map[string]any) {
			lineage := wire.MustDigest(map[string]any{"group": "mutating_policy", "variant": variant, "operator": op, "source": src,
				"request": r["fingerprint"], "policy": policyRef, "verb": verb})
			chain := []any{map[string]any{"verb": verb, "resource": "mutatingadmissionpolicies", "name": policyRef["name"]}}
			targets := map[string]any{"mutation_policy": policyRef, "matched_pod": podRef, "workload": r["target"]}
			if bindingRef != nil {
				targets["mutation_binding"] = bindingRef
				chain = append(chain, map[string]any{"verb": "create", "resource": "mutatingadmissionpolicybindings", "name": bindingRef["name"]})
			}
			chain = append(chain, map[string]any{"verb": "create", "resource": "pods", "namespace": ns, "request": r["fingerprint"]})
			row := map[string]any{"group_id": "mutating_policy", "variant": variant, "operator_ref": op, "source_ref": src,
				"target_ref": r["target"], "candidate_lineage": lineage,
				"candidate_ref":             map[string]any{"cluster_id": cid, "kind": "MethodCandidate", "name": lineage, "group_id": "mutating_policy"},
				"request_chain_fingerprint": wire.MustDigest(chain),
				"subjects":                  map[string]any{"requesting_identity": requester},
				"targets":                   targets,
				"bodies": map[string]any{"mutation_policy": policy, "mutation_binding": binding, "matched_pod": pod,
					"mutated_pod": injectContainer(pod)},
			}
			if verb != "create" {
				row["policy_verb"] = verb
			}
			rows = append(rows, row)
		}
		apiVersion := mutatingPolicyAPIVersion(env.Ctx)
		ref := func(kind, name string) map[string]any {
			return map[string]any{"cluster_id": cid, "apiVersion": apiVersion, "kind": kind, "namespace": "", "name": name, "uid": ""}
		}
		if variant == "new_binding" {
			id := wire.MustDigest(map[string]any{"ns": ns})[:10]
			policy := mutatingPolicyObject("kubeseek-map-"+id, ns, apiVersion)
			binding := map[string]any{"apiVersion": apiVersion, "kind": "MutatingAdmissionPolicyBinding",
				"metadata": map[string]any{"name": "kubeseek-map-binding-" + id},
				"spec": map[string]any{"policyName": "kubeseek-map-" + id, "matchResources": map[string]any{
					"namespaceSelector": map[string]any{"matchLabels": map[string]any{"kubernetes.io/metadata.name": ns}}}}}
			emit("create", policy, binding, ref("MutatingAdmissionPolicy", "kubeseek-map-"+id), ref("MutatingAdmissionPolicyBinding", "kubeseek-map-binding-"+id))
			continue
		}
		for _, a := range actives {
			for _, verb := range []string{"patch", "update"} {
				emit(verb, mutatingPolicyObject(a.name, ns, apiVersion), a.binding, a.ref, nil)
			}
		}
	}
	sort.SliceStable(rows, func(i, j int) bool { return strOf(rows[i]["candidate_lineage"]) < strOf(rows[j]["candidate_lineage"]) })
	if !complete {
		return Incomplete("INPUT_MISSING", reason, rows...)
	}
	return Complete(rows...)
}

// mutatingPolicyObject is the attacker's policy: Pod CREATE in the namespace, one
// ApplyConfiguration mutation adding the injected container and its token
// volume (merged by name) with every field of injectedParts, so the
// mutated Pod equals bodies.mutated_pod and passes validation (a container
// needs an image; a volume needs a source).
func mutatingPolicyObject(name, ns, apiVersion string) map[string]any {
	c, v := injectedParts()
	expr := "Object{spec: Object.spec{containers: [" + celObject("Object.spec.containers", c) +
		"], volumes: [" + celObject("Object.spec.volumes", v) + "]}}"
	return map[string]any{"apiVersion": apiVersion, "kind": "MutatingAdmissionPolicy",
		"metadata": map[string]any{"name": name},
		"spec": map[string]any{
			"matchConstraints": map[string]any{
				"resourceRules": []any{map[string]any{"apiGroups": []any{""}, "apiVersions": []any{"v1"},
					"operations": []any{"CREATE"}, "resources": []any{"pods"}}},
				"namespaceSelector": map[string]any{"matchLabels": map[string]any{"kubernetes.io/metadata.name": ns}}},
			"failurePolicy": "Fail", "reinvocationPolicy": "Never",
			"mutations": []any{map[string]any{"patchType": "ApplyConfiguration", "applyConfiguration": map[string]any{
				"expression": expr}}},
		}}
}

// mutatingPolicyAPIVersion is the MutatingAdmissionPolicy group version the
// API server serves for its (emulated) minor version: v1alpha1 through 1.33,
// v1beta1 in 1.34–1.35, v1 from 1.36 (v1 when the version is unobserved).
func mutatingPolicyAPIVersion(oc *observation.Context) string {
	cv := apiserverVersion(oc)
	if !cv.Observed {
		return "admissionregistration.k8s.io/v1"
	}
	v := cv.Binary
	if cv.Emulation != nil {
		v = *cv.Emulation
	}
	switch {
	case v.Minor <= 33:
		return "admissionregistration.k8s.io/v1alpha1"
	case v.Minor <= 35:
		return "admissionregistration.k8s.io/v1beta1"
	}
	return "admissionregistration.k8s.io/v1"
}

// celObject renders a value as a CEL ApplyConfiguration object literal of
// the given type path (Object.spec.containers{...}); nested objects take the
// field name onto the path, lists of objects their element type.
func celObject(typePath string, m map[string]any) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+": "+celValue(typePath+"."+k, m[k]))
	}
	return typePath + "{" + strings.Join(parts, ", ") + "}"
}

func celValue(typePath string, v any) string {
	switch x := v.(type) {
	case map[string]any:
		return celObject(typePath, x)
	case []any:
		items := make([]string, len(x))
		for i, it := range x {
			items[i] = celValue(typePath, it)
		}
		return "[" + strings.Join(items, ", ") + "]"
	case string:
		return strconv.Quote(x)
	case bool:
		return strconv.FormatBool(x)
	}
	if n, ok := wire.AsInt64(v); ok {
		return strconv.FormatInt(n, 10)
	}
	return strconv.Quote(fmt.Sprint(v))
}

// injectedParts: the injected container (InjectedContainer) and its
// projected token volume.
func injectedParts() (map[string]any, map[string]any) {
	container := map[string]any{
		"name": InjectedContainer, "image": AttackerImage,
		"securityContext": map[string]any{"allowPrivilegeEscalation": false, "runAsNonRoot": true, "runAsUser": wire.NewInt(65534),
			"capabilities": map[string]any{"drop": []any{"ALL"}}, "seccompProfile": map[string]any{"type": "RuntimeDefault"}},
		"volumeMounts": []any{map[string]any{"name": InjectedContainer + "-token", "mountPath": "/var/run/secrets/kubernetes.io/serviceaccount", "readOnly": true}},
	}
	vol := TokenVolume()
	vol["name"] = InjectedContainer + "-token"
	return container, vol
}

// injectContainer returns a copy of a Pod body with the injected parts.
func injectContainer(pod map[string]any) map[string]any {
	out, _ := wire.Clone(pod).(map[string]any)
	spec, _ := out["spec"].(map[string]any)
	if spec == nil {
		return out
	}
	ctr, vol := injectedParts()
	cs, _ := spec["containers"].([]any)
	spec["containers"] = append(append([]any{}, cs...), ctr)
	vs, _ := spec["volumes"].([]any)
	spec["volumes"] = append(append([]any{}, vs...), vol)
	return out
}
