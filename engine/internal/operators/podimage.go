package operators

import (
	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
)

func init() {
	Register("pod.image_field_mutable", podImageFieldMutable)
	Register("admission.image_request_allowed", imageRequestAllowed)
	Register("pod.same_uid_image_execution", sameUIDImageExecution)
}

const mirrorAnnotation = "kubernetes.io/config.mirror"

func containerImagePod(env Env, args map[string]any) (*observation.Resource, string, *evaluate.Result) {
	ref, _ := get(args, "proposal", "targets", "pod").(map[string]any)
	name := str(get(args, "proposal", "container"))
	if ref == nil || name == "" {
		return nil, "", evaluate.Unresolved(evaluate.StatusInputMissing, "image_target_unresolved", nil)
	}
	p := facts.IndexOf(ctxOf(env)).Find("Pod", str(ref["namespace"]), str(ref["name"]))
	if p == nil || (str(ref["uid"]) != "" && p.Ref.UID != str(ref["uid"])) {
		return nil, "", evaluate.Decided(false, "pod_not_observed", nil)
	}
	return p, name, nil
}

// podImageFieldMutable: Kubernetes allows updating the image of a
// Pod's regular and init containers (not ephemeral ones); the path targets
// a regular container (an init container that already ran is not rerun).
// The Pod must not be terminating.
func podImageFieldMutable(env Env, args map[string]any) *evaluate.Result {
	p, name, r := containerImagePod(env, args)
	if r != nil {
		return r
	}
	spec := facts.PodSpec(p)
	if spec == nil || isUnknownMarker(spec) {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "pod_spec_not_observed", nil)
	}
	found := false
	for _, c := range asList(spec["containers"]) {
		if cm, _ := c.(map[string]any); str(cm["name"]) == name {
			found = true
		}
	}
	if !found {
		return evaluate.Decided(false, "not_a_regular_container", map[string]any{"container": name})
	}
	if facts.PodTerminating(p) {
		return evaluate.Decided(false, "pod_terminating", nil)
	}
	return evaluate.Decided(true, "container_image_field_mutable", map[string]any{"container": name})
}

// imageRequestAllowed: the image update is admitted. Pod Security
// does not re-evaluate a Pod update that changes only images. Validating
// policies and webhooks apply to the UPDATE; an enabled
// ImagePolicyWebhook plugin is opaque (U). Pulling and starting the
// attacker image on the node is not observable: only the path's
// STANDARD_IMAGE_DELIVERY scope gate bridges it.
func imageRequestAllowed(env Env, args map[string]any) *evaluate.Result {
	pod, _ := get(args, "proposal", "bodies", "patched_pod").(map[string]any)
	if pod == nil {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "patched_pod_unresolved", nil)
	}
	verb := str(get(args, "proposal", "pod_verb"))
	oc := ctxOf(env)
	ix := facts.IndexOf(oc)
	st, _ := args["before_state"].(facts.State)
	req := map[string]any{"verb": verb, "api_group": "", "api_version": "v1", "resource": "pods", "subresource": "",
		"namespace": str(get(pod, "metadata", "namespace")), "name": str(get(pod, "metadata", "name")), "body": pod}
	ops := []evaluate.Lazy{
		{Eval: func() *evaluate.Result {
			if changed := admissionObjectChanged(st); changed != "" {
				return evaluate.Unresolved(evaluate.StatusInputMissing, "admission_configuration_changed_in_state:"+changed, nil)
			}
			return evaluate.Decided(true, "admission_configuration_as_observed", nil)
		}},
		{Eval: func() *evaluate.Result { return vapCheck(env, ix, req) }},
		{Eval: func() *evaluate.Result { return webhookCheck(ix, st, req) }},
		{Eval: func() *evaluate.Result {
			return withAdmissionPlugin(env, oc, "ImagePolicyWebhook", false, func(ps pluginState) *evaluate.Result {
				switch {
				case !ps.known:
					return evaluate.Unresolved(evaluate.StatusInputMissing, "image_policy_plugin_state_not_observed:"+ps.why, nil)
				case ps.on:
					return evaluate.Unresolved(evaluate.StatusInputMissing, "opaque_image_policy_webhook", nil)
				}
				return evaluate.Decided(true, "no_image_policy_webhook", nil)
			})
		}},
		{Eval: func() *evaluate.Result {
			if gate(env, "STANDARD_IMAGE_DELIVERY") {
				r := evaluate.Decided(true, "standard_image_delivery", map[string]any{"basis": "SCOPE_GATE"})
				r.Assumptions = []string{"STANDARD_IMAGE_DELIVERY"}
				return r
			}
			return evaluate.Unresolved(evaluate.StatusInputMissing, "image_pull_not_observed", nil)
		}},
	}
	r := evaluate.All(ops)
	if r.Value == evaluate.True {
		r.Reason = "image_update_admitted"
	}
	return r
}

// sameUIDImageExecution: the kubelet sees the container spec change
// and restarts the container with the new image inside the same Pod (same
// UID, identity, volumes). It does not for a mirror Pod (the kubelet runs
// the static manifest, not the API object), a Pod that finished or is
// terminating, or a node that is not Ready. A container whose run state is
// not observed leaves it undecided.
func sameUIDImageExecution(env Env, args map[string]any) *evaluate.Result {
	p, name, r := containerImagePod(env, args)
	if r != nil {
		return r
	}
	if get(p.Properties, "metadata", "annotations", mirrorAnnotation) != nil || ownedByNode(p) {
		return evaluate.Decided(false, "mirror_pod_spec_not_applied_by_kubelet", nil)
	}
	switch str(get(facts.PodStatus(p), "phase")) {
	case "Succeeded", "Failed":
		return evaluate.Decided(false, "pod_finished", nil)
	}
	if facts.PodTerminating(p) {
		return evaluate.Decided(false, "pod_terminating", nil)
	}
	node := facts.IndexOf(ctxOf(env)).Find("Node", "", str(facts.PodSpec(p)["nodeName"]))
	if node == nil {
		return evaluate.Unresolved(evaluate.StatusInputMissing, "pod_node_not_observed", nil)
	}
	st, _ := get(node.Properties, "status").(map[string]any)
	switch readyCondition(st) {
	case evaluate.False:
		return evaluate.Decided(false, "node_not_ready", nil)
	case evaluate.Unknown:
		// Ready=Unknown (the node stopped reporting) or not observed:
		// the kubelet may not act on the change
		return evaluate.Unresolved(evaluate.StatusInputMissing, "node_ready_unknown", nil)
	}
	switch facts.ContainerRunState(p, name) {
	case facts.RunRunning:
		return evaluate.Decided(true, "kubelet_restarts_container_with_new_image", map[string]any{"pod": p.Ref.Wire(), "container": name})
	case facts.RunNotRunning:
		return evaluate.Unresolved(evaluate.StatusInputMissing, "container_not_running_restart_policy_not_modelled", nil)
	}
	return evaluate.Unresolved(evaluate.StatusInputMissing, "execution_run_state_not_observed", nil)
}

// ownedByNode: a mirror Pod's controller owner reference is its Node.
func ownedByNode(p *observation.Resource) bool {
	for _, o := range asList(p.Row["owner_references"]) {
		if om, _ := o.(map[string]any); str(om["kind"]) == "Node" {
			return true
		}
	}
	return false
}
