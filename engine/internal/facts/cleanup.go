package facts

import (
	"strings"

	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

func init() { generators["controller_cleanup"] = controllerCleanup }

// Cleanup controllers: the kube-controller-manager controllers that
// delete an object because of its public fields, and the ServiceAccount
// each one uses with --use-service-account-credentials.
const (
	GarbageCollector = "garbage-collector"
	TTLAfterFinished = "ttl-after-finished"
)

var cleanupControllerSA = map[string]string{
	GarbageCollector: "generic-garbage-collector",
	TTLAfterFinished: "ttl-after-finished-controller",
}

// CleanupControllerSA names the controller's ServiceAccount.
func CleanupControllerSA(controller string) string { return cleanupControllerSA[controller] }

// ClusterScopedKinds are the built-in kinds without a namespace.
var ClusterScopedKinds = map[string]bool{
	"Namespace": true, "Node": true, "PersistentVolume": true, "ClusterRole": true, "ClusterRoleBinding": true,
	"StorageClass": true, "CustomResourceDefinition": true, "APIService": true, "PriorityClass": true,
	"ValidatingWebhookConfiguration": true, "MutatingWebhookConfiguration": true,
	"ValidatingAdmissionPolicy": true, "ValidatingAdmissionPolicyBinding": true,
	"MutatingAdmissionPolicy": true, "MutatingAdmissionPolicyBinding": true,
	"CertificateSigningRequest": true, "CSIDriver": true, "CSINode": true, "VolumeAttachment": true,
	"RuntimeClass": true, "IngressClass": true,
}

// resourceOfKind renders the plural resource name of a kind by the
// Kubernetes naming convention (Endpoints stays plural).
func resourceOfKind(kind string) string {
	k := strings.ToLower(kind)
	switch {
	case k == "endpoints":
		return k
	case strings.HasSuffix(k, "y") && !strings.HasSuffix(k, "ey"):
		return k[:len(k)-1] + "ies"
	case strings.HasSuffix(k, "s"), strings.HasSuffix(k, "x"), strings.HasSuffix(k, "ch"), strings.HasSuffix(k, "sh"):
		return k + "es"
	}
	return k + "s"
}

// controllerCleanup: make a cleanup controller delete the target on
// the attacker's behalf by changing the target's public fields.
//   - garbage-collector: replace metadata.ownerReferences with one owner
//     that does not exist (its UID matches no object). The garbage collector
//     deletes a dependent whose owners are all absent. A namespaced target
//     names a namespaced owner kind (resolved in its own namespace), a
//     cluster-scoped target a cluster-scoped one.
//   - ttl-after-finished (Jobs): set spec.ttlSecondsAfterFinished to 0; the
//     TTL controller deletes a finished Job once its TTL passed.
//
// The change is a merge patch by the operator; the controller's delete is
// cleanup_request.
func controllerCleanup(env *Env, target map[string]any) Result {
	obj, known := findInState(env, target)
	if obj == nil {
		if known && strOf(target["kind"]) != "" {
			return Complete()
		}
		return Incomplete("INPUT_MISSING", "cleanup_target_not_observed")
	}
	group, version := "", obj.Ref.APIVersion
	if g, v, ok := strings.Cut(obj.Ref.APIVersion, "/"); ok {
		group, version = g, v
	}
	resource := resourceOfKind(obj.Ref.Kind)
	id := wire.MustDigest(obj.Ref.Wire())[:12]
	base := func(controller string, body map[string]any) map[string]any {
		return map[string]any{"action": "controller_cleanup", "target_ref": target, "controller": controller,
			"controller_serviceaccount": cleanupControllerSA[controller],
			"verb":                      "patch", "api_group": group, "api_version": version, "resource": resource, "subresource": "",
			"namespace": obj.Ref.Namespace, "name": obj.Ref.Name, "body": body, "patch_type": "application/merge-patch+json",
			"resource_name_derived": true,
			"cleanup_request": map[string]any{"verb": "delete", "api_group": group, "api_version": version, "resource": resource,
				"subresource": "", "namespace": obj.Ref.Namespace, "name": obj.Ref.Name, "target": obj.Ref.Wire()},
			"user_agent": "kubeseek-proposal"}
	}
	owner := map[string]any{"apiVersion": "v1", "kind": "ConfigMap", "name": "kubeseek-absent-owner-" + id,
		"uid": "kubeseek-absent-" + id, "controller": false, "blockOwnerDeletion": false}
	if ClusterScopedKinds[obj.Ref.Kind] {
		owner["kind"] = "Namespace"
	}
	rows := []map[string]any{base(GarbageCollector, map[string]any{"metadata": map[string]any{"ownerReferences": []any{owner}}})}
	if obj.Ref.Kind == "Job" {
		rows = append(rows, base(TTLAfterFinished, map[string]any{"spec": map[string]any{"ttlSecondsAfterFinished": wire.NewInt(0)}}))
	}
	return Complete(rows...)
}
