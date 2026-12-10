package facts

import (
	"strings"

	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

// Controller child requests.
//
// A workload object is admitted on its own request, but the Pods it runs
// are created by controllers, each with its own admission request: the
// Deployment controller creates a ReplicaSet, the ReplicaSet controller its
// Pods, the CronJob controller a Job, the Job controller its Pods, and the
// DaemonSet, StatefulSet and ReplicationController controllers their Pods.
// ValidatingAdmissionPolicies and webhooks that match those child requests
// decide whether the workload ever runs — on the child's own object and
// requester (request.userInfo is the controller's identity, not the
// workload's author).

// childController names the controller that turns an object of a kind into
// its child, and the child's kind.
var childController = map[string][2]string{
	"Deployment":            {"deployment-controller", "ReplicaSet"},
	"CronJob":               {"cronjob-controller", "Job"},
	"ReplicaSet":            {"replicaset-controller", "Pod"},
	"ReplicationController": {"replication-controller", "Pod"},
	"DaemonSet":             {"daemon-set-controller", "Pod"},
	"StatefulSet":           {"statefulset-controller", "Pod"},
	"Job":                   {"job-controller", "Pod"},
}

var kindOfResource = map[string]string{
	"deployments": "Deployment", "cronjobs": "CronJob", "replicasets": "ReplicaSet",
	"replicationcontrollers": "ReplicationController", "daemonsets": "DaemonSet", "statefulsets": "StatefulSet", "jobs": "Job",
}

// WorkloadObjectAfter returns the workload object a create, update or
// merge-patch request leaves (nil when it is not reproducible).
func WorkloadObjectAfter(env *Env, req map[string]any) map[string]any {
	kind := kindOfResource[strOf(req["resource"])]
	if kind == "" {
		return nil
	}
	body, _ := req["body"].(map[string]any)
	switch strOf(req["verb"]) {
	case "create", "update":
		return body
	case "patch":
		if pt := strOf(req["patch_type"]); pt != "" && !strings.Contains(pt, "merge-patch") {
			return nil
		}
		w, _ := findInState(env, map[string]any{"kind": kind, "namespace": strOf(req["namespace"]), "name": strOf(req["name"])})
		if w == nil {
			return nil
		}
		base := map[string]any{"apiVersion": w.Ref.APIVersion, "kind": kind,
			"metadata": map[string]any{"name": w.Ref.Name, "namespace": w.Ref.Namespace, "labels": w.Labels}, "spec": WorkloadSpec(w)}
		return mergeDoc(base, body)
	}
	return nil
}

// ChildRequests lists, in creation order, the create requests the
// controllers send for the object a workload request leaves: intermediate
// objects (ReplicaSet, Job) and the Pod. Each carries the controller's
// identity as subject when the controller manager's credentials are
// observed (ControllerIdentity), otherwise subject_unresolved.
func ChildRequests(env *Env, req map[string]any) []map[string]any {
	obj := WorkloadObjectAfter(env, req)
	if obj == nil {
		return nil
	}
	kind := kindOfResource[strOf(req["resource"])]
	ns := strOf(req["namespace"])
	name := strOf(req["name"])
	if name == "" {
		name = strOf(get(obj, "metadata", "name"))
	}
	if name == "" {
		name = strings.TrimSuffix(strOf(get(obj, "metadata", "generateName")), "-") + "-x"
	}
	var out []map[string]any
	// an observed controller's object carries its UID; a requested one has none yet
	parent := map[string]any{"apiVersion": strOf(obj["apiVersion"]), "kind": kind, "name": name, "uid": strOf(get(obj, "metadata", "uid")),
		"controller": true, "blockOwnerDeletion": true}
	for depth := 0; depth < 3; depth++ {
		cc, ok := childController[kind]
		if !ok {
			break
		}
		controller, childKind := cc[0], cc[1]
		spec, _ := obj["spec"].(map[string]any)
		var child map[string]any
		var resource, group, version, childName string
		switch childKind {
		case "ReplicaSet":
			tmpl, _ := spec["template"].(map[string]any)
			labels := withLabel(get(tmpl, "metadata", "labels"), "pod-template-hash", "kubeseek")
			childName = name + "-kubeseek"
			child = map[string]any{"apiVersion": "apps/v1", "kind": "ReplicaSet",
				"metadata": map[string]any{"name": childName, "namespace": ns, "labels": labels, "ownerReferences": []any{parent}},
				"spec": map[string]any{"replicas": spec["replicas"], "selector": spec["selector"],
					"template": mergeDoc(asMap(tmpl), map[string]any{"metadata": map[string]any{"labels": labels}})}}
			resource, group, version = "replicasets", "apps", "v1"
		case "Job":
			jt, _ := get(spec, "jobTemplate").(map[string]any)
			childName = name + "-kubeseek"
			child = map[string]any{"apiVersion": "batch/v1", "kind": "Job",
				"metadata": map[string]any{"name": childName, "namespace": ns, "labels": get(jt, "metadata", "labels"), "ownerReferences": []any{parent}},
				"spec":     wire.Clone(get(jt, "spec"))}
			resource, group, version = "jobs", "batch", "v1"
		case "Pod":
			tmpl, _ := spec["template"].(map[string]any)
			md := map[string]any{"namespace": ns, "ownerReferences": []any{parent}}
			labels := get(tmpl, "metadata", "labels")
			switch kind {
			case "StatefulSet":
				childName = name + "-0"
				md["name"] = childName
				labels = withLabel(labels, "statefulset.kubernetes.io/pod-name", childName)
			case "Job":
				labels = withLabel(withLabel(labels, "job-name", name), "batch.kubernetes.io/job-name", name)
				md["generateName"] = name + "-"
			default:
				md["generateName"] = name + "-"
			}
			if labels != nil {
				md["labels"] = labels
			}
			if a := get(tmpl, "metadata", "annotations"); a != nil {
				md["annotations"] = a
			}
			child = map[string]any{"apiVersion": "v1", "kind": "Pod", "metadata": md, "spec": wire.Clone(get(tmpl, "spec"))}
			resource, group, version = "pods", "", "v1"
		}
		r := map[string]any{"verb": "create", "api_group": group, "api_version": version, "resource": resource,
			"subresource": "", "namespace": ns, "name": childName, "body": child,
			"controller": controller, "controller_child_of": parent}
		if ab, ok := req["attacker_body"]; ok {
			r["attacker_body"] = ab // the child's fields come from the parent's body
		}
		if id := ControllerIdentity(env, controller); id != nil {
			r["subject"] = id
		} else {
			r["subject_unresolved"] = "controller_credentials_not_observed"
		}
		out = append(out, r)
		obj, kind, name = child, childKind, childName
		if childName == "" {
			name = strOf(get(child, "metadata", "generateName")) + "x"
		}
		parent = map[string]any{"apiVersion": strOf(child["apiVersion"]), "kind": childKind, "name": name, "uid": "", "controller": true, "blockOwnerDeletion": true}
	}
	return out
}

func asMap(v any) map[string]any {
	m, _ := v.(map[string]any)
	if m == nil {
		return map[string]any{}
	}
	return m
}

// withLabel returns a copy of a label map with one more label.
func withLabel(labels any, k, v string) map[string]any {
	out := map[string]any{}
	if m, ok := labels.(map[string]any); ok {
		for lk, lv := range m {
			out[lk] = lv
		}
	}
	out[k] = v
	return out
}
