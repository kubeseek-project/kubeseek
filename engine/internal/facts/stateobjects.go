package facts

import (
	"github.com/kubeseek-project/kubeseek/contracts/observation"
)

// Objects of a hypothetical state.
//
// The action proposal generators name their targets by reference. A target
// may be an object an earlier step of the same lineage created: a Pod a
// created workload runs (facts.execution_candidates), or an object a create
// request made (a Role, a RoleBinding, a ServiceAccount, a workload). Looking
// such a reference up in the observed inventory alone finds nothing, and with
// a complete Pod collection the proposal domain would be an empty complete
// result: a false F for every chain that acts on what it created.
//
// stateObjects renders the created objects of a state as inventory rows
// (no UID, properties from the request body); findInState looks a reference
// up in the observed inventory first and then among them.

// createdKinds maps the resources of create requests to the kinds whose
// objects the generators look up (workloads become Pods through
// facts.execution_candidates; the workload objects themselves are listed
// too).
var createdKinds = map[string]string{
	"roles": "Role", "clusterroles": "ClusterRole", "rolebindings": "RoleBinding", "clusterrolebindings": "ClusterRoleBinding",
	"serviceaccounts": "ServiceAccount", "secrets": "Secret", "configmaps": "ConfigMap", "services": "Service",
	"namespaces": "Namespace", "events": "Event",
	"persistentvolumeclaims": "PersistentVolumeClaim", "persistentvolumes": "PersistentVolume",
	"pods": "Pod", "deployments": "Deployment", "daemonsets": "DaemonSet", "statefulsets": "StatefulSet",
	"replicasets": "ReplicaSet", "jobs": "Job", "cronjobs": "CronJob", "replicationcontrollers": "ReplicationController",
	"mutatingwebhookconfigurations": "MutatingWebhookConfiguration", "validatingwebhookconfigurations": "ValidatingWebhookConfiguration",
}

// stateObjects lists the objects the requests of a hypothetical state
// created, and the Pods the created workloads run. The second result is
// false when the state holds requests the producers cannot reproduce
// (HypotheticalModeled): the list may then miss objects.
func stateObjects(env *Env) ([]*observation.Resource, bool) {
	if !env.State.Hypothetical {
		return nil, true
	}
	ok, _ := HypotheticalModeled(env)
	cid := env.Ctx.Snapshot.ClusterID
	var out []*observation.Resource
	for _, req := range env.State.Applied {
		if strOf(req["verb"]) != "create" || strOf(req["subresource"]) != "" {
			continue
		}
		kind, known := createdKinds[strOf(req["resource"])]
		if !known || kind == "Pod" || hasUnresolved(req) {
			continue // created Pods are listed below, placed on their nodes
		}
		body, _ := req["body"].(map[string]any)
		name := strOf(req["name"])
		if name == "" {
			name = strOf(get(body, "metadata", "name"))
		}
		if name == "" {
			continue // a generated name: the object is reachable only by its request
		}
		ns := strOf(req["namespace"])
		if kind == "Namespace" {
			ns = ""
		}
		props := map[string]any{}
		for k, v := range body {
			if k != "metadata" && k != "apiVersion" && k != "kind" {
				props[k] = v
			}
		}
		labels, _ := get(body, "metadata", "labels").(map[string]any)
		api := strOf(body["apiVersion"])
		out = append(out, &observation.Resource{
			Ref:        observation.ResourceRef{ClusterID: cid, APIVersion: api, Kind: kind, Namespace: ns, Name: name},
			Labels:     labels,
			Properties: props,
			Row:        map[string]any{"attacker_defined": true, "hypothetical": true, "request_fingerprint": req["fingerprint"]},
		})
	}
	// the Pods of created workloads (one per node a scheduler may choose)
	for _, row := range executionCandidates(env).Rows {
		ref, _ := row["pod_ref"].(map[string]any)
		if ref == nil || strOf(ref["name"]) == "" {
			continue
		}
		spec, _ := row["pod_spec"].(map[string]any)
		s := map[string]any{}
		for k, v := range spec {
			s[k] = v
		}
		if n, _ := row["node_ref"].(map[string]any); n != nil {
			s["nodeName"] = strOf(n["name"])
		}
		out = append(out, &observation.Resource{
			Ref:        observation.ResourceRef{ClusterID: cid, APIVersion: "v1", Kind: "Pod", Namespace: strOf(ref["namespace"]), Name: strOf(ref["name"])},
			Properties: map[string]any{"spec": s},
			Row:        map[string]any{"attacker_defined": true, "hypothetical": true, "request_fingerprint": row["request_fingerprint"]},
		})
	}
	return out, ok
}

// findInState locates a referenced object in the observed inventory or, in
// a hypothetical state, among the objects the state created (a created
// object has no UID; a reference with a UID names an observed object).
// known is false when the object is not found and the domain it was looked
// up in is not complete.
func findInState(env *Env, ref map[string]any) (r *observation.Resource, known bool) {
	if r := findRef(env, ref); r != nil {
		return r, true
	}
	kind, ns, name := strOf(ref["kind"]), strOf(ref["namespace"]), strOf(ref["name"])
	objs, modeled := stateObjects(env)
	if strOf(ref["uid"]) == "" {
		for _, o := range objs {
			if o.Ref.Kind == kind && o.Ref.Namespace == ns && o.Ref.Name == name {
				return o, true
			}
		}
	}
	complete, _ := env.Index.CollectionComplete(kind)
	return nil, complete && modeled
}

// FindInState is findInState for the operators.
func FindInState(env *Env, ref map[string]any) (*observation.Resource, bool) {
	return findInState(env, ref)
}

// DeletedInState reports a delete of the named object among the requests of
// the env's state. Delete requests are kept exactly in the state merge
// key (only workload creates are abstracted, their fresh names
// renamed consistently), so two merged states agree on it.
func DeletedInState(env *Env, resource, group, ns, name string) bool {
	if !env.State.Hypothetical {
		return false
	}
	for _, req := range env.State.Applied {
		if strOf(req["verb"]) == "delete" && strOf(req["resource"]) == resource && strOf(req["api_group"]) == group &&
			strOf(req["namespace"]) == ns && strOf(req["name"]) == name && strOf(req["subresource"]) == "" {
			return true
		}
	}
	return false
}

// kindInState lists the observed objects of a kind followed by those the
// state created; complete reports whether the list is the whole kind.
func kindInState(env *Env, kind string) ([]*observation.Resource, bool) {
	out := append([]*observation.Resource(nil), env.Index.Kind(kind)...)
	objs, modeled := stateObjects(env)
	for _, o := range objs {
		if o.Ref.Kind == kind {
			out = append(out, o)
		}
	}
	complete, _ := env.Index.CollectionComplete(kind)
	return out, complete && modeled
}

// namespaceInState lists the objects of a kind in one namespace, observed
// and created.
func namespaceInState(env *Env, kind, ns string) []*observation.Resource {
	out := append([]*observation.Resource(nil), env.Index.InNamespace(kind, ns)...)
	objs, _ := stateObjects(env)
	for _, o := range objs {
		if o.Ref.Kind == kind && o.Ref.Namespace == ns {
			out = append(out, o)
		}
	}
	return out
}
