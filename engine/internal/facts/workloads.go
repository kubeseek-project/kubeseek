package facts

import (
	"sort"
	"strings"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

func init() {
	Register("facts.workloads", workloads)
	Register("facts.template_consumption_candidates", templateConsumption)
	generators["modify_workload_template"] = modifyWorkloadTemplate
}

var controllerKindsByName = map[string]workloadKind{
	"Deployment": kindDeployment, "DaemonSet": kindDaemonSet, "StatefulSet": kindStatefulSet,
	"ReplicaSet": kindReplicaSet, "Job": kindJob, "CronJob": kindCronJob, "ReplicationController": kindRC,
}

// controllerIdentity is the controller that creates the pods of a kind.
var controllerIdentity = map[string]string{
	"Deployment": "replicaset-controller", "ReplicaSet": "replicaset-controller", "DaemonSet": "daemon-set-controller",
	"StatefulSet": "statefulset-controller", "Job": "job-controller", "CronJob": "job-controller",
	"ReplicationController": "replication-controller",
}

// workloads implements facts.workloads: observed pod controllers with
// their pod template and update behavior.
func workloads(env *Env) Result {
	var rows []map[string]any
	complete, reason := true, ""
	for kind := range controllerKindsByName {
		if ok, why := env.Index.CollectionComplete(kind); !ok {
			complete, reason = false, why
		}
	}
	for _, kind := range []string{"Deployment", "DaemonSet", "StatefulSet", "ReplicaSet", "Job", "CronJob", "ReplicationController"} {
		for _, r := range env.Index.Kind(kind) {
			rows = append(rows, WorkloadRow(r))
		}
	}
	if !complete {
		return Incomplete("INPUT_MISSING", reason, rows...)
	}
	return Complete(rows...)
}

// WorkloadSpec returns the observed spec of a workload: the supplement's
// public CEL input object when bound (most complete), otherwise the
// inventory projection (which keeps the pod template at top level).
func WorkloadSpec(r *observation.Resource) map[string]any {
	if r.Supplement != nil {
		if s, ok := get(r.Supplement.Fields, "scenarioCELInput", "value", "object", "spec").(map[string]any); ok {
			return s
		}
	}
	if s, ok := get(r.Properties, "spec").(map[string]any); ok {
		return s
	}
	spec := map[string]any{}
	for _, k := range []string{"template", "jobTemplate", "strategy", "updateStrategy", "paused", "schedule", "suspend", "replicas"} {
		if v, ok := r.Properties[k]; ok {
			spec[k] = v
		}
	}
	return spec
}

// WorkloadRow renders an observed workload.
func WorkloadRow(r *observation.Resource) map[string]any {
	spec := WorkloadSpec(r)
	k := controllerKindsByName[r.Ref.Kind]
	_, specObserved := get(r.Properties, "spec").(map[string]any)
	return map[string]any{
		"resource_ref": r.Ref.Wire(), "kind": r.Ref.Kind, "resource": k.Resource, "api_group": k.Group,
		"template": templateOfKind(spec, r.Ref.Kind), "paused": spec["paused"],
		"update_strategy": updateStrategy(spec, r.Ref.Kind), "labels": r.Labels, "observed": true,
		// fields that decide whether a template change replaces Pods:
		// absent fields take their API defaults only when the whole spec is
		// observed
		"replicas": spec["replicas"], "suspend": spec["suspend"],
		"partition": get(spec, "updateStrategy", "rollingUpdate", "partition"), "spec_observed": specObserved,
	}
}

func templateOfKind(spec map[string]any, kind string) any {
	if kind == "CronJob" {
		return get(spec, "jobTemplate", "spec", "template")
	}
	return get(spec, "template")
}

func updateStrategy(spec map[string]any, kind string) string {
	switch kind {
	case "Deployment":
		if s := strOf(get(spec, "strategy", "type")); s != "" {
			return s
		}
		return "RollingUpdate"
	case "DaemonSet", "StatefulSet":
		if s := strOf(get(spec, "updateStrategy", "type")); s != "" {
			return s
		}
		return "RollingUpdate"
	}
	return ""
}

// templatePatchPath returns the path of the pod template inside a kind.
func templatePatchPath(kind string) []string {
	if kind == "CronJob" {
		return []string{"spec", "jobTemplate", "spec", "template", "spec"}
	}
	return []string{"spec", "template", "spec"}
}

func nest(path []string, leaf map[string]any) map[string]any {
	out := leaf
	for i := len(path) - 1; i >= 0; i-- {
		out = map[string]any{path[i]: out}
	}
	return out
}

// secretTokenMountPath is where a template change mounts an existing Secret.
const secretTokenMountPath = "/var/run/secrets/kubeseek/secret"

// tokenSecretVariants lists, sorted, the Secrets of a namespace worth
// mounting for a token: one per ServiceAccount an observed legacy token
// Secret names, and one Secret whose type or annotation is not observed
// (every such Secret may hold any ServiceAccount's token of the namespace:
// secretTokenHolders gives them all the same holders). Secrets of another
// observed type hold no token.
func tokenSecretVariants(env *Env, ns string) []string {
	secs := append([]*observation.Resource(nil), env.Index.InNamespace("Secret", ns)...)
	sort.Slice(secs, func(i, j int) bool { return secs[i].Ref.Name < secs[j].Ref.Name })
	var out []string
	bySA := map[string]bool{}
	unknown := false
	for _, s := range secs {
		holders, state, _ := secretTokenHolders(env, ns, s.Ref.Name)
		switch {
		case len(holders) == 0:
		case state == "OBSERVED":
			if !bySA[holders[0]] {
				bySA[holders[0]] = true
				out = append(out, s.Ref.Name)
			}
		case !unknown:
			unknown = true
			out = append(out, s.Ref.Name)
		}
	}
	return out
}

// mountSecret adds a Secret volume to a pod spec and mounts it into the
// injected container.
func mountSecret(spec map[string]any, secret string) {
	vols, _ := spec["volumes"].([]any)
	spec["volumes"] = append(append([]any{}, vols...), map[string]any{"name": "kubeseek-secret",
		"secret": map[string]any{"secretName": secret}})
	cs, _ := spec["containers"].([]any)
	out := make([]any, len(cs))
	for i, c := range cs {
		cm, _ := c.(map[string]any)
		if strOf(cm["name"]) == "kubeseek-injected" {
			cc := make(map[string]any, len(cm))
			for k, v := range cm {
				cc[k] = v
			}
			mounts, _ := cm["volumeMounts"].([]any)
			cc["volumeMounts"] = append(append([]any{}, mounts...), map[string]any{"name": "kubeseek-secret",
				"mountPath": secretTokenMountPath, "readOnly": true})
			out[i] = cc
			continue
		}
		out[i] = c
	}
	spec["containers"] = out
}

// modifyWorkloadTemplate: inject an attacker container into the target's
// pod template, keeping the template's ServiceAccount (merge patch and a
// full update, so either RBAC verb can carry it).
func modifyWorkloadTemplate(env *Env, target map[string]any) Result {
	w, known := findInState(env, target)
	if w == nil {
		if known {
			return Complete()
		}
		return Incomplete("INPUT_MISSING", "workload_collection_incomplete")
	}
	k, ok := controllerKindsByName[w.Ref.Kind]
	if !ok {
		return Complete()
	}
	// the injected container mounts an explicit projected token volume, so
	// it holds the template's ServiceAccount token whatever the automount
	// settings are
	inject := map[string]any{"name": "kubeseek-injected", "image": AttackerImage,
		"volumeMounts":    []any{TokenMount()},
		"securityContext": map[string]any{"allowPrivilegeEscalation": false, "capabilities": map[string]any{"drop": []any{"ALL"}}}}
	spec := WorkloadSpec(w)
	tmplSpec, _ := get(map[string]any{"spec": spec}, templatePatchPath(w.Ref.Kind)...).(map[string]any)
	containers, _ := tmplSpec["containers"].([]any)
	newContainers := append(append([]any{}, containers...), inject)
	volumes, _ := tmplSpec["volumes"].([]any)
	newVolumes := append([]any{}, volumes...)
	for i, v := range newVolumes {
		if vm, _ := v.(map[string]any); strOf(vm["name"]) == tokenVolumeName {
			newVolumes = append(newVolumes[:i:i], newVolumes[i+1:]...)
			break
		}
	}
	newVolumes = append(newVolumes, TokenVolume())
	patch := nest(templatePatchPath(w.Ref.Kind), map[string]any{"containers": newContainers, "volumes": newVolumes})
	full := wire.Clone(map[string]any{"apiVersion": apiVersion(k), "kind": k.Kind,
		"metadata": map[string]any{"name": w.Ref.Name, "namespace": w.Ref.Namespace}, "spec": spec}).(map[string]any)
	if ts, ok := get(full, templatePatchPath(w.Ref.Kind)...).(map[string]any); ok {
		ts["containers"] = newContainers
		ts["volumes"] = newVolumes
	}
	if k.Kind == "CronJob" {
		// Whoever may patch the CronJob may also resume it; the same
		// request sets spec.suspend=false so the next scheduled Job runs the
		// changed template (a no-op when it already runs)
		patch["spec"].(map[string]any)["suspend"] = false
		if fs, ok := full["spec"].(map[string]any); ok {
			fs["suspend"] = false
		}
	}
	base := func(verb string, body map[string]any, ptype string) map[string]any {
		return map[string]any{"action": "modify_workload_template", "target_ref": target, "verb": verb,
			"api_group": k.Group, "api_version": k.Version, "resource": k.Resource, "subresource": "",
			"namespace": w.Ref.Namespace, "name": w.Ref.Name, "body": body, "patch_type": ptype,
			"options": map[string]any{}, "user_agent": "kubeseek-proposal", "workload_kind": k.Kind}
	}
	rows := []map[string]any{base("patch", patch, "application/merge-patch+json"), base("update", full, "")}
	// KubeSeek-010: the changed template may also mount an
	// existing Secret of the namespace as a volume — the kubelet fetches it
	// for the Pod, the requester needs no permission on Secrets. A legacy
	// token Secret then gives the Pod another ServiceAccount's token even
	// when the template's own ServiceAccount may not change (a policy
	// forbidding it on UPDATE). Secrets that may hold the same tokens give
	// the same lineages, so one Secret per class (tokenSecretVariants).
	for _, sec := range tokenSecretVariants(env, w.Ref.Namespace) {
		p, f := wire.Clone(patch).(map[string]any), wire.Clone(full).(map[string]any)
		for _, body := range []map[string]any{p, f} {
			if ts, ok := get(body, templatePatchPath(w.Ref.Kind)...).(map[string]any); ok {
				mountSecret(ts, sec)
			}
		}
		for _, r := range []map[string]any{base("patch", p, "application/merge-patch+json"), base("update", f, "")} {
			r["mounted_secret"] = sec
			rows = append(rows, r)
		}
	}
	// The same request may switch the template to another
	// ServiceAccount of the namespace. ServiceAccount admission only checks
	// that it exists; no permission on the ServiceAccount itself is needed,
	// so update/patch on the workload is enough to run as any of them.
	current := strOf(tmplSpec["serviceAccountName"])
	if current == "" {
		current = strOf(tmplSpec["serviceAccount"])
	}
	if current == "" {
		current = "default"
	}
	sas := namespaceInState(env, "ServiceAccount", w.Ref.Namespace)
	sort.Slice(sas, func(i, j int) bool { return sas[i].Ref.Name < sas[j].Ref.Name })
	for _, sa := range sas {
		if sa.Ref.Name == current {
			continue
		}
		p := wire.Clone(patch).(map[string]any)
		if ts, ok := get(p, templatePatchPath(w.Ref.Kind)...).(map[string]any); ok {
			ts["serviceAccountName"] = sa.Ref.Name
			ts["serviceAccount"] = nil // the deprecated alias must not keep the old name
		}
		f := wire.Clone(full).(map[string]any)
		if ts, ok := get(f, templatePatchPath(w.Ref.Kind)...).(map[string]any); ok {
			ts["serviceAccountName"] = sa.Ref.Name
			delete(ts, "serviceAccount")
		}
		for _, r := range []map[string]any{base("patch", p, "application/merge-patch+json"), base("update", f, "")} {
			r["serviceaccount_ref"] = sa.Ref.Wire()
			rows = append(rows, r)
		}
	}
	if ok, why := env.Index.CollectionComplete("ServiceAccount"); !ok {
		return Incomplete("INPUT_MISSING", why, rows...)
	}
	return Complete(rows...)
}

// patchedTemplate applies a workload patch/update request to the observed
// workload and returns its new pod template spec.
func patchedTemplate(env *Env, req map[string]any) (*observation.Resource, map[string]any, bool) {
	kind := ""
	for k, wk := range controllerKindsByName {
		if wk.Resource == strOf(req["resource"]) {
			kind = k
		}
	}
	w := env.Index.Find(kind, strOf(req["namespace"]), strOf(req["name"]))
	if w == nil {
		return nil, nil, false
	}
	body, _ := req["body"].(map[string]any)
	var doc map[string]any
	switch strOf(req["verb"]) {
	case "update":
		doc = body
	case "patch":
		if !strings.Contains(strOf(req["patch_type"]), "merge-patch") && strOf(req["patch_type"]) != "" {
			return nil, nil, false // strategic/JSON patches are not modeled
		}
		doc = mergeDoc(map[string]any{"spec": WorkloadSpec(w)}, body)
	default:
		return nil, nil, false
	}
	ts, ok := get(doc, templatePatchPath(kind)...).(map[string]any)
	return w, ts, ok
}

func mergeDoc(doc map[string]any, patch map[string]any) map[string]any {
	out, _ := wire.Clone(doc).(map[string]any)
	if out == nil {
		out = map[string]any{}
	}
	for k, p := range patch {
		if p == nil {
			delete(out, k)
			continue
		}
		if pm, ok := p.(map[string]any); ok {
			if cm, ok := out[k].(map[string]any); ok {
				out[k] = mergeDoc(cm, pm)
				continue
			}
		}
		out[k] = wire.Clone(p)
	}
	return out
}

// templateConsumption implements facts.template_consumption_candidates:
// for each execution a template change would start, the controller that
// creates the pod and the pod creation request it sends.
func templateConsumption(env *Env) Result {
	if !env.State.Hypothetical {
		return Complete()
	}
	ec := executionCandidates(env)
	var rows []map[string]any
	for _, ex := range ec.Rows {
		parent, _ := ex["workload_ref"].(map[string]any)
		kind := strOf(parent["kind"])
		ctrl := controllerIdentity[kind]
		if ctrl == "" {
			continue
		}
		spec, _ := ex["pod_spec"].(map[string]any)
		pod := map[string]any{"apiVersion": "v1", "kind": "Pod",
			"metadata": map[string]any{"namespace": ex["namespace"], "generateName": strOf(parent["name"]) + "-"}, "spec": spec}
		// The controller's observed identity (its ServiceAccount under
		// --use-service-account-credentials, else the controller manager's);
		// without the options the ServiceAccount form is kept
		creator := ControllerIdentity(env, ctrl)
		if creator == nil {
			creator = ServiceAccountIdentity(env.Ctx.Snapshot.ClusterID, "kube-system", ctrl,
				env.Index.Find("ServiceAccount", "kube-system", ctrl), map[string]any{"kind": "CONTROLLER", "state": "STANDARD"})
		}
		rows = append(rows, map[string]any{
			"parent_workload_ref": parent, "parent_request_fingerprint": ex["request_fingerprint"],
			"execution_candidate_id": ex["candidate_id"], "creator": creator,
			"creation_proposal": map[string]any{"body": pod, "resource": "pods", "verb": "create", "api_group": ""},
			"hypothetical":      true,
		})
	}
	if !ec.Complete {
		return Incomplete(ec.Status, ec.Reason, rows...)
	}
	return Complete(rows...)
}
