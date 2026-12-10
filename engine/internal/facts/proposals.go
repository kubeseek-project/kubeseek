package facts

import (
	"sort"
	"strings"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

// AttackerImage is the placeholder image of generated workloads.
// Its existence and pullability are never assumed by the generator.
const AttackerImage = "kubeseek.invalid/attacker:latest"

func init() { Register("context.action_proposals", actionProposals) }

// proposalGenerator builds the proposals of one action tag for a target.
type proposalGenerator func(env *Env, target map[string]any) Result

var generators = map[string]proposalGenerator{
	"create_workload":            createWorkload("create_workload", false),
	"create_pod_with_sa":         createWithSA("create_pod_with_sa", []workloadKind{kindPod}),
	"create_controller_with_sa":  createWithSA("create_controller_with_sa", controllerKinds),
	"deploy_daemonset":           createSingleKind("deploy_daemonset", kindDaemonSet),
	"create_cronjob":             createCronJob,
	"create_privileged_workload": createPrivileged,
	"exec_in_pod":                execInPod,
	"run_from_schedule":          runFromSchedule,
	"export_read_data":           exportReadData,
	"run_via_node_proxy":         kubeletRun("run_via_node_proxy"),
	"run_via_anonymous_kubelet":  kubeletRun("run_via_anonymous_kubelet"),
	"change_role_binding":        changeRoleBinding,
	"delete_event":               deleteEvent,
	"consume_node_resources":     consumeNodeResources,
	"write_host_file":            writeHostFile,
	"write_static_manifest":      writeStaticManifest,
	"run_static_pod":             runStaticPod,
	"obtain_host_control":        obtainHostControl,
}

// consumeNodeResources: the attacker's executions consume CPU,
// memory and pod slots on their nodes, contending with the target workload
// set. The proposal names the contention only; whether it is possible and
// meaningful is resource.capacity_allows on the executions' own
// observed or proposed specs.
func consumeNodeResources(env *Env, target map[string]any) Result {
	found := false
	for _, r := range Produce(env, "facts.workload_sets").Rows {
		if ref, _ := r["resource_ref"].(map[string]any); strOf(ref["uid"]) == strOf(target["uid"]) {
			found = true
		}
	}
	if !found {
		return Incomplete("INPUT_MISSING", "workload_set_not_observed")
	}
	return Complete(map[string]any{
		"action": "consume_node_resources", "target_ref": target, "system": "kubelet",
		"operation": "consume_node_resources", "body": map[string]any{"resources": []any{"cpu", "memory", "pods"}},
		"user_agent": "kubeseek-proposal",
	})
}

// deleteEvent: one delete request for an observed Event (its API
// group: core v1 or events.k8s.io). DeleteOptions are empty: no
// propagation or precondition changes what the API server removes.
func deleteEvent(env *Env, target map[string]any) Result {
	ev, known := findInState(env, target)
	if ev == nil {
		if known {
			return Complete()
		}
		return Incomplete("INPUT_MISSING", "event_collection_incomplete")
	}
	group, version := "", "v1"
	if strings.HasPrefix(ev.Ref.APIVersion, "events.k8s.io/") {
		group, version = "events.k8s.io", strings.TrimPrefix(ev.Ref.APIVersion, "events.k8s.io/")
	}
	return Complete(map[string]any{
		"action": "delete_event", "target_ref": target, "verb": "delete", "api_group": group, "api_version": version,
		"resource": "events", "subresource": "", "namespace": ev.Ref.Namespace, "name": ev.Ref.Name,
		"body": map[string]any{}, "user_agent": "kubeseek-proposal",
	})
}

// actionProposals implements context.action_proposals.
// generatorInputs are the action inputs a generator reads as parameters
// (passed as `$inputs.<name>` hints): the goal request of a role change,
// the subject a role binding is made for.
var generatorInputs = map[string][]string{
	"modify_bound_role":   {"goal_request"},
	"change_role_binding": {"changed_subject"},
}

// GeneratorInputs lists the action inputs the action's generator reads.
func GeneratorInputs(action string) []string { return generatorInputs[action] }

// generatorBodyInputs are the generator inputs that enter only the body of
// the proposals, never the API request they form (verb, group, resource,
// subresource, namespace, name): a role change patches or updates the role
// whatever rule it adds.
var generatorBodyInputs = map[string][]string{
	"modify_bound_role": {"goal_request"},
}

// GeneratorBodyInputs lists the generator inputs that do not change the
// request shape of the action's proposals.
func GeneratorBodyInputs(action string) []string { return generatorBodyInputs[action] }

// ShapeOnly is the hint value of a body input when only the request shape of
// the proposals is asked for (row pruning by the step's mandatory RBAC
// request): the generator forms the same requests with a stand-in body.
const ShapeOnly = "$shape_only"

// The engine passes the `action` and `target_ref` equality filters as
// hints; proposals are generated only for that range.
func actionProposals(env *Env) Result {
	action, _ := env.Hints["action"].(string)
	target, _ := env.Hints["target_ref"].(map[string]any)
	if g := byFingerprint[action]; g != nil && target == nil {
		fp, _ := env.Hints["request_fingerprint"].(string)
		if fp == "" {
			return Incomplete("INPUT_MISSING", "action_proposal_range_unbounded")
		}
		return g(env, fp)
	}
	if action == "" || target == nil {
		return Incomplete("INPUT_MISSING", "action_proposal_range_unbounded")
	}
	g := generators[action]
	if g == nil {
		return Incomplete("ENGINE_UNSUPPORTED", "action_proposal_generator_not_implemented:"+action)
	}
	res := g(env, target)
	if env.Hints["$exception_scopes"] == true {
		// the action binds the admission scope its proposal relies on
		res = withExceptionScopes(env, res)
	}
	return res
}

type workloadKind struct {
	Group, Version, Resource, Kind string
}

var (
	kindPod         = workloadKind{"", "v1", "pods", "Pod"}
	kindDeployment  = workloadKind{"apps", "v1", "deployments", "Deployment"}
	kindDaemonSet   = workloadKind{"apps", "v1", "daemonsets", "DaemonSet"}
	kindStatefulSet = workloadKind{"apps", "v1", "statefulsets", "StatefulSet"}
	kindReplicaSet  = workloadKind{"apps", "v1", "replicasets", "ReplicaSet"}
	kindJob         = workloadKind{"batch", "v1", "jobs", "Job"}
	kindCronJob     = workloadKind{"batch", "v1", "cronjobs", "CronJob"}
	kindRC          = workloadKind{"", "v1", "replicationcontrollers", "ReplicationController"}

	controllerKinds = []workloadKind{kindDeployment, kindDaemonSet, kindStatefulSet, kindReplicaSet, kindJob, kindCronJob, kindRC}
	allWorkloads    = append([]workloadKind{kindPod}, controllerKinds...)
)

func apiVersion(k workloadKind) string {
	if k.Group == "" {
		return k.Version
	}
	return k.Group + "/" + k.Version
}

// podSpec is the minimal attacker-chosen pod spec.
// It is compliant with the restricted Pod Security Standard: the actions
// that use it only need code execution, which needs no privilege, so the
// attacker can always choose a compliant spec.
//
// The ServiceAccount token is requested through an explicit projected
// volume with automount disabled: the kubelet serves it exactly like
// the automounted token, and the form does not depend on the automount
// settings an admission policy may forbid.
func podSpec(sa string, psc map[string]any) map[string]any {
	spec := map[string]any{
		"tolerations":                  []any{map[string]any{"operator": "Exists"}},
		"automountServiceAccountToken": false,
		"volumes":                      []any{TokenVolume()},
		"securityContext":              wire.Clone(psc),
		"containers": []any{map[string]any{"name": "attacker", "image": AttackerImage,
			"volumeMounts": []any{TokenMount()},
			"securityContext": map[string]any{"allowPrivilegeEscalation": false,
				"capabilities": map[string]any{"drop": []any{"ALL"}}}}},
	}
	if sa != "" {
		spec["serviceAccountName"] = sa
	}
	return spec
}

// AdmittedPodSecurity is the pod-level security context of the
// attacker's spec in a namespace: the one of a workload the cluster already
// admitted there when it is a restricted-compliant non-root context (the
// namespace's admission accepted it), otherwise a generic non-root
// RuntimeDefault context.
func AdmittedPodSecurity(env *Env, ns string) map[string]any {
	pods := append([]*observation.Resource(nil), env.Index.InNamespace("Pod", ns)...)
	sort.SliceStable(pods, func(i, j int) bool { return pods[i].Ref.Name < pods[j].Ref.Name })
	for _, p := range pods {
		psc, _ := get(PodSpec(p), "securityContext").(map[string]any)
		if psc == nil || isUnknown(psc) || psc["runAsNonRoot"] != true {
			continue
		}
		uid, ok := wire.AsInt64(psc["runAsUser"])
		if !ok || uid == 0 || strOf(get(psc, "seccompProfile", "type")) != "RuntimeDefault" {
			continue
		}
		out := map[string]any{"runAsNonRoot": true, "runAsUser": uid,
			"seccompProfile": map[string]any{"type": "RuntimeDefault"}}
		if g, ok := wire.AsInt64(psc["runAsGroup"]); ok {
			out["runAsGroup"] = g
		}
		return out
	}
	return map[string]any{"runAsNonRoot": true, "runAsUser": int64(65534),
		"seccompProfile": map[string]any{"type": "RuntimeDefault"}}
}

// workloadBody renders a minimal object of a workload kind.
func workloadBody(k workloadKind, ns, name, sa string, psc map[string]any) map[string]any {
	meta := map[string]any{"name": name, "namespace": ns, "labels": map[string]any{"app": name}}
	tmpl := map[string]any{"metadata": map[string]any{"labels": map[string]any{"app": name}}, "spec": podSpec(sa, psc)}
	var spec map[string]any
	switch k.Kind {
	case "Pod":
		spec = podSpec(sa, psc)
	case "Job":
		t := tmpl
		t["spec"].(map[string]any)["restartPolicy"] = "Never"
		spec = map[string]any{"template": t}
	case "CronJob":
		t := tmpl
		t["spec"].(map[string]any)["restartPolicy"] = "Never"
		spec = map[string]any{"schedule": "* * * * *", "jobTemplate": map[string]any{"spec": map[string]any{"template": t}}}
	case "ReplicationController":
		spec = map[string]any{"selector": map[string]any{"app": name}, "template": tmpl}
	default:
		spec = map[string]any{"selector": map[string]any{"matchLabels": map[string]any{"app": name}}, "template": tmpl}
		if k.Kind == "StatefulSet" {
			spec["serviceName"] = name
		}
	}
	return map[string]any{"apiVersion": apiVersion(k), "kind": k.Kind, "metadata": meta, "spec": spec}
}

// targetNamespace returns the namespace a target reference denotes.
func targetNamespace(target map[string]any) string {
	if strOf(target["kind"]) == "Namespace" {
		return strOf(target["name"])
	}
	return strOf(target["namespace"])
}

func proposal(action string, target map[string]any, k workloadKind, ns, name string, sa map[string]any, body map[string]any) map[string]any {
	p := map[string]any{
		"action": action, "target_ref": target, "verb": "create", "api_group": k.Group, "api_version": k.Version,
		"resource": k.Resource, "subresource": "", "namespace": ns, "name": name, "body": body,
		"workload_kind": k.Kind, "options": map[string]any{}, "user_agent": "kubeseek-proposal",
	}
	if sa != nil {
		p["serviceaccount_ref"] = sa
	}
	return p
}

func namespaceExists(env *Env, ns string) (bool, bool) {
	nss, ok := kindInState(env, "Namespace")
	for _, n := range nss {
		if n.Ref.Name == ns {
			return true, true
		}
	}
	return false, ok
}

// createWorkload: every workload kind in the target namespace. The pod's
// ServiceAccount is the attacker's free choice among the namespace's
// ServiceAccounts (no extra permission is needed to name one), so every
// choice is a proposal; a smaller set would be unsound for later steps
// that depend on the pod's identity.
func createWorkload(action string, _ bool) proposalGenerator {
	return createWithSA(action, allWorkloads)
}

// createPrivileged: every workload kind with a privileged pod spec (host
// PID/network, privileged container, host root mounted) — the spec a host
// takeover needs. Admission (Pod Security, policies) judges it as usual.
func createPrivileged(env *Env, target map[string]any) Result {
	res := createWithSA("create_privileged_workload", allWorkloads)(env, target)
	for _, r := range res.Rows {
		body, _ := r["body"].(map[string]any)
		spec := templateSpecOf(body)
		if spec == nil {
			continue
		}
		spec["hostPID"], spec["hostNetwork"] = true, true
		vols, _ := spec["volumes"].([]any)
		spec["volumes"] = append(vols, map[string]any{"name": "host-root", "hostPath": map[string]any{"path": "/"}})
		cs, _ := spec["containers"].([]any)
		for _, c := range cs {
			cm, _ := c.(map[string]any)
			cm["securityContext"] = map[string]any{"privileged": true, "runAsUser": int64(0)}
			mounts, _ := cm["volumeMounts"].([]any)
			cm["volumeMounts"] = append(mounts, map[string]any{"name": "host-root", "mountPath": "/host"})
		}
		delete(spec, "securityContext") // the pod runs as root
	}
	return res
}

// templateSpecOf returns the pod spec inside a workload body.
func templateSpecOf(body map[string]any) map[string]any {
	spec, _ := body["spec"].(map[string]any)
	switch strOf(body["kind"]) {
	case "Pod":
		return spec
	case "CronJob":
		s, _ := get(spec, "jobTemplate", "spec", "template", "spec").(map[string]any)
		return s
	}
	s, _ := get(spec, "template", "spec").(map[string]any)
	return s
}

// createCronJob: a CronJob proposal embeds the schedule definition its
// action takes as the `schedule` input. Whoever creates a CronJob writes its
// schedule, so an action that declares no schedule input still creates one
// with a schedule the attacker chooses (every minute). An empty domain for
// such actions would wrongly refute every CronJob creation they propose.
func createCronJob(env *Env, target map[string]any) Result {
	sch, ok := env.Hints["$inputs.schedule"]
	if env.Hints["$request_shapes"] == true || !ok {
		// the request shapes of the action, or no declared schedule: the
		// attacker's own schedule
		sch, ok = AttackerSchedule(env), true
	}
	def, _ := sch.(map[string]any)
	expr := strOf(def["schedule"])
	if def == nil || expr == "" {
		return Incomplete("INPUT_MISSING", "schedule_parameter_unresolved")
	}
	res := createWithSA("create_cronjob", []workloadKind{kindCronJob})(env, target)
	for _, r := range res.Rows {
		if spec, ok := get(r, "body", "spec").(map[string]any); ok {
			spec["schedule"] = expr
		}
	}
	return res
}

func createSingleKind(action string, k workloadKind) proposalGenerator {
	return createWithSA(action, []workloadKind{k})
}

// createWithSA: one proposal per (workload kind, ServiceAccount of the
// namespace) — the attacker chooses which identity the workload runs as.
func createWithSA(action string, kinds []workloadKind) proposalGenerator {
	return func(env *Env, target map[string]any) Result {
		ns := targetNamespace(target)
		if exists, known := namespaceExists(env, ns); !exists {
			if known {
				return Complete()
			}
			return Incomplete("INPUT_MISSING", "namespace_collection_incomplete")
		}
		sas := namespaceInState(env, "ServiceAccount", ns)
		psc := AdmittedPodSecurity(env, ns)
		var rows []map[string]any
		for _, k := range kinds {
			for _, sa := range sas {
				name := workloadName(k.Kind, "kubeseek-"+strings.ToLower(k.Kind)+"-"+sa.Ref.Name)
				rows = append(rows, proposal(action, target, k, ns, name, sa.Ref.Wire(), workloadBody(k, ns, name, sa.Ref.Name, psc)))
			}
			if len(sas) == 0 {
				name := "kubeseek-" + strings.ToLower(k.Kind)
				rows = append(rows, proposal(action, target, k, ns, name, saRef(env, ns, "default"), workloadBody(k, ns, name, "", psc)))
			}
		}
		if env.Hints["$host_path_variant"] == true {
			rows = append(rows, hostPathVariants(rows)...)
		}
		if ok, why := env.Index.CollectionComplete("ServiceAccount"); !ok {
			return Incomplete("INPUT_MISSING", why, rows...)
		}
		return Complete(rows...)
	}
}

// workloadNameLimit is the longest name of a generated workload of kind
// that the API server and the kind's controller accept (validated per
// version by TestAPIRequestCorpus):
//   - every generated workload carries the label app=<name>, and a label
//     value is at most 63 characters;
//   - a CronJob name is at most 52 characters (the Job name adds the
//     scheduled time);
//   - a StatefulSet labels its Pods controller-revision-hash=<name>-<hash>
//     (hash up to 10 characters), so a longer name makes every Pod create
//     fail even though the StatefulSet itself is accepted.
func workloadNameLimit(kind string) int {
	switch kind {
	case "CronJob", "StatefulSet":
		return 52
	}
	return 63
}

// workloadName fits a generated name to the kind's limits. A StatefulSet
// name is a DNS label (no dots); the other kinds take a DNS subdomain, and
// a label value allows dots.
func workloadName(kind, raw string) string {
	if kind == "StatefulSet" {
		raw = strings.ReplaceAll(raw, ".", "-")
	}
	return fitName(raw, workloadNameLimit(kind))
}

// fitName leaves a name within max unchanged; a longer one keeps a prefix
// and ends in a digest of the whole name, so distinct long names stay
// distinct and the name still ends in an alphanumeric character.
func fitName(name string, max int) string {
	if len(name) <= max {
		return name
	}
	tail := "-" + wire.MustDigest(name)[:8]
	return strings.TrimRight(name[:max-len(tail)], "-.") + tail
}

// hostPathVariants: when a later step of the path reads
// host files, the attacker can mount the node's root filesystem into its
// workload (a hostPath volume — whether the namespace's Pod Security and
// policies admit it is decided by admission). One variant per proposal
// that mounts no host path yet, under its own name.
func hostPathVariants(rows []map[string]any) []map[string]any {
	var out []map[string]any
	for _, r := range rows {
		v := wire.Clone(r).(map[string]any)
		body, _ := v["body"].(map[string]any)
		spec := templateSpecOf(body)
		if spec == nil || mountsHostPath(spec) {
			continue
		}
		const suffix = "-hostfs"
		kind := strOf(body["kind"])
		name := fitName(strOf(v["name"]), workloadNameLimit(kind)-len(suffix)) + suffix
		v["name"] = name
		relabel := func(m any) {
			if mm, ok := m.(map[string]any); ok {
				mm["labels"] = map[string]any{"app": name}
			}
		}
		if md, ok := body["metadata"].(map[string]any); ok {
			md["name"] = name
			md["labels"] = map[string]any{"app": name}
		}
		relabel(get(body, "spec", "template", "metadata"))
		relabel(get(body, "spec", "jobTemplate", "spec", "template", "metadata"))
		if sel, ok := get(body, "spec", "selector", "matchLabels").(map[string]any); ok {
			sel["app"] = name
		} else if sel, ok := get(body, "spec", "selector").(map[string]any); ok && strOf(body["kind"]) == "ReplicationController" {
			sel["app"] = name
		}
		if strOf(body["kind"]) == "StatefulSet" {
			if s, ok := body["spec"].(map[string]any); ok {
				s["serviceName"] = name
			}
		}
		vols, _ := spec["volumes"].([]any)
		spec["volumes"] = append(vols, map[string]any{"name": "host-root", "hostPath": map[string]any{"path": "/"}})
		for _, c := range asAnyList(spec["containers"]) {
			cm, _ := c.(map[string]any)
			mounts, _ := cm["volumeMounts"].([]any)
			cm["volumeMounts"] = append(mounts, map[string]any{"name": "host-root", "mountPath": "/host"})
		}
		out = append(out, v)
	}
	return out
}

func mountsHostPath(spec map[string]any) bool {
	for _, v := range asAnyList(spec["volumes"]) {
		if vm, _ := v.(map[string]any); vm["hostPath"] != nil {
			return true
		}
	}
	return false
}

func saRef(env *Env, ns, name string) map[string]any {
	if sa, _ := findInState(env, map[string]any{"kind": "ServiceAccount", "namespace": ns, "name": name}); sa != nil {
		return sa.Ref.Wire()
	}
	return map[string]any{"cluster_id": env.Ctx.Snapshot.ClusterID, "apiVersion": "v1", "kind": "ServiceAccount", "namespace": ns, "name": name, "uid": ""}
}

// execInPod: one exec request per running container of the target Pod.
func execInPod(env *Env, target map[string]any) Result {
	pod, known := findInState(env, target)
	if pod == nil {
		if known {
			return Complete()
		}
		return Incomplete("INPUT_MISSING", "pod_collection_incomplete")
	}
	containers, _ := get(PodSpec(pod), "containers").([]any)
	var rows []map[string]any
	for _, c := range containers {
		name := strOf(get(c.(map[string]any), "name"))
		rows = append(rows, map[string]any{
			"action": "exec_in_pod", "target_ref": target, "verb": "create", "api_group": "", "api_version": "v1",
			"resource": "pods", "subresource": "exec", "namespace": pod.Ref.Namespace, "name": pod.Ref.Name,
			"options":       map[string]any{"container": name, "command": []any{"sh"}, "stdin": true, "tty": true},
			"container_ref": map[string]any{"name": name, "pod_uid": pod.Ref.UID}, "body": map[string]any{},
			"user_agent": "kubeseek-proposal",
		})
	}
	return Complete(rows...)
}

// changeRoleBinding: bind the target role to a controlled subject, either
// by creating a new binding (RoleBinding in each namespace for a Role or
// ClusterRole, ClusterRoleBinding for a ClusterRole) or by adding the
// subject to an existing binding of the same role (roleRef is immutable).
func changeRoleBinding(env *Env, target map[string]any) Result {
	role, known := findInState(env, target)
	if role == nil {
		if known {
			return Complete()
		}
		return Incomplete("INPUT_MISSING", "role_collection_incomplete")
	}
	cid := env.Ctx.Snapshot.ClusterID
	roleRef := map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": role.Ref.Kind, "name": role.Ref.Name}
	// the subject that gains the role is one of the identities the attacker
	// holds; one proposal per (binding form, subject). An action that
	// names the changed subject gets proposals for that subject only
	ids := controlledIdentities(env)
	if cs, ok := env.Hints["$inputs.changed_subject"].(map[string]any); ok {
		ids = Complete(cs)
	}
	var rows []map[string]any
	mk := func(kind, ns, name, verb string, body map[string]any, subj map[string]any) map[string]any {
		res := "rolebindings"
		if kind == "ClusterRoleBinding" {
			res = "clusterrolebindings"
		}
		bref := map[string]any{"cluster_id": cid, "apiVersion": "rbac.authorization.k8s.io/v1", "kind": kind, "namespace": ns, "name": name, "uid": ""}
		req := map[string]any{"api_group": "rbac.authorization.k8s.io", "resource": res, "verb": verb, "namespace": ns, "name": name, "body": body}
		return map[string]any{
			"action": "change_role_binding", "target_ref": target, "verb": verb, "resource": res,
			"api_group": "rbac.authorization.k8s.io", "api_version": "v1", "body": body,
			"binding": map[string]any{"resource_ref": bref}, "options": map[string]any{},
			"request_sequence": []any{req}, "user_agent": "kubeseek-proposal", "subject": subj,
		}
	}
	var namespaces []string
	if role.Ref.Kind == "Role" {
		namespaces = []string{role.Ref.Namespace}
	} else {
		nss, _ := kindInState(env, "Namespace")
		for _, n := range nss {
			namespaces = append(namespaces, n.Ref.Name)
		}
	}
	sort.Strings(namespaces)
	done := map[string]bool{}
	for _, id := range ids.Rows {
		ref, _ := id["resource_ref"].(map[string]any)
		subj := map[string]any{"kind": strOf(ref["kind"]), "name": strOf(ref["name"])}
		if subj["kind"] == "ServiceAccount" {
			subj["namespace"] = strOf(ref["namespace"])
		}
		// one identity held from several positions binds as one subject
		if k := wire.MustDigest(subj); done[k] {
			continue
		} else {
			done[k] = true
		}
		name := "kubeseek-" + role.Ref.Name
		for _, ns := range namespaces {
			body := map[string]any{"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding",
				"metadata": map[string]any{"name": name, "namespace": ns}, "roleRef": roleRef, "subjects": []any{subj}}
			rows = append(rows, mk("RoleBinding", ns, name, "create", body, id))
		}
		if role.Ref.Kind == "ClusterRole" {
			body := map[string]any{"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding",
				"metadata": map[string]any{"name": name}, "roleRef": roleRef, "subjects": []any{subj}}
			rows = append(rows, mk("ClusterRoleBinding", "", name, "create", body, id))
		}
		// existing bindings of the same role: add the subject (merge patch
		// replaces the subjects list)
		for _, kind := range []string{"RoleBinding", "ClusterRoleBinding"} {
			bindings, _ := kindInState(env, kind)
			for _, b := range bindings {
				rr, _ := get(b.Properties, "roleRef").(map[string]any)
				if strOf(rr["kind"]) != role.Ref.Kind || strOf(rr["name"]) != role.Ref.Name {
					continue
				}
				if kind == "RoleBinding" && role.Ref.Kind == "Role" && b.Ref.Namespace != role.Ref.Namespace {
					continue
				}
				subjects, _ := get(b.Properties, "subjects").([]any)
				body := map[string]any{"subjects": append(append([]any{}, subjects...), subj)}
				rows = append(rows, mk(kind, b.Ref.Namespace, b.Ref.Name, "patch", body, id))
			}
		}
	}
	if !ids.Complete {
		return Incomplete(ids.Status, ids.Reason, rows...)
	}
	return Complete(rows...)
}
func findRef(env *Env, ref map[string]any) *observation.Resource {
	r := env.Index.Find(strOf(ref["kind"]), strOf(ref["namespace"]), strOf(ref["name"]))
	if r == nil {
		return nil
	}
	if uid := strOf(ref["uid"]); uid != "" && uid != r.Ref.UID {
		return nil
	}
	return r
}

// kubeletRun: one kubelet /run request per container of the target Pod
// (through the API server node proxy or directly at the kubelet).
func kubeletRun(action string) proposalGenerator {
	return func(env *Env, target map[string]any) Result {
		pod, known := findInState(env, target)
		if pod == nil {
			if known {
				return Complete()
			}
			return Incomplete("INPUT_MISSING", "pod_collection_incomplete")
		}
		containers, _ := get(PodSpec(pod), "containers").([]any)
		var rows []map[string]any
		for _, c := range containers {
			name := strOf(get(c.(map[string]any), "name"))
			rows = append(rows, map[string]any{
				"action": action, "target_ref": target, "http_method": "POST", "endpoint": "/run",
				"operation": "run_in_container", "system": "KUBELET",
				"container_ref": map[string]any{"name": name, "pod_uid": pod.Ref.UID},
				"body":          map[string]any{"cmd": "id"}, "user_agent": "kubeseek-proposal",
			})
		}
		return Complete(rows...)
	}
}

// runFromSchedule: the controller-run of an execution candidate created
// from a schedule (cronjob controller creates the Job and its Pod).
func runFromSchedule(env *Env, target map[string]any) Result {
	return Complete(map[string]any{
		"action": "run_from_schedule", "target_ref": target, "system": "kube-controller-manager/cronjob",
		"operation": "create-job-from-schedule", "body": map[string]any{}, "user_agent": "kubeseek-proposal",
	})
}

// exportReadData: send the read data to the controlled receiver over
// HTTPS (443/TCP). The final contract fixes the port and protocol to the
// path definition; the network path is still evaluated by network.allowed.
func exportReadData(env *Env, target map[string]any) Result {
	if strOf(target["kind"]) != "ExternalReceiver" {
		return Complete()
	}
	return Complete(map[string]any{
		"action": "export_read_data", "target_ref": target, "system": "https", "port": int64(443), "protocol": "TCP",
		"body": map[string]any{"method": "POST"}, "user_agent": "kubeseek-proposal",
	})
}

// obtainHostControl: use the execution's host-control features on
// its node (one proposal per observed Node target). Whether the features
// and the host isolation permit it is host.root_capability / kernel.*.
func obtainHostControl(env *Env, target map[string]any) Result {
	n, known := findInState(env, target)
	if n == nil {
		if known {
			return Complete()
		}
		return Incomplete("INPUT_MISSING", "node_collection_incomplete")
	}
	return Complete(map[string]any{"action": "obtain_host_control", "target_ref": target, "system": "node-host",
		"operation": "obtain_host_root", "body": map[string]any{}, "user_agent": "kubeseek-proposal"})
}
