package facts

import (
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

// StartModel names the start model.
const StartModel = "WORKLOAD_FOOTHOLD_V2"

// Foothold is one consistent start: the identity, network position and
// (optionally) execution the attacker holds at the same time.
type Foothold struct {
	Operator  map[string]any
	Source    map[string]any
	Execution map[string]any // nil when the start is not a workload
}

func get(m map[string]any, path ...string) any {
	var cur any = m
	for _, p := range path {
		mm, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = mm[p]
	}
	return cur
}

func strOf(v any) string { s, _ := v.(string); return s }

// PodSpec returns the observed spec of a Pod row.
func PodSpec(r *observation.Resource) map[string]any {
	s, _ := get(r.Properties, "spec").(map[string]any)
	return s
}

// IsMirrorPod: the Pod is the API mirror of a static Pod (config.mirror
// annotation, or owned by its Node).
func IsMirrorPod(r *observation.Resource) bool {
	if r == nil {
		return false
	}
	if _, ok := get(r.Properties, "metadata", "annotations", "kubernetes.io/config.mirror").(string); ok {
		return true
	}
	for _, o := range asAnyList(r.Row["owner_references"]) {
		if om, _ := o.(map[string]any); strOf(om["kind"]) == "Node" {
			return true
		}
	}
	return false
}

// PodServiceAccount returns the ServiceAccount a Pod runs as, and
// false for a mirror Pod without one: the ServiceAccount admission plugin
// sets it on every Pod created through the API, but a static Pod's mirror
// has none, so no token or graph edge follows from it.
func PodServiceAccount(r *observation.Resource) (string, bool) {
	sa := strOf(get(PodSpec(r), "serviceAccountName"))
	if sa == "" {
		sa = strOf(get(PodSpec(r), "serviceAccount"))
	}
	if sa == "" && IsMirrorPod(r) {
		return "", false
	}
	if sa == "" {
		sa = "default"
	}
	return sa, true
}

// ServiceAccountOf returns the effective ServiceAccount name of a Pod.
func ServiceAccountOf(r *observation.Resource) string {
	sa := strOf(get(PodSpec(r), "serviceAccountName"))
	if sa == "" {
		sa = "default"
	}
	return sa
}

// TokenExposure reports whether the Pod receives a ServiceAccount token
// and on which evidence. ok=false with a reason means unknown.
func TokenExposure(ix *Index, pod *observation.Resource) (exposed bool, evidence string, known bool) {
	spec := PodSpec(pod)
	if spec == nil || isUnknown(spec) {
		return false, "pod_spec_not_collected", false
	}
	if vols, ok := spec["volumes"].([]any); ok {
		for _, v := range vols {
			srcs, _ := get(v.(map[string]any), "projected", "sources").([]any)
			for _, s := range srcs {
				if sm, ok := s.(map[string]any); ok && sm["serviceAccountToken"] != nil {
					return true, "projected_serviceaccount_token_volume", true
				}
			}
		}
		// the stored spec is post-admission: the ServiceAccount admission
		// plugin would have added the token volume, so its absence from the
		// observed volume list proves that no token is mounted (this also
		// covers static/mirror pods, which never get a token)
		return false, "no_token_volume_in_observed_spec", true
	}
	if b, ok := spec["automountServiceAccountToken"].(bool); ok {
		if !b {
			return false, "pod_automount_disabled", true
		}
	} else {
		sa := ix.Find("ServiceAccount", pod.Ref.Namespace, ServiceAccountOf(pod))
		if sa != nil {
			if b, ok := get(sa.Properties, "automountServiceAccountToken").(bool); ok && !b {
				return false, "serviceaccount_automount_disabled", true
			}
		}
	}
	// automount is effective but the injected volume is not in the
	// observed spec: the token mount itself is not observed.
	return false, "token_volume_not_observed", false
}

func isUnknown(v any) bool {
	m, ok := v.(map[string]any)
	return ok && (m["$kubeseek_unknown"] == true || m["$kubeseek_partial"] == true)
}

// ServiceAccountIdentity renders an Identity row for a ServiceAccount.
func ServiceAccountIdentity(clusterID, ns, name string, sa *observation.Resource, auth map[string]any) map[string]any {
	ref := map[string]any{"cluster_id": clusterID, "apiVersion": "v1", "kind": "ServiceAccount", "namespace": ns, "name": name, "uid": ""}
	if sa != nil {
		ref = sa.Ref.Wire()
	}
	return map[string]any{
		"kind": "ServiceAccount", "resource_ref": ref,
		"username":       "system:serviceaccount:" + ns + ":" + name,
		"groups":         []any{"system:serviceaccounts", "system:serviceaccounts:" + ns, "system:authenticated"},
		"authentication": auth,
	}
}

// AnonymousIdentity renders the anonymous Identity row.
func AnonymousIdentity(clusterID string, auth map[string]any) map[string]any {
	return map[string]any{
		"kind": "User",
		"resource_ref": map[string]any{"cluster_id": clusterID, "apiVersion": "rbac.authorization.k8s.io/v1", "kind": "User",
			"namespace": "", "name": "system:anonymous", "uid": ""},
		"username": "system:anonymous", "groups": []any{"system:unauthenticated"}, "authentication": auth,
	}
}

// Footholds enumerates the consistent start combinations.
// complete=false means some workload's token exposure is not observed; such
// workloads still yield footholds whose identity carries the unresolved
// authentication state, so identity.usable stays undecided for them.
func Footholds(env *Env) ([]Foothold, bool, string) {
	// footholds read only the observed inventory: computed once per context
	// the shared slice is returned without spare capacity: callers append
	// their own footholds (EntryFootholds, controlledIdentities), which must
	// go to a new array, not into the cached one another goroutine reads
	if v, ok := footholdCache.Load(env.Ctx); ok {
		fc := v.(footholdEntry)
		return fc.feet[:len(fc.feet):len(fc.feet)], fc.complete, fc.reason
	}
	feet, complete, reason := footholds(env)
	feet = feet[:len(feet):len(feet)]
	footholdCache.Store(env.Ctx, footholdEntry{feet, complete, reason})
	return feet, complete, reason
}

type footholdEntry struct {
	feet     []Foothold
	complete bool
	reason   string
}

var footholdCache sync.Map

func footholds(env *Env) ([]Foothold, bool, string) {
	ix := env.Index
	cid := env.Ctx.Snapshot.ClusterID
	complete, reason := true, ""
	for _, k := range []string{"Pod", "ServiceAccount"} {
		if ok, why := ix.CollectionComplete(k); !ok {
			complete, reason = false, why
		}
	}
	external := map[string]any{"kind": "EXTERNAL", "resource_ref": map[string]any{"cluster_id": cid, "kind": "NetworkPosition", "name": "external"}}
	var out []Foothold
	for _, pod := range ix.Kind("Pod") {
		spec := PodSpec(pod)
		node := strOf(get(spec, "nodeName"))
		saName := ServiceAccountOf(pod)
		sa := ix.Find("ServiceAccount", pod.Ref.Namespace, saName)
		exposed, evidence, known := TokenExposure(ix, pod)
		_, listed := spec["containers"].([]any)
		var containers []any
		for _, c := range RunningContainerSpecs(spec) { // native sidecars run too
			containers = append(containers, c)
		}
		if spec == nil || isUnknown(spec) || !listed {
			// the Pod runs containers that were not observed: its executions
			// are missing from the domain, which is then not complete
			complete, reason = false, "pod_containers_not_observed:"+pod.Ref.Namespace+"/"+pod.Ref.Name
		}
		// only a running container is an execution: containers whose
		// absence is confirmed give no foothold, and a pod none of whose
		// containers may run holds no mounted token either
		runState := map[string]string{}
		var live []any
		anyRunning := false
		for _, c := range containers {
			cname := strOf(get(c.(map[string]any), "name"))
			st := ContainerRunState(pod, cname)
			runState[cname] = st
			if st != RunNotRunning {
				live = append(live, c)
			}
			anyRunning = anyRunning || st == RunRunning
		}
		if len(containers) > 0 && len(live) == 0 {
			continue
		}
		containers = live
		// a workload without a token still gives an execution foothold; it
		// just holds no API identity (Operator nil)
		var op map[string]any
		if !known || exposed {
			state := "OBSERVED"
			if !known || (len(containers) > 0 && !anyRunning) {
				state = "UNRESOLVED"
			}
			auth := map[string]any{"kind": "SERVICEACCOUNT_TOKEN", "evidence": evidence, "state": state,
				"source_pod_ref": pod.Ref.Wire()}
			op = ServiceAccountIdentity(cid, pod.Ref.Namespace, saName, sa, auth)
		}
		podPos := map[string]any{"kind": "POD_NETWORK", "pod_ref": pod.Ref.Wire(), "namespace": pod.Ref.Namespace,
			"node_name": node, "resource_ref": pod.Ref.Wire()}
		emit := func(op map[string]any) {
			for _, src := range []map[string]any{external, podPos} {
				if op == nil && src["kind"] == "EXTERNAL" {
					continue // neither an identity nor the workload
				}
				if len(containers) == 0 {
					if op != nil {
						out = append(out, Foothold{Operator: op, Source: src})
					}
					continue
				}
				for _, c := range containers {
					cname := strOf(get(c.(map[string]any), "name"))
					exec := map[string]any{
						"resource_ref": pod.Ref.Wire(), "pod_ref": pod.Ref.Wire(), "node_name": node,
						"container_ref":      map[string]any{"name": cname, "pod_uid": pod.Ref.UID},
						"serviceaccount_ref": saRefOrNil(op),
						"network_position":   podPos, "observed": runObserved(runState[cname]), "run_state": runState[cname],
						"node_ref": nodeRefOf(env, node),
					}
					if src["kind"] == "EXTERNAL" {
						exec = nil // an external position does not hold the workload
					}
					out = append(out, Foothold{Operator: op, Source: src, Execution: exec})
					if exec == nil {
						break
					}
				}
			}
		}
		emit(op)
		// A mounted Secret may be a ServiceAccount token Secret; with
		// its type not collected, the token's subject is unknown — each
		// ServiceAccount of the namespace is a possible holder, undecided
		holders, why := secretTokenFootholds(env, cid, pod, anyRunning)
		if why != "" {
			complete, reason = false, why
		}
		for _, h := range holders {
			emit(h)
		}
	}
	// anonymous requests can be sent from outside and from any held pod
	// position; whether anonymous authentication is enabled is a separate
	// observation (cluster.anonymous_authentication)
	anonState, anonEvidence := AnonymousState(env)
	if anonState != "DISABLED" {
		anon := AnonymousIdentity(cid, map[string]any{"kind": "ANONYMOUS", "evidence": anonEvidence, "state": anonState})
		out = append(out, Foothold{Operator: anon, Source: external})
	}
	sort.SliceStable(out, func(i, j int) bool {
		return wire.MustDigest(footWire(out[i])) < wire.MustDigest(footWire(out[j]))
	})
	return dedupFootholds(out), complete, reason
}

func saRefOrNil(op map[string]any) any {
	if op == nil {
		return nil
	}
	return op["resource_ref"]
}

func footWire(f Foothold) map[string]any {
	m := map[string]any{"operator": f.Operator, "source": f.Source}
	if f.Execution != nil {
		m["execution"] = f.Execution
	}
	return m
}

func dedupFootholds(in []Foothold) []Foothold {
	seen := map[string]bool{}
	var out []Foothold
	for _, f := range in {
		d := wire.MustDigest(footWire(f))
		if !seen[d] {
			seen[d] = true
			out = append(out, f)
		}
	}
	return out
}

// NodeStartHint marks a path whose start capability is a node identity
// (its first action checks identity.node_subject_usable on the operator).
const NodeStartHint = "$node_start"

// NodeFootholds: a held workload with host access — a privileged
// container, or a hostPath mount covering the kubelet credential — gives
// the attacker its node's kubelet identity system:node:<node>.
func NodeFootholds(env *Env) []Foothold {
	cid := env.Ctx.Snapshot.ClusterID
	var out []Foothold
	seen := map[string]bool{}
	for _, pod := range env.Index.Kind("Pod") {
		spec := PodSpec(pod)
		node := strOf(get(spec, "nodeName"))
		if node == "" || isUnknown(spec) {
			continue
		}
		evidence, evState := hostAccessEvidence(env.Index, pod, spec)
		if evidence == "" {
			continue
		}
		running, live := podRunSummary(pod)
		if !live {
			continue // no container of the pod runs
		}
		credState := evState
		if !running {
			credState = "UNRESOLVED"
		}
		n := env.Index.Find("Node", "", node)
		if n == nil {
			continue
		}
		podPos := map[string]any{"kind": "POD_NETWORK", "pod_ref": pod.Ref.Wire(), "namespace": pod.Ref.Namespace,
			"node_name": node, "resource_ref": pod.Ref.Wire()}
		key := node + "\x00" + pod.Ref.UID
		if seen[key] {
			continue
		}
		seen[key] = true
		auth := map[string]any{"kind": "NODE_CLIENT_CREDENTIAL", "evidence": evidence, "state": credState,
			"obtained": true, "source_pod_ref": pod.Ref.Wire()}
		op := map[string]any{"kind": "User",
			"resource_ref": map[string]any{"cluster_id": cid, "apiVersion": "rbac.authorization.k8s.io/v1", "kind": "User",
				"namespace": "", "name": "system:node:" + node, "uid": ""},
			"username": "system:node:" + node, "groups": []any{"system:nodes", "system:authenticated"},
			"authentication": auth, "node_ref": n.Ref.Wire()}
		out = append(out, Foothold{Operator: op, Source: podPos})
	}
	return append(out, nodeCloudRoleFootholds(env)...)
}

// kubeletClientKeyDir holds the kubelet's client certificate and key in a
// kubeadm node (root-owned, mode 0600); kubelet.conf usually references
// them by path rather than embedding them.
const kubeletClientKeyDir = "/var/lib/kubelet/pki"
const kubeletKubeconfig = "/etc/kubernetes/kubelet.conf"

// coversPath: the host directory or file mounted at hostPath (cleaned) is
// the wanted path or a parent of it.
func coversPath(mounted, want string) bool {
	mounted = strings.TrimSuffix(mounted, "/")
	return mounted == "" || mounted == want || strings.HasPrefix(want, mounted+"/")
}

// hostAccessEvidence names why a held Pod reaches its node's kubelet
// credential, with the state of that evidence:
//   - only containers that run count: the regular containers and native
//     sidecars, not init containers that have finished;
//   - a privileged container counts by the privileged-root rule: OBSERVED when it is host root
//     (uid 0, standard runtime, Linux), UNRESOLVED when that is undecided,
//     not at all on a sandbox runtime or a Windows node;
//   - a hostPath mount counts through its effective host path (hostPath +
//     subPath): covering the kubelet's client key directory, the key is
//     readable by a root process (OBSERVED) and undecided otherwise
//     (the key is root-only); covering only kubelet.conf, the credential is
//     usually referenced rather than embedded (UNRESOLVED).
//
// state is "" when the Pod gives no node credential.
func hostAccessEvidence(ix *Index, pod *observation.Resource, spec map[string]any) (evidence, state string) {
	vols := map[string]string{}
	for _, v := range asAnyList(spec["volumes"]) {
		vm, _ := v.(map[string]any)
		if hp, ok := vm["hostPath"].(map[string]any); ok {
			vols[strOf(vm["name"])] = strOf(hp["path"])
		}
	}
	attacker := pod != nil && pod.Row["attacker_defined"] == true
	better := func(ev, st string) {
		if state == "OBSERVED" {
			return
		}
		if st == "OBSERVED" || state == "" {
			evidence, state = ev, st
		}
	}
	for _, cm := range RunningContainerSpecs(spec) {
		root := ContainerUID(spec, cm, attacker) == UIDRoot
		if get(cm, "securityContext", "privileged") == true {
			switch v, _ := PrivilegedHostRoot(ix, spec, cm, attacker); v {
			case "T":
				better("privileged_container_host_access", "OBSERVED")
			case "U":
				better("privileged_container_host_access", "UNRESOLVED")
			}
		}
		for _, m := range asAnyList(cm["volumeMounts"]) {
			mm, _ := m.(map[string]any)
			hp, ok := vols[strOf(mm["name"])]
			if !ok {
				continue
			}
			eff := strings.TrimSuffix(hp, "/")
			if sp := strings.Trim(strOf(mm["subPath"]), "/"); sp != "" {
				eff += "/" + sp
			}
			switch {
			case coversPath(eff, kubeletClientKeyDir) || strings.HasPrefix(eff, kubeletClientKeyDir+"/"):
				st := "UNRESOLVED"
				if root {
					st = "OBSERVED"
				}
				better("hostpath_covers_kubelet_credential", st)
			case coversPath(eff, kubeletKubeconfig):
				better("hostpath_covers_kubelet_kubeconfig", "UNRESOLVED")
			}
		}
	}
	return evidence, state
}

// secretTokenFootholds returns the ServiceAccount identities a pod may
// hold through mounted Secret volumes, with the row's state.
func secretTokenFootholds(env *Env, cid string, pod *observation.Resource, running bool) ([]map[string]any, string) {
	spec := PodSpec(pod)
	if spec == nil || isUnknown(spec) {
		return nil, ""
	}
	ns := pod.Ref.Namespace
	var out []map[string]any
	why := ""
	seen := map[string]bool{}
	for _, name := range mountedSecrets(spec) {
		holders, state, w := secretTokenHolders(env, ns, name)
		if w != "" {
			why = w
		}
		if !running {
			state = "UNRESOLVED"
		}
		for _, sa := range holders {
			if seen[sa+"\x00"+state] {
				continue
			}
			seen[sa+"\x00"+state] = true
			auth := map[string]any{"kind": "SERVICEACCOUNT_TOKEN", "evidence": "secret_volume_serviceaccount_token", "state": state,
				"source_pod_ref": pod.Ref.Wire()}
			out = append(out, ServiceAccountIdentity(cid, ns, sa, env.Index.Find("ServiceAccount", ns, sa), auth))
		}
	}
	return out, why
}

// MountedTokenServiceAccounts lists the ServiceAccounts whose token an
// observed Pod holds: its own when the token volume is observed, and those
// of the observed ServiceAccount token Secrets it mounts.
func MountedTokenServiceAccounts(env *Env, pod *observation.Resource) []string {
	var out []string
	if ok, _, known := TokenExposure(env.Index, pod); ok && known {
		out = append(out, ServiceAccountOf(pod))
	}
	spec := PodSpec(pod)
	if spec == nil || isUnknown(spec) {
		return out
	}
	for _, name := range mountedSecrets(spec) {
		if sa := SecretTokenServiceAccount(env, pod.Ref.Namespace, name); sa != "" && !slices.Contains(out, sa) {
			out = append(out, sa)
		}
	}
	return out
}

// SecretTokenServiceAccount is the ServiceAccount an observed token Secret
// authenticates as ("" when the Secret is no valid token of one observed
// ServiceAccount).
func SecretTokenServiceAccount(env *Env, ns, name string) string {
	holders, state, _ := secretTokenHolders(env, ns, name)
	if state != "OBSERVED" || len(holders) != 1 {
		return ""
	}
	return holders[0]
}

// mountedSecrets lists the Secrets a pod spec mounts (secret volumes and
// projected secret sources mounted by some container).
func mountedSecrets(spec map[string]any) []string {
	byVol := map[string][]string{}
	for _, v := range asAnyList(spec["volumes"]) {
		vm, _ := v.(map[string]any)
		if s := strOf(get(vm, "secret", "secretName")); s != "" {
			byVol[strOf(vm["name"])] = append(byVol[strOf(vm["name"])], s)
		}
		for _, src := range asAnyList(get(vm, "projected", "sources")) {
			if s := strOf(get(src.(map[string]any), "secret", "name")); s != "" {
				byVol[strOf(vm["name"])] = append(byVol[strOf(vm["name"])], s)
			}
		}
	}
	var out []string
	seen := map[string]bool{}
	for _, k := range []string{"containers", "initContainers"} {
		for _, c := range asAnyList(spec[k]) {
			for _, m := range asAnyList(get(c.(map[string]any), "volumeMounts")) {
				for _, s := range byVol[strOf(get(m.(map[string]any), "name"))] {
					if !seen[s] {
						seen[s] = true
						out = append(out, s)
					}
				}
			}
		}
	}
	sort.Strings(out)
	return out
}

// CarrierlessServiceAccounts: every observed ServiceAccount is a start
// candidate, whether or not a carrier of
// its token is observed — the start capability is acquired outside the
// scenario, and a token issued earlier (projected tokens stay valid up to a
// year with the default --service-account-extend-token-expiration) may
// still be held. A ServiceAccount no foothold already carries enters from
// outside with its usability UNRESOLVED (identity.usable then stays U).
// The kube-controller-manager's controller ServiceAccounts (kube-system
// ServiceAccounts bound by a system:controller:<name> ClusterRoleBinding)
// are not start candidates: their tokens are held by the control plane.
// User and Group subjects are not start candidates.
func CarrierlessServiceAccounts(env *Env, feet []Foothold) []Foothold {
	cid := env.Ctx.Snapshot.ClusterID
	carried := map[string]bool{}
	for _, f := range feet {
		if f.Operator != nil && strOf(f.Operator["kind"]) == "ServiceAccount" {
			ref, _ := f.Operator["resource_ref"].(map[string]any)
			carried[strOf(ref["namespace"])+"/"+strOf(ref["name"])] = true
		}
	}
	controllers := map[string]bool{}
	for _, b := range env.Index.Kind("ClusterRoleBinding") {
		name, isCtrl := strings.CutPrefix(b.Ref.Name, "system:controller:")
		if !isCtrl {
			continue
		}
		for _, s := range asAnyList(get(b.Properties, "subjects")) {
			sm, _ := s.(map[string]any)
			if strOf(sm["kind"]) == "ServiceAccount" && strOf(sm["namespace"]) == "kube-system" && strOf(sm["name"]) == name {
				controllers[name] = true
			}
		}
	}
	external := map[string]any{"kind": "EXTERNAL", "resource_ref": map[string]any{"cluster_id": cid, "kind": "NetworkPosition", "name": "external"}}
	var out []Foothold
	for _, sa := range env.Index.Kind("ServiceAccount") {
		if sa.Ref.UID == "" || carried[sa.Ref.Namespace+"/"+sa.Ref.Name] {
			continue
		}
		if sa.Ref.Namespace == "kube-system" && controllers[sa.Ref.Name] {
			continue
		}
		auth := map[string]any{"kind": "SERVICEACCOUNT_TOKEN", "evidence": "serviceaccount_carrier_not_observed", "state": "UNRESOLVED"}
		out = append(out, Foothold{Operator: ServiceAccountIdentity(cid, sa.Ref.Namespace, sa.Ref.Name, sa, auth), Source: external})
	}
	return out
}

// EntryFootholds is every start position of a path: the held footholds,
// the node identities a held workload can act as (the Node authorizer
// decides their requests) and the ServiceAccounts without a held carrier.
func EntryFootholds(env *Env) ([]Foothold, bool, string) {
	feet, complete, reason := Footholds(env)
	feet = append(feet, NodeFootholds(env)...)
	feet = append(feet, CarrierlessServiceAccounts(env, feet)...)
	return feet, complete, reason
}

// EntryRows projects footholds on the entry input names a path needs and
// removes duplicates. kinds maps input name -> source (context.entry.*).
func EntryRows(env *Env, kinds map[string]string) ([]map[string]any, bool, string) {
	if row, ok := externalStart(env, kinds); ok {
		// KubeSeek-065: a location outside the cluster without Kubernetes
		// credentials is a start of its own, not one of the held footholds
		return []map[string]any{row}, true, ""
	}
	feet, complete, reason := EntryFootholds(env)
	var rows []map[string]any
	seen := map[string]bool{}
	for _, f := range feet {
		row := map[string]any{}
		ok := true
		for name, src := range kinds {
			switch src {
			case "context.entry.operator":
				if f.Operator == nil {
					ok = false
				} else {
					row[name] = f.Operator
				}
			case "context.entry.source":
				row[name] = f.Source
			case "context.entry.control":
				// a declared start capability exercised from the foothold:
				// its subject is the held identity, else the held position
				subj := any(f.Operator)
				if f.Operator == nil {
					subj = f.Source
				} else if f.Source["kind"] == "POD_NETWORK" {
					// Started from the held workload, the subject also
					// controls that Pod's execution (an EXTERNAL start with the
					// same token does not)
					held := map[string]any{}
					for k, v := range f.Operator {
						held[k] = v
					}
					held["foothold_pod_ref"] = f.Source["pod_ref"]
					subj = held
				}
				row[name] = map[string]any{"kind": "DeclaredCapability", "subject": subj, "source": f.Source}
			case "context.entry.schedule":
				// a start parameter, not a foothold: the schedule definition
				// the attacker chooses for the workloads it creates
				row[name] = AttackerSchedule(env)
			case "context.entry.execution":
				if f.Execution == nil {
					ok = false
				} else {
					row[name] = f.Execution
				}
			case "context.entry.file_write":
				// KubeSeek-043: the declared start capability — writing into
				// the static Pod manifest directory of the held execution's
				// node, whatever that directory is (host.file_access decides
				// the path against the node's kubelet configuration)
				if f.Execution == nil {
					ok = false
				} else {
					row[name] = map[string]any{"kind": "NodeFileWrite", "capability": "STATIC_POD_MANIFEST_WRITE",
						"file": map[string]any{"node_ref": f.Execution["node_ref"]}}
				}
			case "context.entry.runtime_control":
				// A held container that mounts a container runtime
				// socket from its node controls that runtime directly
				rc := RuntimeControl(env, f.Execution)
				if rc == nil {
					ok = false
					// a container with host control can reach the runtime
					// without a socket mount: that start is not modelled
					if HostControlCapable(env, f.Execution) && complete {
						complete, reason = false, "runtime_reachable_through_host_control_not_modelled"
					}
				} else {
					row[name] = rc
				}
			default:
				ok = false
				if complete {
					complete, reason = false, "entry_model_not_declared:"+src
				}
			}
		}
		if !ok {
			continue
		}
		d := wire.MustDigest(row)
		if !seen[d] {
			seen[d] = true
			rows = append(rows, row)
		}
	}
	return rows, complete, reason
}

// externalStart: when every entry input is context.entry.external_position,
// the single start row holding the cluster-external network position.
func externalStart(env *Env, kinds map[string]string) (map[string]any, bool) {
	if len(kinds) == 0 {
		return nil, false
	}
	row := map[string]any{}
	for name, src := range kinds {
		if src != "context.entry.external_position" {
			return nil, false
		}
		row[name] = map[string]any{"kind": "EXTERNAL", "resource_ref": map[string]any{"cluster_id": env.Ctx.Snapshot.ClusterID,
			"kind": "NetworkPosition", "name": "external"}}
	}
	return row, true
}

// AnonymousState reads cluster.anonymous_authentication: ENABLED, DISABLED
// or UNRESOLVED (not decidable from the collected public fields).
func AnonymousState(env *Env) (string, string) {
	// a collected AuthenticationConfiguration
	// (--authentication-config, which replaces --anonymous-auth) decides
	if s, ev, ok := authConfigAnonymous(env); ok {
		return s, ev
	}
	s, ev := anonymousDatasetState(env)
	os, oev, ok := anonymousFromOptions(env)
	if s == "UNRESOLVED" {
		if ok {
			return os, oev
		}
		return s, ev
	}
	// C (block_on_observed_conflict): the running API server's flag and the
	// mirror Pod spec it was started from must agree
	if ok && os != s {
		return "UNRESOLVED", "anonymous_auth_sources_conflict"
	}
	return s, ev
}

// anonymousFromOptions decides anonymous authentication from the captured
// kube-apiserver options: an observed --anonymous-auth value decides; with
// the flag absent from the command line and no --authentication-config
// referenced, the flag's default applies (true). ok is false otherwise
// (an authentication configuration file may govern).
func anonymousFromOptions(env *Env) (string, string, bool) {
	opts, ok, _ := OptionsOf(env.Ctx, APIServer)
	if !ok {
		return "", "", false
	}
	switch opts.State("anonymous-auth") {
	case "PRESENT":
		switch v := opts.Options["anonymous-auth"].(type) {
		case bool:
			if v {
				return "ENABLED", "apiserver_anonymous_auth_flag", true
			}
			return "DISABLED", "apiserver_anonymous_auth_flag", true
		case string:
			switch strings.ToLower(strings.TrimSpace(v)) {
			case "true":
				return "ENABLED", "apiserver_anonymous_auth_flag", true
			case "false":
				return "DISABLED", "apiserver_anonymous_auth_flag", true
			}
		}
	case "ABSENT_IN_API":
		if strOf(opts.Raw["authentication_config_reference_state"]) == "ABSENT_IN_API" {
			return "ENABLED", "apiserver_anonymous_auth_default_true", true
		}
	}
	return "", "", false
}

// anonymousDatasetState reads the collector's resolution of the flag.
func anonymousDatasetState(env *Env) (string, string) {
	ds, _ := get(env.Ctx.Snapshot.Doc, "datasets", "cluster.anonymous_authentication").(map[string]any)
	if ds == nil {
		return "UNRESOLVED", "dataset_not_collected"
	}
	items, _ := ds["items"].([]any)
	if len(items) == 0 {
		return "UNRESOLVED", "no_apiserver_observation"
	}
	state := ""
	for _, it := range items {
		im, _ := it.(map[string]any)
		res, _ := im["resolution"].(map[string]any)
		if res["status"] != "resolved" {
			return "UNRESOLVED", "apiserver_anonymous_flag_unresolved"
		}
		sv := Sourced(im["enabled"])
		v, ok := sv.Value.(bool)
		if sv.State == ValueAbsent && Sourced(im["authentication_config"]).State == ValueAbsent {
			// the flag is not given and no authentication configuration
			// file governs: --anonymous-auth defaults to true (the same
			// rule anonymousFromOptions applies to the mirror Pod spec)
			v, ok = true, true
		} else if sv.State != ValuePresent || !ok {
			return "UNRESOLVED", "apiserver_anonymous_flag_unresolved"
		}
		s := "DISABLED"
		if v {
			s = "ENABLED"
		}
		if state != "" && state != s {
			return "UNRESOLVED", "apiserver_instances_disagree"
		}
		state = s
	}
	return state, "apiserver_flag_observed"
}

// authConfigAnonymous reads the anonymous section of the API servers'
// AuthenticationConfiguration (cluster.authentication_configuration): not
// enabled is DISABLED; enabled without conditions ENABLED; enabled only for
// listed paths is DISABLED for the API resource requests the scenarios send
// when no listed path is under /api or /apis (health endpoints), else
// UNRESOLVED. ok is false when no instance's content is observed (the flag
// dataset decides then); instances must agree.
func authConfigAnonymous(env *Env) (string, string, bool) {
	ds, _ := get(env.Ctx.Snapshot.Doc, "datasets", "cluster.authentication_configuration").(map[string]any)
	items := asAnyList(ds["items"])
	if len(items) == 0 {
		return "", "", false
	}
	state, evidence := "", ""
	for _, it := range items {
		im, _ := it.(map[string]any)
		if strOf(get(im, "resolution", "status")) != "resolved" || strOf(get(im, "content", "state")) != "PRESENT" {
			return "", "", false
		}
		s, ev := "DISABLED", "authentication_configuration_anonymous_not_enabled"
		an, _ := get(im, "content", "value", "anonymous").(map[string]any)
		if an["enabled"] == true {
			conds := asAnyList(an["conditions"])
			s, ev = "ENABLED", "authentication_configuration_anonymous_enabled"
			if len(conds) > 0 {
				s, ev = "DISABLED", "authentication_configuration_anonymous_health_paths_only"
				for _, c := range conds {
					p := strOf(get(c.(map[string]any), "path"))
					if p == "/api" || p == "/apis" || strings.HasPrefix(p, "/api/") || strings.HasPrefix(p, "/apis/") {
						s, ev = "UNRESOLVED", "authentication_configuration_anonymous_resource_path_condition"
					}
				}
			}
		}
		if state != "" && state != s {
			return "UNRESOLVED", "apiserver_instances_disagree", true
		}
		state, evidence = s, ev
	}
	return state, evidence, true
}

func nodeRefOf(env *Env, name string) map[string]any {
	if n := env.Index.Find("Node", "", name); n != nil {
		return n.Ref.Wire()
	}
	return map[string]any{"cluster_id": env.Ctx.Snapshot.ClusterID, "apiVersion": "v1", "kind": "Node", "namespace": "", "name": name, "uid": ""}
}

// AttackerSchedule is the attacker-chosen schedule definition parameter.
func AttackerSchedule(env *Env) map[string]any {
	return map[string]any{
		"kind": "ScheduleDefinition", "schedule": "* * * * *", "name": "kubeseek-schedule",
		"resource_ref": map[string]any{"cluster_id": env.Ctx.Snapshot.ClusterID, "apiVersion": "kubeseek.io/v1",
			"kind": "ScheduleDefinition", "namespace": "", "name": "kubeseek-schedule", "uid": ""},
		"attacker_defined": true,
	}
}
