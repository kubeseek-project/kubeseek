package connection

import (
	"sort"
	"strings"
)

// Projection statuses.
const (
	Verifiable   = "VERIFIABLE"
	Unverifiable = "UNVERIFIABLE"
)

// EffectVocabulary maps a definition goal.effect_key onto the connection
// effect vocabulary.
// The mapping is by effect meaning, never by scenario or path ID.
var EffectVocabulary = map[string]string{
	"HOST_FILE_READ":                    "HOST_FILE_READ",
	"NODE_SCOPED_CREDENTIAL_ACCESS":     "NODE_SCOPED_CREDENTIAL_ACCESS",
	"SERVICE_REACHABLE":                 "INTERNAL_DISCOVERY_REACHABILITY",
	"INTERNAL_SERVICE_ACCESS":           "INTERNAL_DISCOVERY_REACHABILITY",
	"SECRET_READ":                       "SECRET_READ",
	"SECRET_EXPORTED":                   "SECRET_EXFILTRATION",
	"TARGET_POD_EXEC":                   "OTHER_WORKLOAD_EXECUTION",
	"SCHEDULED_EXEC":                    "SCHEDULED_PERSISTENCE",
	"POD_EXEC":                          "WORKLOAD_TEMPLATE_INJECTION",
	"SERVICE_DENIAL":                    "SERVICE_DENIAL",
	"CLOUD_WEB_IDENTITY_TOKEN_OBTAINED": "CLOUD_WEB_IDENTITY_TOKEN_OBTAINED",
	"CLOUD_POD_IDENTITY_OBTAINED":       "CLOUD_POD_IDENTITY_OBTAINED",
	"CLOUD_NODE_IAM_ROLE_OBTAINED":      "CLOUD_NODE_IAM_ROLE_OBTAINED",
	// project vocabulary (docs/connection-projection-extension.md): the
	// effect key itself names the effect
	"ADMIN_API_IDENTITY":                  "ADMIN_API_IDENTITY",
	"EVENT_EVIDENCE_REDUCTION":            "EVENT_EVIDENCE_REDUCTION",
	"SAME_POD_IMAGE_CODE_EXECUTION":       "SAME_POD_IMAGE_CODE_EXECUTION",
	"NATIVE_ADMISSION_MUTATION":           "NATIVE_ADMISSION_MUTATION",
	"HOST_ROOT":                           "HOST_ROOT",
	"MULTI_NODE_EXEC":                     "MULTI_NODE_EXEC",
	"TRAFFIC_REDIRECTION":                 "TRAFFIC_REDIRECTION",
	"TRAFFIC_SNIFFING":                    "TRAFFIC_SNIFFING",
	"HOST_FILE_ACCESS":                    "HOST_FILE_ACCESS",
	"RELOCATED_POD_CREDENTIAL_ACCESS":     "RELOCATED_POD_CREDENTIAL_ACCESS",
	"AGGREGATED_REQUEST_RESPONSE_CONTROL": "AGGREGATED_REQUEST_RESPONSE_CONTROL",
	"MULTI_NODE_RESOURCE_IMPACT":          "MULTI_NODE_RESOURCE_IMPACT",
	"EXTERNAL_REACH":                      "EXTERNAL_REACH",
}

// Generation roles of the comparison vocabulary.
const (
	RoleIdentityExecution = "identity-execution"
	RoleServiceClient     = "internal-service-client"
	RoleScheduled         = "scheduled-execution"
	RoleTemplateConsumed  = "template-consumed-execution"
	RoleNodeBoundToken    = "node-requested-bound-token"
	RoleExternalReceiver  = "external-raw-byte-receiver"
	// project vocabulary
	RoleHostControl       = "host-control-execution"
	RoleStaticPod         = "static-pod-execution"
	RoleNodeWide          = "node-wide-execution"
	RoleAdmissionMutated  = "admission-mutated-execution"
	RoleAdmissionInjected = "admission-injected-execution"
)

// Projected is one semantic connection of a witness.
type Projected struct {
	Object map[string]any // meaning fields only
	ID     string         // "" when unverifiable
	Status string
	Reason string // why the object cannot be rebuilt (Unverifiable)
	// Limitations name parts of the comparison form that the
	// evidence cannot reconstruct (the object keeps only proven facts).
	Limitations []string
}

// Witness is the evidence of one positive candidate as recorded in the
// report: its bindings and the ordered (step, action) list.
type Witness struct {
	EffectKey string
	Choices   map[string]any
	Steps     [][2]string // (step id, action)
}

// generated is a pending generated execution whose role is fixed by how a
// later step uses it.
type generated struct {
	index        int // position in roles
	namespaceUID any
	sa           any // ServiceAccount the execution runs as
}

type builder struct {
	w            Witness
	source       any
	identity     string // current identity (UID or username)
	identities   []any
	intermediate []any
	roles        []any
	roleCount    map[string]int
	pending      *generated // the last generated execution
	reader       any        // read origin of the last data read
	target       any
	targets      []any
	dataAsset    any
	details      map[string]any
	lastSecret   any
	unverifiable []string
	limitations  []string
	// generated executions by the namespace/name the creating step chose
	// (used only to find a later step's not yet observed target; the name
	// itself never enters the meaning)
	made     map[string]madeExec
	schedKey string // the CronJob of the last create_cronjob
	anonProp map[string]any
}

type madeExec struct {
	role int // index in roles
	sa   any
}

// Project rebuilds the semantic connections of a witness. A witness that
// reaches several final targets at once (the backends of one Service)
// yields one connection per target.
func Project(w Witness) []Projected {
	b := &builder{w: w, roleCount: map[string]int{}, made: map[string]madeExec{}}
	effect, ok := EffectVocabulary[w.EffectKey]
	if !ok {
		b.unverifiable = append(b.unverifiable, "effect_key_not_mapped:"+w.EffectKey)
		effect = w.EffectKey
	}
	b.entry()
	for i, st := range w.Steps {
		b.step(st[0], st[1], i == len(w.Steps)-1)
	}
	b.settlePending("")
	targets := b.targets
	if len(targets) == 0 {
		targets = []any{b.target}
	}
	var out []Projected
	for _, t := range targets {
		obj := map[string]any{"source": b.source, "identity_chain": nonNil(b.identities),
			"intermediate_assets": nonNil(b.intermediate), "target": t, "effect": effect,
			"generation_roles": nonNil(b.roles)}
		if b.dataAsset != nil {
			obj["data_asset"] = b.dataAsset
		}
		if len(b.details) > 0 {
			obj["effect_details"] = b.details
		}
		p := Projected{Object: obj, Status: Verifiable, Limitations: dedupSorted(b.limitations)}
		reasons := append([]string(nil), b.unverifiable...)
		if b.source == nil {
			reasons = append(reasons, "source_not_reconstructed")
		}
		if t == nil {
			reasons = append(reasons, "target_not_reconstructed")
		}
		if len(reasons) > 0 {
			p.Status, p.Reason = Unverifiable, strings.Join(dedupSorted(reasons), ",")
		} else if id, err := ID(obj); err == nil {
			p.ID = id
		} else {
			p.Status, p.Reason = Unverifiable, "canonical_encoding_failed"
		}
		out = append(out, p)
	}
	return out
}

func (b *builder) entry() {
	e, _ := b.w.Choices["entry"].(map[string]any)
	switch {
	case e["execution"] != nil:
		ex, _ := e["execution"].(map[string]any)
		b.source = podContainer(ex["pod_ref"], ex["container_ref"])
		// a container holds no API identity until it reads a token: the
		// first token read is the first identity_chain entry
		b.reader = b.source
	case e["operator"] != nil:
		op, _ := e["operator"].(map[string]any)
		ref, _ := op["resource_ref"].(map[string]any)
		switch str(ref["kind"]) {
		case "ServiceAccount":
			// a ServiceAccount start: the identity itself is the source;
			// the chain lists only later identity transitions
			b.source = observed(ref)
			b.identity = str(ref["uid"])
		default:
			b.nodeStart(op)
		}
	case e["control"] != nil:
		c, _ := e["control"].(map[string]any)
		if sub, _ := c["subject"].(map[string]any); sub != nil {
			b.source = observed(sub["resource_ref"])
			if str(mapOf(sub["resource_ref"])["kind"]) == "User" {
				// a user identity (no uid): a node client credential is a
				// node start, any other user is named by its username
				if user := str(sub["username"]); sub["node_ref"] != nil || strings.HasPrefix(user, "system:node:") {
					b.nodeStart(sub)
				} else if user != "" {
					b.source = map[string]any{"kind": "User", "username": user}
					b.identity = user
				}
			}
			if str(mapOf(sub["resource_ref"])["kind"]) == "ServiceAccount" {
				// as for an operator start, the chain lists only transitions
				b.identity = str(mapOf(sub["resource_ref"])["uid"])
			}
			b.limitations = append(b.limitations, "start_container_not_bound")
		}
	case str(mapOf(e["source"])["kind"]) == "EXTERNAL":
		// a start outside the cluster network with no credential
		b.source = map[string]any{"kind": "ExternalNetworkStart"}
	}
}

// nodeStart: a node-scoped identity start (NodeClientStart). The comparison
// form also carries entry_conditions and a conditional network origin
// (api_reachability is a model description); those are not facts of the
// run and are not reconstructed.
func (b *builder) nodeStart(op map[string]any) {
	username := str(op["username"])
	nodeRef := nodeRefOf(op)
	ident := map[string]any{"kind": "ConditionalNodeIdentity", "username": username, "groups": nonNil(toSlice(op["groups"]))}
	start := map[string]any{"kind": "NodeClientStart", "identity": ident}
	if nodeRef != nil {
		ident["node_ref"] = nodeRef
		start["node_ref"] = nodeRef
	} else {
		b.limitations = append(b.limitations, "node_ref_not_bound")
	}
	b.source = start
	b.identity = username
	b.limitations = append(b.limitations, "conditional_origin_not_reconstructed")
}

func (b *builder) step(id, action string, final bool) {
	get := func(k string) map[string]any {
		m, _ := b.w.Choices[id+"."+k].(map[string]any)
		return m
	}
	tgt, prop := get("target"), get("proposal")
	switch action {
	case "modify_workload_template":
		ref := observed(tgt["resource_ref"])
		if final {
			b.target = ref
		} else {
			b.intermediate = append(b.intermediate, ref)
		}
		b.addRole(RoleTemplateConsumed, map[string]any{"parent_uid": uidOf(tgt["resource_ref"])})
	case "create_pod_with_sa", "create_workload", "create_controller_with_sa",
		"create_pod_with_cloud_sa", "create_controller_with_cloud_sa",
		"create_pod_with_pod_identity_sa", "create_controller_with_pod_identity_sa",
		"create_pod_with_new_pod_identity_sa", "create_controller_with_new_pod_identity_sa",
		"create_pod_with_new_cloud_sa", "create_controller_with_new_cloud_sa",
		"create_pod_for_imds", "create_controller_for_imds":
		b.createExecution(tgt, prop, final)
	case "use_anonymous_api_create_workload", "use_anonymous_api_create_cronjob", "use_anonymous_api_deploy_daemonset":
		// the anonymous API request; the next step makes the object
		b.anonymousStart()
		b.anonProp = prop
	case "create_workload_from_anonymous":
		b.createExecution(tgt, b.anonOr(prop), final)
	case "create_cronjob", "create_cronjob_from_anonymous":
		// the schedule itself is not an execution; its runs are
		b.schedKey = madeKey(b.anonOr(prop))
	case "run_from_schedule":
		ns := uidOf(mapOf(get("target"))["namespace_ref"])
		if ns == nil {
			ns = b.scheduleNamespace()
		}
		if b.schedKey != "" {
			b.made[b.schedKey] = madeExec{role: len(b.roles)}
		}
		b.addRole(RoleScheduled, map[string]any{"namespace_uid": ns})
		b.reader = map[string]any{"kind": "GeneratedExecutionRole", "role_symbol": RoleScheduled}
		if final {
			if ns != nil {
				b.target = map[string]any{"kind": "Namespace", "uid": ns}
			}
		}
	case "read_provided_token":
		b.settlePending(RoleIdentityExecution)
		subject := uidOf(tgt["subject_ref"])
		if s, ok := subject.(string); ok && s != b.identity {
			b.identities = append(b.identities, s)
			b.identity = s
		}
	case "use_token_for_api", "discover_internal_targets":
	case "read_secret":
		ref := observed(tgt["resource_ref"])
		b.lastSecret = ref
		if final {
			b.target = ref
		} else {
			b.intermediate = append(b.intermediate, ref)
		}
	case "export_read_data":
		b.target = map[string]any{"kind": "Receiver", "generation_role": RoleExternalReceiver,
			"name": refName(tgt["resource_ref"]), "port": tgt["port"], "transport": str(tgt["protocol"])}
		b.limitations = append(b.limitations, "receiver_address_attacker_defined", "receiver_control_origin_free_text")
		b.dataAsset = b.lastSecret
		b.details = map[string]any{"port": tgt["port"], "transport": str(prop["system"])}
		if b.reader != nil {
			b.details["read_origin"] = b.reader
		}
		b.limitations = append(b.limitations, "transfer_max_bytes_not_observed")
		if n := len(b.intermediate); n > 0 && sameRef(b.intermediate[n-1], b.lastSecret) {
			b.intermediate = b.intermediate[:n-1]
		}
	case "exec_in_pod", "run_via_node_proxy", "run_via_anonymous_kubelet":
		if action == "run_via_anonymous_kubelet" {
			b.anonymousStart()
		}
		ref := podContainerTarget(tgt["pod_ref"], tgt["container_ref"])
		reader := podContainer(tgt["pod_ref"], tgt["container_ref"])
		if ref == nil {
			// a Pod not yet observed: one of the path's own generated executions
			if gen := b.generatedTarget(tgt); gen != nil {
				ref, reader = gen, gen
			} else if !final {
				b.unverifiable = append(b.unverifiable, "intermediate_not_reconstructed")
			}
		}
		if final {
			b.target = ref
		} else if ref != nil {
			b.intermediate = append(b.intermediate, ref)
		}
		b.reader = reader
	case "read_host_file":
		t := map[string]any{"kind": "HostFile", "node_uid": uidOf(tgt["node_ref"])}
		// facts.host_files records an observed path as host_path (absent,
		// with path_collected:false, when the collector did not record it)
		if p := str(tgt["host_path"]); p != "" && tgt["path_collected"] != false {
			t["path"] = p
		} else {
			// the purpose label is never substituted for the real path
			b.unverifiable = append(b.unverifiable, "host_file_path_not_collected")
		}
		b.target = t
	case "reduce_service_availability":
		b.target = observed(tgt["resource_ref"])
	case "connect_internal_service":
		b.settlePending(RoleServiceClient)
		svc := observed(tgt["service_ref"])
		pods, _ := tgt["backend_pods"].([]any)
		for _, p := range pods {
			b.targets = append(b.targets, map[string]any{"kind": "ServiceEndpoint", "service_ref": svc, "backend_ref": observed(p)})
		}
		// a Service without a selector: its observed endpoint addresses
		addrs, _ := tgt["endpoint_addresses"].([]any)
		for _, a := range addrs {
			am := mapOf(a)
			backend := observed(am["pod_ref"])
			if backend == nil && str(am["ip"]) != "" {
				backend = map[string]any{"kind": "IPAddress", "address": str(am["ip"])}
			}
			b.targets = append(b.targets, map[string]any{"kind": "ServiceEndpoint", "service_ref": svc, "backend_ref": backend})
		}
		if len(pods) == 0 && len(addrs) == 0 {
			b.unverifiable = append(b.unverifiable, "service_backend_not_observed")
		}
	case "read_cloud_web_identity_token":
		b.settlePending(RoleIdentityExecution)
		subject := uidOf(tgt["subject_ref"])
		if s, ok := subject.(string); ok && s != b.identity {
			b.identities = append(b.identities, s)
			b.identity = s
		}
		b.cloudIdentityTarget(tgt, tgt["subject_ref"])
	case "issue_cloud_web_identity_token":
		subject := uidOf(tgt["resource_ref"])
		if s, ok := subject.(string); ok && s != b.identity {
			b.identities = append(b.identities, s)
			b.identity = s
		}
		b.cloudIdentityTarget(tgt, tgt["resource_ref"])
	case "obtain_cloud_pod_identity":
		b.settlePending(RoleIdentityExecution)
		subject := uidOf(tgt["subject_ref"])
		if s, ok := subject.(string); ok && s != b.identity {
			b.identities = append(b.identities, s)
			b.identity = s
		}
		b.cloudIdentityTarget(tgt, tgt["subject_ref"])
	case "query_cloud_imds":
		b.settlePending(RoleIdentityExecution)
		b.cloudIMDSTarget(tgt)
	case "request_bound_pod_token":
		b.nodeCredentialAccess(prop, tgt, true)
	case "read_pod_referenced_secret":
		b.nodeCredentialAccess(prop, tgt, false)

	// project vocabulary (docs/connection-projection-extension.md 4)
	case "change_role_binding":
		// the granted Role or ClusterRole; the binding name is attacker chosen
		b.asset(observed(tgt["resource_ref"]), final)
	case "edit_aws_auth_configmap", "recreate_aws_auth_configmap":
		// the edited (or deleted and created again) kube-system/aws-auth;
		// the mapped IAM role and user name are attacker chosen
		b.asset(observed(prop["configmap_ref"]), final)
	case "create_aws_auth_configmap":
		// the ConfigMap does not exist yet: its namespace (kube-system)
		b.asset(observed(tgt["resource_ref"]), final)
	case "issue_sa_token", "read_issued_token_secret", "mount_issued_token_secret":
		b.settlePending(RoleIdentityExecution)
		b.switchIdentity(uidOf(tgt["resource_ref"]))
	case "create_privileged_workload":
		b.createExecution(tgt, prop, final)
	case "obtain_host_control", "ptrace_host_process", "enter_host_pid_namespace",
		"escape_via_cgroup_v1", "escape_via_core_pattern", "load_kernel_module":
		// the technique is not meaning: control of one node is one connection
		b.settlePending(RoleHostControl)
		b.asset(observed(tgt["resource_ref"]), final)
	case "use_privileged_scc", "verify_scc_host_control", "create_admission_webhook", "write_static_manifest",
		"create_serviceaccount_for_pod_identity", "create_serviceaccount_for_irsa_trust", "delete_aws_auth_configmap":
		// no meaning of its own: a later step names what is reached
		// (webhook and manifest names are attacker chosen; the
		// ServiceAccount is the one a Pod Identity association or an IAM
		// trust policy names, and the role step names it; the deleted
		// aws-auth is named by the create that follows)
	case "write_host_file":
		t := map[string]any{"kind": "HostFile", "node_uid": uidOf(tgt["node_ref"])}
		if p := str(tgt["host_path"]); p != "" && tgt["path_collected"] != false {
			t["path"] = p
		} else {
			b.unverifiable = append(b.unverifiable, "host_file_path_not_collected")
		}
		b.asset(t, final)
	case "run_static_pod":
		node := uidOf(tgt["node_ref"])
		b.fixedGenerated(RoleStaticPod, map[string]any{"node_uid": node}, nil)
		if final && node != nil {
			b.target = map[string]any{"kind": "Node", "uid": node}
		}
	case "deploy_daemonset", "deploy_daemonset_from_anonymous":
		prop = b.anonOr(prop)
		ns := uidOf(tgt["resource_ref"])
		b.fixedGenerated(RoleNodeWide, map[string]any{"namespace_uid": ns}, prop["serviceaccount_ref"])
		if k := madeKey(prop); k != "" {
			b.made[k] = madeExec{role: len(b.roles) - 1, sa: uidOf(prop["serviceaccount_ref"])}
		}
		if final {
			b.target = observed(tgt["resource_ref"])
		}
	case "create_mutating_policy_binding":
		ref := observed(tgt["resource_ref"])
		b.asset(ref, final)
		b.addRole(RoleAdmissionMutated, map[string]any{"parent_uid": uidOf(tgt["resource_ref"])})
	case "mutate_admission_request":
		parent := mapOf(tgt["target"])
		b.fixedGenerated(RoleAdmissionInjected, map[string]any{"parent_uid": uidOf(parent)}, tgt["serviceaccount_ref"])
		if final {
			b.target = observed(parent)
		}
	case "change_container_image", "redirect_by_pod_status_ip":
		b.asset(observed(tgt["resource_ref"]), final)
	case "change_service_routing":
		b.asset(observed(tgt["resource_ref"]), final)
		b.details = map[string]any{"port": prop["port"], "transport": str(prop["protocol"])}
	case "capture_visible_traffic":
		flow := get("target_flow")
		pod, svc := observed(flow["pod_ref"]), observed(flow["service_ref"])
		var t any = pod
		if svc != nil && pod != nil {
			t = map[string]any{"kind": "ServiceEndpoint", "service_ref": svc, "backend_ref": pod}
		}
		b.asset(t, final)
		b.details = map[string]any{"capture_scope": str(tgt["scope"])}
	case "reach_exposed_service":
		svc := observed(tgt["service_ref"])
		if svc == nil {
			svc = observed(tgt["resource_ref"])
		}
		pods, _ := tgt["backend_pods"].([]any)
		for _, p := range pods {
			b.targets = append(b.targets, map[string]any{"kind": "ServiceEndpoint", "service_ref": svc, "backend_ref": observed(p)})
		}
		if len(pods) == 0 {
			b.unverifiable = append(b.unverifiable, "service_backend_not_observed")
		}
		b.details = map[string]any{"entry_points": entryPoints(tgt["entry_points"])}
	default:
		b.unverifiable = append(b.unverifiable, "action_not_projected:"+action)
	}
}

// settlePending fixes the role of the last generated execution by its use;
// a generated execution whose use is not observed keeps the identity role.
func (b *builder) settlePending(role string) {
	g := b.pending
	if g == nil {
		return
	}
	if role == "" {
		role = RoleIdentityExecution
	}
	b.pending = nil
	b.roleCount[role]++
	r := map[string]any{"role": role, "namespace_uid": g.namespaceUID}
	b.roles[g.index] = r
	gen := map[string]any{"kind": "GeneratedExecutionRole", "role_symbol": role,
		"generation_roles": []any{r}}
	if sa := uidOf(g.sa); sa != nil {
		gen["service_account"] = sa
	}
	b.reader = gen
}

// nodeCredentialAccess: node-scoped credential access (KubeSeek-041). A token request names
// the bound Pod and yields that Pod's ServiceAccount token; a referenced
// Secret read targets the Secret.
func (b *builder) nodeCredentialAccess(prop, tgt map[string]any, token bool) {
	if b.source == nil {
		if opRef, _ := prop["operator_ref"].(map[string]any); opRef != nil {
			b.nodeStart(map[string]any{"username": opRef["name"]})
		}
	}
	targets, _ := prop["targets"].(map[string]any)
	pod := observed(targets["pod"])
	if token {
		b.addRole(RoleNodeBoundToken, map[string]any{"bound_pod_uid": uidOf(targets["pod"])})
		sa := observed(targets["pod_serviceaccount"])
		if sa == nil {
			b.unverifiable = append(b.unverifiable, "bound_serviceaccount_not_observed")
		}
		b.target = sa
		return
	}
	sec := observed(targets["pod_referenced_secret"])
	if sec == nil {
		b.unverifiable = append(b.unverifiable, "referenced_secret_not_observed")
	}
	if pod != nil {
		b.intermediate = append(b.intermediate, pod)
	}
	b.target = sec
}

func (b *builder) cloudIdentityTarget(src map[string]any, saRef any) {
	id := str(src["cloud_identity"])
	if id == "" {
		b.unverifiable = append(b.unverifiable, "cloud_identity_not_reconstructed")
		return
	}
	t := map[string]any{
		"kind":      "CloudIdentity",
		"provider":  str(src["cloud_provider"]),
		"mechanism": str(src["mechanism"]),
		"id":        id,
	}
	if u := uidOf(saRef); u != nil {
		t["service_account_uid"] = u
	}
	b.target = t
	b.details = map[string]any{
		"audience": str(src["audience"]),
		// a TRUE path has the trust policy evaluated (IRSA and Pod Identity)
		"claim_limit": "IAM_PERMISSIONS_NOT_EVALUATED",
	}
}

func (b *builder) cloudIMDSTarget(src map[string]any) {
	id := str(src["cloud_identity"])
	if id == "" {
		b.unverifiable = append(b.unverifiable, "cloud_imds_identity_not_reconstructed")
		return
	}
	t := map[string]any{
		"kind":      "CloudIdentity",
		"provider":  str(src["cloud_provider"]),
		"mechanism": str(src["mechanism"]),
		"id":        id,
	}
	if u := uidOf(src["node_ref"]); u != nil {
		t["node_uid"] = u
	}
	b.target = t
	b.details = map[string]any{
		"instance_id": str(src["instance_id"]),
		"claim_limit": "IAM_PERMISSIONS_NOT_EVALUATED",
	}
}

// createExecution: a step that creates a workload under a chosen
// ServiceAccount; the role of its execution is fixed by its later use.
func (b *builder) createExecution(tgt, prop map[string]any, final bool) {
	b.settlePending("")
	b.pending = &generated{index: len(b.roles), namespaceUID: uidOf(tgt["resource_ref"]), sa: prop["serviceaccount_ref"]}
	if k := madeKey(prop); k != "" {
		b.made[k] = madeExec{role: len(b.roles), sa: uidOf(prop["serviceaccount_ref"])}
	}
	b.roles = append(b.roles, nil) // role fixed by its later use
	if final {
		b.settlePending(RoleIdentityExecution)
		b.target = observed(tgt["resource_ref"])
	}
}

// madeKey is the namespace/name a creating proposal chose.
func madeKey(prop map[string]any) string {
	if str(prop["name"]) == "" {
		return ""
	}
	return str(prop["namespace"]) + "/" + str(prop["name"])
}

// anonOr: an object made after an anonymous API request is described by
// that request's proposal.
func (b *builder) anonOr(prop map[string]any) map[string]any {
	if prop == nil && b.anonProp != nil {
		return b.anonProp
	}
	if prop == nil {
		return map[string]any{}
	}
	return prop
}

// anonymousStart: the path acts as the anonymous user (no credential); the
// network position it sends from is not meaning.
func (b *builder) anonymousStart() {
	if b.identity != "" {
		return
	}
	if s := mapOf(b.source); b.source == nil || s["kind"] == "ExternalNetworkStart" {
		b.source = map[string]any{"kind": "User", "username": "system:anonymous"}
		b.identity = "system:anonymous"
	}
}

// generatedTarget: a not yet observed Pod of a workload or schedule this
// path created, as the generated execution role of that step.
func (b *builder) generatedTarget(tgt map[string]any) any {
	for _, k := range []string{"workload_ref", "schedule_ref"} {
		r := mapOf(tgt[k])
		m, ok := b.made[str(r["namespace"])+"/"+str(r["name"])]
		if !ok || str(r["name"]) == "" {
			continue
		}
		if b.pending != nil && b.pending.index == m.role {
			b.settlePending("")
		}
		role := b.roles[m.role]
		if role == nil {
			return nil
		}
		gen := map[string]any{"kind": "GeneratedExecutionRole", "role_symbol": mapOf(role)["role"],
			"generation_roles": []any{role}}
		if m.sa != nil {
			gen["service_account"] = m.sa
		}
		return gen
	}
	return nil
}

// asset places a reached asset: the target on the last step, an
// intermediate asset before it.
func (b *builder) asset(ref any, final bool) {
	if final {
		b.target = ref
	} else if ref != nil {
		b.intermediate = append(b.intermediate, ref)
	}
}

// switchIdentity appends a ServiceAccount UID the chain moves to.
func (b *builder) switchIdentity(uid any) {
	if s, ok := uid.(string); ok && s != b.identity {
		b.identities = append(b.identities, s)
		b.identity = s
	}
}

// fixedGenerated records a generated execution whose role the creating step
// itself fixes (no later use decides it); it becomes the read origin.
func (b *builder) fixedGenerated(role string, extra map[string]any, sa any) {
	b.settlePending("")
	b.addRole(role, extra)
	gen := map[string]any{"kind": "GeneratedExecutionRole", "role_symbol": role,
		"generation_roles": []any{b.roles[len(b.roles)-1]}}
	if u := uidOf(sa); u != nil {
		gen["service_account"] = u
	}
	b.reader = gen
}

// entryPoints keeps the kind and port of each outside entry point of an
// exposed Service (node addresses are placement, not meaning).
func entryPoints(v any) []any {
	out := []any{}
	for _, e := range toSlice(v) {
		m := mapOf(e)
		p := map[string]any{"kind": str(m["kind"])}
		for _, k := range []string{"node_port", "port"} {
			if x, ok := m[k]; ok && x != nil {
				p[k] = x
			}
		}
		out = append(out, p)
	}
	return out
}

func (b *builder) addRole(name string, extra map[string]any) {
	r := map[string]any{"role": name}
	for k, v := range extra {
		r[k] = v
	}
	b.roleCount[name]++
	if name == RoleScheduled {
		r["occurrence"] = b.roleCount[name]
	} else if n := b.roleCount[name]; n > 1 {
		r["occurrence"] = n
	}
	b.roles = append(b.roles, r)
}

func (b *builder) scheduleNamespace() any {
	for _, st := range b.w.Steps {
		if st[1] == "create_cronjob" || st[1] == "create_cronjob_from_anonymous" {
			t, _ := b.w.Choices[st[0]+".target"].(map[string]any)
			return uidOf(t["resource_ref"])
		}
	}
	return nil
}

func nodeRefOf(op map[string]any) any {
	if n := observed(op["node_ref"]); n != nil {
		return n
	}
	return nil
}

func observed(ref any) any {
	m, _ := ref.(map[string]any)
	if m == nil || str(m["uid"]) == "" {
		return nil
	}
	return map[string]any{"kind": str(m["kind"]), "uid": str(m["uid"])}
}

// podContainer is the PodContainer reference of a start or read origin.
func podContainer(pod, container any) any {
	ref, _ := observed(pod).(map[string]any)
	if ref == nil {
		return nil
	}
	ref["kind"] = "PodContainer"
	if c, _ := container.(map[string]any); str(c["name"]) != "" {
		ref["container"] = str(c["name"])
	}
	return ref
}

// podContainerTarget: a Pod target with the selected container.
func podContainerTarget(pod, container any) any {
	ref, _ := observed(pod).(map[string]any)
	if ref == nil {
		return nil
	}
	if c, _ := container.(map[string]any); str(c["name"]) != "" {
		ref["container"] = str(c["name"])
	}
	return ref
}

func uidOf(ref any) any {
	m, _ := ref.(map[string]any)
	if u := str(m["uid"]); u != "" {
		return u
	}
	return nil
}

func mapOf(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

func toSlice(v any) []any {
	s, _ := v.([]any)
	return s
}

func refName(ref any) string {
	m, _ := ref.(map[string]any)
	return str(m["name"])
}

func sameRef(a, b any) bool {
	am, bm := mapOf(a), mapOf(b)
	return am != nil && bm != nil && am["kind"] == bm["kind"] && am["uid"] == bm["uid"]
}

func str(v any) string {
	s, _ := v.(string)
	return s
}

func nonNil(v []any) []any {
	if v == nil {
		return []any{}
	}
	return v
}

func dedupSorted(in []string) []string {
	s := append([]string(nil), in...)
	sort.Strings(s)
	var out []string
	for i, x := range s {
		if i == 0 || x != s[i-1] {
			out = append(out, x)
		}
	}
	return out
}
