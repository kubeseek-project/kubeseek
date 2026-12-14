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
}

// Generation roles of the comparison vocabulary.
const (
	RoleIdentityExecution = "identity-execution"
	RoleServiceClient     = "internal-service-client"
	RoleScheduled         = "scheduled-execution"
	RoleTemplateConsumed  = "template-consumed-execution"
	RoleNodeBoundToken    = "node-requested-bound-token"
	RoleExternalReceiver  = "external-raw-byte-receiver"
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
}

// Project rebuilds the semantic connections of a witness. A witness that
// reaches several final targets at once (the backends of one Service)
// yields one connection per target.
func Project(w Witness) []Projected {
	b := &builder{w: w, roleCount: map[string]int{}}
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
			b.limitations = append(b.limitations, "start_container_not_bound")
		}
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
		"create_pod_for_imds", "create_controller_for_imds":
		b.settlePending("")
		b.pending = &generated{index: len(b.roles), namespaceUID: uidOf(tgt["resource_ref"]), sa: prop["serviceaccount_ref"]}
		b.roles = append(b.roles, nil) // role fixed by its later use
		if final {
			b.settlePending(RoleIdentityExecution)
			b.target = observed(tgt["resource_ref"])
		}
	case "create_cronjob":
		// the schedule itself is not an execution; its runs are
	case "run_from_schedule":
		ns := uidOf(mapOf(get("target"))["namespace_ref"])
		if ns == nil {
			ns = b.scheduleNamespace()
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
	case "exec_in_pod":
		ref := podContainerTarget(tgt["pod_ref"], tgt["container_ref"])
		if final {
			b.target = ref
		} else {
			b.intermediate = append(b.intermediate, ref)
		}
		b.reader = podContainer(tgt["pod_ref"], tgt["container_ref"])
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
		if st[1] == "create_cronjob" {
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
