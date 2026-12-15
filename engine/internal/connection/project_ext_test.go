package connection

import (
	"encoding/json"
	"os"
	"testing"
)

// Projection rules of the project vocabulary
// (docs/connection-projection-extension.md 4).

func opEntry() map[string]any {
	return map[string]any{"operator": map[string]any{"username": "system:serviceaccount:ns:op",
		"resource_ref": ref("ServiceAccount", "sa-op")}, "source": map[string]any{"kind": "POD_NETWORK"}}
}

func execEntry() map[string]any {
	return map[string]any{"execution": map[string]any{"pod_ref": ref("Pod", "p"), "container_ref": map[string]any{"name": "c"}}}
}

func one(t *testing.T, w Witness) map[string]any {
	t.Helper()
	p := Project(w)
	if len(p) != 1 || p[0].Status != Verifiable {
		t.Fatalf("want one verifiable connection: %+v", p)
	}
	return p[0].Object
}

func TestExtRoleBindingGrantedRole(t *testing.T) {
	o := one(t, Witness{EffectKey: "ADMIN_API_IDENTITY", Steps: [][2]string{{"s01", "change_role_binding"}}, Choices: map[string]any{
		"entry": opEntry(), "s01.target": map[string]any{"resource_ref": ref("ClusterRole", "cr-admin")},
		"s01.proposal": map[string]any{"binding": map[string]any{"resource_ref": ref("ClusterRoleBinding", "")}},
	}})
	if o["effect"] != "ADMIN_API_IDENTITY" || !sameRef(o["target"], ref("ClusterRole", "cr-admin")) || len(o["identity_chain"].([]any)) != 0 {
		t.Fatalf("granted role is the target, identity unchanged: %v", o)
	}
	o = one(t, Witness{EffectKey: "SECRET_READ", Steps: [][2]string{{"s01", "change_role_binding"}, {"s02", "read_secret"}}, Choices: map[string]any{
		"entry": opEntry(), "s01.target": map[string]any{"resource_ref": ref("Role", "r1")},
		"s02.target": map[string]any{"resource_ref": ref("Secret", "sec")},
	}})
	if im := o["intermediate_assets"].([]any); len(im) != 1 || !sameRef(im[0], ref("Role", "r1")) || !sameRef(o["target"], ref("Secret", "sec")) {
		t.Fatalf("a granted role before the last step is intermediate: %v", o)
	}
}

func hostWitness(technique string, proposalName string) Witness {
	return Witness{EffectKey: "HOST_ROOT", Steps: [][2]string{{"s01", "create_privileged_workload"}, {"s02", technique}}, Choices: map[string]any{
		"entry":               opEntry(),
		"s01.target":          map[string]any{"resource_ref": ref("Namespace", "ns-1")},
		"s01.proposal":        map[string]any{"name": proposalName, "serviceaccount_ref": ref("ServiceAccount", "sa-x")},
		"s01.deployment_node": map[string]any{"resource_ref": ref("Node", "node-a")},
		"s02.target":          map[string]any{"resource_ref": ref("Node", "node-a")},
	}}
}

func TestExtHostControlTargetsNodeWhateverTheTechnique(t *testing.T) {
	a := Project(hostWitness("obtain_host_control", "kubeseek-a"))
	b := Project(hostWitness("ptrace_host_process", "kubeseek-b"))
	if len(a) != 1 || a[0].Status != Verifiable || a[0].ID != b[0].ID {
		t.Fatalf("one node takeover is one connection: %+v %+v", a, b)
	}
	o := a[0].Object
	roles := o["generation_roles"].([]any)
	if !sameRef(o["target"], ref("Node", "node-a")) || len(roles) != 1 || mapOf(roles[0])["role"] != RoleHostControl ||
		mapOf(roles[0])["namespace_uid"] != "ns-1" {
		t.Fatalf("host control object %v", o)
	}
	// an existing execution start: no generated role
	o = one(t, Witness{EffectKey: "HOST_ROOT", Steps: [][2]string{{"s01", "enter_host_pid_namespace"}}, Choices: map[string]any{
		"entry": execEntry(), "s01.target": map[string]any{"resource_ref": ref("Node", "node-b")},
	}})
	if len(o["generation_roles"].([]any)) != 0 || !sameRef(o["target"], ref("Node", "node-b")) {
		t.Fatalf("observed execution host control %v", o)
	}
}

func TestExtDaemonSetNodeWideExecution(t *testing.T) {
	steps := [][2]string{{"s01", "read_provided_token"}, {"s02", "use_token_for_api"}, {"s03", "deploy_daemonset"}}
	ch := map[string]any{"entry": execEntry(),
		"s01.target":   map[string]any{"subject_ref": ref("ServiceAccount", "sa-1")},
		"s03.target":   map[string]any{"resource_ref": ref("Namespace", "ns-1")},
		"s03.proposal": map[string]any{"serviceaccount_ref": ref("ServiceAccount", "sa-ds")},
	}
	o := one(t, Witness{EffectKey: "MULTI_NODE_EXEC", Steps: steps, Choices: ch})
	roles := o["generation_roles"].([]any)
	if !sameRef(o["target"], ref("Namespace", "ns-1")) || len(roles) != 1 || mapOf(roles[0])["role"] != RoleNodeWide {
		t.Fatalf("daemonset final step: %v", o)
	}
	// later steps read the DaemonSet's token
	ch["s04.target"] = map[string]any{"subject_ref": ref("ServiceAccount", "sa-ds")}
	ch["s06.target"] = map[string]any{"resource_ref": ref("Secret", "sec")}
	ch["s07.target"] = map[string]any{"resource_ref": ref("ExternalReceiver", ""), "port": 443}
	ch["s07.proposal"] = map[string]any{"system": "https"}
	o = one(t, Witness{EffectKey: "SECRET_EXPORTED", Steps: append(steps, [2]string{"s04", "read_provided_token"},
		[2]string{"s05", "use_token_for_api"}, [2]string{"s06", "read_secret"}, [2]string{"s07", "export_read_data"}), Choices: ch})
	chain := o["identity_chain"].([]any)
	if len(chain) != 2 || chain[1] != "sa-ds" {
		t.Fatalf("identity moves to the DaemonSet ServiceAccount: %v", chain)
	}
	ro := mapOf(mapOf(o["effect_details"])["read_origin"])
	if ro["role_symbol"] != RoleNodeWide || ro["service_account"] != "sa-ds" {
		t.Fatalf("read origin is the node-wide execution: %v", ro)
	}
}

func staticWitness(manifest string) Witness {
	return Witness{EffectKey: "POD_EXEC", Steps: [][2]string{{"s01", "write_static_manifest"}, {"s02", "run_static_pod"}}, Choices: map[string]any{
		"entry":        execEntry(),
		"s01.proposal": map[string]any{"definition_ref": map[string]any{"kind": "StaticPodDefinition", "name": manifest}},
		"s01.target":   map[string]any{"resource_ref": ref("HostFile", ""), "node_ref": ref("Node", "node-a")},
		"s02.target":   map[string]any{"resource_ref": map[string]any{"kind": "Pod", "name": manifest + "-node-a"}, "node_ref": ref("Node", "node-a")},
	}}
}

func TestExtStaticPodIgnoresManifestName(t *testing.T) {
	a, b := Project(staticWitness("x")), Project(staticWitness("y"))
	if len(a) != 1 || a[0].Status != Verifiable || a[0].ID != b[0].ID {
		t.Fatalf("manifest names are attacker chosen: %+v %+v", a, b)
	}
	o := a[0].Object
	roles := o["generation_roles"].([]any)
	if !sameRef(o["target"], ref("Node", "node-a")) || mapOf(roles[0])["role"] != RoleStaticPod || mapOf(roles[0])["node_uid"] != "node-a" {
		t.Fatalf("static pod object %v", o)
	}
}

func TestExtAdmission(t *testing.T) {
	o := one(t, Witness{EffectKey: "POD_EXEC", Steps: [][2]string{{"s01", "create_admission_webhook"}, {"s02", "mutate_admission_request"}}, Choices: map[string]any{
		"entry":        map[string]any{"control": map[string]any{"kind": "DeclaredCapability", "subject": map[string]any{"resource_ref": ref("ServiceAccount", "sa-op")}}},
		"s01.proposal": map[string]any{"name": "kubeseek-webhook"},
		"s02.target":   map[string]any{"target": ref("ReplicaSet", "rs-1"), "serviceaccount_ref": ref("ServiceAccount", "sa-op")},
	}})
	roles := o["generation_roles"].([]any)
	if !sameRef(o["target"], ref("ReplicaSet", "rs-1")) || mapOf(roles[0])["role"] != RoleAdmissionInjected || mapOf(roles[0])["parent_uid"] != "rs-1" {
		t.Fatalf("webhook injection object %v", o)
	}
	// the control subject is the start identity: reading its own token adds no transition
	o = one(t, Witness{EffectKey: "SECRET_READ", Steps: [][2]string{{"s01", "create_admission_webhook"}, {"s02", "mutate_admission_request"},
		{"s03", "read_provided_token"}, {"s04", "use_token_for_api"}, {"s05", "read_secret"}}, Choices: map[string]any{
		"entry":      map[string]any{"control": map[string]any{"subject": map[string]any{"resource_ref": ref("ServiceAccount", "sa-op")}}},
		"s02.target": map[string]any{"target": ref("ReplicaSet", "rs-1"), "serviceaccount_ref": ref("ServiceAccount", "sa-op")},
		"s03.target": map[string]any{"subject_ref": ref("ServiceAccount", "sa-op")},
		"s05.target": map[string]any{"resource_ref": ref("Secret", "sec")},
	}})
	if len(o["identity_chain"].([]any)) != 0 {
		t.Fatalf("no transition to the start identity: %v", o["identity_chain"])
	}
	o = one(t, Witness{EffectKey: "NATIVE_ADMISSION_MUTATION", Steps: [][2]string{{"s01", "create_mutating_policy_binding"}}, Choices: map[string]any{
		"entry": opEntry(), "s01.target": map[string]any{"resource_ref": ref("DaemonSet", "ds-1")},
	}})
	if !sameRef(o["target"], ref("DaemonSet", "ds-1")) || mapOf(o["generation_roles"].([]any)[0])["role"] != RoleAdmissionMutated {
		t.Fatalf("mutating policy object %v", o)
	}
}

func TestExtTrafficAndImage(t *testing.T) {
	o := one(t, Witness{EffectKey: "TRAFFIC_REDIRECTION", Steps: [][2]string{{"s01", "change_service_routing"}}, Choices: map[string]any{
		"entry": opEntry(), "s01.target": map[string]any{"resource_ref": ref("Endpoints", "ep")},
		"s01.proposal": map[string]any{"port": 443, "protocol": "TCP", "receiver_ref": map[string]any{"kind": "ExternalReceiver", "name": "r"}},
	}})
	if !sameRef(o["target"], ref("Endpoints", "ep")) || mapOf(o["effect_details"])["transport"] != "TCP" {
		t.Fatalf("routing object %v", o)
	}
	cap := func(svc any) map[string]any {
		return one(t, Witness{EffectKey: "TRAFFIC_SNIFFING", Steps: [][2]string{{"s01", "capture_visible_traffic"}}, Choices: map[string]any{
			"entry": execEntry(), "s01.target": map[string]any{"node_ref": ref("Node", "n"), "scope": "NODE_HOST_NETWORK"},
			"s01.target_flow": map[string]any{"pod_ref": ref("Pod", "victim"), "service_ref": svc},
		}})
	}
	if o = cap(ref("Service", "svc")); mapOf(o["target"])["kind"] != "ServiceEndpoint" || mapOf(o["effect_details"])["capture_scope"] != "NODE_HOST_NETWORK" {
		t.Fatalf("captured service flow %v", o)
	}
	if o = cap(nil); !sameRef(o["target"], ref("Pod", "victim")) {
		t.Fatalf("captured pod flow %v", o)
	}
	for _, a := range []string{"change_container_image", "redirect_by_pod_status_ip"} {
		o = one(t, Witness{EffectKey: "SAME_POD_IMAGE_CODE_EXECUTION", Steps: [][2]string{{"s01", a}}, Choices: map[string]any{
			"entry": opEntry(), "s01.target": map[string]any{"resource_ref": ref("Pod", "victim")},
		}})
		if !sameRef(o["target"], ref("Pod", "victim")) {
			t.Fatalf("%s object %v", a, o)
		}
	}
}

func TestExtExternalReach(t *testing.T) {
	w := Witness{EffectKey: "EXTERNAL_REACH", Steps: [][2]string{{"s01", "reach_exposed_service"}}, Choices: map[string]any{
		"entry": map[string]any{"source": map[string]any{"kind": "EXTERNAL", "resource_ref": map[string]any{"kind": "NetworkPosition", "name": "external"}}},
		"s01.target": map[string]any{"resource_ref": ref("Service", "svc"), "service_ref": ref("Service", "svc"),
			"backend_pods":   []any{ref("Pod", "b1"), ref("Pod", "b2")},
			"entry_points":   []any{map[string]any{"kind": "NODE_PORT", "node_port": 30003}},
			"node_addresses": []any{map[string]any{"address": "10.0.0.1"}}},
	}}
	p := Project(w)
	if len(p) != 2 || p[0].Status != Verifiable || p[0].ID == p[1].ID {
		t.Fatalf("one connection per backend: %+v", p)
	}
	o := p[0].Object
	if mapOf(o["source"])["kind"] != "ExternalNetworkStart" {
		t.Fatalf("external start %v", o["source"])
	}
	ep := mapOf(o["effect_details"])["entry_points"].([]any)
	if len(ep) != 1 || mapOf(ep[0])["node_port"] != 30003 || len(mapOf(ep[0])) != 2 {
		t.Fatalf("entry points keep kind and port only: %v", ep)
	}
	w.Choices["s01.target"].(map[string]any)["backend_pods"] = []any{}
	if p = Project(w); p[0].Status != Unverifiable || p[0].Reason != "service_backend_not_observed,target_not_reconstructed" {
		t.Fatalf("no backend: %+v", p)
	}
}

func TestExtIssuedTokenSwitchesIdentity(t *testing.T) {
	for _, a := range []string{"issue_sa_token", "read_issued_token_secret", "mount_issued_token_secret"} {
		o := one(t, Witness{EffectKey: "SECRET_READ", Steps: [][2]string{{"s01", a}, {"s02", "use_token_for_api"}, {"s03", "read_secret"}}, Choices: map[string]any{
			"entry": opEntry(), "s01.target": map[string]any{"resource_ref": ref("ServiceAccount", "sa-t")},
			"s03.target": map[string]any{"resource_ref": ref("Secret", "sec")},
		}})
		if c := o["identity_chain"].([]any); len(c) != 1 || c[0] != "sa-t" {
			t.Fatalf("%s identity chain %v", a, c)
		}
	}
}

func TestExtExecIntoOwnGeneratedPod(t *testing.T) {
	hyp := func(name string) map[string]any {
		return map[string]any{"pod_ref": map[string]any{"kind": "Pod", "name": name + "-x1", "namespace": "ns", "uid": ""},
			"container_ref": map[string]any{"name": "attacker"},
			"workload_ref":  map[string]any{"kind": "CronJob", "name": name, "namespace": "ns", "uid": ""}}
	}
	w := Witness{EffectKey: "TARGET_POD_EXEC", Steps: [][2]string{{"s01", "create_controller_with_sa"}, {"s02", "read_provided_token"},
		{"s03", "use_token_for_api"}, {"s04", "deploy_daemonset"}, {"s05", "exec_in_pod"}}, Choices: map[string]any{
		"entry":        execEntry(),
		"s01.target":   map[string]any{"resource_ref": ref("Namespace", "ns-1")},
		"s01.proposal": map[string]any{"name": "cj", "namespace": "ns", "serviceaccount_ref": ref("ServiceAccount", "sa-1")},
		"s02.target":   map[string]any{"subject_ref": ref("ServiceAccount", "sa-1")},
		"s04.target":   map[string]any{"resource_ref": ref("Namespace", "ns-1")},
		"s04.proposal": map[string]any{"name": "ds", "namespace": "ns", "serviceaccount_ref": ref("ServiceAccount", "sa-1")},
		"s05.target":   hyp("cj"),
	}}
	o := one(t, w)
	tg := mapOf(o["target"])
	if tg["kind"] != "GeneratedExecutionRole" || tg["role_symbol"] != RoleIdentityExecution || tg["service_account"] != "sa-1" {
		t.Fatalf("exec into the Pod of the first created workload, not the DaemonSet: %v", tg)
	}
	// a Pod of no step of this path stays unverifiable
	w.Choices["s05.target"] = hyp("other")
	if p := Project(w); p[0].Status != Unverifiable || p[0].Reason != "target_not_reconstructed" {
		t.Fatalf("unknown generated pod: %+v", p)
	}
	// an unknown Pod before the last step is never a null intermediate asset
	w.Steps = append(w.Steps, [2]string{"s06", "read_secret"})
	w.Choices["s06.target"] = map[string]any{"resource_ref": ref("Secret", "sec")}
	w.EffectKey = "SECRET_READ"
	if p := Project(w); p[0].Status != Unverifiable || p[0].Reason != "intermediate_not_reconstructed" {
		t.Fatalf("unknown intermediate pod: %+v", p)
	}
}

func TestExtUserStarts(t *testing.T) {
	node := one(t, Witness{EffectKey: "SERVICE_REACHABLE", Steps: [][2]string{{"s01", "connect_internal_service"}}, Choices: map[string]any{
		"entry": map[string]any{"control": map[string]any{"subject": map[string]any{"kind": "User", "username": "system:node:w1",
			"groups": []any{"system:nodes"}, "node_ref": ref("Node", "w1"), "resource_ref": map[string]any{"kind": "User", "name": "system:node:w1"}}}},
		"s01.target": map[string]any{"service_ref": ref("Service", "svc"), "backend_pods": []any{ref("Pod", "b1")}},
	}})
	if mapOf(node["source"])["kind"] != "NodeClientStart" {
		t.Fatalf("node credential start: %v", node["source"])
	}
	anon := one(t, Witness{EffectKey: "POD_EXEC", Steps: [][2]string{{"s01", "use_anonymous_api_create_workload"}, {"s02", "create_workload_from_anonymous"}}, Choices: map[string]any{
		"entry":        map[string]any{"source": map[string]any{"kind": "EXTERNAL"}},
		"s01.proposal": map[string]any{"name": "p", "namespace": "ns", "serviceaccount_ref": ref("ServiceAccount", "sa-d")},
		"s01.target":   map[string]any{"resource_ref": ref("Namespace", "ns-1")},
		"s02.target":   map[string]any{"resource_ref": ref("Namespace", "ns-1")},
	}})
	if s := mapOf(anon["source"]); s["kind"] != "User" || s["username"] != "system:anonymous" || !sameRef(anon["target"], ref("Namespace", "ns-1")) {
		t.Fatalf("anonymous start: %v", anon)
	}
}

// TestProjectVocabulary: every effect and generation role a projection can
// emit is listed in testdata/project-vocabulary.json.
func TestProjectVocabulary(t *testing.T) {
	raw, err := os.ReadFile("testdata/project-vocabulary.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Effects map[string][]string `json:"effects"`
		Roles   map[string][]string `json:"generation_roles"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	allowed := func(m map[string][]string) map[string]bool {
		out := map[string]bool{}
		for _, l := range m {
			for _, x := range l {
				out[x] = true
			}
		}
		return out
	}
	effects, roles := allowed(v.Effects), allowed(v.Roles)
	for k, e := range EffectVocabulary {
		if !effects[e] {
			t.Errorf("effect %s (from %s) is not in the vocabulary", e, k)
		}
	}
	for _, r := range []string{RoleIdentityExecution, RoleServiceClient, RoleScheduled, RoleTemplateConsumed, RoleNodeBoundToken,
		RoleExternalReceiver, RoleHostControl, RoleStaticPod, RoleNodeWide, RoleAdmissionMutated, RoleAdmissionInjected} {
		if !roles[r] {
			t.Errorf("generation role %s is not in the vocabulary", r)
		}
	}
}
