package connection

import "testing"

func ref(kind, uid string) map[string]any {
	return map[string]any{"kind": kind, "name": "n-" + uid, "namespace": "ns", "uid": uid}
}

func secretWitness(createAction, workloadKind string) Witness {
	return Witness{EffectKey: "SECRET_READ", Steps: [][2]string{
		{"s01", createAction}, {"s02", "read_provided_token"}, {"s03", "use_token_for_api"}, {"s04", "read_secret"}},
		Choices: map[string]any{
			"entry": map[string]any{"operator": map[string]any{"username": "system:serviceaccount:ns:op",
				"resource_ref": ref("ServiceAccount", "sa-op")}, "source": map[string]any{"kind": "EXTERNAL"}},
			"s01.proposal":        map[string]any{"workload_kind": workloadKind, "serviceaccount_ref": ref("ServiceAccount", "sa-reader")},
			"s01.target":          map[string]any{"resource_ref": ref("Namespace", "ns-1")},
			"s01.deployment_node": map[string]any{"resource_ref": ref("Node", "node-a")},
			"s02.target":          map[string]any{"subject_ref": ref("ServiceAccount", "sa-reader")},
			"s04.target":          map[string]any{"resource_ref": ref("Secret", "sec-1")},
		}}
}

func TestProjectionIgnoresPlacementAndCreateAction(t *testing.T) {
	a := Project(secretWitness("create_pod_with_sa", "Pod"))
	w := secretWitness("create_controller_with_sa", "Deployment")
	w.Choices["s01.deployment_node"] = map[string]any{"resource_ref": ref("Node", "node-b")}
	w.Choices["entry"].(map[string]any)["source"] = map[string]any{"kind": "POD_NETWORK"}
	b := Project(w)
	if len(a) != 1 || len(b) != 1 || a[0].Status != Verifiable || a[0].ID != b[0].ID {
		t.Fatalf("same meaning must give one connection id: %+v %+v", a, b)
	}
	o := a[0].Object
	if o["effect"] != "SECRET_READ" || mapOf(o["source"])["kind"] != "ServiceAccount" {
		t.Fatalf("object %v", o)
	}
	chain := o["identity_chain"].([]any)
	if len(chain) != 1 || chain[0] != "sa-reader" {
		t.Fatalf("identity chain lists transitions by uid: %v", chain)
	}
	roles := o["generation_roles"].([]any)
	if len(roles) != 1 || mapOf(roles[0])["role"] != RoleIdentityExecution || mapOf(roles[0])["namespace_uid"] != "ns-1" {
		t.Fatalf("roles %v", roles)
	}
	if _, ok := o["data_asset"]; ok {
		t.Fatal("a plain secret read has no data_asset")
	}
}

func TestProjectionObservedExecutionMatchesLegacyShape(t *testing.T) {
	w := Witness{EffectKey: "SECRET_READ", Steps: [][2]string{{"s01", "read_provided_token"}, {"s02", "use_token_for_api"}, {"s03", "read_secret"}},
		Choices: map[string]any{
			"entry":      map[string]any{"execution": map[string]any{"pod_ref": ref("Pod", "synthetic-pod"), "container_ref": map[string]any{"name": "main"}}},
			"s01.target": map[string]any{"subject_ref": ref("ServiceAccount", "synthetic-sa")},
			"s03.target": map[string]any{"resource_ref": ref("Secret", "synthetic-data")},
		}}
	p := Project(w)
	// legacy_projection_examples.json "observed-execution"
	want := map[string]any{"effect": "SECRET_READ", "generation_roles": []any{}, "identity_chain": []any{"synthetic-sa"},
		"intermediate_assets": []any{}, "source": map[string]any{"container": "main", "kind": "PodContainer", "uid": "synthetic-pod"},
		"target": map[string]any{"kind": "Secret", "uid": "synthetic-data"}}
	wantID, _ := ID(want)
	if len(p) != 1 || p[0].ID != wantID {
		t.Fatalf("observed execution projection %v", p[0].Object)
	}
}

func TestProjectionServiceEndpointsAndHostFile(t *testing.T) {
	w := Witness{EffectKey: "SERVICE_REACHABLE", Steps: [][2]string{{"s01", "connect_internal_service"}}, Choices: map[string]any{
		"entry": map[string]any{"execution": map[string]any{"pod_ref": ref("Pod", "p"), "container_ref": map[string]any{"name": "c"}}},
		"s01.target": map[string]any{"service_ref": ref("Service", "svc"),
			"backend_pods": []any{ref("Pod", "b1"), ref("Pod", "b2")}},
	}}
	p := Project(w)
	if len(p) != 2 || mapOf(p[0].Object["target"])["kind"] != "ServiceEndpoint" || p[0].ID == p[1].ID {
		t.Fatalf("one connection per backend: %+v", p)
	}
	h := Project(Witness{EffectKey: "HOST_FILE_READ", Steps: [][2]string{{"s01", "read_host_file"}}, Choices: map[string]any{
		"entry":      map[string]any{"execution": map[string]any{"pod_ref": ref("Pod", "p"), "container_ref": map[string]any{"name": "c"}}},
		"s01.target": map[string]any{"node_ref": ref("Node", "n"), "purpose": "x", "path_collected": false},
	}})
	if len(h) != 1 || h[0].Status != Unverifiable || h[0].Reason != "host_file_path_not_collected" {
		t.Fatalf("uncollected host path must be unverifiable: %+v", h)
	}
	if _, has := mapOf(h[0].Object["target"])["path"]; has {
		t.Fatal("purpose must never stand in for the path")
	}
}

func TestProjectionUnknownEffectIsUnverifiable(t *testing.T) {
	w := secretWitness("create_pod_with_sa", "Pod")
	w.EffectKey = "NEW_EFFECT"
	if p := Project(w); p[0].Status != Unverifiable {
		t.Fatalf("unmapped effect must stay unverifiable: %+v", p)
	}
}

func TestProjectionCollectedHostPathAndEndpointAddresses(t *testing.T) {
	exec := map[string]any{"execution": map[string]any{"pod_ref": ref("Pod", "p"), "container_ref": map[string]any{"name": "c"}}}
	h := Project(Witness{EffectKey: "HOST_FILE_READ", Steps: [][2]string{{"s01", "read_host_file"}}, Choices: map[string]any{
		"entry": exec, "s01.target": map[string]any{"node_ref": ref("Node", "n"), "host_path": "/etc/kubernetes/pki/ca.crt", "exists": true},
	}})
	if len(h) != 1 || h[0].Status != Verifiable || mapOf(h[0].Object["target"])["path"] != "/etc/kubernetes/pki/ca.crt" {
		t.Fatalf("an observed host_path is the target path: %+v", h)
	}
	s := Project(Witness{EffectKey: "SERVICE_REACHABLE", Steps: [][2]string{{"s01", "connect_internal_service"}}, Choices: map[string]any{
		"entry": exec, "s01.target": map[string]any{"service_ref": ref("Service", "svc"), "backend_pods": []any{},
			"endpoint_addresses": []any{map[string]any{"ip": "10.0.0.11", "host_network": true}}},
	}})
	if len(s) != 1 || s[0].Status != Verifiable {
		t.Fatalf("endpoint address projection: %+v", s)
	}
	if b := mapOf(mapOf(s[0].Object["target"])["backend_ref"]); b["kind"] != "IPAddress" || b["address"] != "10.0.0.11" {
		t.Fatalf("host-network endpoint backend: %v", b)
	}
}
