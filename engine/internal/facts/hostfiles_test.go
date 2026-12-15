package facts

import (
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

func obj(kind, ns, name string, props map[string]any) map[string]any {
	return map[string]any{"api_version": "v1", "kind": kind, "namespace": ns, "name": name, "uid": "uid-" + name,
		"resource_version": "1", "id": "x-" + name, "type": "K8S::" + kind, "properties": props, "source_refs": []any{"x"},
		"snapshot_id": "s", "execution_verified": false, "labels": map[string]any{}, "owner_references": []any{}, "observation_status": "KNOWN"}
}

func clusterContext(t *testing.T, datasets map[string]any, items ...any) *observation.Context {
	cols := map[string]any{}
	for _, k := range []string{"K8S::core::Pod", "K8S::core::ServiceAccount", "K8S::core::Node", "K8S::core::Service", "K8S::core::Endpoints"} {
		cols[k] = map[string]any{"status": "COMPLETE", "count": wire.NewInt(0), "reason": nil}
	}
	doc := map[string]any{"format": "kubeseek.snapshot.v1", "snapshot_id": "s", "cluster_id": "c", "collected_at": "x",
		"sources": map[string]any{}, "resources": map[string]any{}, "datasets": datasets,
		"inventory": map[string]any{"collections": cols, "resources": items}}
	if _, err := wire.Seal(doc); err != nil {
		t.Fatal(err)
	}
	snap, err := observation.ParseSnapshot(doc)
	if err != nil {
		t.Fatal(err)
	}
	return &observation.Context{Snapshot: snap, SnapshotSHA: snap.SHA256, ContextSHA: snap.SHA256}
}

func running() map[string]any {
	return map[string]any{"phase": "Running", "conditions": conds("ContainersReady", "True")}
}

func hostPathPod(name, typ string, status map[string]any) map[string]any {
	spec := map[string]any{"nodeName": "n1",
		"volumes":    []any{map[string]any{"name": "v", "hostPath": map[string]any{"path": "/etc/kubernetes/pki/" + name + ".crt", "type": typ}}},
		"containers": []any{map[string]any{"name": "app", "volumeMounts": []any{map[string]any{"name": "v", "mountPath": "/m"}}}}}
	p := obj("Pod", "kube-system", name, map[string]any{"spec": spec})
	if status != nil {
		p["properties"].(map[string]any)["status"] = status
	}
	return p
}

// A hostPath volume of type File mounted by a running container
// observes that exact host file on the pod's node; other hostPath types and
// containers that do not run observe nothing.
func TestHostPathFileRows(t *testing.T) {
	hostFilesDS := map[string]any{"host.files": map[string]any{"collection": map[string]any{"status": "complete"}, "items": []any{}}}
	oc := clusterContext(t, hostFilesDS, obj("Node", "", "n1", map[string]any{}),
		hostPathPod("file", "File", running()),
		hostPathPod("dir", "Directory", running()),
		hostPathPod("unset", "", running()),
		hostPathPod("stopped", "File", map[string]any{"phase": "Succeeded"}))
	env := &Env{Ctx: oc, Index: IndexOf(oc), State: Observed(oc)}
	res := Produce(env, "facts.host_files")
	if !res.Complete {
		t.Fatalf("complete inputs must give a complete result: %+v", res)
	}
	// the running File mount, and a not-collected file of n1: the empty
	// dataset covers no node
	if len(res.Rows) != 2 || res.Rows[1]["path_collected"] != false || get(res.Rows[1], "node_ref", "name") != "n1" {
		t.Fatalf("want the running File mount and n1's uncovered marker, got %d rows: %v", len(res.Rows), res.Rows)
	}
	r := res.Rows[0]
	if r["host_path"] != "/etc/kubernetes/pki/file.crt" || r["exists"] != true || r["basis"] != HostPathFileBasis ||
		get(r, "node_ref", "name") != "n1" || r["path_collected"] != nil {
		t.Fatalf("row %v", r)
	}
	for _, k := range []string{"mode", "owner", "readable"} {
		if _, ok := r[k]; ok {
			t.Fatalf("permissions must never be inferred (%s)", k)
		}
	}
}

// A state-free source (static T-impossibility) has the observed
// rows in a hypothetical state, here one that creates a running Pod with a
// hostPath File mount.
func TestStateFreeHostFiles(t *testing.T) {
	if !StateFree("facts.host_files") {
		t.Fatal("facts.host_files reads the observed context only")
	}
	hostFilesDS := map[string]any{"host.files": map[string]any{"collection": map[string]any{"status": "complete"}, "items": []any{
		map[string]any{"metadata": map[string]any{"name": "kubelet-unit", "uid": "hf-1"}, "node_uid": "uid-n1", "path": "<not-collected>",
			"labels": map[string]any{"purpose": "kubelet_service_unit"}}}}}
	oc := clusterContext(t, hostFilesDS, obj("Node", "", "n1", map[string]any{}), hostPathPod("file", "File", running()))
	obs := Produce(&Env{Ctx: oc, Index: IndexOf(oc), State: Observed(oc)}, "facts.host_files")
	created := hostPathPod("attacker", "File", running())
	hyp := Observed(oc).Derive("create", []map[string]any{{"operation": "create", "namespace": "kube-system", "object": created}})
	got := Produce(&Env{Ctx: oc, Index: IndexOf(oc), State: hyp}, "facts.host_files")
	if wire.MustDigest(rowsAny(obs.Rows)) != wire.MustDigest(rowsAny(got.Rows)) {
		t.Fatalf("rows differ:\nobserved %v\nhypothetical %v", obs.Rows, got.Rows)
	}
}

func TestHostPathFileRowsWithoutDataset(t *testing.T) {
	oc := clusterContext(t, map[string]any{}, obj("Node", "", "n1", map[string]any{}), hostPathPod("file", "File", running()))
	env := &Env{Ctx: oc, Index: IndexOf(oc), State: Observed(oc)}
	res := Produce(env, "facts.host_files")
	if res.Complete || len(res.Rows) != 2 {
		t.Fatalf("an uncollected dataset keeps the result incomplete but still lists observed mounts: %+v", res)
	}
}

// An invalidated legacy token Secret, or one bound to an earlier
// ServiceAccount UID, holds no usable token.
func TestLegacyTokenSecretValidity(t *testing.T) {
	sec := func(name string, labels map[string]any, uid string) map[string]any {
		s := obj("Secret", "app", name, map[string]any{"type": "kubernetes.io/service-account-token",
			"metadata": map[string]any{"annotations": map[string]any{"kubernetes.io/service-account.name": "web",
				"kubernetes.io/service-account.uid": uid}}})
		if labels != nil {
			s["labels"] = labels
		}
		return s
	}
	oc := clusterContext(t, map[string]any{}, obj("ServiceAccount", "app", "web", map[string]any{}),
		sec("ok", nil, "uid-web"), sec("invalid", map[string]any{"kubernetes.io/legacy-token-invalid-since": "2026-01-01"}, "uid-web"),
		sec("stale", nil, "uid-old"))
	env := &Env{Ctx: oc, Index: IndexOf(oc), State: Observed(oc)}
	if h, st, _ := secretTokenHolders(env, "app", "ok"); len(h) != 1 || st != "OBSERVED" {
		t.Fatalf("valid token: %v %s", h, st)
	}
	for _, n := range []string{"invalid", "stale"} {
		if h, _, _ := secretTokenHolders(env, "app", n); len(h) != 0 {
			t.Fatalf("%s token: %v", n, h)
		}
	}
}

// An ingress rule without peers admits every source (empty selectors);
// an ipBlock peer is listed with its block (its membership is undecided).
func TestPeerRowsAllSourcesAndIPBlock(t *testing.T) {
	np := obj("NetworkPolicy", "app", "np", map[string]any{"spec": map[string]any{"podSelector": map[string]any{},
		"ingress": []any{
			map[string]any{"ports": []any{map[string]any{"port": wire.NewInt(80)}}},
			map[string]any{"from": []any{map[string]any{"ipBlock": map[string]any{"cidr": "10.0.0.0/8"}}}},
		}}})
	np["api_version"] = "networking.k8s.io/v1"
	oc := clusterContext(t, map[string]any{}, np)
	rows := Produce(&Env{Ctx: oc, Index: IndexOf(oc), State: Observed(oc)}, "facts.network_peer_selectors").Rows
	var all, block map[string]any
	for _, r := range rows {
		if r["all_sources"] == true {
			all = r
		}
		if r["ip_block"] != nil {
			block = r
		}
	}
	if all == nil || !LabelsMatch(all["namespace_selector"].(map[string]any), map[string]any{"x": "y"}) {
		t.Fatalf("allow-all rule: %v", rows)
	}
	if block == nil {
		t.Fatalf("ipBlock peer: %v", rows)
	}
}

// A node's referenced-Secret candidates include the Secrets of the
// PersistentVolumes bound to its Pods' claims (another namespace allowed).
func TestNodeCredentialsIncludePVSecrets(t *testing.T) {
	pod := obj("Pod", "app", "db", map[string]any{"spec": map[string]any{"nodeName": "n1",
		"containers": []any{map[string]any{"name": "c"}},
		"volumes":    []any{map[string]any{"name": "d", "persistentVolumeClaim": map[string]any{"claimName": "data"}}}}})
	pvc := obj("PersistentVolumeClaim", "app", "data", map[string]any{"spec": map[string]any{"volumeName": "pv1"}})
	pv := obj("PersistentVolume", "", "pv1", map[string]any{"spec": map[string]any{"csi": map[string]any{"driver": "d",
		"nodePublishSecretRef": map[string]any{"name": "creds", "namespace": "storage"}}}})
	oc := clusterContext(t, map[string]any{}, obj("Node", "", "n1", map[string]any{}), pod, pvc, pv)
	env := &Env{Ctx: oc, Index: IndexOf(oc), State: Observed(oc), Hints: map[string]any{"group_id": "node_credentials", "variant": "referenced_secret",
		"operator_ref": map[string]any{"kind": "User", "name": "system:node:n1"}, "source_ref": map[string]any{"kind": "NetworkPosition"}}}
	rows := Produce(env, "facts.method_request_candidates").Rows
	found := false
	for _, r := range rows {
		if get(r, "targets", "pod_referenced_secret", "namespace") == "storage" && get(r, "targets", "pod_referenced_secret", "name") == "creds" {
			found = true
		}
	}
	if !found {
		t.Fatalf("the PV's node publish secret is a candidate: %v", rows)
	}
}

// A scheduled Pod whose status was not collected may run; the client
// and flow domains that leave it out are not complete.
func TestStatusUncollectedPodsKeepDomainsOpen(t *testing.T) {
	app := obj("Pod", "app", "a", map[string]any{"spec": map[string]any{"nodeName": "n1", "containers": []any{map[string]any{"name": "c"}}}})
	app["labels"] = map[string]any{"app": "a"}
	svc := obj("Service", "app", "s", map[string]any{"spec": map[string]any{"selector": map[string]any{"app": "a"},
		"ports": []any{map[string]any{"port": wire.NewInt(80)}}}})
	oc := clusterContext(t, map[string]any{}, obj("Node", "", "n1", map[string]any{}), app, svc)
	env := &Env{Ctx: oc, Index: IndexOf(oc), State: Observed(oc), Hints: map[string]any{"service_ref": map[string]any{"name": "s"}}}
	if r := Produce(env, "facts.service_clients"); r.Complete || r.Reason != "client_pod_status_not_collected" {
		t.Fatalf("service clients: a status-uncollected Pod keeps the domain open: %+v", r)
	}
	if r := Produce(env, "facts.network_flow_candidates"); r.Complete || r.Reason != "service_backend_pod_status_not_collected" {
		t.Fatalf("network flows: a status-uncollected backend keeps the domain open: %+v", r)
	}
}

// Discovery knowledge is complete only for service enumeration; any
// other or unresolved request leaves it undecided instead of empty.
func TestDiscoveryCandidatesOnlyEnumeration(t *testing.T) {
	oc := clusterContext(t, map[string]any{}, obj("Service", "app", "s1", map[string]any{}))
	mk := func(reqs map[string]any) Result {
		return Produce(&Env{Ctx: oc, Index: IndexOf(oc), State: Observed(oc), Requests: reqs}, "facts.discovery_candidates")
	}
	if r := mk(map[string]any{"selected": map[string]any{"operation": "enumerate_services", "system": "DNS", "fingerprint": "f"}}); !r.Complete || len(r.Rows) != 1 {
		t.Fatalf("enumeration: %+v", r)
	}
	if r := mk(map[string]any{"selected": map[string]any{"resource": "selfsubjectrulesreviews", "verb": "create"}}); r.Complete {
		t.Fatal("a permission query's knowledge is not modelled: incomplete, not empty")
	}
	if r := mk(map[string]any{"selected": map[string]any{"operation": "enumerate_services", "body": map[string]any{"$unresolved": "x"}}}); r.Complete {
		t.Fatal("an unresolved request: incomplete")
	}
}

// A node the host.files dataset covers keeps its listed files only (a
// complete domain for it); a node it does not cover gets a not-collected
// file, so its lineages stay undecided.
func TestHostFilesNodeCoverage(t *testing.T) {
	ds := map[string]any{"host.files": map[string]any{"collection": map[string]any{"status": "complete"}, "items": []any{
		map[string]any{"node_uid": "uid-n1", "path": "/etc/kubernetes/admin.conf", "exists": true,
			"metadata": map[string]any{"name": "admin.conf", "uid": "f1"}, "labels": map[string]any{"purpose": "kubeconfig"},
			"resolution": map[string]any{"status": "resolved"}}}}}
	oc := clusterContext(t, ds, obj("Node", "", "n1", map[string]any{}), obj("Node", "", "n2", map[string]any{}))
	res := Produce(&Env{Ctx: oc, Index: IndexOf(oc), State: Observed(oc)}, "facts.host_files")
	if !res.Complete || len(res.Rows) != 2 {
		t.Fatalf("rows %v", res.Rows)
	}
	byNode := map[string]map[string]any{}
	for _, r := range res.Rows {
		byNode[strOf(get(r, "node_ref", "name"))] = r
	}
	if byNode["n1"]["host_path"] != "/etc/kubernetes/admin.conf" || byNode["n1"]["path_collected"] != nil {
		t.Fatalf("covered node: %v", byNode["n1"])
	}
	if byNode["n2"]["path_collected"] != false || byNode["n2"]["coverage"] != "node_not_covered_by_host_files" {
		t.Fatalf("uncovered node: %v", byNode["n2"])
	}
}

// A Service without a selector routes to its Endpoints addresses; a
// host-network address is attributed to the node, never to one of the
// host-network pods that share it.
func TestSelectorlessServiceEndpoints(t *testing.T) {
	hostPod := func(name string) map[string]any {
		p := obj("Pod", "kube-system", name, map[string]any{"spec": map[string]any{"nodeName": "n1", "hostNetwork": true,
			"containers": []any{map[string]any{"name": "c"}}}, "status": map[string]any{"phase": "Running", "podIP": "10.0.0.11"}})
		return p
	}
	app := obj("Pod", "default", "app", map[string]any{"spec": map[string]any{"nodeName": "n1", "containers": []any{map[string]any{"name": "c"}}},
		"status": map[string]any{"phase": "Running", "podIP": "10.244.0.5"}})
	svc := obj("Service", "default", "kubernetes", map[string]any{"spec": map[string]any{"clusterIP": "10.96.0.1",
		"ports": []any{map[string]any{"name": "https", "port": wire.NewInt(443), "targetPort": wire.NewInt(6443)}}}})
	ep := obj("Endpoints", "default", "kubernetes", map[string]any{"subsets": []any{map[string]any{
		"addresses":         []any{map[string]any{"ip": "10.0.0.11"}, map[string]any{"ip": "10.244.0.5"}, map[string]any{"ip": "192.0.2.9"}},
		"notReadyAddresses": []any{map[string]any{"ip": "10.244.0.99"}},
		"ports":             []any{map[string]any{"name": "https", "port": wire.NewInt(6443)}}}}})
	ep["uid"], ep["id"] = "uid-endpoints-kubernetes", "x-endpoints-kubernetes"
	oc := clusterContext(t, map[string]any{}, obj("Node", "", "n1", map[string]any{}), hostPod("kube-apiserver"), hostPod("etcd"), app, svc, ep)
	env := &Env{Ctx: oc, Index: IndexOf(oc), State: Observed(oc)}
	res := Produce(env, "facts.service_endpoints")
	if len(res.Rows) != 1 {
		t.Fatalf("rows %v", res.Rows)
	}
	row := res.Rows[0]
	addrs := row["endpoint_addresses"].([]any)
	if row["endpoints_observed"] != true || len(addrs) != 3 {
		t.Fatalf("ready addresses only: %v", row)
	}
	host, pod, unattributed := addrs[0].(map[string]any), addrs[1].(map[string]any), addrs[2].(map[string]any)
	if host["host_network"] != true || get(host, "node_ref", "name") != "n1" || host["pod_ref"] != nil {
		t.Fatalf("host-network address must belong to the node: %v", host)
	}
	if get(pod, "pod_ref", "name") != "app" || pod["host_network"] != nil {
		t.Fatalf("pod address: %v", pod)
	}
	if unattributed["pod_ref"] != nil || unattributed["node_ref"] != nil {
		t.Fatalf("an unexplained address stays unattributed: %v", unattributed)
	}
	if n, _ := wire.AsInt64(host["port"]); n != 6443 {
		t.Fatalf("endpoint port %v", host["port"])
	}
}

// One delete request per observed Event, in the Event's API group.
func TestDeleteEventProposal(t *testing.T) {
	ev := obj("Event", "app", "e1", map[string]any{"metadata": map[string]any{}})
	ev["api_version"] = "events.k8s.io/v1"
	oc := clusterContext(t, map[string]any{}, ev)
	target := map[string]any{"kind": "Event", "namespace": "app", "name": "e1", "uid": "uid-e1"}
	env := &Env{Ctx: oc, Index: IndexOf(oc), State: Observed(oc), Hints: map[string]any{"action": "delete_event", "target_ref": target}}
	res := Produce(env, "context.action_proposals")
	if !res.Complete || len(res.Rows) != 1 {
		t.Fatalf("proposals %+v", res)
	}
	p := res.Rows[0]
	if p["verb"] != "delete" || p["api_group"] != "events.k8s.io" || p["resource"] != "events" || p["name"] != "e1" {
		t.Fatalf("proposal %v", p)
	}
}

// facts.events reads the observed context only: a hypothetical state (here
// after a role binding create) has the observed rows, so the engine may
// share them among states.
func TestStateFreeEvents(t *testing.T) {
	if !StateFree("facts.events") {
		t.Fatal("facts.events reads the observed context only")
	}
	ev := obj("Event", "app", "e1", map[string]any{"metadata": map[string]any{}, "involvedObject": map[string]any{"kind": "Pod", "name": "p"}})
	oc := clusterContext(t, map[string]any{}, ev)
	obs := Produce(&Env{Ctx: oc, Index: IndexOf(oc), State: Observed(oc)}, "facts.events")
	binding := map[string]any{"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding",
		"metadata": map[string]any{"name": "grab", "namespace": "app"},
		"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "admin"}}
	hyp := Observed(oc).Derive("bind", []map[string]any{{"operation": "create", "namespace": "app", "object": binding}})
	got := Produce(&Env{Ctx: oc, Index: IndexOf(oc), State: hyp}, "facts.events")
	if len(obs.Rows) != 1 || wire.MustDigest(rowsAny(obs.Rows)) != wire.MustDigest(rowsAny(got.Rows)) {
		t.Fatalf("rows differ:\nobserved %v\nhypothetical %v", obs.Rows, got.Rows)
	}
}

// Workload sets group running pods by their top-level controller.
func TestWorkloadSets(t *testing.T) {
	pod := func(name, node string, owners ...any) map[string]any {
		p := obj("Pod", "app", name, map[string]any{"spec": map[string]any{"nodeName": node, "containers": []any{map[string]any{"name": "c"}}},
			"status": running()})
		if owners != nil {
			p["owner_references"] = owners
		}
		return p
	}
	ref := func(kind, name string) map[string]any {
		return map[string]any{"kind": kind, "name": name, "uid": "uid-" + name, "controller": true}
	}
	dep := obj("Deployment", "app", "shop", map[string]any{})
	rs := obj("ReplicaSet", "app", "shop-1", map[string]any{})
	rs["owner_references"] = []any{ref("Deployment", "shop")}
	oc := clusterContext(t, map[string]any{}, obj("Node", "", "n1", map[string]any{}), obj("Node", "", "n2", map[string]any{}), dep, rs,
		pod("shop-a", "n1", ref("ReplicaSet", "shop-1")), pod("shop-b", "n2", ref("ReplicaSet", "shop-1")), pod("solo", "n1"))
	env := &Env{Ctx: oc, Index: IndexOf(oc), State: Observed(oc)}
	rows := Produce(env, "facts.workload_sets").Rows
	if len(rows) != 2 {
		t.Fatalf("want the Deployment set and the standalone pod: %v", rows)
	}
	var shop map[string]any
	for _, r := range rows {
		if get(r, "workload_ref", "kind") == "Deployment" {
			shop = r
		}
	}
	if shop == nil || len(shop["members"].([]any)) != 2 || len(shop["node_refs"].([]any)) != 2 {
		t.Fatalf("deployment set %v", shop)
	}
	ws := get(shop, "resource_ref").(map[string]any)
	env.Hints = map[string]any{"action": "consume_node_resources", "target_ref": ws}
	if p := Produce(env, "context.action_proposals"); !p.Complete || len(p.Rows) != 1 || p.Rows[0]["operation"] != "consume_node_resources" {
		t.Fatalf("consume proposal %+v", p)
	}
}
