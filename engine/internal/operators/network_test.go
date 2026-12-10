package operators

import (
	"net"
	"strings"
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
)

// crd returns a CustomResourceDefinition inventory row for group/kind.
func crd(group, kind string) map[string]any {
	return row("CustomResourceDefinition", "", strings.ToLower(kind)+"s."+group, map[string]any{"spec": map[string]any{
		"group": group, "names": map[string]any{"kind": kind},
		"versions": []any{map[string]any{"name": "v1", "served": true}}}})
}

// enforcerCRD makes a NetworkPolicy enforcer (Calico) evident.
var enforcerCRD = crd("crd.projectcalico.org", "IPPool")

const crdCollection = "K8S::apiextensions.k8s.io::CustomResourceDefinition"

func netContext(t *testing.T) *observation.Context {
	return netContextWith(t, []any{enforcerCRD}, crdCollection)
}

// netContextWith builds the shop/ops fixture with extra inventory rows and
// the given extra complete collections.
func netContextWith(t *testing.T, extra []any, extraCols ...string) *observation.Context {
	cols := map[string]any{}
	for _, k := range append([]string{"K8S::networking.k8s.io::NetworkPolicy", "K8S::core::Pod", "K8S::core::Namespace"}, extraCols...) {
		cols[k] = map[string]any{"status": "COMPLETE", "count": wire.NewInt(0), "reason": nil}
	}
	pod := func(ns, name string, labels map[string]any) map[string]any {
		r := row("Pod", ns, name, map[string]any{"spec": map[string]any{}})
		r["labels"] = labels
		return r
	}
	ns := func(name string) map[string]any {
		r := row("Namespace", "", name, map[string]any{})
		r["labels"] = map[string]any{"kubernetes.io/metadata.name": name}
		return r
	}
	np := func(nsn, name string, spec map[string]any) map[string]any {
		return row("NetworkPolicy", nsn, name, map[string]any{"spec": spec})
	}
	res := []any{
		ns("shop"), ns("ops"),
		pod("shop", "web", map[string]any{"app": "web"}),
		pod("shop", "db", map[string]any{"app": "db"}),
		pod("ops", "tool", map[string]any{"app": "tool"}),
		np("shop", "deny", map[string]any{"podSelector": map[string]any{}, "policyTypes": []any{"Ingress", "Egress"}}),
		np("shop", "web-to-db", map[string]any{"podSelector": map[string]any{"matchLabels": map[string]any{"app": "web"}},
			"policyTypes": []any{"Egress"},
			"egress": []any{map[string]any{"to": []any{map[string]any{"podSelector": map[string]any{"matchLabels": map[string]any{"app": "db"}}}},
				"ports": []any{map[string]any{"port": wire.NewInt(5432), "protocol": "TCP"}}}}}),
		np("shop", "db-from-web", map[string]any{"podSelector": map[string]any{"matchLabels": map[string]any{"app": "db"}},
			"policyTypes": []any{"Ingress"},
			"ingress":     []any{map[string]any{"from": []any{map[string]any{"podSelector": map[string]any{"matchLabels": map[string]any{"app": "web"}}}}}}}),
		np("shop", "web-api", map[string]any{"podSelector": map[string]any{"matchLabels": map[string]any{"app": "web"}},
			"policyTypes": []any{"Egress"},
			"egress": []any{map[string]any{"to": []any{map[string]any{"ipBlock": map[string]any{"cidr": "10.0.0.10/32"}}},
				"ports": []any{map[string]any{"port": wire.NewInt(6443)}}}}}),
	}
	res = append(res, extra...)
	doc := map[string]any{"format": "kubeseek.snapshot.v1", "snapshot_id": "s", "cluster_id": "c", "collected_at": "x",
		"sources": map[string]any{}, "resources": map[string]any{}, "datasets": map[string]any{},
		"inventory": map[string]any{"collections": cols, "resources": res}}
	if _, err := wire.Seal(doc); err != nil {
		t.Fatal(err)
	}
	snap, err := observation.ParseSnapshot(doc)
	if err != nil {
		t.Fatal(err)
	}
	return &observation.Context{Snapshot: snap, SnapshotSHA: snap.SHA256, ContextSHA: snap.SHA256}
}

func podEnd(t *testing.T, oc *observation.Context, ns, name string) flowEnd {
	ix := indexOf(oc)
	e, ok := endOf(ix, map[string]any{"pod_ref": map[string]any{"kind": "Pod", "namespace": ns, "name": name}})
	if !ok {
		t.Fatalf("pod %s/%s", ns, name)
	}
	return e
}

func TestNetworkPolicyFlows(t *testing.T) {
	oc := netContext(t)
	web, db, tool := podEnd(t, oc, "shop", "web"), podEnd(t, oc, "shop", "db"), podEnd(t, oc, "ops", "tool")
	cases := []struct {
		name     string
		src, dst flowEnd
		port     int64
		want     evaluate.Value
	}{
		{"allowed pair", web, db, 5432, evaluate.True},
		{"wrong port", web, db, 80, evaluate.False},
		{"db egress denied", db, web, 80, evaluate.False},
		{"other namespace into deny-all", tool, db, 5432, evaluate.False},
		{"unselected namespace egress", tool, flowEnd{external: true}, 443, evaluate.True},
		{"ipBlock to api", web, flowEnd{nodeTarget: true, ip: net.ParseIP("10.0.0.10")}, 6443, evaluate.True},
		{"ipBlock other address", web, flowEnd{nodeTarget: true, ip: net.ParseIP("10.0.0.11")}, 6443, evaluate.False},
		// the attacker picks labels: with deny-all selecting every pod, only
		// rules of the namespace can allow, and web-to-db does allow db:5432
		{"attacker pod in deny-all ns", flowEnd{attacker: true, namespace: "shop"}, db, 5432, evaluate.True},
		{"attacker pod blocked port", flowEnd{attacker: true, namespace: "shop"}, flowEnd{external: true}, 443, evaluate.False},
		{"attacker pod free namespace", flowEnd{attacker: true, namespace: "ops"}, flowEnd{external: true}, 443, evaluate.True},
	}
	for _, c := range cases {
		if got := FlowAllowed(oc, c.src, c.dst, c.port, "TCP"); got.v != c.want {
			t.Errorf("%s: got %s (%s)", c.name, got.v.Letter(), got.reason)
		}
	}
}

// An attacker Pod has one label set for both sides. In "lab", pods
// labelled app=web may not send anything (egress deny), while the target only
// admits app=web: the attacker needs app=web for ingress and must not carry it
// for egress, so no label set works — undecided, not allowed. When the egress
// deny selects another label, app=web satisfies both sides.
func TestAttackerLabelsConsistentAcrossSides(t *testing.T) {
	pod := func(ns, name string, labels map[string]any) map[string]any {
		r := row("Pod", ns, name, map[string]any{"spec": map[string]any{}})
		r["labels"] = labels
		return r
	}
	ns := func(name string) map[string]any {
		r := row("Namespace", "", name, map[string]any{})
		r["labels"] = map[string]any{"kubernetes.io/metadata.name": name}
		return r
	}
	np := func(name string, spec map[string]any) map[string]any {
		return row("NetworkPolicy", "lab", name, map[string]any{"spec": spec})
	}
	ingressFromWeb := np("api-from-web", map[string]any{"podSelector": map[string]any{"matchLabels": map[string]any{"app": "api"}},
		"policyTypes": []any{"Ingress"},
		"ingress":     []any{map[string]any{"from": []any{map[string]any{"podSelector": map[string]any{"matchLabels": map[string]any{"app": "web"}}}}}}})
	denyEgress := func(app string) map[string]any {
		return np("deny-"+app, map[string]any{"podSelector": map[string]any{"matchLabels": map[string]any{"app": app}}, "policyTypes": []any{"Egress"}})
	}
	ctx := func(extra ...any) *observation.Context {
		res := append([]any{ns("lab"), pod("lab", "api", map[string]any{"app": "api"}), ingressFromWeb, enforcerCRD}, extra...)
		cols := map[string]any{}
		for _, k := range []string{"K8S::networking.k8s.io::NetworkPolicy", "K8S::core::Pod", "K8S::core::Namespace", crdCollection} {
			cols[k] = map[string]any{"status": "COMPLETE", "count": wire.NewInt(0), "reason": nil}
		}
		doc := map[string]any{"format": "kubeseek.snapshot.v1", "snapshot_id": "s", "cluster_id": "c", "collected_at": "x",
			"sources": map[string]any{}, "resources": map[string]any{}, "datasets": map[string]any{},
			"inventory": map[string]any{"collections": cols, "resources": res}}
		if _, err := wire.Seal(doc); err != nil {
			t.Fatal(err)
		}
		snap, err := observation.ParseSnapshot(doc)
		if err != nil {
			t.Fatal(err)
		}
		return &observation.Context{Snapshot: snap, SnapshotSHA: snap.SHA256, ContextSHA: snap.SHA256}
	}
	attacker := flowEnd{attacker: true, namespace: "lab"}
	conflict := ctx(denyEgress("web"))
	if got := FlowAllowed(conflict, attacker, podEnd(t, conflict, "lab", "api"), 80, "TCP"); got.v != evaluate.Unknown {
		t.Errorf("conflicting label requirements: got %s (%s)", got.v.Letter(), got.reason)
	}
	compatible := ctx(denyEgress("db"))
	got := FlowAllowed(compatible, attacker, podEnd(t, compatible, "lab", "api"), 80, "TCP")
	if got.v != evaluate.True || !strings.Contains(got.reason, "attacker_labels:app=web") {
		t.Errorf("compatible label requirements: got %s (%s)", got.v.Letter(), got.reason)
	}
}

// An attacker Pod's address is unknown (an ipBlock peer may
// cover the pod network), and a namespace that is not observed has unknown
// labels — neither refutes.
func TestPeerMatchesUnobserved(t *testing.T) {
	oc := netContext(t)
	ix := indexOf(oc)
	cidr := map[string]any{"ipBlock": map[string]any{"cidr": "10.244.0.0/16"}}
	everything := map[string]any{"ipBlock": map[string]any{"cidr": "0.0.0.0/0"}}
	team := map[string]any{"namespaceSelector": map[string]any{"matchLabels": map[string]any{"team": "a"}}}
	attacker := flowEnd{attacker: true, namespace: "ghost"}
	cases := []struct {
		name string
		peer map[string]any
		want evaluate.Value
	}{
		{"ipBlock vs attacker pod", cidr, evaluate.Unknown},
		{"ipBlock of every address", everything, evaluate.True},
		{"namespace not observed", team, evaluate.Unknown},
		{"select-all namespaces", map[string]any{"namespaceSelector": map[string]any{}}, evaluate.True},
	}
	for _, c := range cases {
		if got := peerMatches(ix, "shop", c.peer, attacker); got.v != c.want {
			t.Errorf("%s: got %s (%s)", c.name, got.v.Letter(), got.reason)
		}
	}
	// an observed namespace still decides
	tool := podEnd(t, oc, "ops", "tool")
	if got := peerMatches(ix, "shop", team, tool); got.v != evaluate.False {
		t.Errorf("observed namespace labels: got %s (%s)", got.v.Letter(), got.reason)
	}
}

// Service backends: kube-proxy routes only to ready endpoints.
func TestBackendRoutable(t *testing.T) {
	pod := func(status map[string]any, md map[string]any) flowEnd {
		props := map[string]any{"spec": map[string]any{}}
		if status != nil {
			props["status"] = status
		}
		if md != nil {
			props["metadata"] = md
		}
		e := flowEnd{pod: &observation.Resource{Properties: props}}
		if ip, _ := status["podIP"].(string); ip != "" {
			e.ip = net.ParseIP(ip)
		} else {
			e.unknownIP = true
		}
		return e
	}
	ready := func(s string) map[string]any {
		return map[string]any{"phase": "Running", "podIP": "10.0.0.5", "conditions": []any{map[string]any{"type": "Ready", "status": s}}}
	}
	cases := []struct {
		name    string
		end     flowEnd
		publish bool
		want    string
	}{
		{"ready", pod(ready("True"), nil), false, "routable"},
		{"not ready", pod(ready("False"), nil), false, "F"},
		{"not ready, published", pod(ready("False"), nil), true, "routable"},
		{"terminated", pod(map[string]any{"phase": "Succeeded"}, nil), false, "F"},
		{"pending without IP", pod(map[string]any{"phase": "Pending"}, nil), false, "F"},
		{"status unobserved", pod(nil, nil), false, "U"},
		{"terminating", pod(ready("True"), map[string]any{"deletionTimestamp": "x"}), false, "U"},
	}
	for _, c := range cases {
		got := "routable"
		if r := backendRoutable(c.end, c.publish); r != nil {
			got = r.Value.Letter()
		}
		if got != c.want {
			t.Errorf("%s: got %s, want %s", c.name, got, c.want)
		}
	}
}

func TestReceiverPlacement(t *testing.T) {
	oc := netContext(t)
	web := podEnd(t, oc, "shop", "web")
	// web-api allows only 10.0.0.10/32:6443; with no internal ranges
	// observed in this fixture that address counts as external
	if v, _ := receiverPlacement(oc, web); v.v != evaluate.True {
		t.Fatalf("external ipBlock must allow placement: %s", v.reason)
	}
	db := podEnd(t, oc, "shop", "db")
	if v, _ := receiverPlacement(oc, db); v.v != evaluate.False {
		t.Fatalf("deny-all egress must block the receiver: %s %s", v.v.Letter(), v.reason)
	}
	tool := podEnd(t, oc, "ops", "tool")
	if v, _ := receiverPlacement(oc, tool); v.v != evaluate.True {
		t.Fatal("unrestricted egress must allow placement")
	}
}

// A claim bound to a local volume pins the Pod to the volume's node; a
// missing claim (complete collection) cannot be scheduled.
func TestVolumeTopologyFit(t *testing.T) {
	n1 := row("Node", "", "n1", map[string]any{})
	n1["labels"] = map[string]any{"kubernetes.io/hostname": "n1"}
	n2 := row("Node", "", "n2", map[string]any{})
	n2["labels"] = map[string]any{"kubernetes.io/hostname": "n2"}
	pv := row("PersistentVolume", "", "local-a", map[string]any{"spec": map[string]any{"nodeAffinity": map[string]any{"required": map[string]any{
		"nodeSelectorTerms": []any{map[string]any{"matchExpressions": []any{map[string]any{"key": "kubernetes.io/hostname", "operator": "In", "values": []any{"n1"}}}}}}}}})
	pvc := row("PersistentVolumeClaim", "app", "data", map[string]any{"spec": map[string]any{"volumeName": "local-a"}})
	oc := admissionContext(t, n1, n2, pv, pvc)
	env := &facts.Env{Ctx: oc, Index: indexOf(oc), State: facts.Observed(oc)}
	spec := func(claim string) map[string]any {
		return map[string]any{"volumes": []any{map[string]any{"name": "d", "persistentVolumeClaim": map[string]any{"claimName": claim}}}}
	}
	if r := volumeTopologyFit(env, nil, "app", spec("data"), "n1"); r != nil {
		t.Errorf("the volume's node: %s", r.Reason)
	}
	if r := volumeTopologyFit(env, nil, "app", spec("data"), "n2"); r == nil || r.Value != evaluate.False {
		t.Errorf("another node: %v", r)
	}
	if r := volumeTopologyFit(env, nil, "app", spec("gone"), "n1"); r == nil || r.Value == evaluate.True {
		t.Errorf("missing claim: %v", r)
	}
	// a claim the proposal itself creates, bound to a volume it creates
	chain := map[string]any{"request_sequence": []any{
		map[string]any{"verb": "create", "resource": "persistentvolumes", "body": map[string]any{"metadata": map[string]any{"name": "pv-new"},
			"spec": map[string]any{"nodeAffinity": map[string]any{"required": map[string]any{"nodeSelectorTerms": []any{map[string]any{
				"matchExpressions": []any{map[string]any{"key": "kubernetes.io/hostname", "operator": "In", "values": []any{"n2"}}}}}}}}}},
		map[string]any{"verb": "create", "resource": "persistentvolumeclaims", "body": map[string]any{"metadata": map[string]any{"name": "new"},
			"spec": map[string]any{"volumeName": "pv-new"}}}}}
	if r := volumeTopologyFit(env, chain, "app", spec("new"), "n2"); r != nil {
		t.Errorf("created claim on its volume's node: %s", r.Reason)
	}
	if r := volumeTopologyFit(env, chain, "app", spec("new"), "n1"); r == nil || r.Value != evaluate.False {
		t.Errorf("created claim elsewhere: %v", r)
	}
}

// Whether a policy selecting a host-network Pod is enforced, and whether
// a selector peer covers its traffic, depends on the CNI: undecided where
// an ordinary Pod would be decided by the selector.
func TestHostNetworkPodPolicy(t *testing.T) {
	oc := netContext(t)
	ix := indexOf(oc)
	web := podEnd(t, oc, "shop", "web")
	tool := podEnd(t, oc, "ops", "tool")
	plain := direction(ix, web, tool, "Egress", 443, "TCP")
	web.hostNetwork = true
	host := direction(ix, web, tool, "Egress", 443, "TCP")
	if plain.v == evaluate.True && plain.reason[:4] == "not_" {
		t.Skip("web is not selected by an egress policy in this fixture")
	}
	if host.v != evaluate.Unknown {
		t.Errorf("selected host-network Pod: %s %s (plain %s %s)", host.v.Letter(), host.reason, plain.v.Letter(), plain.reason)
	}
	peer := map[string]any{"podSelector": map[string]any{}}
	if v := peerMatches(ix, "shop", peer, web); v.v != evaluate.Unknown {
		t.Errorf("host-network peer under a matching selector: %s %s", v.v.Letter(), v.reason)
	}
}

// A Service with internalTrafficPolicy Local reaches only endpoints on
// the client's node: a backend elsewhere is refused, an unknown client
// node is undecided.
func TestServiceInternalTrafficPolicyLocal(t *testing.T) {
	ready := map[string]any{"phase": "Running", "podIP": "10.1.0.2", "conditions": []any{map[string]any{"type": "Ready", "status": "True"}}}
	backend := row("Pod", "app", "api", map[string]any{"spec": map[string]any{"nodeName": "n2", "containers": []any{}}, "status": ready})
	client := row("Pod", "app", "web", map[string]any{"spec": map[string]any{"nodeName": "n1", "containers": []any{}}, "status": ready})
	svc := row("Service", "app", "api", map[string]any{"spec": map[string]any{"internalTrafficPolicy": "Local", "selector": map[string]any{"app": "api"}}})
	oc := admissionContext(t, backend, client, svc)
	ix := indexOf(oc)
	row := map[string]any{"has_selector": true, "target_port": wire.NewInt(8080),
		"backend_pods": []any{map[string]any{"kind": "Pod", "namespace": "app", "name": "api"}},
		"service_ref":  map[string]any{"kind": "Service", "namespace": "app", "name": "api"}}
	from := map[string]any{"pod_ref": map[string]any{"kind": "Pod", "namespace": "app", "name": "web"}}
	if r := serviceFlow(oc, ix, from, row, "TCP"); r.Value != evaluate.False {
		t.Errorf("backend on another node: %s %s", r.Value.Letter(), r.Reason)
	}
	attacker := map[string]any{"kind": "POD_NETWORK", "namespace": "app", "attacker_defined": true, "hypothetical": true,
		"pod_ref": map[string]any{"kind": "Pod", "namespace": "app", "name": "kubeseek"}}
	if r := serviceFlow(oc, ix, attacker, row, "TCP"); r.Value != evaluate.Unknown {
		t.Errorf("unknown client node: %s %s", r.Value.Letter(), r.Reason)
	}
	if got := flowSourceNode(map[string]any{"node_name": "n2"}, flowEnd{}); got != "n2" {
		t.Errorf("client node from the network position: %q", got)
	}
}

// A selector-less Service reaches its Endpoints addresses. A
// host-network address is the node's host end: web's ipBlock egress allows
// 10.0.0.10:6443 only; an unexplained address stays undecided.
func TestSelectorlessServiceFlow(t *testing.T) {
	oc := netContext(t)
	ix := indexOf(oc)
	src := map[string]any{"pod_ref": map[string]any{"kind": "Pod", "namespace": "shop", "name": "web"}}
	svc := func(addrs ...any) map[string]any {
		return map[string]any{"backend_pods": []any{}, "has_selector": false, "endpoints_observed": true, "endpoint_addresses": addrs}
	}
	host := func(ip string) map[string]any {
		return map[string]any{"ip": ip, "port": wire.NewInt(6443), "host_network": true, "node_ref": map[string]any{"kind": "Node", "name": "n1"}}
	}
	cases := []struct {
		name string
		svc  map[string]any
		want evaluate.Value
	}{
		{"allowed host endpoint", svc(host("10.0.0.10")), evaluate.True},
		{"denied host endpoint", svc(host("10.0.0.11")), evaluate.False},
		{"unattributed endpoint", svc(map[string]any{"ip": "192.0.2.1", "port": wire.NewInt(6443)}), evaluate.Unknown},
		{"no endpoints", svc(), evaluate.False},
		{"endpoints not observed", map[string]any{"backend_pods": []any{}, "has_selector": false, "endpoints_observed": false}, evaluate.Unknown},
	}
	for _, c := range cases {
		if got := serviceFlow(oc, ix, src, c.svc, "TCP"); got.Value != c.want {
			t.Errorf("%s: got %s (%s)", c.name, got.Value.Letter(), got.Reason)
		}
	}
}
