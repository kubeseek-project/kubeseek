package api

import (
	"encoding/json"
	"reflect"
	"slices"
	"testing"
)

// Endpoints without a uid of their own (a user, a host file, a service
// endpoint, a node client start, the external network) compare by their
// fields, with the uids they refer to named.
func TestComparedDigestEndpointsWithoutUID(t *testing.T) {
	mk := func(source, target string) *digestPath {
		raw := `{"scenario": "S", "path": "p001", "value": "TRUE", "effect": "E", "connections": [{"effect": "E", "source": ` + source + `, "target": ` + target + `}]}`
		var p digestPath
		if err := json.Unmarshal([]byte(raw), &p); err != nil {
			t.Fatal(err)
		}
		return &p
	}
	ns := "app"
	d := &comparedDigest{names: map[string]objName{
		"node-1":  {Kind: "Node", Name: "worker-1"},
		"node-1b": {Kind: "Node", Name: "worker-1"}, // worker-1 recreated
		"node-2":  {Kind: "Node", Name: "worker-2"},
		"svc-1":   {Kind: "Service", Namespace: &ns, Name: "api"},
		"svc-2":   {Kind: "Service", Namespace: &ns, Name: "db"},
		"pod-1":   {Kind: "Pod", Namespace: &ns, Name: "api-0"},
		"pod-1b":  {Kind: "Pod", Namespace: &ns, Name: "api-0"},
	}}
	user := func(name string) string { return `{"kind": "User", "username": "` + name + `"}` }
	file := func(node, path string) string {
		return `{"kind": "HostFile", "node_uid": "` + node + `", "path": "` + path + `"}`
	}
	svc := func(service, backend string) string {
		return `{"kind": "ServiceEndpoint", "service_ref": {"kind": "Service", "uid": "` + service + `"}, "backend_ref": {"kind": "Pod", "uid": "` + backend + `"}}`
	}
	nodeStart := func(user, node string) string {
		ref := `{"kind": "Node", "uid": "` + node + `"}`
		return `{"kind": "NodeClientStart", "node_ref": ` + ref + `, "identity": {"kind": "ConditionalNodeIdentity", "username": "` + user + `", "groups": ["system:nodes"], "node_ref": ` + ref + `}}`
	}
	same := func(name string, a, b *digestPath, want bool) {
		t.Helper()
		if got := reflect.DeepEqual(d.connections(a), d.connections(b)); got != want {
			t.Errorf("%s: equal = %v, want %v (%v vs %v)", name, got, want, d.connections(a), d.connections(b))
		}
	}
	same("another user", mk(user("alice"), file("node-1", "/etc/a")), mk(user("bob"), file("node-1", "/etc/a")), false)
	same("another node", mk(user("alice"), file("node-1", "/etc/a")), mk(user("alice"), file("node-2", "/etc/a")), false)
	same("another file", mk(user("alice"), file("node-1", "/etc/a")), mk(user("alice"), file("node-1", "/etc/b")), false)
	same("a recreated node", mk(user("alice"), file("node-1", "/etc/a")), mk(user("alice"), file("node-1b", "/etc/a")), true)
	same("another service", mk(`{"kind": "ExternalNetworkStart"}`, svc("svc-1", "pod-1")), mk(`{"kind": "ExternalNetworkStart"}`, svc("svc-2", "pod-1")), false)
	same("a recreated backend", mk(`{"kind": "ExternalNetworkStart"}`, svc("svc-1", "pod-1")), mk(`{"kind": "ExternalNetworkStart"}`, svc("svc-1", "pod-1b")), true)
	same("another node start", mk(nodeStart("system:node:worker-1", "node-1"), file("node-1", "/etc/a")), mk(nodeStart("system:node:worker-2", "node-2"), file("node-1", "/etc/a")), false)

	uids := d.uids(mk(nodeStart("system:node:worker-1", "node-1"), svc("svc-1", "pod-1")))
	for _, want := range []string{"node-1", "svc-1", "pod-1"} {
		if !slices.Contains(uids, want) {
			t.Errorf("uids %v miss %s", uids, want)
		}
	}
	if uids := d.uids(mk(user("alice"), file("node-2", "/etc/a"))); !slices.Contains(uids, "node-2") {
		t.Errorf("uids %v miss the host file's node", uids)
	}
}
