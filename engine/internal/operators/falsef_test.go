package operators

import (
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
)

func objectsContext(t *testing.T, kinds []string, rows ...any) *observation.Context {
	cols := map[string]any{}
	for _, k := range kinds {
		cols["K8S::x::"+k] = map[string]any{"status": "COMPLETE", "count": wire.NewInt(0), "reason": nil}
	}
	doc := map[string]any{"format": "kubeseek.snapshot.v1", "snapshot_id": "s", "cluster_id": "c", "collected_at": "x",
		"sources": map[string]any{}, "resources": map[string]any{}, "datasets": authModes(),
		"inventory": map[string]any{"collections": cols, "resources": rows}}
	if _, err := wire.Seal(doc); err != nil {
		t.Fatal(err)
	}
	snap, err := observation.ParseSnapshot(doc)
	if err != nil {
		t.Fatal(err)
	}
	return &observation.Context{Snapshot: snap, SnapshotSHA: snap.SHA256, ContextSHA: snap.SHA256}
}

// Only a ServiceAccount token needs its ServiceAccount; token users
// (OIDC, static, webhook) need no API object.
func TestIdentityUsableWithoutObject(t *testing.T) {
	oc := objectsContext(t, []string{"ServiceAccount"}, row("ServiceAccount", "app", "web", map[string]any{}))
	auth := map[string]any{"state": "OBSERVED", "kind": "BEARER_TOKEN"}
	use := func(subject map[string]any) string {
		r := identityUsable(testEnv{oc}, map[string]any{"actor": subject, "subject": subject})
		return r.Value.Letter() + ":" + r.Reason
	}
	user := map[string]any{"username": "alice@example.com", "groups": []any{"system:authenticated"}, "authentication": auth}
	if got := use(user); got != "T:identity_usable" {
		t.Errorf("token user: %s", got)
	}
	present := map[string]any{"username": "system:serviceaccount:app:web", "authentication": auth}
	if got := use(present); got != "T:identity_usable" {
		t.Errorf("observed ServiceAccount without uid in the row: %s", got)
	}
	absent := map[string]any{"username": "system:serviceaccount:app:gone", "authentication": auth}
	if got := use(absent); got != "F:serviceaccount_not_observed" {
		t.Errorf("absent ServiceAccount: %s", got)
	}
}

// KubeSeek-011: a ServiceAccount the hypothetical state created exists
// in that state. A token issued for it is valid there and its identity is
// usable; in the observed state, or for another name, it is absent.
func TestCreatedServiceAccountExistsInState(t *testing.T) {
	oc := objectsContext(t, []string{"ServiceAccount", "Namespace"}, row("Namespace", "", "app", map[string]any{}))
	create := map[string]any{"verb": "create", "api_group": "", "resource": "serviceaccounts", "namespace": "app", "name": "report-client",
		"body":        map[string]any{"apiVersion": "v1", "kind": "ServiceAccount", "metadata": map[string]any{"name": "report-client", "namespace": "app"}},
		"fingerprint": "fp"}
	after := facts.Observed(oc).Derive("t", []map[string]any{create})
	cred := func(name string) map[string]any {
		return map[string]any{"kind": "SERVICEACCOUNT_TOKEN", "authentication": map[string]any{"state": "OBSERVED"},
			"subject_ref": map[string]any{"kind": "ServiceAccount", "namespace": "app", "name": name, "uid": ""}}
	}
	valid := func(name string, st facts.State) string {
		r := credentialValidFor(testEnv{oc}, map[string]any{"credential": cred(name), "state": st})
		return r.Value.Letter() + ":" + r.Reason
	}
	if got := valid("report-client", after); got[0] != 'T' {
		t.Errorf("token of the created ServiceAccount in the state after: %s", got)
	}
	if got := valid("report-client", facts.Observed(oc)); got != "F:serviceaccount_not_observed" {
		t.Errorf("observed state: %s", got)
	}
	if got := valid("other", after); got != "F:serviceaccount_not_observed" {
		t.Errorf("another name: %s", got)
	}
	auth := map[string]any{"state": "OBSERVED", "kind": "SERVICEACCOUNT_TOKEN", "obtained": true}
	id := map[string]any{"username": "system:serviceaccount:app:report-client", "authentication": auth,
		"resource_ref": map[string]any{"kind": "ServiceAccount", "namespace": "app", "name": "report-client", "uid": ""}}
	if r := identityUsable(testEnv{oc}, map[string]any{"actor": id, "subject": id, "state": after}); r.Value != evaluate.True {
		t.Errorf("identity of the created ServiceAccount: %s %s", r.Value.Letter(), r.Reason)
	}
	if r := identityUsable(testEnv{oc}, map[string]any{"actor": id, "subject": id}); r.Reason != "serviceaccount_not_observed" {
		t.Errorf("without the state: %s %s", r.Value.Letter(), r.Reason)
	}
}

// Root without CAP_DAC_OVERRIDE still writes a root-owned file
// through the owner bits; image groups are not observed under the default
// supplementalGroupsPolicy.
func TestHostWriteDAC(t *testing.T) {
	pod := func(sc, psc map[string]any) map[string]any {
		return row("Pod", "app", "p", map[string]any{"spec": map[string]any{"securityContext": psc,
			"containers": []any{map[string]any{"name": "c", "securityContext": sc}}}})
	}
	dropDAC := map[string]any{"runAsUser": wire.NewInt(0), "capabilities": map[string]any{"drop": []any{"DAC_OVERRIDE"}}}
	user := map[string]any{"runAsUser": wire.NewInt(1000), "runAsGroup": wire.NewInt(1000)}
	exec := map[string]any{"pod_ref": map[string]any{"kind": "Pod", "namespace": "app", "name": "p"}, "container_ref": map[string]any{"name": "c"}}
	file := func(mode string, uid, gid int64) map[string]any {
		return map[string]any{"mode": mode, "owner": map[string]any{"uid": wire.NewInt(uid), "gid": wire.NewInt(gid)}}
	}
	cases := []struct {
		name string
		p    map[string]any
		f    map[string]any
		want string
	}{
		{"root owner bits without DAC_OVERRIDE", pod(dropDAC, nil), file("0644", 0, 0), "U:lsm_and_acl_not_observed"},
		{"root, read-only owner bits", pod(dropDAC, nil), file("0444", 0, 0), "F:dac_denies_write"},
		{"group-writable, image groups unknown", pod(user, nil), file("0664", 0, 5), "U:image_supplemental_groups_not_observed"},
		{"group-writable, Strict groups", pod(user, map[string]any{"supplementalGroupsPolicy": "Strict"}), file("0664", 0, 5), "F:dac_denies_write"},
	}
	for _, c := range cases {
		oc := objectsContext(t, []string{"Pod"}, c.p)
		r := hostWriteDAC(testEnv{oc}, exec, c.f)
		if got := r.Value.Letter() + ":" + r.Reason; got != c.want {
			t.Errorf("%s: got %s, want %s", c.name, got, c.want)
		}
	}
}

// The Node authorizer graph links a Pod to Secrets of its inline
// volumes and, through claims and volumes, to volume secrets in other
// namespaces.
func TestNodeGraphVolumeSecrets(t *testing.T) {
	pvc := row("PersistentVolumeClaim", "app", "data", map[string]any{"spec": map[string]any{"volumeName": "pv1"}})
	pv := row("PersistentVolume", "", "pv1", map[string]any{"spec": map[string]any{"csi": map[string]any{"driver": "d",
		"nodePublishSecretRef": map[string]any{"name": "creds", "namespace": "storage"}}}})
	spec := map[string]any{"volumes": []any{map[string]any{"name": "v", "persistentVolumeClaim": map[string]any{"claimName": "data"}}}}
	ix := indexOf(objectsContext(t, []string{"PersistentVolumeClaim", "PersistentVolume"}, pvc, pv))
	if got := pvSecretReference(ix, "app", spec, "storage", "creds"); got.Letter() != "T" {
		t.Errorf("PV secret in another namespace: %s", got.Letter())
	}
	if got := pvSecretReference(ix, "app", spec, "app", "creds"); got.Letter() != "F" {
		t.Errorf("same name, other namespace: %s", got.Letter())
	}
	empty := indexOf(objectsContext(t, nil))
	if got := pvSecretReference(empty, "app", spec, "storage", "creds"); got.Letter() != "U" {
		t.Errorf("claim not observed: %s", got.Letter())
	}
	inline := map[string]any{"volumes": []any{map[string]any{"name": "c", "cephfs": map[string]any{"secretRef": map[string]any{"name": "ceph"}}}}}
	if refs := facts.PodSecretRefs(inline); len(refs) != 1 || refs[0] != "ceph" {
		t.Errorf("inline volume secret: %v", refs)
	}
}

// NodeRestriction: a node identity creates only mirror Pods bound to itself
// without API object references, and writes only Pods bound to itself.
func TestNodeRestriction(t *testing.T) {
	ksPod := row("Pod", "kube-system", "kube-apiserver-n1", map[string]any{"spec": map[string]any{"nodeName": "n1"}})
	other := row("Pod", "app", "web", map[string]any{"spec": map[string]any{"nodeName": "n2"}})
	n1 := row("Node", "", "n1", map[string]any{})
	oc := objectsContext(t, []string{"Pod"}, ksPod, other, n1)
	for _, r := range oc.Snapshot.Resources {
		if r.Ref.Name == "kube-apiserver-n1" {
			r.Supplement = &observation.SupplementItem{Ref: r.Ref, Fields: map[string]any{"scenarioCapturedComponentOptions": map[string]any{
				"state": "PRESENT", "value": map[string]any{"component": "kube-apiserver",
					"option_states": map[string]any{"enable-admission-plugins": "PRESENT", "disable-admission-plugins": "ABSENT_IN_API", "admission-control": "ABSENT_IN_API"},
					"options":       map[string]any{"enable-admission-plugins": []any{"NodeRestriction"}}}}}}
		}
	}
	ix := indexOf(oc)
	nodeUID := ""
	for _, r := range oc.Snapshot.Resources {
		if r.Ref.Kind == "Node" {
			nodeUID = r.Ref.UID
		}
	}
	nodeOwner := []any{map[string]any{"apiVersion": "v1", "kind": "Node", "name": "n1", "uid": nodeUID, "controller": true}}
	pod := func(ann map[string]any, spec map[string]any) map[string]any {
		return map[string]any{"verb": "create", "api_group": "", "resource": "pods", "namespace": "app",
			"body": map[string]any{"metadata": map[string]any{"annotations": ann, "ownerReferences": nodeOwner}, "spec": spec}}
	}
	mirror := map[string]any{"kubernetes.io/config.mirror": "hash"}
	noOwner := pod(mirror, map[string]any{"nodeName": "n1", "containers": []any{}})
	noOwner["body"].(map[string]any)["metadata"].(map[string]any)["ownerReferences"] = []any{}
	cases := []struct {
		name string
		req  map[string]any
		want string
	}{
		{"ordinary pod", pod(nil, map[string]any{"nodeName": "n1"}), "F:node_restriction_rejects_non_mirror_pod"},
		{"mirror pod on own node", pod(mirror, map[string]any{"nodeName": "n1", "containers": []any{}}), "T:node_restriction_mirror_pod_allowed"},
		{"mirror pod elsewhere", pod(mirror, map[string]any{"nodeName": "n2"}), "F:node_restriction_mirror_pod_bound_elsewhere"},
		{"mirror pod with secret", pod(mirror, map[string]any{"nodeName": "n1", "volumes": []any{map[string]any{"name": "s",
			"secret": map[string]any{"secretName": "x"}}}}), "F:node_restriction_mirror_pod_references_api_object"},
		{"mirror pod without node owner", noOwner, "F:node_restriction_mirror_pod_owner_reference_not_node"},
		{"status of a pod elsewhere", map[string]any{"verb": "patch", "api_group": "", "resource": "pods", "subresource": "status",
			"namespace": "app", "name": "web"}, "F:node_restriction_pod_bound_elsewhere"},
		// CONNECT is not handled by the plugin; Pod updates are forbidden
		{"exec into a pod elsewhere", map[string]any{"verb": "create", "api_group": "", "resource": "pods", "subresource": "exec",
			"namespace": "app", "name": "web"}, "T:node_restriction_not_applicable_to_connect"},
		{"update of a pod", map[string]any{"verb": "patch", "api_group": "", "resource": "pods", "namespace": "kube-system",
			"name": "kube-apiserver-n1"}, "F:node_restriction_forbids_pod_write"},
		// a node cordons itself but no other node, never changes taints
		{"cordon own node", map[string]any{"verb": "patch", "api_group": "", "resource": "nodes", "name": "n1",
			"body": map[string]any{"spec": map[string]any{"unschedulable": true}}}, "T:node_restriction_own_node"},
		{"cordon other node", map[string]any{"verb": "patch", "api_group": "", "resource": "nodes", "name": "n2",
			"body": map[string]any{"spec": map[string]any{"unschedulable": true}}}, "F:node_restriction_other_node"},
		{"remove own taints", map[string]any{"verb": "patch", "api_group": "", "resource": "nodes", "name": "n1",
			"body": map[string]any{"spec": map[string]any{"taints": []any{}}}}, "F:node_restriction_taint_change_forbidden"},
		{"restricted label", map[string]any{"verb": "patch", "api_group": "", "resource": "nodes", "name": "n1",
			"body": map[string]any{"metadata": map[string]any{"labels": map[string]any{"node-restriction.kubernetes.io/secure": "true"}}}},
			"F:node_restriction_label_forbidden"},
	}
	for _, c := range cases {
		r := nodeRestriction(testEnv{oc}, oc, ix, "n1", c.req)
		if got := r.Value.Letter() + ":" + r.Reason; got != c.want {
			t.Errorf("%s: got %s, want %s", c.name, got, c.want)
		}
	}
}

// For the escalation check, nonResourceURLs of a ClusterRole that a
// RoleBinding in the namespace references count as held (they do not
// authorize a request).
func TestRulesHeldNonResourceViaRoleBinding(t *testing.T) {
	cr := row("ClusterRole", "", "health", map[string]any{"rules": []any{map[string]any{"nonResourceURLs": []any{"/healthz"}, "verbs": []any{"get"}}}})
	rb := row("RoleBinding", "app", "health", map[string]any{"roleRef": map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "health"},
		"subjects": []any{map[string]any{"kind": "ServiceAccount", "name": "web", "namespace": "app"}}})
	oc := objectsContext(t, []string{"Role", "ClusterRole", "RoleBinding", "ClusterRoleBinding"}, cr, rb)
	args := map[string]any{"state": facts.Observed(oc), "actor": "system:serviceaccount:app:web", "namespace": "app",
		"proposal": []any{map[string]any{"nonResourceURLs": []any{"/healthz"}, "verbs": []any{"get"}}}}
	if r := rbacRulesHeld(testEnv{oc}, args); r.Value != evaluate.True {
		t.Fatalf("held through the RoleBinding: %s %s", r.Value.Letter(), r.Reason)
	}
}

// The Node authorizer graph: a node reaches the ServiceAccount token,
// Secrets and ConfigMaps of the Pods bound to it, nothing else.
func TestNodeGraphAuthorization(t *testing.T) {
	pod := row("Pod", "app", "web", map[string]any{"spec": map[string]any{"nodeName": "n1", "serviceAccountName": "web",
		"volumes": []any{map[string]any{"name": "s", "secret": map[string]any{"secretName": "db"}},
			map[string]any{"name": "scratch", "ephemeral": map[string]any{"volumeClaimTemplate": map[string]any{}}}},
		"containers": []any{map[string]any{"name": "c", "envFrom": []any{map[string]any{"configMapRef": map[string]any{"name": "cfg"}}}}}}})
	mirror := row("Pod", "kube-system", "etcd-n3", map[string]any{"spec": map[string]any{"nodeName": "n3",
		"containers": []any{map[string]any{"name": "etcd"}}}, "metadata": map[string]any{"annotations": map[string]any{"kubernetes.io/config.mirror": "h"}}})
	scratch := row("PersistentVolumeClaim", "app", "web-scratch", map[string]any{"spec": map[string]any{}})
	oc := objectsContext(t, []string{"Pod", "Role", "ClusterRole", "RoleBinding", "ClusterRoleBinding"}, pod, mirror, scratch)
	withAPIServerVersion(oc, "v1.36.6", "36") // AuthorizeNodeWithSelectors is locked on
	nodeSubj := func(n string) map[string]any {
		return map[string]any{"username": "system:node:" + n, "groups": []any{"system:nodes", "system:authenticated"}}
	}
	req := func(verb, resource, sub, ns, name string) map[string]any {
		return map[string]any{"verb": verb, "api_group": "", "resource": resource, "subresource": sub, "namespace": ns, "name": name}
	}
	st := facts.Observed(oc)
	cases := []struct {
		name string
		node string
		req  map[string]any
		want string
	}{
		{"token of a pod's SA on the node", "n1", req("create", "serviceaccounts", "token", "app", "web"), "T:request_node_graph_allowed"},
		{"token of another SA", "n1", req("create", "serviceaccounts", "token", "kube-system", "admin"), "F:request_node_graph_denied"},
		{"token from another node", "n2", req("create", "serviceaccounts", "token", "app", "web"), "F:request_node_graph_denied"},
		{"secret of a pod on the node", "n1", req("get", "secrets", "", "app", "db"), "T:request_node_graph_allowed"},
		{"configmap of a pod on the node", "n1", req("get", "configmaps", "", "app", "cfg"), "T:request_node_graph_allowed"},
		{"other secret", "n1", req("get", "secrets", "", "app", "other"), "F:request_node_graph_denied"},
		// static node rules: authorized here, NodeRestriction limits it later
		{"create pods", "n1", req("create", "pods", "", "app", "x"), "T:request_node_authorizer_rules_allow"},
		{"create cronjobs", "n1", map[string]any{"verb": "create", "api_group": "batch", "resource": "cronjobs", "namespace": "app", "name": "x"}, "F:request_rbac_denied"},
		// selector rules — own Node only, Pods through the graph, no
		// unscoped list, ServiceAccount get through the graph
		{"get own node", "n1", req("get", "nodes", "", "", "n1"), "T:request_node_graph_allowed"},
		{"get other node", "n1", req("get", "nodes", "", "", "n2"), "F:request_node_graph_denied"},
		{"get pod on the node", "n1", req("get", "pods", "", "app", "web"), "T:request_node_graph_allowed"},
		{"get pod from another node", "n2", req("get", "pods", "", "app", "web"), "F:request_node_graph_denied"},
		{"list pods without selector", "n1", req("list", "pods", "", "app", ""), "F:request_node_graph_denied"},
		{"get SA of a pod on the node", "n1", req("get", "serviceaccounts", "", "app", "web"), "T:request_node_graph_allowed"},
		{"get other SA", "n1", req("get", "serviceaccounts", "", "kube-system", "admin"), "F:request_node_graph_denied"},
		// the mirror Pod on n3 has no ServiceAccount; no default token
		{"token of default via a mirror pod", "n3", req("create", "serviceaccounts", "token", "kube-system", "default"), "F:request_node_graph_denied"},
		// the claim of a generic ephemeral volume is <pod>-<volume>
		{"claim of an ephemeral volume", "n1", req("get", "persistentvolumeclaims", "", "app", "web-scratch"), "T:request_node_graph_allowed"},
	}
	for _, c := range cases {
		r := rbacAllowed(testEnv{oc}, map[string]any{"subject": nodeSubj(c.node), "request": c.req, "state": st})
		if got := r.Value.Letter() + ":" + r.Reason; got != c.want {
			t.Errorf("%s: got %s, want %s", c.name, got, c.want)
		}
	}
}

func withAPIServerVersion(oc *observation.Context, git, minor string) {
	oc.Supplement = &observation.Supplement{Doc: map[string]any{"api_metadata": map[string]any{"kubernetes_version": map[string]any{
		"state": "PRESENT", "value": map[string]any{"gitVersion": git, "emulationMajor": "1", "emulationMinor": minor}}}}}
}

// The Node authorizer's selector rules and their gate: AuthorizeNodeWithSelectors is beta (default on) in 1.33
// and can be turned off; from 1.34 it is locked on. Off, the Node
// authorizer's static rules let a node read every Node and Pod.
func TestNodeSelectorRulesGate(t *testing.T) {
	apiserver := row("Pod", "kube-system", "kube-apiserver-n1", map[string]any{"spec": map[string]any{"nodeName": "n1"}})
	ctx := func(git, minor string, states, opts map[string]any) *observation.Context {
		oc := objectsContext(t, []string{"Pod", "Node", "Role", "ClusterRole", "RoleBinding", "ClusterRoleBinding"}, apiserver,
			row("Node", "", "n1", map[string]any{}), row("Node", "", "n2", map[string]any{}))
		withAPIServerVersion(oc, git, minor)
		if states != nil {
			for _, r := range oc.Snapshot.Resources {
				if r.Ref.Name == "kube-apiserver-n1" {
					r.Supplement = &observation.SupplementItem{Ref: r.Ref, Fields: map[string]any{"scenarioCapturedComponentOptions": map[string]any{
						"state": "PRESENT", "value": map[string]any{"component": "kube-apiserver", "option_states": states, "options": opts}}}}
				}
			}
		}
		return oc
	}
	off := map[string]any{"feature-gates": "AuthorizeNodeWithSelectors=false"}
	present := map[string]any{"feature-gates": "PRESENT"}
	absent := map[string]any{"feature-gates": "ABSENT_IN_API"}
	cases := []struct {
		name string
		oc   *observation.Context
		want string
	}{
		{"1.33 turned off: static node rules", ctx("v1.33.13", "33", present, off), "T:request_node_authorizer_rules_allow"},
		{"1.33 default on", ctx("v1.33.13", "33", absent, nil), "F:request_node_graph_denied"},
		{"1.33 gate settings not observed", ctx("v1.33.13", "33", nil, nil), "U:node_authorizer_may_allow"},
		// locked on: an explicit false cannot change it
		{"1.34 locked", ctx("v1.34.13", "34", present, off), "F:request_node_graph_denied"},
		{"1.36 locked, settings not observed", ctx("v1.36.6", "36", nil, nil), "F:request_node_graph_denied"},
	}
	for _, c := range cases {
		r := rbacAllowed(testEnv{c.oc}, map[string]any{"state": facts.Observed(c.oc),
			"subject": map[string]any{"username": "system:node:n1", "groups": []any{"system:nodes", "system:authenticated"}},
			"request": map[string]any{"verb": "get", "api_group": "", "resource": "nodes", "subresource": "", "namespace": "", "name": "n2"}})
		if got := r.Value.Letter() + ":" + r.Reason; got != c.want {
			t.Errorf("%s: got %s, want %s", c.name, got, c.want)
		}
	}
	// the own Node is allowed under both rules, whatever is observed
	oc := ctx("v1.33.13", "33", nil, nil)
	r := rbacAllowed(testEnv{oc}, map[string]any{"state": facts.Observed(oc),
		"subject": map[string]any{"username": "system:node:n1", "groups": []any{"system:nodes", "system:authenticated"}},
		"request": map[string]any{"verb": "get", "api_group": "", "resource": "nodes", "subresource": "", "namespace": "", "name": "n1"}})
	if r.Value != evaluate.True {
		t.Errorf("own node with the gate undecided: %s %s", r.Value.Letter(), r.Reason)
	}
}

// Scaling to zero disables the HPA; a deleted object with a
// controlling owner is recreated.
func TestRecoveryControls(t *testing.T) {
	hpa := func(min any) map[string]any {
		spec := map[string]any{"scaleTargetRef": map[string]any{"kind": "Deployment", "name": "web"}}
		if min != nil {
			spec["minReplicas"] = min
		}
		return row("HorizontalPodAutoscaler", "app", "web", map[string]any{"spec": spec})
	}
	owned := row("Pod", "app", "web-1", map[string]any{"metadata": map[string]any{"ownerReferences": []any{
		map[string]any{"kind": "ReplicaSet", "name": "web-1", "controller": true}}}})
	kinds := []string{"HorizontalPodAutoscaler", "Pod"}
	scale := func(n int64) map[string]any {
		return map[string]any{"verb": "patch", "resource": "deployments", "subresource": "scale",
			"body": map[string]any{"spec": map[string]any{"replicas": wire.NewInt(n)}}}
	}
	dep := map[string]any{"kind": "Deployment", "namespace": "app", "name": "web"}
	cases := []struct {
		name string
		oc   *observation.Context
		tgt  map[string]any
		req  map[string]any
		want string
	}{
		{"scale down, HPA restores", objectsContext(t, kinds, hpa(wire.NewInt(2))), dep, scale(1), "F"},
		{"scale to zero disables HPA", objectsContext(t, kinds, hpa(wire.NewInt(2))), dep, scale(0), "T"},
		{"scale to zero, minReplicas 0", objectsContext(t, kinds, hpa(wire.NewInt(0))), dep, scale(0), "U"},
		{"delete owned pod", objectsContext(t, kinds, owned), map[string]any{"kind": "Pod", "namespace": "app", "name": "web-1"},
			map[string]any{"verb": "delete"}, "F"},
	}
	for _, c := range cases {
		r := recoveryControls(testEnv{c.oc}, map[string]any{"target": c.tgt, "request": c.req})
		if r.Value.Letter() != c.want {
			t.Errorf("%s: got %s %s", c.name, r.Value.Letter(), r.Reason)
		}
	}
}

// KubeSeek-014/p003: the anonymous identity a step derives (mode ANONYMOUS, no
// state) is usable exactly when the API server accepts anonymous requests.
func TestDerivedAnonymousIdentityUsable(t *testing.T) {
	ctx := func(datasets map[string]any) *observation.Context {
		doc := map[string]any{"format": "kubeseek.snapshot.v1", "snapshot_id": "s", "cluster_id": "c", "collected_at": "x",
			"sources": map[string]any{}, "resources": map[string]any{}, "datasets": datasets,
			"inventory": map[string]any{"collections": map[string]any{}, "resources": []any{}}}
		if _, err := wire.Seal(doc); err != nil {
			t.Fatal(err)
		}
		snap, err := observation.ParseSnapshot(doc)
		if err != nil {
			t.Fatal(err)
		}
		return &observation.Context{Snapshot: snap, SnapshotSHA: snap.SHA256, ContextSHA: snap.SHA256}
	}
	anonDS := func(enabled bool) map[string]any {
		return map[string]any{"cluster.anonymous_authentication": map[string]any{"items": []any{map[string]any{
			"resolution": map[string]any{"status": "resolved"}, "enabled": enabled}}}}
	}
	id := map[string]any{"resource_ref": map[string]any{"kind": "User", "name": "system:anonymous"},
		"groups": []any{"system:unauthenticated"}, "authentication": map[string]any{"mode": "ANONYMOUS"}}
	use := func(oc *observation.Context) string {
		r := identityUsable(testEnv{oc}, map[string]any{"actor": id, "subject": id})
		return r.Value.Letter() + ":" + r.Reason
	}
	if got := use(ctx(anonDS(true))); got != "T:identity_usable" {
		t.Errorf("anonymous enabled: %s", got)
	}
	if got := use(ctx(anonDS(false))); got != "F:anonymous_authentication_disabled" {
		t.Errorf("anonymous disabled: %s", got)
	}
	if got := use(ctx(map[string]any{})); got != "U:authentication_unresolved:dataset_not_collected" {
		t.Errorf("not collected: %s", got)
	}
}
