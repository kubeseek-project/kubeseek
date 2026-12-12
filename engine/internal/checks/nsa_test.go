package checks

import (
	"testing"

	ch "github.com/kubeseek-project/kubeseek/contracts/checks"
	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

// The cases follow the Kubernetes API semantics of each field (RBAC rule
// matching, NetworkPolicy isolation, service account token mounting); none
// is taken from a fixture's expected output.

func TestWritableRootFS(t *testing.T) {
	runCases(t, "pod.writable-root-fs", []podCase{
		{name: "read-only", spec: c(`{"name":"a","securityContext":{"readOnlyRootFilesystem":true}}`), want: P},
		{name: "unset", spec: c(`{"name":"a"}`), posture: true, want: F},
		{name: "false", spec: c(`{"name":"a","securityContext":{"readOnlyRootFilesystem":false}}`), posture: true, want: F},
		{name: "init container unset", spec: `{"initContainers":[{"name":"i"}],"containers":[{"name":"a","securityContext":{"readOnlyRootFilesystem":true}}]}`, posture: true, want: F},
		{name: "windows Pod", spec: `{"os":{"name":"windows"},"containers":[{"name":"a"}]}`, posture: true, want: P},
		{name: "OS not collected", spec: c(`{"name":"a"}`), posture: false, want: U, reason: reasonNotCollected},
	})
}

func TestResourceLimits(t *testing.T) {
	both := `"resources":{"limits":{"cpu":"1","memory":"1Gi"}}`
	runCases(t, "pod.resource-limits", []podCase{
		{name: "both", spec: c(`{"name":"a",` + both + `}`), want: P},
		{name: "cpu only", spec: c(`{"name":"a","resources":{"limits":{"cpu":"1"}}}`), want: F},
		{name: "requests only", spec: c(`{"name":"a","resources":{"requests":{"cpu":"1","memory":"1Gi"}}}`), want: F},
		{name: "Pod-level limits", spec: `{` + both + `,"containers":[{"name":"a"}]}`, want: P},
		{name: "Pod-level cpu, container memory", spec: `{"resources":{"limits":{"cpu":"1"}},"containers":[{"name":"a","resources":{"limits":{"memory":"1Gi"}}}]}`, want: P},
		{name: "init container", spec: `{"initContainers":[{"name":"i"}],"containers":[{"name":"a",` + both + `}]}`, want: F},
		{name: "ephemeral containers cannot set resources", spec: `{"containers":[{"name":"a",` + both + `}],"ephemeralContainers":[{"name":"d"}]}`, want: P},
		{name: "withheld", spec: c(`{"name":"a","resources":{"$kubeseek_unknown":true}}`), want: U, reason: reasonWithheld},
	})
}

func TestDefaultAccount(t *testing.T) {
	runCases(t, "sa.default-account", []podCase{
		{name: "unset", spec: c(`{"name":"a"}`), want: F},
		{name: "default", spec: `{"serviceAccountName":"default","containers":[{"name":"a"}]}`, want: F},
		{name: "own account", spec: `{"serviceAccountName":"app","containers":[{"name":"a"}]}`, want: P},
		{name: "deprecated field", spec: `{"serviceAccount":"app","containers":[{"name":"a"}]}`, want: P},
	})
}

func TestUnpinnedImage(t *testing.T) {
	img := func(s string) string { return c(`{"name":"a","image":"` + s + `"}`) }
	runCases(t, "image.unpinned-tag", []podCase{
		{name: "no tag", spec: img("nginx"), want: F},
		{name: "latest", spec: img("docker.io/library/nginx:latest"), want: F},
		{name: "version tag", spec: img("nginx:1.27.3"), want: P},
		{name: "registry port, no tag", spec: img("registry.local:5000/team/app"), want: F},
		{name: "registry port, tag", spec: img("registry.local:5000/team/app:v1"), want: P},
		{name: "digest", spec: img("nginx@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"), want: P},
		{name: "latest with digest", spec: img("nginx:latest@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"), want: P},
	})
}

func TestSecretEnv(t *testing.T) {
	runCases(t, "secret.env-injection", []podCase{
		{name: "secretKeyRef", spec: c(`{"name":"a","env":[{"name":"PW","valueFrom":{"secretKeyRef":{"name":"db"}}}]}`), want: F},
		{name: "configMapKeyRef", spec: c(`{"name":"a","env":[{"name":"X","valueFrom":{"configMapKeyRef":{"name":"cfg"}}}]}`), want: P},
		{name: "envFrom secretRef", spec: c(`{"name":"a","envFrom":[{"secretRef":{"name":"db"}}]}`), want: F},
		{name: "envFrom configMapRef", spec: c(`{"name":"a","envFrom":[{"configMapRef":{"name":"cfg"}}]}`), want: P},
		{name: "plain env", spec: c(`{"name":"a","env":[{"name":"X"}]}`), want: P},
	})
}

// decode reads JSON like a snapshot does.
func decode(t *testing.T, s string) map[string]any {
	t.Helper()
	v, err := wire.Decode([]byte(s), wire.Limits{})
	if err != nil {
		t.Fatalf("%s: %v", s, err)
	}
	m, _ := v.(map[string]any)
	return m
}

// objectEnv is an environment of objects; complete names the collections
// the snapshot lists completely.
func objectEnv(objs []*observation.Resource, complete ...string) *env {
	snap := &observation.Snapshot{ByUID: map[string]*observation.Resource{}, Collections: map[string]*observation.Collection{}}
	for _, r := range objs {
		snap.Resources = append(snap.Resources, r)
		snap.ByUID[r.Ref.UID] = r
	}
	for _, k := range complete {
		snap.Collections[k] = &observation.Collection{Key: k, Status: observation.CollectionComplete}
	}
	return newEnv(snap, true, 36)
}

func res(apiVersion, kind, ns, name string, props map[string]any) *observation.Resource {
	r := &observation.Resource{Properties: props, Row: map[string]any{}, Labels: map[string]any{}}
	r.Ref = observation.ResourceRef{APIVersion: apiVersion, Kind: kind, Namespace: ns, Name: name, UID: kind + "/" + ns + "/" + name}
	if ns == "" {
		r.Ref.NamespaceAbsent = true
	}
	return r
}

func TestTokenAutomount(t *testing.T) {
	sa := func(name, props string) *observation.Resource {
		return res("v1", "ServiceAccount", "ns", name, decode(t, props))
	}
	e := objectEnv([]*observation.Resource{
		sa("off", `{"automountServiceAccountToken":false}`), sa("on", `{"automountServiceAccountToken":true}`), sa("plain", `{}`),
	}, serviceAccountCollection)
	cases := []struct {
		name, spec string
		mirror     bool
		want       string
	}{
		{"Pod false wins over the account", `{"serviceAccountName":"on","automountServiceAccountToken":false,"containers":[]}`, false, P},
		{"Pod true wins over the account", `{"serviceAccountName":"off","automountServiceAccountToken":true,"containers":[]}`, false, F},
		{"account false", `{"serviceAccountName":"off","containers":[]}`, false, P},
		{"account true", `{"serviceAccountName":"on","containers":[]}`, false, F},
		{"neither sets it: mounted", `{"serviceAccountName":"plain","containers":[]}`, false, F},
		{"account not in the snapshot", `{"serviceAccountName":"gone","containers":[]}`, false, U},
		{"static Pod", `{"containers":[]}`, true, P},
	}
	for _, tc := range cases {
		p := newPodView(res("v1", "Pod", "ns", "p", map[string]any{"spec": decode(t, tc.spec)}), e)
		p.mirror = tc.mirror
		if got := judgeTokenAutomount(p); got.result != tc.want {
			t.Errorf("%s: %s %+v, want %s", tc.name, got.result, got.evidence, tc.want)
		}
	}
}

type objCase struct {
	name  string
	obj   *observation.Resource
	want  string
	label map[string]any
}

func runObjects(t *testing.T, id string, e *env, cases []objCase) {
	t.Helper()
	j := objectJudges[id]
	if j == nil {
		t.Fatalf("no judge %s", id)
	}
	for _, tc := range cases {
		if tc.label != nil {
			tc.obj.Labels = tc.label
		}
		got := j(e, tc.obj)
		if got.result != tc.want {
			t.Errorf("%s / %s: got %s %+v, want %s", id, tc.name, got.result, got.evidence, tc.want)
		}
		if got.result == ch.Fail && len(got.evidence) == 0 {
			t.Errorf("%s / %s: a failure without evidence", id, tc.name)
		}
	}
}

func TestPodSecurityLabel(t *testing.T) {
	ns := func() *observation.Resource { return res("v1", "Namespace", "", "a", map[string]any{}) }
	runObjects(t, "ns.pod-security-label", objectEnv(nil), []objCase{
		{name: "no label", obj: ns(), want: F},
		{name: "privileged", obj: ns(), label: map[string]any{psaEnforce: "privileged"}, want: F},
		{name: "baseline", obj: ns(), label: map[string]any{psaEnforce: "baseline"}, want: P},
		{name: "restricted", obj: ns(), label: map[string]any{psaEnforce: "restricted"}, want: P},
		{name: "warn only", obj: ns(), label: map[string]any{"pod-security.kubernetes.io/warn": "restricted"}, want: F},
	})
}

func TestNamespacePresence(t *testing.T) {
	objs := []*observation.Resource{
		res("v1", "ResourceQuota", "quota", "q", map[string]any{}),
		res("v1", "LimitRange", "limits", "l", map[string]any{}),
		res("networking.k8s.io/v1", "NetworkPolicy", "quota", "np", map[string]any{}),
	}
	ns := func(name string) *observation.Resource { return res("v1", "Namespace", "", name, map[string]any{}) }
	full := objectEnv(objs, quotaCollection, limitRangeCollection, netpolCollection)
	runObjects(t, "ns.resource-quota", full, []objCase{
		{name: "quota", obj: ns("quota"), want: P},
		{name: "limit range", obj: ns("limits"), want: P},
		{name: "neither", obj: ns("empty"), want: F},
	})
	runObjects(t, "ns.resource-quota", objectEnv(objs, quotaCollection), []objCase{
		{name: "limit ranges not all listed", obj: ns("empty"), want: U},
		{name: "a quota is enough", obj: ns("quota"), want: P},
	})
	runObjects(t, "ns.no-network-policy", full, []objCase{
		{name: "policy", obj: ns("quota"), want: P},
		{name: "none", obj: ns("limits"), want: F},
	})
	runObjects(t, "ns.no-network-policy", objectEnv(objs), []objCase{
		{name: "policies not all listed", obj: ns("limits"), want: U},
	})
}

func TestDefaultDeny(t *testing.T) {
	np := func(ns, name, spec string) *observation.Resource {
		return res("networking.k8s.io/v1", "NetworkPolicy", ns, name, map[string]any{"spec": decode(t, spec)})
	}
	e := objectEnv([]*observation.Resource{
		np("both", "deny", `{"podSelector":{},"policyTypes":["Ingress","Egress"]}`),
		np("ingress", "deny", `{"podSelector":{},"policyTypes":["Ingress"]}`),
		np("split", "in", `{"podSelector":{}}`),
		np("split", "out", `{"podSelector":{"matchLabels":{}},"policyTypes":["Egress"],"egress":[{"to":[{"namespaceSelector":{"matchLabels":{"name":"dns"}}}],"ports":[{"port":53,"protocol":"UDP"}]}]}`),
		np("labelled", "deny", `{"podSelector":{"matchLabels":{"app":"web"}},"policyTypes":["Ingress","Egress"]}`),
		np("allowall", "deny", `{"podSelector":{},"policyTypes":["Ingress","Egress"],"ingress":[{}]}`),
		np("ports", "deny", `{"podSelector":{},"policyTypes":["Ingress","Egress"],"ingress":[{"ports":[{"port":80}]}]}`),
		np("implicit", "egress", `{"podSelector":{},"egress":[{"to":[{"ipBlock":{"cidr":"10.0.0.0/8"}}]}]}`),
		np("withheld", "deny", `{"$kubeseek_unknown":true}`),
	}, netpolCollection)
	ns := func(name string) *observation.Resource { return res("v1", "Namespace", "", name, map[string]any{}) }
	runObjects(t, "ns.no-default-deny", e, []objCase{
		{name: "both directions", obj: ns("both"), want: P},
		{name: "ingress only", obj: ns("ingress"), want: F},
		{name: "one policy per direction", obj: ns("split"), want: P},
		{name: "selects some Pods", obj: ns("labelled"), want: F},
		{name: "a rule without peers admits all", obj: ns("allowall"), want: F},
		{name: "a rule with ports only admits every peer", obj: ns("ports"), want: F},
		{name: "no policyTypes: Ingress, and Egress from its rules", obj: ns("implicit"), want: P},
		{name: "no policy", obj: ns("none"), want: F},
		{name: "a withheld policy", obj: ns("withheld"), want: U},
	})
}

func TestServiceExposure(t *testing.T) {
	svc := func(spec string) *observation.Resource {
		return res("v1", "Service", "ns", "s", map[string]any{"spec": decode(t, spec)})
	}
	svcAnn := func(spec string, ann map[string]any) *observation.Resource {
		return res("v1", "Service", "ns", "s", map[string]any{
			"metadata": map[string]any{"annotations": ann},
			"spec":     decode(t, spec),
		})
	}
	runObjects(t, "svc.unrestricted-exposure", objectEnv(nil), []objCase{
		{name: "ClusterIP", obj: svc(`{"type":"ClusterIP"}`), want: P},
		{name: "no type", obj: svc(`{}`), want: P},
		{name: "NodePort", obj: svc(`{"type":"NodePort"}`), want: F},
		{name: "LoadBalancer without ranges", obj: svc(`{"type":"LoadBalancer"}`), want: F},
		{name: "LoadBalancer with a range", obj: svc(`{"type":"LoadBalancer","loadBalancerSourceRanges":["10.0.0.0/8"]}`), want: P},
		{name: "LoadBalancer open to all", obj: svc(`{"type":"LoadBalancer","loadBalancerSourceRanges":["10.0.0.0/8","0.0.0.0/0"]}`), want: F},
		{name: "externalIPs", obj: svc(`{"type":"ClusterIP","externalIPs":["192.0.2.10"]}`), want: F},
		{name: "withheld", obj: svc(`{"$kubeseek_unknown":true}`), want: U},
		{name: "AWS scheme=internal without controller type still fails", obj: svcAnn(`{"type":"LoadBalancer"}`, map[string]any{"service.beta.kubernetes.io/aws-load-balancer-scheme": "internal"}), want: F},
		{name: "AWS external type with scheme=internal passes", obj: svcAnn(`{"type":"LoadBalancer"}`, map[string]any{
			"service.beta.kubernetes.io/aws-load-balancer-type":   "external",
			"service.beta.kubernetes.io/aws-load-balancer-scheme": "internal",
		}), want: P},
		{name: "AWS internal by legacy annotation", obj: svcAnn(`{"type":"LoadBalancer"}`, map[string]any{"service.beta.kubernetes.io/aws-load-balancer-internal": "true"}), want: P},
		{name: "AWS nlb-ip defaults internal", obj: svcAnn(`{"type":"LoadBalancer"}`, map[string]any{"service.beta.kubernetes.io/aws-load-balancer-type": "nlb-ip"}), want: P},
		{name: "AWS external type with internet-facing fails", obj: svcAnn(`{"type":"LoadBalancer"}`, map[string]any{
			"service.beta.kubernetes.io/aws-load-balancer-type":   "external",
			"service.beta.kubernetes.io/aws-load-balancer-scheme": "internet-facing",
		}), want: F},
		{name: "AWS external type with internal=false fails", obj: svcAnn(`{"type":"LoadBalancer"}`, map[string]any{
			"service.beta.kubernetes.io/aws-load-balancer-type":     "external",
			"service.beta.kubernetes.io/aws-load-balancer-internal": "false",
		}), want: F},
		{name: "AWS external type with unrecognized scheme fails", obj: svcAnn(`{"type":"LoadBalancer"}`, map[string]any{
			"service.beta.kubernetes.io/aws-load-balancer-type":   "external",
			"service.beta.kubernetes.io/aws-load-balancer-scheme": "unknown-value",
		}), want: F},
		{name: "AWS nlb without scheme still fails", obj: svcAnn(`{"type":"LoadBalancer"}`, map[string]any{"service.beta.kubernetes.io/aws-load-balancer-type": "nlb"}), want: F},
		{name: "AWS internal LB with externalIPs still fails", obj: svcAnn(`{"type":"LoadBalancer","externalIPs":["192.0.2.10"]}`, map[string]any{"service.beta.kubernetes.io/aws-load-balancer-internal": "true"}), want: F},
	})
}

func role(t *testing.T, rules string) *observation.Resource {
	return res("rbac.authorization.k8s.io/v1", "ClusterRole", "", "r", decode(t, `{"rules":`+rules+`}`))
}

func TestRoleRules(t *testing.T) {
	e := objectEnv(nil)
	runObjects(t, "rbac.wildcard", e, []objCase{
		{name: "verbs *", obj: role(t, `[{"apiGroups":[""],"resources":["pods"],"verbs":["*"]}]`), want: F},
		{name: "resources *", obj: role(t, `[{"apiGroups":[""],"resources":["*"],"verbs":["get"]}]`), want: F},
		{name: "any resource's subresource", obj: role(t, `[{"apiGroups":["apps"],"resources":["*/scale"],"verbs":["update"]}]`), want: F},
		{name: "explicit", obj: role(t, `[{"apiGroups":[""],"resources":["pods"],"verbs":["get","list"]}]`), want: P},
	})
	runObjects(t, "rbac.secret-read", e, []objCase{
		{name: "get secrets", obj: role(t, `[{"apiGroups":[""],"resources":["secrets"],"verbs":["get"]}]`), want: F},
		{name: "every resource", obj: role(t, `[{"apiGroups":["*"],"resources":["*"],"verbs":["list"]}]`), want: F},
		{name: "named Secrets", obj: role(t, `[{"apiGroups":[""],"resources":["secrets"],"resourceNames":["tls"],"verbs":["get"]}]`), want: P},
		{name: "create only", obj: role(t, `[{"apiGroups":[""],"resources":["secrets"],"verbs":["create"]}]`), want: P},
		{name: "another group", obj: role(t, `[{"apiGroups":["apps"],"resources":["secrets"],"verbs":["get"]}]`), want: P},
	})
	runObjects(t, "rbac.pod-create-exec", e, []objCase{
		{name: "create pods", obj: role(t, `[{"apiGroups":[""],"resources":["pods"],"verbs":["create"]}]`), want: F},
		{name: "exec", obj: role(t, `[{"apiGroups":[""],"resources":["pods/exec"],"verbs":["create"]}]`), want: F},
		{name: "attach by */attach", obj: role(t, `[{"apiGroups":[""],"resources":["*/attach"],"verbs":["create"]}]`), want: F},
		{name: "get exec", obj: role(t, `[{"apiGroups":[""],"resources":["pods/exec"],"verbs":["get"]}]`), want: P},
		{name: "pods/log", obj: role(t, `[{"apiGroups":[""],"resources":["pods/log"],"verbs":["create","get"]}]`), want: P},
		{name: "create deployments", obj: role(t, `[{"apiGroups":["apps"],"resources":["deployments"],"verbs":["create"]}]`), want: P},
	})
	runObjects(t, "rbac.escalation-verbs", e, []objCase{
		{name: "bind", obj: role(t, `[{"apiGroups":["rbac.authorization.k8s.io"],"resources":["clusterroles"],"verbs":["bind"]}]`), want: F},
		{name: "escalate", obj: role(t, `[{"apiGroups":["rbac.authorization.k8s.io"],"resources":["roles"],"verbs":["escalate"]}]`), want: F},
		{name: "impersonate", obj: role(t, `[{"apiGroups":[""],"resources":["serviceaccounts"],"verbs":["impersonate"]}]`), want: F},
		{name: "everything", obj: role(t, `[{"apiGroups":["*"],"resources":["*"],"verbs":["*"]}]`), want: F},
		{name: "read roles", obj: role(t, `[{"apiGroups":["rbac.authorization.k8s.io"],"resources":["roles"],"verbs":["get","list"]}]`), want: P},
	})
	runObjects(t, "rbac.nodes-proxy", e, []objCase{
		{name: "get nodes/proxy", obj: role(t, `[{"apiGroups":[""],"resources":["nodes/proxy"],"verbs":["get"]}]`), want: F},
		{name: "*/proxy", obj: role(t, `[{"apiGroups":[""],"resources":["*/proxy"],"verbs":["create"]}]`), want: F},
		{name: "nodes", obj: role(t, `[{"apiGroups":[""],"resources":["nodes","nodes/metrics"],"verbs":["get"]}]`), want: P},
	})
}

func binding(t *testing.T, kind, roleRef, subjects string) *observation.Resource {
	ns := ""
	if kind == "RoleBinding" {
		ns = "ns"
	}
	return res("rbac.authorization.k8s.io/v1", kind, ns, "b", decode(t, `{"roleRef":`+roleRef+`,"subjects":`+subjects+`}`))
}

func TestBindings(t *testing.T) {
	admin := `{"apiGroup":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"cluster-admin"}`
	view := `{"apiGroup":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"view"}`
	e := objectEnv(nil)
	runObjects(t, "rbac.cluster-admin-binding", e, []objCase{
		{name: "system:masters", obj: binding(t, "ClusterRoleBinding", admin, `[{"kind":"Group","name":"system:masters"}]`), want: P},
		{name: "kubeadm admin group", obj: binding(t, "ClusterRoleBinding", admin, `[{"kind":"Group","name":"kubeadm:cluster-admins"}]`), want: P},
		{name: "a user", obj: binding(t, "ClusterRoleBinding", admin, `[{"kind":"User","name":"alice"}]`), want: F},
		{name: "a service account", obj: binding(t, "ClusterRoleBinding", admin, `[{"kind":"ServiceAccount","name":"ci","namespace":"tools"}]`), want: F},
		{name: "another role", obj: binding(t, "ClusterRoleBinding", view, `[{"kind":"User","name":"alice"}]`), want: P},
	})
	runObjects(t, "rbac.anonymous-binding", e, []objCase{
		{name: "anonymous user", obj: binding(t, "RoleBinding", view, `[{"kind":"User","name":"system:anonymous"}]`), want: F},
		{name: "unauthenticated group", obj: binding(t, "ClusterRoleBinding", view, `[{"kind":"Group","name":"system:unauthenticated"}]`), want: F},
		{name: "authenticated group", obj: binding(t, "ClusterRoleBinding", view, `[{"kind":"Group","name":"system:authenticated"}]`), want: P},
	})
}
