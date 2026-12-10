package operators

import (
	"strings"
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
)

// A ValidatingAdmissionPolicy that matches only Pod
// creates decides a Deployment through the Pod its ReplicaSet controller
// creates — on that Pod's spec and with the controller as request.userInfo.
func TestWorkloadChildPodAdmission(t *testing.T) {
	pol := row("ValidatingAdmissionPolicy", "", "pods-sa", map[string]any{"spec": map[string]any{
		"matchConstraints": map[string]any{"resourceRules": []any{map[string]any{"operations": []any{"CREATE"},
			"apiGroups": []any{""}, "apiVersions": []any{"v1"}, "resources": []any{"pods"}}}},
		"validations": []any{map[string]any{"expression": "object.spec.serviceAccountName != 'admin-sa'"}}}})
	pol["api_version"] = "admissionregistration.k8s.io/v1"
	bind := row("ValidatingAdmissionPolicyBinding", "", "pods-sa", map[string]any{"spec": map[string]any{
		"policyName": "pods-sa", "validationActions": []any{"Deny"}}})
	bind["api_version"] = "admissionregistration.k8s.io/v1"
	oc := admissionContext(t, pol, bind)
	dep := func(sa string) map[string]any {
		return map[string]any{"verb": "create", "api_group": "apps", "api_version": "v1", "resource": "deployments",
			"namespace": "lab", "name": "web", "attacker_body": false,
			"body": map[string]any{"apiVersion": "apps/v1", "kind": "Deployment", "metadata": map[string]any{"name": "web", "namespace": "lab"},
				"spec": map[string]any{"replicas": 1.0, "template": map[string]any{"metadata": map[string]any{"labels": map[string]any{"app": "web"}},
					"spec": map[string]any{"serviceAccountName": sa, "containers": []any{map[string]any{"name": "c", "image": "i"}}}}}}}
	}
	// the fixture leaves Pod Security and quotas undecided: look at the
	// policy operands themselves
	run := func(sa string) (string, string) {
		r := admissionAllowed(testEnv{oc}, map[string]any{"request": dep(sa), "state": facts.Observed(oc)})
		deciding := ""
		for _, o := range r.Operands {
			if o.Value.Letter() == "F" {
				deciding = o.Reason
			}
		}
		return r.Value.Letter(), deciding
	}
	if v, why := run("admin-sa"); v != "F" || !strings.HasPrefix(why, "rejects_pods_created_by_controller:vap_validation_denied") {
		t.Fatalf("the controller's Pod with the forbidden ServiceAccount is denied: %s %s", v, why)
	}
	if v, why := run("app-sa"); v == "F" {
		t.Fatalf("an allowed Pod spec is not denied: %s", why)
	}
	// the child Pod's request: owned by the Deployment's ReplicaSet, created
	// by the ReplicaSet controller (identity unresolved here: no options)
	kids := facts.ChildRequests(&facts.Env{Ctx: oc, Index: facts.IndexOf(oc), State: facts.Observed(oc)}, dep("x"))
	if len(kids) != 2 || kids[0]["resource"] != "replicasets" || kids[1]["resource"] != "pods" ||
		kids[1]["controller"] != "replicaset-controller" || kids[1]["subject_unresolved"] == nil {
		t.Fatalf("children: %v", kids)
	}
	if r := celRequest(kids[1]); r["userInfo"] != nil || get(r, "resource", "resource") != "pods" {
		t.Fatalf("unresolved controller: no userInfo; %v", r)
	}
}

// A VAP binding selects namespaces by their labels and objects by theirs:
// a Pod in a namespace the binding does not select is not matched, so an
// unevaluated policy leaves it undecided only where it applies
// (KubeSeek-019/p001: a CronJob in an unlabeled namespace would otherwise be U
// through its child Pod).
func TestVAPSelectorsNarrowMatch(t *testing.T) {
	pol := row("ValidatingAdmissionPolicy", "", "guard", map[string]any{"spec": map[string]any{
		"matchConstraints": map[string]any{"namespaceSelector": map[string]any{}, "objectSelector": map[string]any{},
			"resourceRules": []any{map[string]any{"operations": []any{"CREATE"}, "apiGroups": []any{""},
				"apiVersions": []any{"v1"}, "resources": []any{"pods"}, "scope": "Namespaced"}}}}})
	pol["api_version"] = "admissionregistration.k8s.io/v1"
	bind := func(name string, mr map[string]any) map[string]any {
		b := row("ValidatingAdmissionPolicyBinding", "", name, map[string]any{"spec": map[string]any{
			"policyName": "guard", "validationActions": []any{"Deny"}, "matchResources": mr}})
		b["api_version"] = "admissionregistration.k8s.io/v1"
		return b
	}
	enforced := row("Namespace", "", "enforced", map[string]any{})
	enforced["labels"] = map[string]any{"policy": "enforced"}
	pod := func(ns string, labels map[string]any) map[string]any {
		return map[string]any{"verb": "create", "api_group": "", "api_version": "v1", "resource": "pods", "namespace": ns, "name": "p",
			"attacker_body": false, "body": map[string]any{"apiVersion": "v1", "kind": "Pod",
				"metadata": map[string]any{"name": "p", "namespace": ns, "labels": labels},
				"spec":     map[string]any{"containers": []any{map[string]any{"name": "c"}}}}}
	}
	check := func(oc any, req map[string]any) string {
		c := oc.(*observation.Context)
		r := vapCheck(testEnv{c}, facts.IndexOf(c), req)
		return r.Value.Letter() + ":" + r.Reason
	}
	byNS := admissionContext(t, pol, enforced, bind("by-ns", map[string]any{
		"namespaceSelector": map[string]any{"matchLabels": map[string]any{"policy": "enforced"}}}))
	if got := check(byNS, pod("lab", nil)); got != "T:vap_no_matching_binding" {
		t.Errorf("unselected namespace: %s", got)
	}
	if got := check(byNS, pod("enforced", nil)); got != "U:vap_cel_not_evaluated" {
		t.Errorf("selected namespace: %s", got)
	}
	changed := pod("lab", nil)
	changed["namespace_changed_in_state"] = true
	if got := check(byNS, changed); got != "U:vap_cel_not_evaluated" {
		t.Errorf("labels changed in the state: %s", got)
	}
	if got := check(byNS, pod("missing", nil)); got != "U:vap_cel_not_evaluated" {
		t.Errorf("unobserved namespace: %s", got)
	}
	byObj := admissionContext(t, pol, bind("by-obj", map[string]any{
		"objectSelector": map[string]any{"matchLabels": map[string]any{"app": "web"}}}))
	if got := check(byObj, pod("lab", map[string]any{"app": "other"})); got != "T:vap_no_matching_binding" {
		t.Errorf("unselected object: %s", got)
	}
	if got := check(byObj, pod("lab", map[string]any{"app": "web"})); got != "U:vap_cel_not_evaluated" {
		t.Errorf("selected object: %s", got)
	}
}

// NamespaceLifecycle rejects creates in a namespace being deleted.
func TestNamespaceLifecycleTerminating(t *testing.T) {
	dying := row("Namespace", "", "dying", map[string]any{"status": map[string]any{"phase": "Terminating"}})
	oc := admissionContext(t, dying)
	create := func(ns string) map[string]any {
		return map[string]any{"verb": "create", "api_group": "", "resource": "configmaps", "namespace": ns, "name": "c",
			"body": map[string]any{"apiVersion": "v1", "kind": "ConfigMap", "metadata": map[string]any{"name": "c", "namespace": ns}}}
	}
	r := admissionAllowed(testEnv{oc}, map[string]any{"request": create("dying"), "state": facts.Observed(oc)})
	if r.Value != evaluate.False || r.Reason != "namespace_terminating" {
		t.Fatalf("terminating namespace: %s %s", r.Value.Letter(), r.Reason)
	}
	if r := admissionAllowed(testEnv{oc}, map[string]any{"request": create("lab"), "state": facts.Observed(oc)}); r.Reason == "namespace_terminating" {
		t.Fatal("an active namespace is not terminating")
	}
}

// KubeSeek-038 c01: selector.matches judges a Namespace object (a resources
// row) on its own labels, not through the row's namespace field, which
// would leave it undecided.
func TestSelectorMatchesNamespaceObject(t *testing.T) {
	enforced := row("Namespace", "", "enforced", map[string]any{})
	enforced["labels"] = map[string]any{"policy": "enforced"}
	oc := admissionContext(t, enforced)
	sel := map[string]any{"namespace_selector": map[string]any{"matchLabels": map[string]any{"policy": "enforced"}}}
	nsRow := func(name string) map[string]any {
		return map[string]any{"resource_ref": map[string]any{"kind": "Namespace", "namespace": "", "name": name}}
	}
	if got := call(t, testEnv{oc}, "selector.matches", map[string]any{"resource": nsRow("enforced"), "selector": sel}); got[:1] != "T" {
		t.Errorf("labeled namespace: %s", got)
	}
	if got := call(t, testEnv{oc}, "selector.matches", map[string]any{"resource": nsRow("lab"), "selector": sel}); got != "F:namespace_selector_mismatch" {
		t.Errorf("unlabeled namespace: %s", got)
	}
}

// A namespace whose object the state changed is not judged on its
// observed labels: a denial selected by namespace labels is not decisive.
func TestVAPNamespaceChangedInState(t *testing.T) {
	pol := row("ValidatingAdmissionPolicy", "", "lab-only", map[string]any{"spec": map[string]any{
		"matchConstraints": map[string]any{"resourceRules": []any{map[string]any{"operations": []any{"CREATE"},
			"apiGroups": []any{""}, "apiVersions": []any{"v1"}, "resources": []any{"pods"}}}},
		"validations": []any{map[string]any{"expression": "false"}}}})
	pol["api_version"] = "admissionregistration.k8s.io/v1"
	bind := row("ValidatingAdmissionPolicyBinding", "", "lab-only", map[string]any{"spec": map[string]any{
		"policyName": "lab-only", "validationActions": []any{"Deny"}}})
	bind["api_version"] = "admissionregistration.k8s.io/v1"
	oc := admissionContext(t, pol, bind)
	pod := map[string]any{"verb": "create", "api_group": "", "api_version": "v1", "resource": "pods", "namespace": "lab", "name": "p",
		"attacker_body": false, "body": map[string]any{"apiVersion": "v1", "kind": "Pod", "metadata": map[string]any{"name": "p", "namespace": "lab"},
			"spec": map[string]any{"containers": []any{map[string]any{"name": "c"}}}}}
	ix := facts.IndexOf(oc)
	if r := vapCheck(testEnv{oc}, ix, pod); r.Value != evaluate.False {
		t.Fatalf("observed namespace: decisive denial, got %s %s", r.Value.Letter(), r.Reason)
	}
	changed := map[string]any{}
	for k, v := range pod {
		changed[k] = v
	}
	changed["namespace_changed_in_state"] = true
	if r := vapCheck(testEnv{oc}, ix, changed); r.Value == evaluate.False {
		t.Fatalf("namespace changed in the state: not decisive, got %s", r.Reason)
	}
	st := facts.Observed(oc).Derive("t", []map[string]any{{"verb": "patch", "api_group": "", "resource": "namespaces", "name": "lab",
		"body": map[string]any{"metadata": map[string]any{"labels": map[string]any{"x": "y"}}}}})
	if !namespaceChangedInState(st, "lab") || namespaceChangedInState(st, "other") {
		t.Fatal("namespaceChangedInState")
	}
}

// User namespaces: from policy version 1.35 a Pod with hostUsers false
// may run as root under restricted; below it is denied; an unobserved
// version leaves it undecided.
func TestPSAUserNamespaceRelaxation(t *testing.T) {
	spec := map[string]any{"hostUsers": false, "securityContext": map[string]any{"runAsUser": 0.0,
		"seccompProfile": map[string]any{"type": "RuntimeDefault"}},
		"containers": []any{map[string]any{"name": "c", "securityContext": map[string]any{"allowPrivilegeEscalation": false,
			"capabilities": map[string]any{"drop": []any{"ALL"}}}}}}
	check := func(version string) string {
		labels := map[string]any{"pod-security.kubernetes.io/enforce": "restricted"}
		if version != "" {
			labels["pod-security.kubernetes.io/enforce-version"] = version
		}
		r := psaCheckIn(nsIndex(t, labels), facts.State{}, "lab", spec)
		return r.Value.Letter() + ":" + r.Reason
	}
	if got := check("v1.35"); got != "T:psa_restricted_allowed" {
		t.Errorf("v1.35: %s", got)
	}
	if got := check("v1.34"); got != "F:psa_restricted_denied" {
		t.Errorf("v1.34: %s", got)
	}
	if got := check(""); got != "U:psa_policy_version_not_observed" {
		t.Errorf("latest without an observed server version: %s", got)
	}
}

// From policy version 1.34 baseline forbids a host in probes and
// lifecycle handlers.
func TestPSAProbeHost(t *testing.T) {
	spec := map[string]any{"containers": []any{map[string]any{"name": "c",
		"livenessProbe": map[string]any{"httpGet": map[string]any{"host": "10.0.0.1", "port": 80.0}}}}}
	check := func(version string) string {
		r := psaCheckIn(nsIndex(t, map[string]any{"pod-security.kubernetes.io/enforce": "baseline",
			"pod-security.kubernetes.io/enforce-version": version}), facts.State{}, "lab", spec)
		return r.Value.Letter()
	}
	if check("v1.34") != "F" || check("v1.33") != "T" {
		t.Fatalf("1.34: %s, 1.33: %s", check("v1.34"), check("v1.33"))
	}
}

// The resourceNames restrict a rule to named requests; under matchPolicy
// Exact, apiVersions restrict it to those versions.
func TestRulesMatchNamesAndVersions(t *testing.T) {
	rules := []any{map[string]any{"operations": []any{"CREATE", "UPDATE"}, "apiGroups": []any{"apps"}, "apiVersions": []any{"v1beta1"},
		"resources": []any{"deployments"}, "resourceNames": []any{"web"}}}
	req := func(name string) map[string]any {
		return map[string]any{"verb": "update", "api_group": "apps", "api_version": "v1", "resource": "deployments", "name": name, "namespace": "lab"}
	}
	if !rulesMatch(rules, req("web")) || rulesMatch(rules, req("other")) {
		t.Fatal("resourceNames")
	}
	if rulesMatchPolicy(rules, req("web"), "Exact") {
		t.Fatal("Exact: v1 is not listed")
	}
	if !rulesMatchPolicy(rules, req("web"), "Equivalent") {
		t.Fatal("Equivalent: any served version")
	}
}

// A client certificate whose CN looks like a ServiceAccount user gets
// no ServiceAccount groups (only the token authenticator adds them).
func TestX509SubjectGroups(t *testing.T) {
	cert := map[string]any{"kind": "X509_CLIENT_CERTIFICATE", "username": "system:serviceaccount:app:web", "groups": []any{"team"}}
	s, _ := SubjectOf(cert)
	if has(s.Groups, "system:serviceaccounts") || has(s.Groups, "system:serviceaccounts:app") || !has(s.Groups, "team") ||
		!has(s.Groups, "system:authenticated") || s.SAName != "web" {
		t.Fatalf("x509 subject: %+v", s)
	}
	tok, _ := SubjectOf(map[string]any{"username": "system:serviceaccount:app:web", "groups": []any{}})
	if !has(tok.Groups, "system:serviceaccounts:app") {
		t.Fatalf("token subject keeps SA groups: %+v", tok)
	}
}

// celRequest carries the requester and the request's kind and resource.
func TestCELRequestAttributes(t *testing.T) {
	r := celRequest(map[string]any{"verb": "create", "api_group": "batch", "resource": "cronjobs", "namespace": "lab", "name": "c",
		"subject": map[string]any{"username": "system:serviceaccount:lab:deployer", "groups": []any{"system:serviceaccounts"}},
		"body":    map[string]any{"apiVersion": "batch/v1", "kind": "CronJob"}})
	if r["operation"] != "CREATE" || get(r, "userInfo", "username") != "system:serviceaccount:lab:deployer" ||
		get(r, "kind", "kind") != "CronJob" || get(r, "resource", "version") != "v1" {
		t.Fatalf("request: %v", r)
	}
}
