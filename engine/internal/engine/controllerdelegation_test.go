package engine

import (
	"fmt"
	"strings"
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/engine/internal/contract"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
)

// delegationOpts shapes the controller delegation fixture.
type delegationOpts struct {
	noCreate       bool           // the author may not create the custom resource
	authorReads    bool           // the author may get Secrets in the victim namespace
	operatorScoped bool           // the operator reads Secrets in its own namespace only
	egressDeny     bool           // the operator Pod's egress is denied
	refProps       map[string]any // the spec schema (default: passwordGrant.secretRef + baseUrl)
	rootRules      bool           // a validation rule at the schema root
	tag            string         // the operator image tag (default v0.13.0)
	clusterKind    bool           // the custom resource is the cluster-scoped ClusterKeycloakInstance
}

func strProp() map[string]any { return map[string]any{"type": "string"} }

// delegationCluster: the reproduction structure — an
// author ServiceAccount attacker/attacker that may create KeycloakInstances
// in its namespace, a keycloak-operator running ghcr.io/hostzero-gmbh/
// keycloak-operator:v0.13.0 with a ServiceAccount that reads Secrets
// cluster-wide, and a Secret victim/db-creds.
func delegationCluster(t *testing.T, o delegationOpts) *observation.Context {
	ns := func(n string) map[string]any {
		return synObj("v1", "Namespace", "", n, map[string]any{}, map[string]any{"kubernetes.io/metadata.name": n})
	}
	n1 := synObj("v1", "Node", "", "n1", synNodeProps("10.0.0.11"), map[string]any{"kubernetes.io/hostname": "n1"})
	author := synObj("v1", "ServiceAccount", "attacker", "attacker", map[string]any{}, nil)
	foot := synPod("attacker", "attacker-pod", "n1", "attacker", "10.244.1.40")
	opSA := synObj("v1", "ServiceAccount", "keycloak-operator", "keycloak-operator", map[string]any{}, nil)
	op := synPod("keycloak-operator", "keycloak-operator-0", "n1", "keycloak-operator", "10.244.1.50")
	props := op["properties"].(map[string]any)
	image := "ghcr.io/hostzero-gmbh/keycloak-operator:v0.13.0"
	if o.tag != "" {
		image = "ghcr.io/hostzero-gmbh/keycloak-operator:" + o.tag
	}
	props["spec"].(map[string]any)["containers"].([]any)[0].(map[string]any)["image"] = image
	props["status"].(map[string]any)["containerStatuses"] = []any{map[string]any{"name": "main", "ready": true,
		"state": map[string]any{"running": map[string]any{}}, "image": image,
		"imageID": "ghcr.io/hostzero-gmbh/keycloak-operator@sha256:0d0d"}}
	secret := synObj("v1", "Secret", "victim", "db-creds", map[string]any{"type": "Opaque"}, nil)
	spec := o.refProps
	if spec == nil {
		spec = map[string]any{
			"baseUrl": strProp(),
			"auth": map[string]any{"type": "object", "properties": map[string]any{"passwordGrant": map[string]any{"type": "object", "properties": map[string]any{
				"secretRef": map[string]any{"type": "object", "properties": map[string]any{"name": strProp(), "namespace": strProp()}}}}}},
		}
	}
	root := map[string]any{"type": "object", "properties": map[string]any{
		"spec":   map[string]any{"type": "object", "properties": spec},
		"status": map[string]any{"type": "object", "properties": map[string]any{"ref": map[string]any{"type": "object", "properties": map[string]any{"name": strProp(), "namespace": strProp()}}}},
	}}
	if o.rootRules {
		root["x-kubernetes-validations"] = []any{map[string]any{"rule": "self.metadata.name.size() < 64"}}
	}
	kind, plural, scope := "KeycloakInstance", "keycloakinstances", "Namespaced"
	if o.clusterKind {
		kind, plural, scope = "ClusterKeycloakInstance", "clusterkeycloakinstances", "Cluster"
	}
	crd := synObj("apiextensions.k8s.io/v1", "CustomResourceDefinition", "", plural+".keycloak.hostzero.com", map[string]any{"spec": map[string]any{
		"group": "keycloak.hostzero.com", "scope": scope,
		"names":    map[string]any{"kind": kind, "plural": plural, "singular": strings.ToLower(kind)},
		"versions": []any{map[string]any{"name": "v1beta1", "served": true, "storage": true, "schema": map[string]any{"openAPIV3Schema": root}}}}}, nil)
	rule := func(group, res string, verbs ...any) map[string]any {
		return map[string]any{"apiGroups": []any{group}, "resources": []any{res}, "verbs": verbs}
	}
	bind := func(kind, ns, name, roleKind, saNS, sa string) map[string]any {
		return synObj("rbac.authorization.k8s.io/v1", kind, ns, name, map[string]any{
			"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": roleKind, "name": name},
			"subjects": []any{map[string]any{"kind": "ServiceAccount", "name": sa, "namespace": saNS}}}, nil)
	}
	rows := []any{ns("attacker"), ns("victim"), ns("keycloak-operator"), n1, author, foot, opSA, op, secret, crd}
	switch {
	case o.noCreate:
	case o.clusterKind:
		rows = append(rows,
			synObj("rbac.authorization.k8s.io/v1", "ClusterRole", "", "ckci-author", map[string]any{"rules": []any{
				rule("keycloak.hostzero.com", "clusterkeycloakinstances", "create", "update", "patch", "get")}}, nil),
			bind("ClusterRoleBinding", "", "ckci-author", "ClusterRole", "attacker", "attacker"))
	default:
		rows = append(rows,
			synObj("rbac.authorization.k8s.io/v1", "Role", "attacker", "kci-author", map[string]any{"rules": []any{
				rule("keycloak.hostzero.com", "keycloakinstances", "create", "update", "patch", "get")}}, nil),
			bind("RoleBinding", "attacker", "kci-author", "Role", "attacker", "attacker"))
	}
	if o.authorReads {
		rows = append(rows,
			synObj("rbac.authorization.k8s.io/v1", "Role", "victim", "secret-reader", map[string]any{"rules": []any{rule("", "secrets", "get")}}, nil),
			bind("RoleBinding", "victim", "secret-reader", "Role", "attacker", "attacker"))
	}
	opRules := []any{rule("keycloak.hostzero.com", "keycloakinstances", "get", "list", "watch"),
		rule("keycloak.hostzero.com", "clusterkeycloakinstances", "get", "list", "watch"),
		rule("keycloak.hostzero.com", "keycloakinstances/status", "update", "patch")}
	if o.operatorScoped {
		rows = append(rows,
			synObj("rbac.authorization.k8s.io/v1", "ClusterRole", "", "keycloak-operator", map[string]any{"rules": opRules}, nil),
			bind("ClusterRoleBinding", "", "keycloak-operator", "ClusterRole", "keycloak-operator", "keycloak-operator"),
			synObj("rbac.authorization.k8s.io/v1", "Role", "keycloak-operator", "own-secrets", map[string]any{"rules": []any{rule("", "secrets", "get", "list", "watch")}}, nil),
			bind("RoleBinding", "keycloak-operator", "own-secrets", "Role", "keycloak-operator", "keycloak-operator"))
	} else {
		rows = append(rows,
			synObj("rbac.authorization.k8s.io/v1", "ClusterRole", "", "keycloak-operator", map[string]any{"rules": append(opRules,
				rule("", "secrets", "get", "list", "watch", "create", "update", "patch", "delete"))}, nil),
			bind("ClusterRoleBinding", "", "keycloak-operator", "ClusterRole", "keycloak-operator", "keycloak-operator"))
	}
	if o.egressDeny {
		// a Calico CRD evidences a NetworkPolicy enforcer
		rows = append(rows, synObj("apiextensions.k8s.io/v1", "CustomResourceDefinition", "", "ippools.crd.projectcalico.org", map[string]any{"spec": map[string]any{
			"group": "crd.projectcalico.org", "names": map[string]any{"kind": "IPPool"}}}, nil), synObj("networking.k8s.io/v1", "NetworkPolicy", "keycloak-operator", "deny-egress", map[string]any{"spec": map[string]any{
			"podSelector": map[string]any{}, "policyTypes": []any{"Egress"}}}, nil))
	}
	rows = append(rows, apiServerObjects()...)
	return synSnapshot(t, synKinds, rows...)
}

// keycloakEntry follows advisory GHSA-4rxw-9v2m-88g5: the affected range
// does not check the namespace boundary, the fixed range does.
func keycloakEntry(fixed bool, delivery []any) map[string]any {
	id, versions := "hostzero-keycloak-operator-ghsa-4rxw-9v2m-88g5", map[string]any{"min_inclusive": "0.10.0", "max_exclusive": "0.13.1"}
	if fixed {
		id, versions = "hostzero-keycloak-operator-ghsa-4rxw-9v2m-88g5-fixed", map[string]any{"min_inclusive": "0.13.1"}
	}
	return map[string]any{
		"id":              id,
		"controller":      map[string]any{"image_repository": "ghcr.io/hostzero-gmbh/keycloak-operator", "versions": []any{versions}},
		"custom_resource": map[string]any{"group": "keycloak.hostzero.com", "kind": "KeycloakInstance", "versions": []any{"v1beta1"}},
		"references": []any{map[string]any{"field": "spec.auth.passwordGrant.secretRef", "name_field": "name", "namespace_field": "namespace",
			"target": map[string]any{"group": "", "kind": "Secret"}, "namespace_boundary_checked": fixed, "controller_verbs": []any{"get"}}},
		"delivery": delivery,
		"source":   map[string]any{"kind": "ADVISORY", "reference": "GHSA-4rxw-9v2m-88g5", "reviewed_at": "2026-12-04"},
	}
}

func withCatalog(t *testing.T, oc *observation.Context, entries ...map[string]any) *observation.Context {
	t.Helper()
	list := []any{}
	for _, e := range entries {
		list = append(list, e)
	}
	cat, err := observation.ParseControllerCatalog(map[string]any{"format": observation.ControllerCatalogFormat, "entries": list})
	if err != nil {
		t.Fatal(err)
	}
	cat.SHA256 = "test"
	oc.AttachControllerCatalog(cat)
	return oc
}

var sendDelivery = []any{map[string]any{"branch": "SEND_TO_ADDRESS", "address_field": "spec.baseUrl", "data": "REFERENCED_VALUE"}}

func modelValue(pr *PathRun, id string) evaluate.Value {
	for _, mr := range pr.Models {
		if mr.Profile.ID == id {
			return mr.Result.Value
		}
	}
	return evaluate.Unknown
}

// KubeSeek-070/071: a custom resource reference
// makes its controller read a Secret in another namespace with its own
// identity. Without a catalog entry the controller's behavior is not
// decided; a matching entry decides it.
func TestKubeSeek070ControllerDelegationChain(t *testing.T) {
	expect := func(name string, oc *observation.Context, def string, want evaluate.Value, model, outcome string) {
		t.Helper()
		pr := runPathAll(t, oc, def, "p001")
		o := stepOutcomes(pr)
		if pr.Result.Value != want || outcome != "" && o[model][outcome] == 0 {
			t.Errorf("%s %s: path %s, want %s with %q; outcomes %v", name, def, pr.Result.Value.Letter(), want.Letter(), outcome, o)
		}
	}
	U, T, F := evaluate.Unknown, evaluate.True, evaluate.False
	// no catalog: the operator ServiceAccount is a candidate that reads the
	// target; its behavior is not cataloged
	expect("no catalog", delegationCluster(t, delegationOpts{}), "KubeSeek-070", U, "general-v1",
		"s02:controller_reads_reference=U:controller_behavior_not_cataloged")
	expect("no catalog", delegationCluster(t, delegationOpts{}), "KubeSeek-071", U, "general-v1",
		"s02:controller_reads_reference=U:controller_behavior_not_cataloged")
	// the catalog entry (send to spec.baseUrl): the models bridge only the
	// route outside the cluster (EXTERNAL_NETWORK_FILTER, a general core
	// default the vulnerable model keeps)
	affected, fixed := keycloakEntry(false, sendDelivery), keycloakEntry(true, sendDelivery)
	pr := runPathAll(t, withCatalog(t, delegationCluster(t, delegationOpts{}), affected, fixed), "KubeSeek-070", "p001")
	if modelValue(pr, "general-v1") != T || modelValue(pr, "vulnerable-v1") != T {
		t.Errorf("catalog 070: general %s vulnerable %s, %v", modelValue(pr, "general-v1").Letter(), modelValue(pr, "vulnerable-v1").Letter(), stepOutcomes(pr))
	}
	for _, mr := range pr.Models {
		if mr.Result.Value == T && !has(mr.Result.Assumptions, "EXTERNAL_NETWORK_FILTER") {
			t.Errorf("%s: T without the external route assumption %v", mr.Profile.ID, mr.Result.Assumptions)
		}
	}
	expect("catalog", withCatalog(t, delegationCluster(t, delegationOpts{}), affected, fixed), "KubeSeek-071", F, "general-v1",
		"s03:controller_writes_back=F:controller_does_not_deliver:WRITE_BACK")
	// a delivery that needs a call outside the cluster to succeed first is
	// not decided True from the snapshot; a denied route stays False
	gated := []any{map[string]any{"branch": "SEND_TO_ADDRESS", "address_field": "spec.baseUrl", "data": "REFERENCED_VALUE",
		"external_preconditions": []any{"EXTERNAL_API_ACCEPTS_REQUEST"}}}
	expect("external precondition", withCatalog(t, delegationCluster(t, delegationOpts{}), keycloakEntry(false, gated)), "KubeSeek-070", U, "general-v1",
		"s03:controller_sends_to_address=U:delivery_requires_external_service")
	expect("external precondition egress denied", withCatalog(t, delegationCluster(t, delegationOpts{egressDeny: true}), keycloakEntry(false, gated)), "KubeSeek-070", F, "general-v1", "")
	// the advisory range bounds: 0.10.0 is affected
	expect("first affected", withCatalog(t, delegationCluster(t, delegationOpts{tag: "v0.10.0"}), affected, fixed), "KubeSeek-070", T, "general-v1", "")
	// the fixed version checks the namespace boundary
	expect("fixed version", withCatalog(t, delegationCluster(t, delegationOpts{tag: "v0.13.1"}), affected, fixed), "KubeSeek-070", F, "general-v1",
		"s02:controller_reads_reference=F:controller_checks_namespace_boundary")
	// outside every cataloged range the behavior is inferred again
	expect("uncataloged version", withCatalog(t, delegationCluster(t, delegationOpts{tag: "v0.13.1"}), affected), "KubeSeek-070", U, "general-v1",
		"s02:controller_reads_reference=U:controller_behavior_not_cataloged")
	expect("before affected", withCatalog(t, delegationCluster(t, delegationOpts{tag: "v0.9.9"}), affected, fixed), "KubeSeek-070", U, "general-v1",
		"s02:controller_reads_reference=U:controller_behavior_not_cataloged")
	// the built-in catalog carries the same advisory
	raw, err := contract.Policy("controller-catalog.json")
	if err != nil {
		t.Fatal(err)
	}
	builtin := func(tag string) *observation.Context {
		cat, err := observation.ParseControllerCatalogBytes(raw)
		if err != nil {
			t.Fatal(err)
		}
		oc := delegationCluster(t, delegationOpts{tag: tag})
		oc.UseBuiltinControllerCatalog(cat)
		return oc
	}
	expect("built-in catalog", builtin("v0.13.0"), "KubeSeek-070", T, "general-v1", "")
	expect("built-in catalog fixed", builtin("v0.13.1"), "KubeSeek-070", F, "general-v1",
		"s02:controller_reads_reference=F:controller_checks_namespace_boundary")
	// the cluster-scoped kind reads any namespace's Secret in every version
	// (the advisory's security model): an author that may create it but not
	// read the Secret gains the read
	clusterOC := func(tag string, cat bool) *observation.Context {
		oc := delegationCluster(t, delegationOpts{tag: tag, clusterKind: true})
		if cat {
			c, err := observation.ParseControllerCatalogBytes(raw)
			if err != nil {
				t.Fatal(err)
			}
			oc.UseBuiltinControllerCatalog(c)
		}
		return oc
	}
	expect("cluster kind", clusterOC("v0.13.0", true), "KubeSeek-070", T, "general-v1", "")
	expect("cluster kind fixed release", clusterOC("v0.14.0", true), "KubeSeek-070", T, "general-v1", "")
	expect("cluster kind no catalog", clusterOC("v0.14.0", false), "KubeSeek-070", U, "general-v1",
		"s02:controller_reads_reference=U:controller_behavior_not_cataloged")
	// the cataloged controller's ServiceAccount reads Secrets of its own
	// namespace only
	expect("operator scoped", withCatalog(t, delegationCluster(t, delegationOpts{operatorScoped: true}), affected, fixed), "KubeSeek-070", F, "general-v1",
		"s02:controller_reads_reference=F:controller_identity_denied_target")
	// without a catalog the open candidates (system:masters) keep it undecided
	expect("operator scoped", delegationCluster(t, delegationOpts{operatorScoped: true}), "KubeSeek-070", U, "general-v1",
		"s02:controller_reads_reference=U:controller_candidate_external_admin")
	// the author reads the target itself: no privilege gap
	expect("author reads", delegationCluster(t, delegationOpts{authorReads: true}), "KubeSeek-070", F, "general-v1",
		"s02:controller_reads_reference=F:author_reads_target_directly")
	// the author may not create the resource
	expect("no create", delegationCluster(t, delegationOpts{noCreate: true}), "KubeSeek-070", F, "general-v1", "")
	// the operator's egress is denied: nothing reaches the receiver
	expect("egress denied", withCatalog(t, delegationCluster(t, delegationOpts{egressDeny: true}), affected, fixed), "KubeSeek-070", F, "general-v1", "")
	// references that cannot point to a Secret in another namespace
	local := map[string]any{"baseUrl": strProp(), "secretRef": map[string]any{"type": "object", "properties": map[string]any{"name": strProp()}}}
	expect("local reference", delegationCluster(t, delegationOpts{refProps: local}), "KubeSeek-070", F, "general-v1", "")
	cm := map[string]any{"baseUrl": strProp(), "tls": map[string]any{"type": "object", "properties": map[string]any{
		"configMapRef": map[string]any{"type": "object", "properties": map[string]any{"name": strProp(), "namespace": strProp()}},
		"services":     map[string]any{"type": "object", "properties": map[string]any{"name": strProp(), "namespace": strProp()}}}}}
	expect("kind-named references", delegationCluster(t, delegationOpts{refProps: cm}), "KubeSeek-070", F, "general-v1", "")
	// no output address field: nothing to send to
	noURL := map[string]any{"secretRef": map[string]any{"type": "object", "properties": map[string]any{"name": strProp(), "namespace": strProp()}}}
	// (the later step decides F whatever the undecided read: U and F is F)
	expect("no address", delegationCluster(t, delegationOpts{refProps: noURL}), "KubeSeek-070", F, "general-v1", "")
	// a spec that keeps unknown fields, and a validation rule the engine does
	// not evaluate
	open := map[string]any{"baseUrl": strProp(), "values": map[string]any{"type": "object", "x-kubernetes-preserve-unknown-fields": true}}
	expect("open schema", delegationCluster(t, delegationOpts{refProps: open}), "KubeSeek-070", U, "general-v1",
		"s01:create_custom_resource=U:crd_schema_open:spec.values")
	expect("validation rule", delegationCluster(t, delegationOpts{rootRules: true}), "KubeSeek-070", U, "general-v1",
		"s01:create_custom_resource=U:crd_validation_rule_not_evaluated")
}

// A catalog reference the CRD schema no longer has is pruned: the API server
// drops unknown fields of a structural schema before it stores the object
// (apiextensions.k8s.io/v1 pruning), so the author cannot set it and the
// controller never sees it. The keycloak 0.13.1 fix removed the namespace
// field from the CRD; a cluster that applied only that CRD still runs the
// affected image.
func TestCatalogReferencePrunedBySchema(t *testing.T) {
	raw, err := contract.Policy("controller-catalog.json")
	if err != nil {
		t.Fatal(err)
	}
	builtin := func(spec map[string]any) *observation.Context {
		cat, err := observation.ParseControllerCatalogBytes(raw)
		if err != nil {
			t.Fatal(err)
		}
		oc := delegationCluster(t, delegationOpts{refProps: spec})
		oc.UseBuiltinControllerCatalog(cat)
		return oc
	}
	secretRef := func(props map[string]any, extra map[string]any) map[string]any {
		ref := map[string]any{"type": "object", "properties": props}
		for k, v := range extra {
			ref[k] = v
		}
		return map[string]any{"baseUrl": strProp(), "auth": map[string]any{"type": "object", "properties": map[string]any{
			"passwordGrant": map[string]any{"type": "object", "properties": map[string]any{"secretRef": ref}}}}}
	}
	cases := []struct {
		name string
		spec map[string]any
		want evaluate.Value
	}{
		// the 0.13.1 CRD: secretRef has no namespace field
		{"namespace field removed", secretRef(map[string]any{"name": strProp(), "passwordKey": strProp(), "usernameKey": strProp()}, nil), evaluate.False},
		// no secretRef at all
		{"reference removed", map[string]any{"baseUrl": strProp(), "auth": map[string]any{"type": "object", "properties": map[string]any{}}}, evaluate.False},
		// the reference object keeps unknown fields: namespace survives
		{"reference keeps unknown fields", secretRef(map[string]any{"name": strProp()}, map[string]any{"x-kubernetes-preserve-unknown-fields": true}), evaluate.True},
		// the affected CRD
		{"affected schema", nil, evaluate.True},
	}
	for _, c := range cases {
		pr := runPathAll(t, builtin(c.spec), "KubeSeek-070", "p001")
		if got := modelValue(pr, "general-v1"); got != c.want {
			t.Errorf("%s: general %s, want %s; %v", c.name, got.Letter(), c.want.Letter(), stepOutcomes(pr))
		}
	}
}

// catalogDetail finds a catalog operand detail anywhere in the general
// model's candidate steps.
func catalogDetail(pr *PathRun, key string) any {
	var walk func(r *evaluate.Result, depth int) any
	walk = func(r *evaluate.Result, depth int) any {
		if r == nil || depth > 40 {
			return nil
		}
		if v, ok := r.Details[key]; ok {
			return v
		}
		for _, op := range r.Operands {
			if v := walk(op, depth+1); v != nil {
				return v
			}
		}
		return nil
	}
	for _, mr := range pr.Models {
		if mr.Profile.ID != "general-v1" {
			continue
		}
		for _, c := range mr.Candidates {
			for _, s := range c.Steps {
				if v := walk(s.Result, 0); v != nil {
					return v
				}
			}
		}
	}
	return nil
}

// The built-in entries say whether the behavior is a defect or by design;
// the operand names the matching remediation without changing any value.
func TestCatalogBehaviorRemediation(t *testing.T) {
	raw, err := contract.Policy("controller-catalog.json")
	if err != nil {
		t.Fatal(err)
	}
	run := func(o delegationOpts) *PathRun {
		cat, err := observation.ParseControllerCatalogBytes(raw)
		if err != nil {
			t.Fatal(err)
		}
		oc := delegationCluster(t, o)
		oc.UseBuiltinControllerCatalog(cat)
		return runPathAll(t, oc, "KubeSeek-070", "p001")
	}
	check := func(name string, pr *PathRun, behavior, want string) {
		t.Helper()
		got := fmt.Sprint(catalogDetail(pr, "catalog_behavior"), " ", catalogDetail(pr, "catalog_remediation"))
		if got != behavior+" "+want {
			t.Errorf("%s: got %s, want %s %s", name, got, behavior, want)
		}
	}
	check("affected", run(delegationOpts{tag: "v0.13.0"}), "DEFECT",
		"map[action:UPGRADE_CONTROLLER fixed_versions:[>=0.13.1] image_repository:ghcr.io/hostzero-gmbh/keycloak-operator]")
	check("fixed", run(delegationOpts{tag: "v0.13.1"}), "DEFECT", "map[action:NONE_FIXED_VERSION_RUNNING]")
	check("cluster kind", run(delegationOpts{tag: "v0.14.0", clusterKind: true}), "BY_DESIGN",
		"map[action:RESTRICT_CUSTOM_RESOURCE_WRITE api_group:keycloak.hostzero.com resource:clusterkeycloakinstances verbs:[create update patch]]")
}
