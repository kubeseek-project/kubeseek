package engine

import (
	"fmt"
	"strings"
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/engine/internal/contract"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
)

// aivenOpts shapes the Aiven operator fixture (advisory GHSA-99j8-wv67-4c72).
type aivenOpts struct {
	image          string // the operator image (default aivenoy/aiven-operator:v0.36.0)
	authorNoSecret bool   // the author may not get Secrets in its own namespace
	noCatalog      bool   // run without the built-in catalog
	serviceUser    bool   // the custom resource is ServiceUser (same source type)
}

// aivenCluster: an author ServiceAccount attacker/attacker that may create
// ClickhouseUsers and get Secrets in its namespace, an aiven-operator whose
// ServiceAccount reads and writes Secrets cluster-wide, and a Secret
// victim/db-creds the author cannot read. The operator copies the password
// named by spec.connInfoSecretSource into a Secret of the resource's
// namespace once the Aiven API calls succeed.
func aivenCluster(t *testing.T, o aivenOpts) *observation.Context {
	ns := func(n string) map[string]any {
		return synObj("v1", "Namespace", "", n, map[string]any{}, map[string]any{"kubernetes.io/metadata.name": n})
	}
	n1 := synObj("v1", "Node", "", "n1", synNodeProps("10.0.0.11"), map[string]any{"kubernetes.io/hostname": "n1"})
	author := synObj("v1", "ServiceAccount", "attacker", "attacker", map[string]any{}, nil)
	foot := synPod("attacker", "attacker-pod", "n1", "attacker", "10.244.1.40")
	opSA := synObj("v1", "ServiceAccount", "aiven-operator", "aiven-operator", map[string]any{}, nil)
	op := synPod("aiven-operator", "aiven-operator-0", "n1", "aiven-operator", "10.244.1.50")
	image := o.image
	if image == "" {
		image = "aivenoy/aiven-operator:v0.36.0"
	}
	props := op["properties"].(map[string]any)
	props["spec"].(map[string]any)["containers"].([]any)[0].(map[string]any)["image"] = image
	props["status"].(map[string]any)["containerStatuses"] = []any{map[string]any{"name": "main", "ready": true,
		"state": map[string]any{"running": map[string]any{}}, "image": image}}
	secret := synObj("v1", "Secret", "victim", "db-creds", map[string]any{"type": "Opaque"}, nil)
	obj := func(p map[string]any) map[string]any { return map[string]any{"type": "object", "properties": p} }
	spec := map[string]any{
		"project": strProp(), "serviceName": strProp(), "username": strProp(),
		"connInfoSecretSource": obj(map[string]any{"name": strProp(), "namespace": strProp(), "passwordKey": strProp()}),
		"connInfoSecretTarget": obj(map[string]any{"name": strProp(), "prefix": strProp()}),
	}
	kind, plural := "ClickhouseUser", "clickhouseusers"
	if o.serviceUser {
		kind, plural = "ServiceUser", "serviceusers"
	}
	crd := synObj("apiextensions.k8s.io/v1", "CustomResourceDefinition", "", plural+".aiven.io", map[string]any{"spec": map[string]any{
		"group": "aiven.io", "scope": "Namespaced",
		"names":    map[string]any{"kind": kind, "plural": plural, "singular": strings.ToLower(kind)},
		"versions": []any{map[string]any{"name": "v1alpha1", "served": true, "storage": true, "schema": map[string]any{"openAPIV3Schema": obj(map[string]any{"spec": obj(spec)})}}}}}, nil)
	rule := func(group, res string, verbs ...any) map[string]any {
		return map[string]any{"apiGroups": []any{group}, "resources": []any{res}, "verbs": verbs}
	}
	bind := func(kind, ns, name, roleKind, saNS, sa string) map[string]any {
		return synObj("rbac.authorization.k8s.io/v1", kind, ns, name, map[string]any{
			"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": roleKind, "name": name},
			"subjects": []any{map[string]any{"kind": "ServiceAccount", "name": sa, "namespace": saNS}}}, nil)
	}
	authorRules := []any{rule("aiven.io", plural, "create", "update", "patch", "get")}
	if !o.authorNoSecret {
		authorRules = append(authorRules, rule("", "secrets", "get"))
	}
	rows := []any{ns("attacker"), ns("victim"), ns("aiven-operator"), n1, author, foot, opSA, op, secret, crd,
		synObj("rbac.authorization.k8s.io/v1", "Role", "attacker", "chu-author", map[string]any{"rules": authorRules}, nil),
		bind("RoleBinding", "attacker", "chu-author", "Role", "attacker", "attacker"),
		synObj("rbac.authorization.k8s.io/v1", "ClusterRole", "", "aiven-operator", map[string]any{"rules": []any{
			rule("aiven.io", plural, "get", "list", "watch", "update", "patch"),
			rule("aiven.io", plural+"/status", "update", "patch"),
			rule("", "secrets", "get", "list", "watch", "create", "update", "patch", "delete")}}, nil),
		bind("ClusterRoleBinding", "", "aiven-operator", "ClusterRole", "aiven-operator", "aiven-operator")}
	rows = append(rows, apiServerObjects()...)
	oc := synSnapshot(t, synKinds, rows...)
	if !o.noCatalog {
		raw, err := contract.Policy("controller-catalog.json")
		if err != nil {
			t.Fatal(err)
		}
		cat, err := observation.ParseControllerCatalogBytes(raw)
		if err != nil {
			t.Fatal(err)
		}
		oc.UseBuiltinControllerCatalog(cat)
	}
	return oc
}

// KubeSeek-071 with the built-in Aiven entries: the affected range copies
// another namespace's password into the author's namespace, but only after
// Aiven API calls the snapshot cannot show, so it stays UNKNOWN; the fixed
// release reads the resource's namespace only.
func TestKubeSeek071AivenClickhouseUserWriteBack(t *testing.T) {
	U, F := evaluate.Unknown, evaluate.False
	expect := func(name string, oc *observation.Context, def string, want evaluate.Value, outcome string) {
		t.Helper()
		pr := runPathAll(t, oc, def, "p001")
		o := stepOutcomes(pr)
		if pr.Result.Value != want || outcome != "" && o["general-v1"][outcome] == 0 {
			t.Errorf("%s %s: path %s, want %s with %q; outcomes %v", name, def, pr.Result.Value.Letter(), want.Letter(), outcome, o)
		}
	}
	gated := "s03:controller_writes_back=U:delivery_requires_external_service"
	expect("affected", aivenCluster(t, aivenOpts{}), "KubeSeek-071", U, gated)
	expect("first affected", aivenCluster(t, aivenOpts{image: "aivenoy/aiven-operator:v0.31.0"}), "KubeSeek-071", U, gated)
	expect("docker.io spelling", aivenCluster(t, aivenOpts{image: "docker.io/aivenoy/aiven-operator:v0.36.0"}), "KubeSeek-071", U, gated)
	expect("fixed", aivenCluster(t, aivenOpts{image: "aivenoy/aiven-operator:v0.37.0"}), "KubeSeek-071", F,
		"s02:controller_reads_reference=F:controller_checks_namespace_boundary")
	expect("before affected", aivenCluster(t, aivenOpts{image: "aivenoy/aiven-operator:v0.30.0"}), "KubeSeek-071", U,
		"s02:controller_reads_reference=U:controller_behavior_not_cataloged")
	expect("no catalog", aivenCluster(t, aivenOpts{noCatalog: true}), "KubeSeek-071", U,
		"s02:controller_reads_reference=U:controller_behavior_not_cataloged")
	// the author cannot read the written Secret: nothing reaches it
	expect("author reads no Secret", aivenCluster(t, aivenOpts{authorNoSecret: true}), "KubeSeek-071", F, "")
	// a defect with a cataloged fixed release: the remediation is the upgrade
	if got := fmt.Sprint(catalogDetail(runPathAll(t, aivenCluster(t, aivenOpts{}), "KubeSeek-071", "p001"), "catalog_remediation")); got !=
		"map[action:UPGRADE_CONTROLLER fixed_versions:[>=0.37.0] image_repository:aivenoy/aiven-operator]" {
		t.Errorf("aiven remediation: %s", got)
	}
	// ServiceUser shares the source type and the upstream fix
	expect("service user", aivenCluster(t, aivenOpts{serviceUser: true}), "KubeSeek-071", U, gated)
	expect("service user fixed", aivenCluster(t, aivenOpts{serviceUser: true, image: "aivenoy/aiven-operator:v0.37.0"}), "KubeSeek-071", F,
		"s02:controller_reads_reference=F:controller_checks_namespace_boundary")
	expect("service user before field", aivenCluster(t, aivenOpts{serviceUser: true, image: "aivenoy/aiven-operator:v0.30.0"}), "KubeSeek-071", U,
		"s02:controller_reads_reference=U:controller_behavior_not_cataloged")
	// the entry delivers by write-back only
	expect("send branch", aivenCluster(t, aivenOpts{}), "KubeSeek-070", F,
		"s03:controller_sends_to_address=F:controller_does_not_deliver:SEND_TO_ADDRESS")
}
