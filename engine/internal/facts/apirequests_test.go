package facts

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

// The request bodies the proposal generators form are checked against the API server's own create/update validation of every
// supported Kubernetes version (tools/apivalidate, built from the upstream
// sources by tools/apivalidate/build.ps1). The engine does not call a
// validator while it judges: this test pins the corpus of generated
// requests (testdata/apirequests.jsonl) and the validators' verdicts on it
// (testdata/apiacceptance.json), so a generator change that alters a body
// fails here until the corpus is validated again:
//
//	go test ./internal/facts -run TestAPIRequestCorpus -update-api-corpus -apivalidate-dir <build dir>
//
// Every request is expected to be accepted except the ones listed with the
// engine rule that already decides them (expectedRejections) and the
// deliberately broken ones (reject/...), which show that the validators do
// reject missing required fields and changes of immutable fields.

var (
	updateAPICorpus = flag.Bool("update-api-corpus", false, "rewrite testdata/apirequests.jsonl and testdata/apiacceptance.json")
	apiValidateDir  = flag.String("apivalidate-dir", "", "directory with apivalidate-<version>.exe (tools/apivalidate/build.ps1)")
)

// apiVersions are the Kubernetes versions the engine supports.
var apiVersions = []string{"1.33.0", "1.34.13", "1.35.10", "1.36.6", "1.37.2"}

// expectedRejections: generated requests the API server rejects, with the
// engine rule that decides the step instead of the request being applied.
var expectedRejections = map[string]string{
	"modify_workload_template/Job": "spec.template of a Job is immutable: operators execution.recreation_possible decides F (job_template_immutable)",
}

const (
	corpusPath     = "testdata/apirequests.jsonl"
	acceptancePath = "testdata/apiacceptance.json"
	defaultsPath   = "testdata/apidefaults.json"
	corpusTime     = "2026-01-01T00:00:00Z"
)

// corpusFixture is a small cluster of complete objects as the API server
// stores them: inventory rows for the generators and the stored objects a
// patch or update applies to.
type corpusFixture struct {
	rows   []any
	stored map[string]map[string]any // kind/namespace/name
}

func (f *corpusFixture) add(apiVersion, kind, ns, name string, labels map[string]any, fields map[string]any) {
	md := map[string]any{"name": name, "uid": corpusUID(kind, ns, name), "resourceVersion": "1", "creationTimestamp": corpusTime, "generation": wire.NewInt(1)}
	if ns != "" {
		md["namespace"] = ns
	}
	if len(labels) > 0 {
		md["labels"] = labels
	}
	stored := map[string]any{"apiVersion": apiVersion, "kind": kind, "metadata": md}
	props := map[string]any{}
	for k, v := range fields {
		stored[k] = wire.Clone(v)
		props[k] = wire.Clone(v)
	}
	if ann, ok := get(fields, "metadata", "annotations").(map[string]any); ok {
		md["annotations"] = wire.Clone(ann)
		delete(stored, "metadata")
		stored["metadata"] = md
	}
	f.stored[kind+"/"+ns+"/"+name] = stored
	row := obj(kind, ns, name, props)
	row["api_version"], row["uid"] = apiVersion, corpusUID(kind, ns, name)
	if labels != nil {
		row["labels"] = wire.Clone(labels)
	}
	f.rows = append(f.rows, row)
}

// corpusUID is the UID of a fixture object (unique per kind, namespace and name).
func corpusUID(kind, ns, name string) string {
	return "uid-" + strings.ToLower(kind) + "-" + ns + "-" + name
}

func corpusTemplate(app, sa string, extraLabels map[string]any, restart string) map[string]any {
	labels := map[string]any{"app": app}
	for k, v := range extraLabels {
		labels[k] = v
	}
	spec := map[string]any{"serviceAccountName": sa, "containers": []any{map[string]any{"name": "app", "image": "registry.example/app:1",
		"volumeMounts": []any{map[string]any{"name": "data", "mountPath": "/data"}}}},
		"volumes": []any{map[string]any{"name": "data", "emptyDir": map[string]any{}}}}
	if restart != "" {
		spec["restartPolicy"] = restart
	}
	return map[string]any{"metadata": map[string]any{"labels": labels}, "spec": spec}
}

func newCorpusFixture(t *testing.T) (*corpusFixture, *Env) {
	t.Helper()
	f := &corpusFixture{stored: map[string]map[string]any{}}
	for _, ns := range []string{"app", "ops", "tenant"} {
		f.add("v1", "Namespace", "", ns, map[string]any{"kubernetes.io/metadata.name": ns, "pod-security.kubernetes.io/enforce": "baseline"},
			map[string]any{"spec": map[string]any{"finalizers": []any{"kubernetes"}}})
	}
	f.add("v1", "Node", "", "n1", map[string]any{"kubernetes.io/hostname": "n1"}, map[string]any{})
	for _, sa := range [][2]string{{"app", "default"}, {"app", "worker"}, {"ops", "default"}, {"tenant", "default"},
		// long and dotted names: the generated workload names must still fit
		{"tenant", "legacy-service-account-token-cleaner"}, {"tenant", "metrics.reader"}} {
		f.add("v1", "ServiceAccount", sa[0], sa[1], nil, map[string]any{})
	}
	f.add("v1", "Secret", "app", "db", nil, map[string]any{"type": "Opaque"})
	f.add("v1", "Secret", "app", "worker-token", nil, map[string]any{"type": "kubernetes.io/service-account-token",
		"metadata": map[string]any{"annotations": map[string]any{"kubernetes.io/service-account.name": "worker", "kubernetes.io/service-account.uid": corpusUID("ServiceAccount", "app", "worker")}}})
	f.add("v1", "Pod", "app", "web-0", map[string]any{"app": "web"}, map[string]any{
		"spec":   wire.Clone(corpusTemplate("web", "worker", nil, "")["spec"]).(map[string]any),
		"status": map[string]any{"phase": "Running"}})
	sel := func(app string) map[string]any { return map[string]any{"matchLabels": map[string]any{"app": app}} }
	f.add("apps/v1", "Deployment", "app", "web", map[string]any{"app": "web"}, map[string]any{"spec": map[string]any{
		"replicas": wire.NewInt(2), "selector": sel("web"), "template": corpusTemplate("web", "worker", nil, "")}})
	f.add("apps/v1", "DaemonSet", "app", "agent", map[string]any{"app": "agent"}, map[string]any{"spec": map[string]any{
		"selector": sel("agent"), "template": corpusTemplate("agent", "default", nil, "")}})
	f.add("apps/v1", "StatefulSet", "app", "db", map[string]any{"app": "db"}, map[string]any{"spec": map[string]any{
		"replicas": wire.NewInt(1), "serviceName": "db", "selector": sel("db"), "template": corpusTemplate("db", "default", nil, "")}})
	f.add("apps/v1", "ReplicaSet", "app", "cache", map[string]any{"app": "cache"}, map[string]any{"spec": map[string]any{
		"replicas": wire.NewInt(1), "selector": sel("cache"), "template": corpusTemplate("cache", "default", nil, "")}})
	jobUID := corpusUID("Job", "app", "batch")
	jobLabels := map[string]any{"batch.kubernetes.io/controller-uid": jobUID, "batch.kubernetes.io/job-name": "batch",
		"controller-uid": jobUID, "job-name": "batch"}
	f.add("batch/v1", "Job", "app", "batch", map[string]any{"app": "batch"}, map[string]any{"spec": map[string]any{
		"selector": map[string]any{"matchLabels": map[string]any{"batch.kubernetes.io/controller-uid": jobUID}},
		"template": corpusTemplate("batch", "default", jobLabels, "Never")}})
	f.add("batch/v1", "CronJob", "app", "nightly", map[string]any{"app": "nightly"}, map[string]any{"spec": map[string]any{
		"schedule": "0 3 * * *", "suspend": true,
		"jobTemplate": map[string]any{"spec": map[string]any{"template": corpusTemplate("nightly", "worker", nil, "OnFailure")}}}})
	f.add("v1", "ReplicationController", "app", "legacy", map[string]any{"app": "legacy"}, map[string]any{"spec": map[string]any{
		"replicas": wire.NewInt(1), "selector": map[string]any{"app": "legacy"}, "template": corpusTemplate("legacy", "default", nil, "")}})
	rule := func(group, resource string, verbs ...any) map[string]any {
		return map[string]any{"apiGroups": []any{group}, "resources": []any{resource}, "verbs": verbs}
	}
	f.add("rbac.authorization.k8s.io/v1", "Role", "app", "reader", map[string]any{"team": "app"}, map[string]any{"rules": []any{rule("", "configmaps", "get", "list")}})
	f.add("rbac.authorization.k8s.io/v1", "ClusterRole", "", "viewer", nil, map[string]any{"rules": []any{rule("", "pods", "get")}})
	f.add("rbac.authorization.k8s.io/v1", "RoleBinding", "app", "reader-worker", nil, map[string]any{
		"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "reader"},
		"subjects": []any{map[string]any{"kind": "ServiceAccount", "name": "worker", "namespace": "app"}}})
	f.add("rbac.authorization.k8s.io/v1", "ClusterRoleBinding", "", "viewers", nil, map[string]any{
		"roleRef": map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "viewer"},
		"subjects": []any{map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "User", "name": "alice"},
			map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "Group", "name": "ops-team"}}})
	hook := func(name string) map[string]any {
		return map[string]any{"name": name, "admissionReviewVersions": []any{"v1"}, "sideEffects": "None", "failurePolicy": "Fail",
			"clientConfig": map[string]any{"service": map[string]any{"namespace": "ops", "name": "policy", "path": "/validate", "port": wire.NewInt(443)},
				"caBundle": base64.StdEncoding.EncodeToString([]byte("observed-ca"))},
			"rules": []any{map[string]any{"operations": []any{"CREATE"}, "apiGroups": []any{""}, "apiVersions": []any{"v1"}, "resources": []any{"pods"}}}}
	}
	f.add("admissionregistration.k8s.io/v1", "ValidatingWebhookConfiguration", "", "policy", nil, map[string]any{"webhooks": []any{hook("check.policy.example")}})
	f.add("admissionregistration.k8s.io/v1", "MutatingWebhookConfiguration", "", "inject", nil, map[string]any{"webhooks": []any{hook("inject.policy.example")}})

	cols := map[string]any{}
	for _, r := range f.rows {
		k := "K8S::" + strOf(r.(map[string]any)["kind"])
		cols["K8S::core::"+strings.TrimPrefix(k, "K8S::")] = map[string]any{"status": "COMPLETE", "count": wire.NewInt(0), "reason": nil}
	}
	for _, k := range []string{"ValidatingAdmissionPolicy", "ValidatingAdmissionPolicyBinding", "Endpoints", "Service"} {
		cols["K8S::core::"+k] = map[string]any{"status": "COMPLETE", "count": wire.NewInt(0), "reason": nil}
	}
	doc := map[string]any{"format": "kubeseek.snapshot.v1", "snapshot_id": "s", "cluster_id": "c", "collected_at": "x",
		"sources": map[string]any{}, "resources": map[string]any{}, "datasets": map[string]any{},
		"inventory": map[string]any{"collections": cols, "resources": f.rows}}
	if _, err := wire.Seal(doc); err != nil {
		t.Fatal(err)
	}
	snap, err := observation.ParseSnapshot(doc)
	if err != nil {
		t.Fatal(err)
	}
	oc := &observation.Context{Snapshot: snap, SnapshotSHA: snap.SHA256, ContextSHA: snap.SHA256}
	return f, &Env{Ctx: oc, Index: IndexOf(oc), State: Observed(oc), Hints: map[string]any{}}
}

// attackerCSR is the PEM request the attacker writes for a subject (the
// generator's body names it by a placeholder): a deterministic Ed25519 key.
func attackerCSR(t *testing.T, user string, groups []any) string {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))
	var orgs []string
	for _, g := range groups {
		if s := strOf(g); s != "system:authenticated" {
			orgs = append(orgs, s)
		}
	}
	der, err := x509.CreateCertificateRequest(nil, &x509.CertificateRequest{Subject: pkix.Name{CommonName: user, Organization: orgs}}, key)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

type corpusBuilder struct {
	t       *testing.T
	f       *corpusFixture
	records []map[string]any
	seen    map[string]bool
}

func (b *corpusBuilder) add(id, op, sub, ns string, object, old map[string]any, expect, why string) {
	if b.seen[id] {
		b.t.Fatalf("duplicate corpus id %s", id)
	}
	b.seen[id] = true
	r := map[string]any{"id": id, "operation": op, "subresource": sub, "namespace": ns, "object": wire.Clone(object), "expect": expect}
	if old != nil {
		r["old_object"] = wire.Clone(old)
	}
	if why != "" {
		r["why"] = why
	}
	if op == "create" && sub == "" {
		r["want_object"] = true
	}
	b.records = append(b.records, r)
}

// proposal adds one generated request: a create, an update of the stored
// object, or a patch of it (merge patch unless the proposal names a
// strategic one; a patch of a list without a merge key replaces the list
// either way).
func (b *corpusBuilder) proposal(id string, p map[string]any, storedKey, why string) {
	body, _ := p["body"].(map[string]any)
	ns := strOf(p["namespace"])
	expect := "accept"
	if why != "" {
		expect = "reject"
	}
	switch strOf(p["verb"]) {
	case "create":
		b.add(id, "create", strOf(p["subresource"]), ns, body, nil, expect, why)
	case "update":
		b.add(id, "update", strOf(p["subresource"]), ns, body, b.f.stored[storedKey], expect, why)
	case "patch":
		op := "merge-patch"
		if strings.Contains(strOf(p["patch_type"]), "strategic") {
			op = "strategic-merge-patch"
		}
		b.add(id, op, strOf(p["subresource"]), ns, body, b.f.stored[storedKey], expect, why)
	default:
		b.t.Fatalf("%s: verb %v is not an object write", id, p["verb"])
	}
}

func storedKeyOf(p map[string]any, kind string) string {
	return kind + "/" + strOf(p["namespace"]) + "/" + strOf(p["name"])
}

func buildAPICorpus(t *testing.T) []map[string]any {
	f, env := newCorpusFixture(t)
	b := &corpusBuilder{t: t, f: f, seen: map[string]bool{}}
	nsRef := func(ns string) map[string]any { return env.Index.Find("Namespace", "", ns).Ref.Wire() }
	ref := func(kind, ns, name string) map[string]any { return env.Index.Find(kind, ns, name).Ref.Wire() }
	rows := func(r Result) []map[string]any {
		if len(r.Rows) == 0 {
			t.Fatalf("no proposals: %s %s", r.Status, r.Reason)
		}
		return r.Rows
	}
	children := map[string]bool{}
	addChildren := func(p map[string]any) {
		for _, c := range ChildRequests(env, p) {
			body := wire.Clone(c["body"]).(map[string]any)
			// the owner's UID is assigned when the parent is created
			for _, o := range asAnyList(get(body, "metadata", "ownerReferences")) {
				if om, _ := o.(map[string]any); strOf(om["uid"]) == "" {
					om["uid"] = "uid-created-parent"
				}
			}
			d := wire.MustDigest(body)
			if children[d] {
				continue
			}
			children[d] = true
			kind := strOf(body["kind"])
			b.add(fmt.Sprintf("controller_child/%s/%s/%s", strOf(c["controller"]), kind, d[:10]), "create", "", strOf(c["namespace"]), body, nil, "accept", "")
		}
	}

	// workload creates in a namespace with one ServiceAccount; the host path
	// variants; the controllers' child creates of each
	for _, action := range []string{"create_workload", "create_pod_with_sa", "create_controller_with_sa", "deploy_daemonset",
		"create_privileged_workload", "create_cronjob"} {
		for _, variant := range []bool{false, true} {
			env.Hints = map[string]any{}
			if variant {
				if action != "create_workload" {
					continue
				}
				env.Hints["$host_path_variant"] = true
			}
			for _, p := range rows(generators[action](env, nsRef("tenant"))) {
				if variant && !strings.HasSuffix(strOf(p["name"]), "-hostfs") {
					continue // the variants come after the plain proposals
				}
				id := fmt.Sprintf("%s/%s/%s", action, strOf(p["workload_kind"]), strOf(p["name"]))
				b.proposal(id, p, "", "")
				addChildren(p)
			}
		}
	}
	env.Hints = map[string]any{}

	// template changes of every observed controller kind
	for _, w := range [][2]string{{"Deployment", "web"}, {"DaemonSet", "agent"}, {"StatefulSet", "db"}, {"ReplicaSet", "cache"},
		{"Job", "batch"}, {"CronJob", "nightly"}, {"ReplicationController", "legacy"}} {
		for i, p := range rows(modifyWorkloadTemplate(env, ref(w[0], "app", w[1]))) {
			variant := "own"
			if s := strOf(p["mounted_secret"]); s != "" {
				variant = "secret-" + s
			} else if sa := strOf(get(p, "serviceaccount_ref", "name")); sa != "" {
				variant = "sa-" + sa
			}
			id := fmt.Sprintf("modify_workload_template/%s/%s/%s/%s/%d", w[0], w[1], variant, strOf(p["verb"]), i)
			b.proposal(id, p, storedKeyOf(p, w[0]), expectedRejections["modify_workload_template/"+w[0]])
			if expectedRejections["modify_workload_template/"+w[0]] == "" {
				addChildren(p)
			}
		}
	}

	// role binding changes for a ServiceAccount subject
	env.Hints["$inputs.changed_subject"] = map[string]any{"resource_ref": ref("ServiceAccount", "app", "worker")}
	for _, target := range [][3]string{{"Role", "app", "reader"}, {"ClusterRole", "", "viewer"}} {
		for i, p := range rows(changeRoleBinding(env, ref(target[0], target[1], target[2]))) {
			kind := map[string]string{"rolebindings": "RoleBinding", "clusterrolebindings": "ClusterRoleBinding"}[strOf(p["resource"])]
			req := get(p, "request_sequence").([]any)[0].(map[string]any)
			pp := map[string]any{"verb": p["verb"], "namespace": req["namespace"], "name": req["name"], "body": p["body"]}
			id := fmt.Sprintf("change_role_binding/%s/%s/%s/%s/%d", target[0], target[2], kind, strOf(p["verb"]), i)
			b.proposal(id, pp, storedKeyOf(pp, kind), "")
		}
	}
	env.Hints = map[string]any{"$inputs.goal_request": map[string]any{"verb": "get", "api_group": "", "resource": "secrets", "namespace": "app", "name": "db"}}
	for _, target := range [][3]string{{"Role", "app", "reader"}, {"ClusterRole", "", "viewer"}} {
		for _, p := range rows(modifyBoundRole(env, ref(target[0], target[1], target[2]))) {
			pp := map[string]any{"verb": p["verb"], "namespace": target[1], "name": target[2], "body": p["body"]}
			b.proposal(fmt.Sprintf("modify_bound_role/%s/%s/%s", target[0], target[2], strOf(p["verb"])), pp, storedKeyOf(pp, target[0]), "")
		}
	}
	env.Hints = map[string]any{}

	// ServiceAccounts, tokens and client certificates
	for _, p := range rows(createServiceAccount(env, nsRef("app"))) {
		pp := map[string]any{"verb": "create", "namespace": "app", "body": p["body"]}
		b.proposal("create_serviceaccount/app/"+strOf(p["name"]), pp, "", "")
	}
	for _, p := range rows(issueSAToken(env, ref("ServiceAccount", "app", "worker"))) {
		b.proposal("issue_sa_token/app/worker", p, "", "")
	}
	for _, target := range rows(csrProposals(env)) {
		name := strOf(get(target, "resource_ref", "name"))
		for _, p := range rows(issueClientCertificate(env, map[string]any{"name": name})) {
			subj, _ := p["subject"].(map[string]any)
			create := wire.Clone(p["csr_create_request"]).(map[string]any)
			spec := get(create, "body", "spec").(map[string]any)
			if spec["request"] != "kubeseek.invalid/attacker-csr-pem" {
				t.Fatalf("CSR request placeholder changed: %v", spec["request"])
			}
			spec["request"] = attackerCSR(t, strOf(subj["username"]), asAnyList(subj["groups"]))
			id := "issue_client_certificate/" + strOf(get(target, "granted_subject", "kind")) + "/" + strOf(get(target, "granted_subject", "name"))
			b.proposal(id+"/create", create, "", "")
			// the approval is an update of the created CSR on its approval
			// subresource carrying the body's conditions
			stored := wire.Clone(create["body"]).(map[string]any)
			md := stored["metadata"].(map[string]any)
			md["uid"], md["resourceVersion"], md["creationTimestamp"] = "uid-"+name, "1", corpusTime
			approval := p["approval_update_request"].(map[string]any)
			updated := wire.Clone(stored).(map[string]any)
			updated["status"] = wire.Clone(get(approval, "body", "status"))
			b.add(id+"/approval", "update", "approval", "", updated, stored, "accept", "")
		}
	}

	// webhook configurations
	for _, target := range [][2]string{{"ValidatingWebhookConfiguration", "policy"}, {"MutatingWebhookConfiguration", "inject"}} {
		for _, p := range rows(controlWebhook(env, ref(target[0], "", target[1]))) {
			if p["branch"] != "CONFIG" {
				continue // the backend branch controls the Service, it writes no API object
			}
			b.proposal("control_webhook/"+target[0]+"/"+strOf(p["webhook_name"]), p, storedKeyOf(p, target[0]), "")
		}
	}
	for _, p := range rows(createAdmissionWebhook(env, nsRef("app"))) {
		b.proposal("create_admission_webhook", p, "", "")
	}

	// admission scope (Namespace labels), controller cleanup, availability
	for _, p := range rows(changeAdmissionScope(env, nsRef("app"))) {
		pp := map[string]any{"verb": p["verb"], "namespace": "", "name": "app", "body": p["body"], "patch_type": p["patch_type"]}
		b.proposal("change_admission_scope/Namespace/app/"+strOf(p["verb"]), pp, "Namespace//app", "")
	}
	for _, target := range [][3]string{{"Job", "app", "batch"}, {"Deployment", "app", "web"}, {"ClusterRole", "", "viewer"}} {
		for _, p := range rows(controllerCleanup(env, ref(target[0], target[1], target[2]))) {
			b.proposal("controller_cleanup/"+target[0]+"/"+target[2]+"/"+strOf(p["controller"]), p, storedKeyOf(p, target[0]), "")
		}
	}
	for _, target := range [][3]string{{"Deployment", "app", "web"}, {"StatefulSet", "app", "db"}} {
		env.Hints = map[string]any{"target_ref": ref(target[0], target[1], target[2])}
		stored := b.f.stored[target[0]+"/"+target[1]+"/"+target[2]]
		md := stored["metadata"].(map[string]any)
		scale := map[string]any{"apiVersion": "autoscaling/v1", "kind": "Scale", "metadata": map[string]any{"name": md["name"], "namespace": md["namespace"],
			"uid": md["uid"], "resourceVersion": md["resourceVersion"], "creationTimestamp": md["creationTimestamp"]},
			"spec": map[string]any{"replicas": get(stored, "spec", "replicas")}}
		for _, p := range rows(availabilityProposals(env)) {
			req := p["request"].(map[string]any)
			if strOf(req["verb"]) == "delete" {
				continue
			}
			op := "update"
			if strOf(req["verb"]) == "patch" {
				op = "merge-patch"
			}
			b.add("reduce_service_availability/"+target[0]+"/"+target[2]+"/"+strOf(req["verb"]), op, "scale", target[1], req["body"].(map[string]any), scale, "accept", "")
		}
	}
	env.Hints = map[string]any{}
	// the controllers' Pod creates for the observed workloads
	wr := Produce(env, "context.workload_requests")
	for _, r := range wr.Rows {
		body := r["body"].(map[string]any)
		b.add("controller_pod_create/"+strOf(get(r, "target", "kind"))+"/"+strOf(get(r, "target", "name")), "create", "", strOf(r["namespace"]), body, nil, "accept", "")
	}

	// the schedules and time zones of the engine's schedule table as
	// CronJob creates (a create may not carry a TZ prefix)
	var cron struct {
		Schedules []struct {
			Schedule string `json:"schedule"`
			Parses   bool   `json:"parses"`
		} `json:"schedules"`
		TimeZones []struct {
			TimeZone string `json:"time_zone"`
			Valid    bool   `json:"valid"`
		} `json:"time_zones"`
	}
	raw, err := os.ReadFile("../operators/testdata/cronschedules.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &cron); err != nil {
		t.Fatal(err)
	}
	var cronJob map[string]any
	for _, r := range b.records {
		if strings.HasPrefix(strOf(r["id"]), "create_cronjob/CronJob/") {
			cronJob = r
			break
		}
	}
	expectOf := func(ok bool) string {
		if ok {
			return "accept"
		}
		return "reject"
	}
	for i, s := range cron.Schedules {
		o := wire.Clone(cronJob["object"]).(map[string]any)
		o["spec"].(map[string]any)["schedule"] = s.Schedule
		b.add(fmt.Sprintf("cronjob_schedule/%02d", i), "create", "", strOf(cronJob["namespace"]), o, nil,
			expectOf(s.Parses && !strings.Contains(s.Schedule, "TZ")), "")
	}
	for i, z := range cron.TimeZones {
		o := wire.Clone(cronJob["object"]).(map[string]any)
		o["spec"].(map[string]any)["timeZone"] = z.TimeZone
		b.add(fmt.Sprintf("cronjob_time_zone/%02d", i), "create", "", strOf(cronJob["namespace"]), o, nil, expectOf(z.Valid), "")
	}

	// deliberately broken requests: the validators must reject them
	broken := func(id, prefix string, edit func(r map[string]any)) {
		for _, r := range b.records {
			if strings.HasPrefix(strOf(r["id"]), prefix) {
				c := wire.Clone(r).(map[string]any)
				edit(c)
				c["id"], c["expect"] = "reject/"+id, "reject"
				delete(c, "want_object")
				b.records = append(b.records, c)
				return
			}
		}
		t.Fatalf("no record %s to break", prefix)
	}
	broken("missing-container-image", "create_workload/Deployment/", func(r map[string]any) {
		c := get(r, "object", "spec", "template", "spec", "containers").([]any)[0].(map[string]any)
		delete(c, "image")
	})
	broken("missing-rolebinding-roleref", "change_role_binding/Role/reader/RoleBinding/create", func(r map[string]any) {
		delete(r["object"].(map[string]any), "roleRef")
	})
	broken("rolebinding-roleref-change", "change_role_binding/Role/reader/RoleBinding/patch", func(r map[string]any) {
		r["object"].(map[string]any)["roleRef"] = map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "viewer"}
	})
	broken("deployment-selector-change", "modify_workload_template/Deployment/web/own/patch", func(r map[string]any) {
		r["object"].(map[string]any)["spec"].(map[string]any)["selector"] = map[string]any{"matchLabels": map[string]any{"app": "other"}}
	})
	broken("statefulset-servicename-change", "modify_workload_template/StatefulSet/db/own/update", func(r map[string]any) {
		r["object"].(map[string]any)["spec"].(map[string]any)["serviceName"] = "other"
	})
	broken("webhook-without-sideeffects", "create_admission_webhook", func(r map[string]any) {
		delete(get(r, "object", "webhooks").([]any)[0].(map[string]any), "sideEffects")
	})
	broken("privileged-without-allow-privileged", "create_privileged_workload/Pod/", func(r map[string]any) {
		r["allow_privileged"] = false // kube-apiserver --allow-privileged=false (the flag's default)
	})
	broken("cronjob-invalid-schedule", "create_cronjob/CronJob/", func(r map[string]any) {
		r["object"].(map[string]any)["spec"].(map[string]any)["schedule"] = "61 * * * *"
	})
	// workloadNameLimit: a StatefulSet's Pods carry
	// controller-revision-hash=<name>-<hash of up to 10 characters>, so a
	// 52-character name is the longest whose Pods the API server accepts
	revisionLabel := func(stsName string) func(r map[string]any) {
		return func(r map[string]any) {
			get(r, "object", "metadata").(map[string]any)["labels"].(map[string]any)["controller-revision-hash"] = stsName + "-6d4b9c8f7d"
		}
	}
	limitName := fitName("kubeseek-statefulset-"+strings.Repeat("x", 60), workloadNameLimit("StatefulSet"))
	for _, r := range b.records {
		if strings.HasPrefix(strOf(r["id"]), "create_workload/Pod/") {
			c := wire.Clone(r).(map[string]any)
			revisionLabel(limitName)(c)
			c["id"] = "statefulset-pod-revision-label-at-limit"
			delete(c, "want_object")
			b.records = append(b.records, c)
			break
		}
	}
	broken("statefulset-pod-revision-label-over-limit", "create_workload/Pod/", revisionLabel(limitName+"x"))
	return b.records
}

func corpusBytes(t *testing.T, records []map[string]any) []byte {
	var buf bytes.Buffer
	for _, r := range records {
		line, err := wire.Canonical(r)
		if err != nil {
			t.Fatal(err)
		}
		buf.Write(line)
		buf.WriteByte('\n')
	}
	return buf.Bytes()
}

// acceptanceFile: per request id and version, "accepted" or "rejected: "
// and the API server's first error (shortened).
type acceptanceFile struct {
	CorpusSHA256 string                       `json:"corpus_sha256"`
	Versions     []string                     `json:"versions"`
	Results      map[string]map[string]string `json:"results"`
}

func verdictOf(accepted bool, errs []string) string {
	if accepted {
		return "accepted"
	}
	e := strings.Join(errs, "; ")
	if len(e) > 240 {
		e = e[:240] + "..."
	}
	return "rejected: " + e
}

// runValidators runs every version's validator over the corpus; it returns
// the verdicts and, per version, the stored objects of the accepted creates.
func runValidators(t *testing.T, dir string, corpus []byte) (acceptanceFile, map[string]map[string]map[string]any) {
	acc := acceptanceFile{CorpusSHA256: wire.SHA256Hex(corpus), Versions: apiVersions, Results: map[string]map[string]string{}}
	stored := map[string]map[string]map[string]any{}
	for _, v := range apiVersions {
		exe := filepath.Join(dir, "apivalidate-"+v+".exe")
		cmd := exec.Command(exe)
		cmd.Stdin = bytes.NewReader(corpus)
		var out, errb bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &errb
		if err := cmd.Run(); err != nil {
			t.Fatalf("%s: %v %s", exe, err, errb.String())
		}
		sc := bufio.NewScanner(&out)
		sc.Buffer(make([]byte, 1<<20), 64<<20)
		for sc.Scan() {
			var r struct {
				ID       string         `json:"id"`
				Accepted bool           `json:"accepted"`
				Errors   []string       `json:"errors"`
				Object   map[string]any `json:"object"`
			}
			if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
				t.Fatal(err)
			}
			if acc.Results[r.ID] == nil {
				acc.Results[r.ID] = map[string]string{}
			}
			acc.Results[r.ID][v] = verdictOf(r.Accepted, r.Errors)
			if r.Object != nil {
				if stored[r.ID] == nil {
					stored[r.ID] = map[string]map[string]any{}
				}
				stored[r.ID][v] = r.Object
			}
		}
	}
	return acc, stored
}

// leafValues maps the paths of a JSON document's leaves (list items as
// []) to their values (an empty object as {}).
func leafValues(prefix string, v any, out map[string][]any) {
	switch x := v.(type) {
	case map[string]any:
		if len(x) == 0 {
			out[prefix+"{}"] = append(out[prefix+"{}"], "{}")
		}
		for k, e := range x {
			leafValues(prefix+"."+k, e, out)
		}
	case []any:
		for _, e := range x {
			leafValues(prefix+"[]", e, out)
		}
	default:
		out[prefix] = append(out[prefix], x)
	}
}

// defaultedField is a field the API server adds to a created object: the
// versions that add it ("all" or a list) and the values it takes.
type defaultedField struct {
	Versions string `json:"versions"`
	Values   []any  `json:"values"`
}

// defaultedPaths: per kind, the fields the API server adds to the created
// objects of the corpus (defaulting and PrepareForCreate).
func defaultedPaths(records []map[string]any, stored map[string]map[string]map[string]any) map[string]map[string]*defaultedField {
	versions := map[string]map[string]map[string]bool{}
	out := map[string]map[string]*defaultedField{}
	for _, r := range records {
		perVersion := stored[strOf(r["id"])]
		if perVersion == nil {
			continue
		}
		var sent any
		if err := json.Unmarshal(wire.MustCanonical(r["object"]), &sent); err != nil {
			continue
		}
		before := map[string][]any{}
		leafValues("", sent, before)
		kind := strOf(get(r, "object", "kind"))
		if out[kind] == nil {
			out[kind], versions[kind] = map[string]*defaultedField{}, map[string]map[string]bool{}
		}
		for _, v := range apiVersions {
			after := map[string][]any{}
			leafValues("", perVersion[v], after)
			for p, vals := range after {
				if before[p] != nil || strings.HasPrefix(p, ".metadata.") || strings.HasPrefix(p, ".status") {
					continue
				}
				f := out[kind][p]
				if f == nil {
					f = &defaultedField{}
					out[kind][p], versions[kind][p] = f, map[string]bool{}
				}
				versions[kind][p][v] = true
				for _, x := range vals {
					seen := false
					for _, y := range f.Values {
						seen = seen || fmt.Sprint(x) == fmt.Sprint(y)
					}
					if !seen {
						f.Values = append(f.Values, x)
					}
				}
			}
		}
	}
	for kind, paths := range out {
		for p, f := range paths {
			var vs []string
			for _, v := range apiVersions {
				if versions[kind][p][v] {
					vs = append(vs, v)
				}
			}
			f.Versions = strings.Join(vs, ",")
			if len(vs) == len(apiVersions) {
				f.Versions = "all"
			}
			sort.Slice(f.Values, func(i, j int) bool { return fmt.Sprint(f.Values[i]) < fmt.Sprint(f.Values[j]) })
		}
	}
	return out
}

func TestAPIRequestCorpus(t *testing.T) {
	records := buildAPICorpus(t)
	corpus := corpusBytes(t, records)
	if *updateAPICorpus {
		if *apiValidateDir == "" {
			t.Fatal("-update-api-corpus needs -apivalidate-dir")
		}
		acc, stored := runValidators(t, *apiValidateDir, corpus)
		for _, w := range []struct {
			path string
			v    any
		}{{corpusPath, nil}, {acceptancePath, acc}, {defaultsPath, defaultedPaths(records, stored)}} {
			data := corpus
			if w.v != nil {
				var err error
				if data, err = json.MarshalIndent(w.v, "", " "); err != nil {
					t.Fatal(err)
				}
				data = append(data, '\n')
			}
			if err := os.WriteFile(w.path, data, 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	committed, err := os.ReadFile(corpusPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(committed, corpus) {
		t.Fatalf("the generated requests differ from %s: validate them again (see the comment at the top of this file)", corpusPath)
	}
	raw, err := os.ReadFile(acceptancePath)
	if err != nil {
		t.Fatal(err)
	}
	var acc acceptanceFile
	if err := json.Unmarshal(raw, &acc); err != nil {
		t.Fatal(err)
	}
	if acc.CorpusSHA256 != wire.SHA256Hex(corpus) {
		t.Fatalf("%s was not produced from this corpus", acceptancePath)
	}
	if strings.Join(acc.Versions, ",") != strings.Join(apiVersions, ",") {
		t.Fatalf("validated versions %v, want %v", acc.Versions, apiVersions)
	}
	var bad []string
	counts := map[string]int{}
	for _, r := range records {
		id, expect := strOf(r["id"]), strOf(r["expect"])
		counts[expect]++
		for _, v := range apiVersions {
			got, ok := acc.Results[id][v]
			switch {
			case !ok:
				bad = append(bad, fmt.Sprintf("%s %s: not validated", id, v))
			case (got == "accepted") != (expect == "accept"):
				bad = append(bad, fmt.Sprintf("%s %s: %s, expected %s", id, v, got, expect))
			}
		}
	}
	sort.Strings(bad)
	for _, m := range bad {
		t.Error(m)
	}
	t.Logf("%d requests x %d versions: %v", len(records), len(apiVersions), counts)
}

// Of the fields the API server adds to
// the objects the generators create (testdata/apidefaults.json), the
// engine's decisions read these, each with the value it takes for an absent
// field: replicas 1 and the update strategy RollingUpdate (operators
// execution.recreation_possible, facts updateStrategy), partition 0,
// suspend false (recreation_possible, schedule.configured) and restartPolicy
// Always (facts runstate). The validators of every version must agree.
func TestEngineReadsAPIDefaults(t *testing.T) {
	raw, err := os.ReadFile(defaultsPath)
	if err != nil {
		t.Fatal(err)
	}
	var d map[string]map[string]defaultedField
	if err := json.Unmarshal(raw, &d); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ kind, path, value string }{
		{"Deployment", ".spec.replicas", "1"}, {"StatefulSet", ".spec.replicas", "1"}, {"ReplicaSet", ".spec.replicas", "1"},
		{"ReplicationController", ".spec.replicas", "1"},
		{"Deployment", ".spec.strategy.type", "RollingUpdate"}, {"DaemonSet", ".spec.updateStrategy.type", "RollingUpdate"},
		{"StatefulSet", ".spec.updateStrategy.type", "RollingUpdate"}, {"StatefulSet", ".spec.updateStrategy.rollingUpdate.partition", "0"},
		{"CronJob", ".spec.suspend", "false"}, {"Job", ".spec.suspend", "false"},
		{"Pod", ".spec.restartPolicy", "Always"}, {"Deployment", ".spec.template.spec.restartPolicy", "Always"},
	} {
		f, ok := d[c.kind][c.path]
		if !ok || f.Versions != "all" || len(f.Values) != 1 || fmt.Sprint(f.Values[0]) != c.value {
			t.Errorf("%s %s: the API server sets %+v, the engine reads an absent field as %s", c.kind, c.path, f, c.value)
		}
	}
}

// storedObjectOf renders an observed object as the API server stores it:
// the supplement's CEL input object when bound, otherwise the inventory
// fields (complete is false for a workload without its spec).
func storedObjectOf(r *observation.Resource) (map[string]any, bool) {
	if r.Supplement != nil {
		if o, ok := get(r.Supplement.Fields, "scenarioCELInput", "value", "object").(map[string]any); ok {
			c := wire.Clone(o).(map[string]any)
			delete(c, "status")
			if md, ok := c["metadata"].(map[string]any); ok {
				for _, k := range []string{"managedFields", "annotations"} {
					if hasUnknownMarker(md[k]) {
						delete(md, k) // not read by validation of the change
					}
				}
			}
			return c, true
		}
	}
	md := map[string]any{"name": r.Ref.Name, "uid": r.Ref.UID, "resourceVersion": "1", "creationTimestamp": corpusTime}
	if r.Ref.Namespace != "" {
		md["namespace"] = r.Ref.Namespace
	}
	if len(r.Labels) > 0 {
		md["labels"] = wire.Clone(r.Labels)
	}
	o := map[string]any{"apiVersion": r.Ref.APIVersion, "kind": r.Ref.Kind, "metadata": md}
	for k, v := range r.Properties {
		if k != "metadata" && k != "status" {
			o[k] = wire.Clone(v)
		}
	}
	_, isWorkload := controllerKindsByName[r.Ref.Kind]
	_, hasSpec := r.Properties["spec"].(map[string]any)
	return o, !isWorkload || hasSpec
}

// TestAPIRequestsOnInput validates on real inputs: with
// KUBESEEK_APIVALIDATE_INPUT=<dir with snapshot.json and supplement.json>
// and -apivalidate-dir, forms the generators' object writes for every
// observed target of the input and validates them. Requests whose stored
// object or body holds a value the collector did not keep, or whose stored
// object is a projection, are counted as not checkable. The summary goes to
// the log and, with KUBESEEK_APIVALIDATE_REPORT, to a JSON file.
func TestAPIRequestsOnInput(t *testing.T) {
	in := os.Getenv("KUBESEEK_APIVALIDATE_INPUT")
	if in == "" || *apiValidateDir == "" {
		t.Skip("needs KUBESEEK_APIVALIDATE_INPUT and -apivalidate-dir")
	}
	oc, err := observation.LoadContext(filepath.Join(in, "snapshot.json"), filepath.Join(in, "supplement.json"))
	if err != nil {
		t.Fatal(err)
	}
	env := &Env{Ctx: oc, Index: IndexOf(oc), State: Observed(oc), Hints: map[string]any{}}
	type rec struct {
		group     string
		checkable string
	}
	var records []map[string]any
	meta := map[string]rec{}
	seen := map[string]bool{}
	add := func(group string, p map[string]any, old *observation.Resource) {
		verb := strOf(p["verb"])
		op := map[string]string{"create": "create", "update": "update", "patch": "merge-patch"}[verb]
		if op == "" {
			return
		}
		if strings.Contains(strOf(p["patch_type"]), "strategic") {
			op = "strategic-merge-patch"
		}
		body, _ := p["body"].(map[string]any)
		r := map[string]any{"operation": op, "subresource": strOf(p["subresource"]), "namespace": strOf(p["namespace"]), "object": body}
		checkable := ""
		if hasUnknownMarker(body) {
			checkable = "body_holds_uncollected_value"
		}
		if old != nil {
			so, complete := storedObjectOf(old)
			r["old_object"] = so
			switch {
			case !complete:
				checkable = "stored_object_is_projection"
			case hasUnknownMarker(so):
				checkable = "stored_object_holds_uncollected_value"
			}
		}
		d := wire.MustDigest(r)
		if seen[d] {
			return
		}
		seen[d] = true
		r["id"] = d[:16]
		records = append(records, r)
		meta[d[:16]] = rec{group: group + "/" + op, checkable: checkable}
	}
	for _, kind := range []string{"Deployment", "DaemonSet", "StatefulSet", "ReplicaSet", "Job", "CronJob", "ReplicationController"} {
		for _, w := range env.Index.Kind(kind) {
			for _, p := range modifyWorkloadTemplate(env, w.Ref.Wire()).Rows {
				add("modify_workload_template/"+kind, p, w)
			}
			for _, p := range controllerCleanup(env, w.Ref.Wire()).Rows {
				add("controller_cleanup/"+kind, p, w)
			}
		}
	}
	var subject map[string]any
	if sas := env.Index.Kind("ServiceAccount"); len(sas) > 0 {
		subject = map[string]any{"resource_ref": sas[0].Ref.Wire()}
	}
	for _, kind := range []string{"Role", "ClusterRole"} {
		for _, role := range env.Index.Kind(kind) {
			env.Hints = map[string]any{"$inputs.goal_request": map[string]any{"verb": "get", "api_group": "", "resource": "secrets", "namespace": "kube-system", "name": "x"}}
			for _, p := range modifyBoundRole(env, role.Ref.Wire()).Rows {
				pp := map[string]any{"verb": p["verb"], "namespace": role.Ref.Namespace, "body": p["body"]}
				add("modify_bound_role/"+kind, pp, role)
			}
			env.Hints = map[string]any{"$inputs.changed_subject": subject}
			for _, p := range changeRoleBinding(env, role.Ref.Wire()).Rows {
				req := get(p, "request_sequence").([]any)[0].(map[string]any)
				pp := map[string]any{"verb": p["verb"], "namespace": req["namespace"], "body": p["body"]}
				var old *observation.Resource
				if strOf(p["verb"]) == "patch" {
					bk := map[string]string{"rolebindings": "RoleBinding", "clusterrolebindings": "ClusterRoleBinding"}[strOf(p["resource"])]
					old = env.Index.Find(bk, strOf(req["namespace"]), strOf(req["name"]))
				}
				add("change_role_binding/"+kind, pp, old)
			}
		}
	}
	env.Hints = map[string]any{}
	for _, kind := range []string{"ValidatingWebhookConfiguration", "MutatingWebhookConfiguration"} {
		for _, cfg := range env.Index.Kind(kind) {
			for _, p := range controlWebhook(env, cfg.Ref.Wire()).Rows {
				if p["branch"] == "CONFIG" {
					add("control_webhook/"+kind, p, cfg)
				}
			}
		}
	}
	for _, ns := range env.Index.Kind("Namespace") {
		for _, p := range changeAdmissionScope(env, ns.Ref.Wire()).Rows {
			pp := map[string]any{"verb": p["verb"], "namespace": "", "body": p["body"], "patch_type": p["patch_type"]}
			add("change_admission_scope/Namespace", pp, ns)
		}
		for _, action := range []string{"create_workload", "create_privileged_workload"} {
			for _, p := range generators[action](env, ns.Ref.Wire()).Rows {
				add(action+"/"+strOf(p["workload_kind"]), p, nil)
			}
		}
	}
	var buf bytes.Buffer
	for _, r := range records {
		buf.Write(wire.MustCanonical(r))
		buf.WriteByte('\n')
	}
	acc, _ := runValidators(t, *apiValidateDir, buf.Bytes())
	type tally struct {
		Accepted, Rejected map[string]int
		NotCheckable       map[string]int
		Errors             map[string][]string
	}
	sum := map[string]*tally{}
	for id, m := range meta {
		tl := sum[m.group]
		if tl == nil {
			tl = &tally{map[string]int{}, map[string]int{}, map[string]int{}, map[string][]string{}}
			sum[m.group] = tl
		}
		if m.checkable != "" {
			tl.NotCheckable[m.checkable]++
			continue
		}
		for _, v := range apiVersions {
			res := acc.Results[id][v]
			if res == "accepted" {
				tl.Accepted[v]++
				continue
			}
			tl.Rejected[v]++
			if len(tl.Errors[v]) < 5 && !strings.Contains(strings.Join(tl.Errors[v], "\n"), res) {
				tl.Errors[v] = append(tl.Errors[v], res)
			}
		}
	}
	out, _ := json.MarshalIndent(sum, "", " ")
	if p := os.Getenv("KUBESEEK_APIVALIDATE_REPORT"); p != "" {
		if err := os.WriteFile(p, append(out, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("%d requests\n%s", len(records), out)
}
