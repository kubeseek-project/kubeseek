package collect

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kubeseek-project/kubeseek/collector/internal/collect/fakeapi"
	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

// roundTrip renders a document as the collector writes it and decodes it as
// the engine reads it.
func roundTrip(t *testing.T, doc map[string]any) (map[string]any, string) {
	t.Helper()
	b, err := wire.Canonical(doc)
	if err != nil {
		t.Fatal(err)
	}
	v, err := wire.Decode(b, wire.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	return v.(map[string]any), string(b)
}

func collectFake(t *testing.T, f *fakeapi.API) (*Result, *observation.Snapshot, *observation.Supplement, string) {
	t.Helper()
	r, err := Collect(context.Background(), f, fixedOptions())
	if err != nil {
		t.Fatal(err)
	}
	snapDoc, snapText := roundTrip(t, r.Snapshot)
	supDoc, supText := roundTrip(t, r.Supplement)
	if dir := os.Getenv("KUBESEEK_COLLECT_DUMP"); dir != "" {
		for name, doc := range map[string]map[string]any{"snapshot.json": r.Snapshot, "supplement.json": r.Supplement} {
			b, _ := wire.Indented(doc)
			_ = os.WriteFile(filepath.Join(dir, name), b, 0o600)
		}
	}
	snap, err := observation.ParseSnapshot(snapDoc)
	if err != nil {
		t.Fatalf("engine rejects the snapshot: %v", err)
	}
	sup, err := observation.ParseSupplement(supDoc)
	if err != nil {
		t.Fatalf("engine rejects the supplement: %v", err)
	}
	if err := observation.Bind(snap, sup); err != nil {
		t.Fatalf("engine cannot bind the supplement: %v", err)
	}
	return r, snap, sup, snapText + supText
}

func TestEngineAcceptsOutput(t *testing.T) {
	r, snap, _, _ := collectFake(t, fakeapi.Cluster())
	if r.ClusterID != "k8s:ns-ks" || snap.ClusterID != r.ClusterID {
		t.Fatalf("cluster id %q", r.ClusterID)
	}
	for _, k := range []string{"K8S::core::Pod", "K8S::core::Secret", "K8S::core::Node", "K8S::apps::Deployment",
		"K8S::admissionregistration.k8s.io::ValidatingAdmissionPolicy", "K8S::events.k8s.io::Event"} {
		if c := snap.Collections[k]; c == nil || c.Status != "COMPLETE" {
			t.Errorf("collection %s not complete: %+v", k, c)
		}
	}
	// not served kinds are UNKNOWN with a reason, never COMPLETE
	if c := snap.Collections["K8S::apps::StatefulSet"]; c == nil || c.Status != "UNKNOWN" || c.Reason == "" {
		t.Errorf("unserved collection: %+v", c)
	}
	// core and events.k8s.io Event with one uid: one row with an alias
	ev := snap.ByUID["event-1"]
	if ev == nil || len(asList(ev.Row["type_aliases"])) != 1 {
		t.Fatalf("event alias row: %+v", ev)
	}
	pod := snap.ByUID["pod-app"]
	if pod.Supplement == nil || pod.Supplement.Fields["scenarioQuotaComputeCharge"] == nil {
		t.Fatal("pod quota charge not bound")
	}
	api := snap.ByUID["pod-apiserver"]
	opts, _ := get(api.Supplement.Fields, "scenarioCapturedComponentOptions", "value").(map[string]any)
	if str(get(opts, "options", "authorization-mode", "0")) == "" && get(opts, "options", "authorization-mode") == nil {
		t.Fatalf("apiserver options not captured: %v", opts)
	}
	if get(opts, "other_arguments_present") != true {
		t.Error("non allow-listed flags must be reduced to other_arguments_present")
	}
}

func TestNothingWithheldLeaks(t *testing.T) {
	_, snap, _, text := collectFake(t, fakeapi.Cluster())
	for _, s := range fakeapi.Leaks {
		if strings.Contains(text, s) {
			t.Errorf("output contains withheld value %q", s)
		}
	}
	for _, s := range []string{"managedFields", "creationTimestamp", `"command"`, `"args"`, `"exec"`, "httpHeaders", "images", "podCIDR", "lastState", "imageID", "messageExpression"} {
		if strings.Contains(text, s) {
			t.Errorf("output contains unread field %q", s)
		}
	}
	// the Secret row is metadata only
	sec := snap.ByUID["secret-1"]
	for k := range sec.Properties {
		if k != "metadata" {
			t.Errorf("secret property %q", k)
		}
	}
	// the VAP keeps every CEL position: public expressions re-emitted,
	// the rest (a comment, a private literal) withheld
	vap := snap.ByUID["vap-1"]
	vals := asList(get(vap.Properties, "spec", "validations"))
	if len(vals) != 3 || get(vals[0], "expression", "$kubeseek_unknown") != true ||
		str(get(vals[1], "expression")) != `variables.max<=5&&object.kind=="Deployment"` ||
		get(vals[2], "expression", "$kubeseek_unknown") != true {
		t.Fatalf("validations %v", vals)
	}
	v0 := asList(get(vap.Properties, "spec", "variables"))[0]
	if str(get(v0, "name")) != "max" || str(get(v0, "expression")) != "object.spec.replicas" {
		t.Errorf("variable %v", v0)
	}
	// gMSA spec masked inside the kept securityContext
	if get(snap.ByUID["pod-app"].Properties, "spec", "securityContext", "windowsOptions", "gmsaCredentialSpec", "$kubeseek_unknown") != true {
		t.Error("gMSA credential spec not masked")
	}
}

func TestReadFieldsKept(t *testing.T) {
	_, snap, sup, _ := collectFake(t, fakeapi.Cluster())
	pod := snap.ByUID["pod-app"].Properties
	checks := map[string]any{
		"spec.nodeName": "n1", "status.phase": "Running", "status.podIP": "10.0.0.5",
		"spec.volumes.0.secret.secretName": "db", "spec.containers.0.env.1.valueFrom.secretKeyRef.name": "db",
		"spec.containers.0.image": "registry/app:1", "spec.securityContext.runAsUser": int64(1000),
	}
	for path, want := range checks {
		got := dig(pod, path)
		if n, ok := wire.AsInt64(got); ok {
			got = n
		}
		if got != want {
			t.Errorf("pod %s = %v, want %v", path, got, want)
		}
	}
	if dig(pod, "spec.containers.0.env.0.value") != nil {
		t.Error("env value kept")
	}
	// posture checks: the host port, and the type of every volume with
	// nothing of its content (emptyDir medium, NFS server, downward items)
	if n, _ := wire.AsInt64(dig(pod, "spec.containers.0.ports.0.hostPort")); n != 18080 || dig(pod, "spec.containers.0.ports.0.hostIP") != nil {
		t.Errorf("container port %v", dig(pod, "spec.containers.0.ports.0"))
	}
	// probe and lifecycle hosts and the Pod OS; the projection says so
	c0 := "spec.containers.0."
	if dig(pod, c0+"readinessProbe.httpGet.host") != "10.0.0.9" || dig(pod, c0+"lifecycle.preStop.tcpSocket.host") != "metadata.internal" ||
		dig(pod, c0+"readinessProbe.httpGet.port") != nil || dig(pod, "spec.os.name") != "linux" {
		t.Errorf("probe hosts or OS: %v %v", dig(pod, c0+"readinessProbe"), dig(pod, c0+"lifecycle"))
	}
	if str(get(snap.Doc, "collector", "posture_fields")) != postureFields {
		t.Errorf("collector %v", snap.Doc["collector"])
	}
	for i, typ := range []string{"secret", "emptyDir", "nfs", "downwardAPI"} {
		v, _ := dig(pod, fmt.Sprintf("spec.volumes.%d", i)).(map[string]any)
		if _, ok := v[typ]; !ok || len(v) != 2 {
			t.Errorf("volume %d = %v, want name and %s", i, v, typ)
		}
		if typ != "secret" {
			if m, _ := v[typ].(map[string]any); len(m) != 0 {
				t.Errorf("volume %d keeps the %s content %v", i, typ, m)
			}
		}
	}
	node := snap.ByUID["node-1"].Properties
	if dig(node, "status.addresses.0.address") != "192.168.0.10" {
		t.Error("node address dropped")
	}
	ep := snap.ByUID["ep-kubernetes"].Properties
	if dig(ep, "subsets.0.addresses.0.ip") != "192.168.0.10" || dig(ep, "subsets.0.ports.0.port") == nil {
		t.Errorf("apiserver endpoints %v", ep)
	}
	svc := snap.ByUID["svc-1"].Properties
	if dig(svc, "status.loadBalancer.ingress.0.ip") != "203.0.113.7" {
		t.Error("LB ingress dropped")
	}
	// EKS allow-listed annotations on ServiceAccount, Service, Ingress
	if got := get(snap.ByUID["sa-1"].Properties, "metadata", "annotations", "eks.amazonaws.com/role-arn"); got != "arn:aws:iam::123456789012:role/app-role" {
		t.Errorf("sa role-arn = %v", got)
	}
	for k, want := range map[string]string{
		"service.beta.kubernetes.io/aws-load-balancer-scheme":   "internal",
		"service.beta.kubernetes.io/aws-load-balancer-internal": "true",
		"service.beta.kubernetes.io/aws-load-balancer-type":     "nlb-ip",
	} {
		if got := get(svc, "metadata", "annotations", k); got != want {
			t.Errorf("service annotation %s = %v, want %q", k, got, want)
		}
	}
	// Ingress annotations are not read by the engine yet, so none are kept
	if got := get(snap.ByUID["ing-1"].Properties, "metadata", "annotations"); got != nil {
		t.Errorf("ingress annotations must not be kept: %v", got)
	}
	// kube-system/aws-auth parsed into supplement; ConfigMap properties keep no data
	awsCM := snap.ByUID["cm-aws-auth"]
	if awsCM == nil || awsCM.Properties["data"] != nil {
		t.Fatalf("aws-auth ConfigMap properties must not keep data: %+v", awsCM)
	}
	if awsCM.Supplement == nil {
		t.Fatal("aws-auth supplement not bound")
	}
	awsAuth, _ := awsCM.Supplement.Fields["scenarioCapturedAwsAuth"].(map[string]any)
	if str(awsAuth["state"]) != "PRESENT" || str(get(awsAuth, "value", "profile")) != "eks-aws-auth/v1" {
		t.Fatalf("scenarioCapturedAwsAuth = %v", awsAuth)
	}
	roles := asList(get(awsAuth, "value", "map_roles"))
	users := asList(get(awsAuth, "value", "map_users"))
	if len(roles) != 1 || str(get(roles[0], "rolearn")) != "arn:aws:iam::123456789012:role/node-role" ||
		str(get(roles[0], "username")) != "system:node:{{EC2PrivateDNSName}}" || len(asList(get(roles[0], "groups"))) != 2 {
		t.Errorf("map_roles = %v", roles)
	}
	if len(users) != 1 || str(get(users[0], "userarn")) != "arn:aws:iam::123456789012:user/admin" ||
		str(get(users[0], "username")) != "admin" || len(asList(get(users[0], "groups"))) != 1 {
		t.Errorf("map_users = %v", users)
	}
	if dig(snap.ByUID["deploy-1"].Properties, "spec.template.spec.containers.0.name") != "web" {
		t.Error("deployment template dropped")
	}
	if dig(snap.ByUID["deploy-1"].Properties, "spec.template.spec.tolerations.0.key") != "dedicated" || dig(pod, "spec.tolerations.0.value") != "web" {
		t.Error("placement tolerations dropped")
	}
	if dig(snap.ByUID["deploy-1"].Properties, "spec.template.metadata.annotations") != nil {
		t.Error("template annotations kept")
	}
	ds, _ := get(snap.Doc, "datasets", "network.external_endpoints").(map[string]any)
	if len(asList(ds["items"])) < 2 {
		t.Errorf("external endpoints %v", ds)
	}
	// host.files: the worker purposes of n1 (no control-plane label), paths
	// not collected
	hf, _ := get(snap.Doc, "datasets", "host.files").(map[string]any)
	if items := asList(hf["items"]); len(items) != len(hostWorkerPurposes) || str(get(hf, "collection", "status")) != "complete" ||
		str(get(items[0], "path")) != notCollectedPath || str(get(items[0], "node_uid")) != "node-1" {
		t.Errorf("host.files %v", hf)
	}
	// the Calico policy extension is inventoried (one object), not as a
	// calico-policy-set-v1 set
	sets := asList(sup.Doc["product_policy_sets"])
	if len(sets) != 1 || str(get(sets[0], "profile")) != policySetProfile ||
		len(asList(get(sets[0], "collections", "networkpolicies", "items"))) != 1 {
		t.Fatalf("policy sets %v", sets)
	}
	// policy objects: identity only; IPPool: identity and CIDR
	np := asList(get(sets[0], "collections", "networkpolicies", "items"))[0].(map[string]any)
	if np["spec"] != nil || str(get(np, "metadata", "name")) != "deny" {
		t.Errorf("policy item %v", np)
	}
	pool := asList(get(sets[0], "collections", "ippools", "items"))
	if len(pool) != 1 || str(get(pool[0], "spec", "cidr")) != "10.244.0.0/16" || get(pool[0], "spec", "ipipMode") != nil {
		t.Errorf("ippool items %v", pool)
	}
}

func TestSecretBodyRefused(t *testing.T) {
	f := fakeapi.Cluster()
	f.SecretBody = true
	_, snap, sup, text := collectFake(t, f)
	c := snap.Collections["K8S::core::Secret"]
	if c.Status != "UNKNOWN" || c.Reason != "metadata_negotiation_failed" {
		t.Fatalf("secret collection %+v", c)
	}
	if strings.Contains(text, "DATA-IN-SECRET") || snap.ByUID["secret-1"] != nil {
		t.Fatal("secret body reached the output")
	}
	for _, r := range f.Requests() {
		meta := strings.Contains(r, "as=PartialObjectMetadataList")
		switch {
		case strings.HasPrefix(r, "/api/v1/secrets") && !meta:
			t.Fatalf("secret request without the metadata Accept: %s", r)
		case strings.HasPrefix(r, "/apis/crd.projectcalico.org/v1/networkpolicies") && !meta:
			t.Fatalf("policy request without the metadata Accept: %s", r)
		case strings.HasPrefix(r, "/apis/crd.projectcalico.org/v1/ippools") && meta:
			t.Fatalf("ippool request must read the CIDR: %s", r)
		}
	}
	// a server ignoring the metadata Accept for policy objects: the set is
	// not collected and no rule reaches the output
	np, _ := get(asList(sup.Doc["product_policy_sets"])[0], "collections", "networkpolicies").(map[string]any)
	if str(np["state"]) != "NOT_COLLECTED" || str(np["reason"]) != "metadata_negotiation_failed" || strings.Contains(text, "POLICY-RULE-TEXT") {
		t.Fatalf("policy set with bodies %v", np)
	}
}

func TestInconsistentListRejected(t *testing.T) {
	f := fakeapi.Cluster()
	f.ChangeRV = true
	r, err := Collect(context.Background(), f, fixedOptions())
	if err != nil {
		t.Fatal(err)
	}
	// every list of more than one page changes between pages: none of them
	// is complete or gives rows (a refusal is not what failed, so nothing is
	// read again by namespace); the cluster is named by a GET of kube-system
	if r.Partial != 0 || r.ClusterID != "k8s:ns-ks" {
		t.Fatalf("partial %d id %q", r.Partial, r.ClusterID)
	}
	snapDoc, _ := roundTrip(t, r.Snapshot)
	snap, err := observation.ParseSnapshot(snapDoc)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"K8S::core::Namespace", "K8S::core::Pod"} {
		if c := snap.Collections[k]; c.Status != "UNKNOWN" || c.Reason == "" {
			t.Fatalf("%s %+v", k, c)
		}
	}
	if snap.ByUID["pod-app"] != nil || snap.ByUID["ns-ks"] != nil {
		t.Fatal("rows from an inconsistent list")
	}
}

func TestAwsAuthParseFailureDiscarded(t *testing.T) {
	f := fakeapi.Cluster()
	for i := range f.Resources {
		if f.Resources[i].Group == "" && f.Resources[i].Kind == "ConfigMap" {
			for j := range f.Resources[i].Objects {
				if str(get(f.Resources[i].Objects[j], "metadata", "name")) == "aws-auth" {
					f.Resources[i].Objects[j]["data"] = map[string]any{
						"mapRoles": "not: [valid: yaml: SECRET-BROKEN-PAYLOAD",
						"otherKey": "SECRET-OTHER-KEY",
					}
				}
			}
		}
	}
	_, snap, _, text := collectFake(t, f)
	for _, leak := range []string{"SECRET-BROKEN-PAYLOAD", "SECRET-OTHER-KEY"} {
		if strings.Contains(text, leak) {
			t.Errorf("broken aws-auth leaked %q", leak)
		}
	}
	awsCM := snap.ByUID["cm-aws-auth"]
	if awsCM == nil || awsCM.Supplement == nil {
		t.Fatal("broken aws-auth must still bind a NOT_COLLECTED supplement record")
	}
	field, _ := awsCM.Supplement.Fields["scenarioCapturedAwsAuth"].(map[string]any)
	if str(field["state"]) != "NOT_COLLECTED" || str(field["reason"]) != "aws_auth_parse_failed" || field["value"] != nil {
		t.Fatalf("broken aws-auth field = %v, want NOT_COLLECTED without value", field)
	}

	// comment-only mapUsers parses as empty list (PRESENT)
	cmComments := map[string]any{"data": map[string]any{
		"mapRoles": "- rolearn: arn:aws:iam::123456789012:role/r\n  username: u\n  groups: [g]\n",
		"mapUsers": "# managed externally\n",
	}}
	if got := awsAuthField(cmComments); str(got["state"]) != "PRESENT" || len(asList(get(got, "value", "map_users"))) != 0 {
		t.Errorf("comment-only mapUsers = %v, want PRESENT with empty map_users", got)
	}
	// binaryData holding mapRoles cannot be parsed safely -> NOT_COLLECTED
	cmBinary := map[string]any{"binaryData": map[string]any{"mapRoles": "b64"}}
	if got := awsAuthField(cmBinary); str(got["state"]) != "NOT_COLLECTED" {
		t.Errorf("binaryData mapRoles = %v, want NOT_COLLECTED", got)
	}
	// duplicate rolearn key in one mapping entry -> NOT_COLLECTED
	cmDup := map[string]any{"data": map[string]any{
		"mapRoles": "- rolearn: arn:aws:iam::123456789012:role/a\n  rolearn: arn:aws:iam::123456789012:role/b\n  groups: [g]\n",
	}}
	if got := awsAuthField(cmDup); str(got["state"]) != "NOT_COLLECTED" {
		t.Errorf("duplicate key aws-auth = %v, want NOT_COLLECTED", got)
	}
}

func fixedOptions() Options {
	n := 0
	return Options{PageSize: 1, Now: func() time.Time { return time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC) },
		NewID: func() string { n++; return fmt.Sprintf("00000000-0000-4000-8000-%012d", n) }}
}

func dig(v any, path string) any {
	for _, p := range strings.Split(path, ".") {
		switch x := v.(type) {
		case map[string]any:
			v = x[p]
		case []any:
			i := 0
			for _, ch := range p {
				i = i*10 + int(ch-'0')
			}
			if i >= len(x) {
				return nil
			}
			v = x[i]
		default:
			return nil
		}
	}
	return v
}

// The API server is recorded without credentials, query or fragment.
func TestAPIServerRecord(t *testing.T) {
	for in, want := range map[string]string{
		"https://ABC.gr7.ap-northeast-2.eks.amazonaws.com":  "https://ABC.gr7.ap-northeast-2.eks.amazonaws.com",
		"https://user:secret@127.0.0.1:6443/k8s/?token=x#f": "https://127.0.0.1:6443/k8s",
		"https://10.0.0.1:443/":                             "https://10.0.0.1:443",
		"ftp://example.com":                                 "",
		"":                                                  "",
		"::bad":                                             "",
	} {
		if got := apiServerRecord(in); got != want {
			t.Errorf("apiServerRecord(%q) = %q, want %q", in, got, want)
		}
	}
}
