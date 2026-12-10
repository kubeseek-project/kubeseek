package collect

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// The in-cluster RBAC (deploy/rbac/base) must grant what the collector lists
// and nothing it does not: rbac.yaml grants get/list on every target kind but
// Secret and names every resource (no "*", so secrets cannot slip in);
// secrets.yaml, a separate file so an install can leave it out, grants only
// secrets list.

type rbacRule struct {
	APIGroups       []string `yaml:"apiGroups"`
	Resources       []string `yaml:"resources"`
	NonResourceURLs []string `yaml:"nonResourceURLs"`
	Verbs           []string `yaml:"verbs"`
}

// clusterRoleRules reads the rules of every ClusterRole in a manifest file.
func clusterRoleRules(t *testing.T, path string) []rbacRule {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var rules []rbacRule
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	for {
		var doc struct {
			Kind  string     `yaml:"kind"`
			Rules []rbacRule `yaml:"rules"`
		}
		if err := dec.Decode(&doc); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		if doc.Kind == "ClusterRole" {
			rules = append(rules, doc.Rules...)
		}
	}
	return rules
}

// grants are the group/resource pairs the rules allow both get and list on
// (list only when listOnly).
func grants(t *testing.T, rules []rbacRule, listOnly bool) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	for _, r := range rules {
		for _, s := range append(append(append([]string{}, r.APIGroups...), r.Resources...), r.Verbs...) {
			if strings.Contains(s, "*") {
				t.Errorf("wildcard %q in rule %+v", s, r)
			}
		}
		for _, v := range r.Verbs {
			if v != "get" && v != "list" {
				t.Errorf("verb %q in rule %+v: the collector only reads", v, r)
			}
		}
		if len(r.NonResourceURLs) > 0 {
			continue
		}
		has := func(v string) bool {
			for _, x := range r.Verbs {
				if x == v {
					return true
				}
			}
			return false
		}
		if !has("list") || (!listOnly && !has("get")) {
			t.Errorf("rule %+v lacks get/list", r)
		}
		for _, g := range r.APIGroups {
			for _, res := range r.Resources {
				out[g+"/"+res] = true
			}
		}
	}
	return out
}

// plural is the resource name the API server serves a built-in kind under.
func plural(kind string) string {
	k := strings.ToLower(kind)
	switch {
	case kind == "Endpoints":
		return k
	case strings.HasSuffix(k, "y"):
		return strings.TrimSuffix(k, "y") + "ies"
	case strings.HasSuffix(k, "s"):
		return k + "es"
	}
	return k + "s"
}

// policyKinds are the traffic-policy custom kinds base grants, with their
// plurals (trafficPolicyKind decides which kinds the collector lists).
var policyKinds = []struct{ group, kind, plural string }{
	{"crd.projectcalico.org", "NetworkPolicy", "networkpolicies"},
	{"crd.projectcalico.org", "GlobalNetworkPolicy", "globalnetworkpolicies"},
	{"crd.projectcalico.org", "HostEndpoint", "hostendpoints"},
	{"projectcalico.org", "NetworkPolicy", "networkpolicies"},
	{"projectcalico.org", "GlobalNetworkPolicy", "globalnetworkpolicies"},
	{"projectcalico.org", "HostEndpoint", "hostendpoints"},
	{"cilium.io", "CiliumNetworkPolicy", "ciliumnetworkpolicies"},
	{"cilium.io", "CiliumClusterwideNetworkPolicy", "ciliumclusterwidenetworkpolicies"},
	{"policy.networking.k8s.io", "AdminNetworkPolicy", "adminnetworkpolicies"},
	{"policy.networking.k8s.io", "BaselineAdminNetworkPolicy", "baselineadminnetworkpolicies"},
	{"policy.networking.k8s.io", "ClusterNetworkPolicy", "clusternetworkpolicies"},
	{"crd.antrea.io", "NetworkPolicy", "networkpolicies"},
	{"crd.antrea.io", "ClusterNetworkPolicy", "clusternetworkpolicies"},
	{"k8s.ovn.org", "EgressFirewall", "egressfirewalls"},
	{"vpcresources.k8s.aws", "SecurityGroupPolicy", "securitygrouppolicies"},
	{"security.istio.io", "AuthorizationPolicy", "authorizationpolicies"},
	{"policy.linkerd.io", "AuthorizationPolicy", "authorizationpolicies"},
	{"policy.linkerd.io", "Server", "servers"},
}

func TestRBACCoversTargets(t *testing.T) {
	base := grants(t, clusterRoleRules(t, "../../../deploy/rbac/base/rbac.yaml"), false)
	want := map[string]bool{}
	secretTarget := false
	for _, tg := range targets {
		key := tg.Group + "/" + plural(tg.Kind)
		if tg.Group == "" && tg.Kind == "Secret" {
			secretTarget = true
			if base[key] {
				t.Error("rbac.yaml grants secrets: they belong in secrets.yaml, which an install can leave out")
			}
			continue
		}
		want[key] = true
	}
	want["crd.projectcalico.org/ippools"] = true // listed whole for spec.cidr
	for _, p := range policyKinds {
		if !trafficPolicyKind(p.group, p.kind) {
			t.Errorf("%s/%s is not a traffic-policy kind the collector lists", p.group, p.kind)
		}
		want[p.group+"/"+p.plural] = true
	}
	for k := range want {
		if !base[k] {
			t.Errorf("base does not grant get/list %s", k)
		}
	}
	for k := range base {
		if !want[k] {
			t.Errorf("base grants %s, which the collector does not list", k)
		}
	}

	if !secretTarget {
		t.Error("the collector no longer lists Secrets: drop deploy/rbac/base/secrets.yaml")
	}
	sec := clusterRoleRules(t, "../../../deploy/rbac/base/secrets.yaml")
	listOnly := rbacRule{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"list"}}
	if len(sec) != 1 || !reflect.DeepEqual(sec[0], listOnly) {
		t.Errorf("secrets.yaml grants %+v, want secrets list only", sec)
	}
}

// TestDeployManifests parses every manifest under deploy/ (no cluster in
// CI): each object names its kind and, unless cluster-scoped, sits in the
// kubeseek namespace; job.yaml and cronjob.yaml run the same Pod; the
// scan and the dashboard server run as the kubeseek service account and
// tell the collector so.
func TestDeployManifests(t *testing.T) {
	clusterScoped := map[string]bool{"Namespace": true, "ClusterRole": true, "ClusterRoleBinding": true}
	pods := map[string]any{}
	files := 0
	err := filepath.WalkDir("../../../deploy", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || filepath.Ext(path) != ".yaml" {
			return err
		}
		files++
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		dec := yaml.NewDecoder(bytes.NewReader(raw))
		for {
			var doc map[string]any
			if err := dec.Decode(&doc); errors.Is(err, io.EOF) {
				break
			} else if err != nil {
				t.Errorf("%s: %v", path, err)
				break
			}
			kind, _ := doc["kind"].(string)
			md, _ := doc["metadata"].(map[string]any)
			if doc["apiVersion"] == nil || kind == "" || md["name"] == nil {
				t.Errorf("%s: object without apiVersion, kind or name", path)
				continue
			}
			if ns, _ := md["namespace"].(string); !clusterScoped[kind] && ns != "kubeseek" {
				t.Errorf("%s: %s %v in namespace %q", path, kind, md["name"], ns)
			}
			switch kind {
			case "Job":
				pods["Job"] = get(doc, "spec", "template")
			case "CronJob":
				pods["CronJob"] = get(doc, "spec", "jobTemplate", "spec", "template")
			case "Deployment":
				pods["Deployment"] = get(doc, "spec", "template")
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if files == 0 {
		t.Fatal("no manifests found")
	}
	if pods["Job"] == nil || !reflect.DeepEqual(pods["Job"], pods["CronJob"]) {
		t.Error("job.yaml and cronjob.yaml must run the same Pod template")
	}
	// the collector learns who it runs as from the downward API (self.go)
	want := map[string]string{"KUBESEEK_SELF_NAMESPACE": "metadata.namespace", "KUBESEEK_SELF_SERVICE_ACCOUNT": "spec.serviceAccountName"}
	for _, kind := range []string{"Job", "Deployment"} {
		if pods[kind] == nil {
			t.Errorf("no %s under deploy/", kind)
			continue
		}
		if sa := str(get(pods[kind], "spec", "serviceAccountName")); sa != "kubeseek" {
			t.Errorf("the %s Pod runs as %q, want kubeseek", kind, sa)
		}
		got := map[string]string{}
		for _, c := range asList(get(pods[kind], "spec", "containers")) {
			for _, e := range asList(get(c, "env")) {
				got[str(get(e, "name"))] = str(get(e, "valueFrom", "fieldRef", "fieldPath"))
			}
		}
		for k, v := range want {
			if got[k] != v {
				t.Errorf("the %s Pod sets %s from %q, want %q", kind, k, got[k], v)
			}
		}
	}
}
