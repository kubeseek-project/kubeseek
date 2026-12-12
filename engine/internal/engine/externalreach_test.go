package engine

import (
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
)

// exposureCluster: one node (InternalIP 10.0.0.11), a ready backend Pod
// app/web listening on 8080 and the given Services; a Calico CRD evidences a
// NetworkPolicy enforcer and the extra rows (policies) are added as given.
func exposureCluster(t *testing.T, extra ...any) *observation.Context {
	node := synObj("v1", "Node", "", "n1", map[string]any{"status": map[string]any{
		"addresses":  []any{map[string]any{"type": "InternalIP", "address": "10.0.0.11"}},
		"nodeInfo":   map[string]any{"containerRuntimeVersion": "containerd://1.7.0", "operatingSystem": "linux"},
		"conditions": []any{map[string]any{"type": "Ready", "status": "True"}}}}, nil)
	web := synPod("app", "web", "n1", "default", "10.244.1.70")
	c := web["properties"].(map[string]any)["spec"].(map[string]any)["containers"].([]any)[0].(map[string]any)
	c["ports"] = []any{map[string]any{"containerPort": wire.NewInt(8080), "protocol": "TCP"}}
	crd := synObj("apiextensions.k8s.io/v1", "CustomResourceDefinition", "", "ippools.crd.projectcalico.org", map[string]any{"spec": map[string]any{
		"group": "crd.projectcalico.org", "names": map[string]any{"kind": "IPPool"}}}, nil)
	rows := []any{node, web, crd, synObj("v1", "Namespace", "", "app", map[string]any{}, map[string]any{"kubernetes.io/metadata.name": "app"}),
		synObj("v1", "ServiceAccount", "app", "default", map[string]any{}, nil)}
	rows = append(rows, extra...)
	return synSnapshot(t, []string{"K8S::Node", "K8S::Pod", "K8S::Service", "K8S::Namespace", "K8S::ServiceAccount",
		"K8S::NetworkPolicy", "K8S::CustomResourceDefinition"}, rows...)
}

func exposedService(name, typ string, extra map[string]any) map[string]any {
	port := map[string]any{"port": wire.NewInt(80), "protocol": "TCP", "targetPort": wire.NewInt(8080)}
	if typ == "NodePort" || typ == "LoadBalancer" {
		port["nodePort"] = wire.NewInt(30080)
	}
	spec := map[string]any{"type": typ, "clusterIP": "10.96.0.80", "selector": map[string]any{"app": "web"}, "ports": []any{port}}
	props := map[string]any{"spec": spec}
	for k, v := range extra {
		if k == "status" {
			props["status"] = v
			continue
		}
		if k == "annotations" {
			props["metadata"] = map[string]any{"annotations": v}
			continue
		}
		spec[k] = v
	}
	return synObj("v1", "Service", "app", name, props, nil)
}

func ingressPolicy(name string, from []any) map[string]any {
	spec := map[string]any{"podSelector": map[string]any{}, "policyTypes": []any{"Ingress"}}
	if from != nil {
		spec["ingress"] = []any{map[string]any{"from": from}}
	}
	return synObj("networking.k8s.io/v1", "NetworkPolicy", "app", name, map[string]any{"spec": spec}, nil)
}

// KubeSeek-065: a client outside the cluster without
// credentials reaches a backend Pod through a Service exposed by node port,
// load balancer or external IP. The route outside the cluster is bridged only
// by the general EXTERNAL_NETWORK_FILTER default.
func TestKubeSeek065ExternalReachChain(t *testing.T) {
	pr := runPathAll(t, exposureCluster(t, exposedService("web", "NodePort", nil)), "KubeSeek-065", "p001")
	if pr.Result.Value != evaluate.True {
		t.Fatalf("node port: path %s, %v", pr.Result.Value.Letter(), stepOutcomes(pr))
	}
	for _, mr := range pr.Models {
		if mr.Result.Value == evaluate.True && !has(mr.Result.Assumptions, "EXTERNAL_NETWORK_FILTER") {
			t.Fatalf("%s: T without the external route assumption %v", mr.Profile.ID, mr.Result.Assumptions)
		}
	}
	// a ClusterIP Service is not exposed outside the cluster
	pr = runPathAll(t, exposureCluster(t, exposedService("web", "ClusterIP", nil)), "KubeSeek-065", "p001")
	if pr.Result.Value != evaluate.False {
		t.Fatalf("cluster IP: path %s, %v", pr.Result.Value.Letter(), stepOutcomes(pr))
	}
	// externalIPs expose a ClusterIP Service too
	pr = runPathAll(t, exposureCluster(t, exposedService("web", "ClusterIP", map[string]any{"externalIPs": []any{"203.0.113.10"}})), "KubeSeek-065", "p001")
	if pr.Result.Value != evaluate.True {
		t.Fatalf("external IP: path %s, %v", pr.Result.Value.Letter(), stepOutcomes(pr))
	}
	// an enforced default-deny ingress policy on the backend
	pr = runPathAll(t, exposureCluster(t, exposedService("web", "NodePort", nil), ingressPolicy("deny", nil)), "KubeSeek-065", "p001")
	if o := stepOutcomes(pr); pr.Result.Value != evaluate.False || o["general-v1"]["s01:reach_exposed_service=F:Ingress_denied_by_policy"] == 0 {
		t.Fatalf("deny all: path %s, %v", pr.Result.Value.Letter(), o)
	}
	// ingress only from in-cluster Pods: neither the external client nor the
	// node address (Cluster policy rewrite) is admitted
	fromPods := []any{map[string]any{"podSelector": map[string]any{"matchLabels": map[string]any{"role": "client"}}}}
	pr = runPathAll(t, exposureCluster(t, exposedService("web", "NodePort", nil), ingressPolicy("pods", fromPods)), "KubeSeek-065", "p001")
	if pr.Result.Value != evaluate.False {
		t.Fatalf("pods only: path %s, %v", pr.Result.Value.Letter(), stepOutcomes(pr))
	}
	// a load balancer restricted to source ranges admits an unknown client
	// only if a range covers it: undecided
	lb := exposedService("web", "LoadBalancer", map[string]any{"loadBalancerSourceRanges": []any{"198.51.100.0/24"},
		"allocateLoadBalancerNodePorts": false,
		"status":                        map[string]any{"loadBalancer": map[string]any{"ingress": []any{map[string]any{"ip": "203.0.113.20"}}}}})
	delete(lb["properties"].(map[string]any)["spec"].(map[string]any)["ports"].([]any)[0].(map[string]any), "nodePort")
	pr = runPathAll(t, exposureCluster(t, lb), "KubeSeek-065", "p001")
	if o := stepOutcomes(pr); pr.Result.Value != evaluate.Unknown || o["general-v1"]["s01:reach_exposed_service=U:load_balancer_source_ranges_restrict_unknown_client"] == 0 {
		t.Fatalf("lb ranges: path %s, %v", pr.Result.Value.Letter(), o)
	}
	// a load balancer whose status was not collected: undecided
	lb = exposedService("web", "LoadBalancer", map[string]any{"allocateLoadBalancerNodePorts": false})
	delete(lb["properties"].(map[string]any)["spec"].(map[string]any)["ports"].([]any)[0].(map[string]any), "nodePort")
	pr = runPathAll(t, exposureCluster(t, lb), "KubeSeek-065", "p001")
	if o := stepOutcomes(pr); pr.Result.Value != evaluate.Unknown || o["general-v1"]["s01:reach_exposed_service=U:load_balancer_status_not_observed"] == 0 {
		t.Fatalf("lb status: path %s, %v", pr.Result.Value.Letter(), o)
	}

	// AWS LoadBalancer internal annotations (no nodePort): scheme=internal is
	// trusted only with AWS Load Balancer Controller evidence (type=external/nlb-ip);
	// without it only internal=true (or 0.0.0.0/0) proves internal.
	lbStatus := map[string]any{"loadBalancer": map[string]any{"ingress": []any{map[string]any{"hostname": "internal-lb.elb.amazonaws.com"}}}}
	for _, tc := range []struct {
		name string
		ann  map[string]any
		want evaluate.Value
	}{
		{"scheme=internal without controller type stays external", map[string]any{"service.beta.kubernetes.io/aws-load-balancer-scheme": "internal"}, evaluate.True},
		{"type=nlb with scheme=internal stays external", map[string]any{
			"service.beta.kubernetes.io/aws-load-balancer-type":   "nlb",
			"service.beta.kubernetes.io/aws-load-balancer-scheme": "internal",
		}, evaluate.True},
		{"type=external with scheme=internal", map[string]any{
			"service.beta.kubernetes.io/aws-load-balancer-type":   "external",
			"service.beta.kubernetes.io/aws-load-balancer-scheme": "internal",
		}, evaluate.False},
		{"internal=true", map[string]any{"service.beta.kubernetes.io/aws-load-balancer-internal": "true"}, evaluate.False},
		{"internal=0.0.0.0/0", map[string]any{"service.beta.kubernetes.io/aws-load-balancer-internal": "0.0.0.0/0"}, evaluate.False},
		{"type=nlb-ip defaults internal", map[string]any{"service.beta.kubernetes.io/aws-load-balancer-type": "nlb-ip"}, evaluate.False},
		{"type=external defaults internal", map[string]any{"service.beta.kubernetes.io/aws-load-balancer-type": "external"}, evaluate.False},
		{"type=external with internal=false stays external", map[string]any{
			"service.beta.kubernetes.io/aws-load-balancer-type":     "external",
			"service.beta.kubernetes.io/aws-load-balancer-internal": "false",
		}, evaluate.True},
		{"type=external with unrecognized scheme stays external", map[string]any{
			"service.beta.kubernetes.io/aws-load-balancer-type":   "external",
			"service.beta.kubernetes.io/aws-load-balancer-scheme": "unknown-value",
		}, evaluate.True},
		{"type=external with unrecognized internal value stays external", map[string]any{
			"service.beta.kubernetes.io/aws-load-balancer-type":     "external",
			"service.beta.kubernetes.io/aws-load-balancer-internal": "maybe",
		}, evaluate.True},
		{"type=nlb-ip with scheme=internet-facing", map[string]any{
			"service.beta.kubernetes.io/aws-load-balancer-type":   "nlb-ip",
			"service.beta.kubernetes.io/aws-load-balancer-scheme": "internet-facing",
		}, evaluate.True},
		{"scheme=internet-facing overrides internal=true", map[string]any{
			"service.beta.kubernetes.io/aws-load-balancer-scheme":   "internet-facing",
			"service.beta.kubernetes.io/aws-load-balancer-internal": "true",
		}, evaluate.True},
		{"type=nlb without scheme stays external", map[string]any{"service.beta.kubernetes.io/aws-load-balancer-type": "nlb"}, evaluate.True},
		{"no annotations stays external", nil, evaluate.True},
	} {
		extra := map[string]any{"allocateLoadBalancerNodePorts": false, "status": lbStatus}
		if tc.ann != nil {
			extra["annotations"] = tc.ann
		}
		s := exposedService("web", "LoadBalancer", extra)
		delete(s["properties"].(map[string]any)["spec"].(map[string]any)["ports"].([]any)[0].(map[string]any), "nodePort")
		pr = runPathAll(t, exposureCluster(t, s), "KubeSeek-065", "p001")
		if pr.Result.Value != tc.want {
			t.Errorf("%s: path %s, want %s (%v)", tc.name, pr.Result.Value.Letter(), tc.want.Letter(), stepOutcomes(pr))
		}
	}

	// AWS internal LB with a nodePort still has the nodePort entry open
	s := exposedService("web", "LoadBalancer", map[string]any{
		"annotations": map[string]any{"service.beta.kubernetes.io/aws-load-balancer-internal": "true"},
		"status":      lbStatus,
	})
	pr = runPathAll(t, exposureCluster(t, s), "KubeSeek-065", "p001")
	if pr.Result.Value != evaluate.True {
		t.Errorf("internal LB with nodePort: path %s, want T (%v)", pr.Result.Value.Letter(), stepOutcomes(pr))
	}
}
