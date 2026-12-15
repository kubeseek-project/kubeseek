// Package fakeapi is an in-memory Kubernetes API server for collector
// tests: discovery for the registered resources and paginated LISTs, as a
// collect.Getter or an http.Handler.
package fakeapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"

	"github.com/kubeseek-project/kubeseek/collector/internal/kubeapi"
)

// API is the fake server.
type API struct {
	Resources []Resource
	Version   map[string]any
	// SecretBody makes metadata-only LISTs return whole objects (a server
	// that ignores the metadata Accept header)
	SecretBody bool
	// ChangeRV makes every page after the first report another
	// resourceVersion
	ChangeRV bool
	// Forbid, when set, refuses (403) every request whose path (without its
	// query) it returns true for: a reader with fewer rights
	Forbid func(path string) bool

	mu       sync.Mutex
	requests []string
}

// Resource is one served resource and its objects.
type Resource struct {
	Group, Version, Name, Kind string
	Namespaced                 bool
	Verbs                      []string
	Objects                    []map[string]any
}

// Add registers a listable resource.
func (f *API) Add(group, version, resource, kind string, namespaced bool, objs ...map[string]any) {
	f.Resources = append(f.Resources, Resource{group, version, resource, kind, namespaced, []string{"get", "list", "watch"}, objs})
}

// Requests returns the paths and Accept headers read so far.
func (f *API) Requests() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.requests...)
}

var errNotFound = &kubeapi.StatusError{Code: 404, Reason: "NotFound"}

// Get serves one GET.
func (f *API) Get(_ context.Context, path, accept string) ([]byte, error) {
	f.mu.Lock()
	f.requests = append(f.requests, path+" "+accept)
	f.mu.Unlock()
	p, rawQuery, _ := strings.Cut(path, "?")
	q, _ := url.ParseQuery(rawQuery)
	reply := func(v any) ([]byte, error) { return json.Marshal(v) }
	switch {
	case p == "/version":
		return reply(f.Version)
	case p == "/api":
		return reply(map[string]any{"kind": "APIVersions", "versions": []any{"v1"}})
	case p == "/apis":
		groups := map[string]bool{}
		var out []any
		for _, r := range f.Resources {
			if r.Group == "" || groups[r.Group] {
				continue
			}
			groups[r.Group] = true
			gv := r.Group + "/" + r.Version
			out = append(out, map[string]any{"name": r.Group,
				"versions":         []any{map[string]any{"groupVersion": gv, "version": r.Version}},
				"preferredVersion": map[string]any{"groupVersion": gv, "version": r.Version}})
		}
		return reply(map[string]any{"kind": "APIGroupList", "groups": out})
	}
	metadataOnly := strings.Contains(accept, "as=PartialObjectMetadataList")
	for _, r := range f.Resources {
		gv, base := r.Version, "/api/"+r.Version
		if r.Group != "" {
			gv = r.Group + "/" + r.Version
			base = "/apis/" + gv
		}
		if p == base {
			var list []any
			for _, x := range f.Resources {
				if x.Group == r.Group && x.Version == r.Version {
					list = append(list, map[string]any{"name": x.Name, "kind": x.Kind, "namespaced": x.Namespaced, "verbs": x.Verbs})
				}
			}
			return reply(map[string]any{"kind": "APIResourceList", "groupVersion": gv, "resources": list})
		}
		rest, ok := strings.CutPrefix(p, base+"/")
		if !ok {
			continue
		}
		// <resource>, <resource>/<name>, namespaces/<ns>/<resource>[/<name>]
		segs := strings.Split(rest, "/")
		objects, name := r.Objects, ""
		switch {
		case len(segs) == 1 && segs[0] == r.Name:
		case len(segs) == 2 && segs[0] == r.Name && !r.Namespaced:
			name = segs[1]
		case len(segs) >= 3 && len(segs) <= 4 && segs[0] == "namespaces" && segs[2] == r.Name && r.Namespaced:
			objects = nil
			for _, o := range r.Objects {
				if o["metadata"].(map[string]any)["namespace"] == segs[1] {
					objects = append(objects, o)
				}
			}
			if len(segs) == 4 {
				name = segs[3]
			}
		default:
			continue
		}
		if f.Forbid != nil && f.Forbid(p) {
			return nil, &kubeapi.StatusError{Code: 403, Reason: "Forbidden"}
		}
		if name != "" {
			for _, o := range objects {
				if o["metadata"].(map[string]any)["name"] == name {
					obj := map[string]any{"kind": r.Kind, "apiVersion": gv}
					for k, v := range o {
						obj[k] = v
					}
					return reply(obj)
				}
			}
			return nil, errNotFound
		}
		limit, _ := strconv.Atoi(q.Get("limit"))
		start, _ := strconv.Atoi(q.Get("continue"))
		if limit <= 0 {
			limit = len(objects) + 1
		}
		end := min(start+limit, len(objects))
		rv := "100"
		if f.ChangeRV && start > 0 {
			rv = "101"
		}
		md := map[string]any{"resourceVersion": rv}
		if end < len(objects) {
			md["continue"] = strconv.Itoa(end)
		}
		items := []any{}
		for _, o := range objects[start:end] {
			if metadataOnly && !f.SecretBody {
				items = append(items, map[string]any{"kind": "PartialObjectMetadata", "apiVersion": "meta.k8s.io/v1", "metadata": o["metadata"]})
				continue
			}
			items = append(items, o)
		}
		kind, api := r.Kind+"List", gv
		if metadataOnly {
			kind, api = "PartialObjectMetadataList", "meta.k8s.io/v1"
		}
		return reply(map[string]any{"kind": kind, "apiVersion": api, "metadata": md, "items": items})
	}
	return nil, errNotFound
}

// ServeHTTP serves the fake over HTTP (GET only).
func (f *API) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	body, err := f.Get(r.Context(), r.URL.RequestURI(), r.Header.Get("Accept"))
	var se *kubeapi.StatusError
	if errors.As(err, &se) {
		w.WriteHeader(se.Code)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Write(body)
}

// Meta builds object metadata with the fields a real server adds.
func Meta(name, ns, uid string, extra ...map[string]any) map[string]any {
	m := map[string]any{"name": name, "uid": uid, "resourceVersion": "7", "creationTimestamp": "2026-01-01T00:00:00Z",
		"managedFields": []any{map[string]any{"manager": "kubectl"}}}
	if ns != "" {
		m["namespace"] = ns
	}
	for _, e := range extra {
		for k, v := range e {
			m[k] = v
		}
	}
	return m
}

// Leaks are values in Cluster() that must never appear in collector
// output.
var Leaks = []string{
	"ENV-LITERAL-VALUE", "hunter2-password", "CONFIGMAP-VALUE", "payments-secret-team", "// ok", "VAP-MESSAGE",
	"LS0tCA-BUNDLE", "https://evil.example/hook", "GMSA-CREDENTIAL", "kubernetes.io/service-account-token",
	"secret-annotation-value", "last-applied-config", "machine-id-123", "DATA-IN-SECRET", "probe-command-arg", "POLICY-RULE-TEXT",
	"NFS-SERVER-HOST", "PROBE-PATH-VALUE", "PROBE-HEADER-VALUE",
	"AWS-AUTH-OTHER-KEY-VALUE", "AWS-AUTH-EXTRA-FIELD", "SA-OTHER-ANNOTATION", "SVC-OTHER-ANNOTATION",
	"ING-OTHER-ANNOTATION", "ING-ALB-SCHEME-LEAK", "ING-ALB-CIDR-LEAK",
}

// Cluster is a small cluster with one object of most interesting kinds,
// each carrying values the collector must withhold.
func Cluster() *API {
	f := &API{Version: map[string]any{"major": "1", "minor": "36", "gitVersion": "v1.36.6", "platform": "linux/amd64",
		"emulationMajor": "1", "emulationMinor": "36", "goVersion": "go1.25", "gitCommit": "abc"}}
	f.Add("", "v1", "namespaces", "Namespace", false,
		map[string]any{"metadata": Meta("kube-system", "", "ns-ks"), "spec": map[string]any{"finalizers": []any{"kubernetes"}}},
		map[string]any{"metadata": Meta("default", "", "ns-default"), "status": map[string]any{"phase": "Active"}})
	f.Add("", "v1", "nodes", "Node", false, map[string]any{
		"metadata": Meta("n1", "", "node-1", map[string]any{"labels": map[string]any{"kubernetes.io/hostname": "n1"},
			"annotations": map[string]any{"node.alpha.kubernetes.io/ttl": "0"}}),
		"spec": map[string]any{"podCIDR": "10.0.0.0/24", "taints": []any{map[string]any{"key": "k", "effect": "NoSchedule", "timeAdded": "x"}}},
		"status": map[string]any{
			"addresses":       []any{map[string]any{"type": "InternalIP", "address": "192.168.0.10"}, map[string]any{"type": "Hostname", "address": "n1"}},
			"allocatable":     map[string]any{"cpu": "4", "memory": "8Gi"},
			"images":          []any{map[string]any{"names": []any{"registry/app:1"}, "sizeBytes": 1}},
			"nodeInfo":        map[string]any{"kubeletVersion": "v1.36.6", "machineID": "machine-id-123", "operatingSystem": "linux", "containerRuntimeVersion": "containerd://2"},
			"daemonEndpoints": map[string]any{"kubeletEndpoint": map[string]any{"Port": 10250}},
			"conditions":      []any{map[string]any{"type": "Ready", "status": "True", "message": "kubelet is posting ready status"}},
		}})
	podSpec := map[string]any{
		"nodeName": "n1", "serviceAccountName": "default", "os": map[string]any{"name": "linux"}, "tolerations": []any{map[string]any{"key": "dedicated", "operator": "Equal", "value": "web", "effect": "NoSchedule"}},
		"securityContext": map[string]any{"windowsOptions": map[string]any{"gmsaCredentialSpec": "GMSA-CREDENTIAL"}, "runAsUser": 1000},
		"containers": []any{map[string]any{
			"name": "web", "image": "registry/app:1", "command": []any{"/app", "--password=hunter2-password"},
			"args":          []any{"probe-command-arg"},
			"env":           []any{map[string]any{"name": "LITERAL", "value": "ENV-LITERAL-VALUE"}, map[string]any{"name": "REF", "valueFrom": map[string]any{"secretKeyRef": map[string]any{"name": "db", "key": "pw"}}}},
			"resources":     map[string]any{"requests": map[string]any{"cpu": "100m"}},
			"livenessProbe": map[string]any{"exec": map[string]any{"command": []any{"probe-command-arg"}}},
			"readinessProbe": map[string]any{"httpGet": map[string]any{"host": "10.0.0.9", "path": "/PROBE-PATH-VALUE", "port": 8080,
				"httpHeaders": []any{map[string]any{"name": "Authorization", "value": "PROBE-HEADER-VALUE"}}}},
			"lifecycle": map[string]any{"preStop": map[string]any{"tcpSocket": map[string]any{"host": "metadata.internal", "port": 80}},
				"postStart": map[string]any{"exec": map[string]any{"command": []any{"probe-command-arg"}}}},
			"volumeMounts": []any{map[string]any{"name": "tok", "mountPath": "/var/run/secrets"}},
			"ports":        []any{map[string]any{"name": "http", "containerPort": 8080, "hostPort": 18080, "hostIP": "0.0.0.0", "protocol": "TCP"}},
		}},
		"volumes": []any{map[string]any{"name": "tok", "secret": map[string]any{"secretName": "db", "items": []any{}}},
			map[string]any{"name": "scratch", "emptyDir": map[string]any{"medium": "Memory", "sizeLimit": "64Mi"}},
			map[string]any{"name": "share", "nfs": map[string]any{"server": "NFS-SERVER-HOST", "path": "/exports"}},
			map[string]any{"name": "info", "downwardAPI": map[string]any{"items": []any{map[string]any{"path": "labels"}}}}},
	}
	pod := map[string]any{
		"metadata": Meta("app", "default", "pod-app", map[string]any{
			"labels":          map[string]any{"app": "web"},
			"annotations":     map[string]any{"kubectl.kubernetes.io/last-applied-configuration": "last-applied-config"},
			"ownerReferences": []any{map[string]any{"apiVersion": "apps/v1", "kind": "ReplicaSet", "name": "app-rs", "uid": "rs-1", "controller": true}}}),
		"spec": podSpec,
		"status": map[string]any{"phase": "Running", "podIP": "10.0.0.5", "qosClass": "Burstable",
			"conditions": []any{map[string]any{"type": "Ready", "status": "True"}},
			"containerStatuses": []any{map[string]any{"name": "web", "ready": true, "restartCount": 0, "image": "registry/app:1", "imageID": "sha256:x",
				"state": map[string]any{"running": map[string]any{"startedAt": "t"}}, "lastState": map[string]any{"terminated": map[string]any{"message": "panic: hunter2-password"}}}},
		},
	}
	apiserver := map[string]any{
		"metadata": Meta("kube-apiserver-n1", "kube-system", "pod-apiserver", map[string]any{
			"labels":      map[string]any{"component": "kube-apiserver", "tier": "control-plane"},
			"annotations": map[string]any{"kubernetes.io/config.mirror": "hash", "kubeadm.kubernetes.io/kube-apiserver.advertise-address.endpoint": "x"}}),
		"spec": map[string]any{"nodeName": "n1", "hostNetwork": true, "containers": []any{map[string]any{
			"name": "kube-apiserver", "image": "registry.k8s.io/kube-apiserver:v1.36.6",
			"command": []any{"kube-apiserver", "--authorization-mode=Node,RBAC", "--enable-admission-plugins=NodeRestriction",
				"--etcd-keyfile=/etc/kubernetes/pki/apiserver-etcd-client.key", "--token-auth-file=/x"},
		}}},
		"status": map[string]any{"phase": "Running"},
	}
	f.Add("", "v1", "pods", "Pod", true, pod, apiserver)
	f.Add("", "v1", "serviceaccounts", "ServiceAccount", true,
		map[string]any{
			"metadata": Meta("default", "default", "sa-1", map[string]any{
				"annotations": map[string]any{
					"eks.amazonaws.com/role-arn": "arn:aws:iam::123456789012:role/app-role",
					"example.com/private":        "SA-OTHER-ANNOTATION",
				},
			}),
			"secrets": []any{map[string]any{"name": "old"}},
		})
	f.Add("", "v1", "configmaps", "ConfigMap", true,
		map[string]any{"metadata": Meta("cfg", "default", "cm-1"), "data": map[string]any{"key": "CONFIGMAP-VALUE"}},
		map[string]any{
			"metadata": Meta("aws-auth", "kube-system", "cm-aws-auth", map[string]any{
				"annotations": map[string]any{"example.com/private": "CONFIGMAP-VALUE"},
			}),
			"data": map[string]any{
				"mapRoles":    "- rolearn: arn:aws:iam::123456789012:role/node-role\n  username: system:node:{{EC2PrivateDNSName}}\n  groups:\n    - system:bootstrappers\n    - system:nodes\n  extra: AWS-AUTH-EXTRA-FIELD\n",
				"mapUsers":    "- userarn: arn:aws:iam::123456789012:user/admin\n  username: admin\n  groups:\n    - system:masters\n",
				"mapAccounts": "- AWS-AUTH-OTHER-KEY-VALUE\n",
				"otherKey":    "AWS-AUTH-OTHER-KEY-VALUE",
			},
		})
	f.Add("", "v1", "secrets", "Secret", true, map[string]any{
		"metadata": Meta("db", "default", "secret-1", map[string]any{"annotations": map[string]any{"kubernetes.io/service-account.name": "secret-annotation-value"}}),
		"type":     "kubernetes.io/service-account-token", "data": map[string]any{"pw": "DATA-IN-SECRET"}})
	f.Add("", "v1", "services", "Service", true, map[string]any{
		"metadata": Meta("web", "default", "svc-1", map[string]any{
			"annotations": map[string]any{
				"service.beta.kubernetes.io/aws-load-balancer-scheme":   "internal",
				"service.beta.kubernetes.io/aws-load-balancer-internal": "true",
				"service.beta.kubernetes.io/aws-load-balancer-type":     "nlb-ip",
				"example.com/private": "SVC-OTHER-ANNOTATION",
			},
		}),
		"spec": map[string]any{"type": "LoadBalancer", "clusterIP": "10.96.0.10", "selector": map[string]any{"app": "web"},
			"ports": []any{map[string]any{"port": 80, "protocol": "TCP", "targetPort": 8080, "nodePort": 30080}}},
		"status": map[string]any{"loadBalancer": map[string]any{"ingress": []any{map[string]any{"ip": "203.0.113.7", "ipMode": "VIP"}}}}})
	f.Add("networking.k8s.io", "v1", "ingresses", "Ingress", true, map[string]any{
		"metadata": Meta("web-ing", "default", "ing-1", map[string]any{
			"annotations": map[string]any{
				"alb.ingress.kubernetes.io/scheme":        "ING-ALB-SCHEME-LEAK",
				"alb.ingress.kubernetes.io/inbound-cidrs": "ING-ALB-CIDR-LEAK",
				"example.com/private":                     "ING-OTHER-ANNOTATION",
			},
		}),
		"spec": map[string]any{"ingressClassName": "alb"},
	})
	f.Add("", "v1", "endpoints", "Endpoints", true, map[string]any{
		"metadata": Meta("kubernetes", "default", "ep-kubernetes"),
		"subsets": []any{map[string]any{"addresses": []any{map[string]any{"ip": "192.168.0.10"}},
			"ports": []any{map[string]any{"name": "https", "port": 6443, "protocol": "TCP"}}}}})
	f.Add("", "v1", "events", "Event", true, map[string]any{
		"metadata": Meta("ev", "default", "event-1"), "message": "pulled image with hunter2-password",
		"involvedObject": map[string]any{"kind": "Pod", "name": "app", "namespace": "default", "uid": "pod-app"}})
	f.Add("events.k8s.io", "v1", "events", "Event", true, map[string]any{
		"metadata": Meta("ev", "default", "event-1"), "note": "pulled image with hunter2-password",
		"regarding": map[string]any{"kind": "Pod", "name": "app", "namespace": "default", "uid": "pod-app"}})
	f.Add("apps", "v1", "deployments", "Deployment", true, map[string]any{
		"metadata": Meta("app", "default", "deploy-1"),
		"spec": map[string]any{"replicas": 2, "strategy": map[string]any{"type": "RollingUpdate", "rollingUpdate": map[string]any{"maxSurge": 1}},
			"selector": map[string]any{"matchLabels": map[string]any{"app": "web"}},
			"template": map[string]any{"metadata": map[string]any{"labels": map[string]any{"app": "web"}, "annotations": map[string]any{"vault": "secret-annotation-value"}},
				"spec": podSpec}}})
	f.Add("admissionregistration.k8s.io", "v1", "validatingadmissionpolicies", "ValidatingAdmissionPolicy", false, map[string]any{
		"metadata": Meta("limit", "", "vap-1"),
		"spec": map[string]any{"failurePolicy": "Fail", "matchConstraints": map[string]any{"resourceRules": []any{map[string]any{"apiGroups": []any{"apps"}, "operations": []any{"CREATE"}, "resources": []any{"deployments"}}}},
			"variables": []any{map[string]any{"name": "max", "expression": "object.spec.replicas"}},
			"validations": []any{map[string]any{"expression": "object.spec.replicas <= 5 // ok", "message": "VAP-MESSAGE"},
				map[string]any{"expression": "variables.max <= 5 &&\n  object.kind == 'Deployment'", "messageExpression": "'VAP-MESSAGE'"},
				map[string]any{"expression": "object.metadata.labels['team'] == 'payments-secret-team'"}}}})
	f.Add("admissionregistration.k8s.io", "v1", "validatingwebhookconfigurations", "ValidatingWebhookConfiguration", false, map[string]any{
		"metadata": Meta("hook", "", "vwc-1"),
		"webhooks": []any{map[string]any{"name": "a.example", "failurePolicy": "Ignore", "rules": []any{},
			"clientConfig": map[string]any{"caBundle": "LS0tCA-BUNDLE", "url": "https://evil.example/hook"}},
			map[string]any{"name": "b.example", "clientConfig": map[string]any{"caBundle": "LS0tCA-BUNDLE", "service": map[string]any{"namespace": "default", "name": "web", "port": 443}}}}})
	f.Add("apiextensions.k8s.io", "v1", "customresourcedefinitions", "CustomResourceDefinition", false, map[string]any{
		"metadata": Meta("networkpolicies.crd.projectcalico.org", "", "crd-1"),
		"spec": map[string]any{"group": "crd.projectcalico.org", "scope": "Namespaced",
			"names":    map[string]any{"kind": "NetworkPolicy", "plural": "networkpolicies", "singular": "networkpolicy"},
			"versions": []any{map[string]any{"name": "v1", "served": true, "storage": true}}}},
		map[string]any{
			"metadata": Meta("ippools.crd.projectcalico.org", "", "crd-2"),
			"spec": map[string]any{"group": "crd.projectcalico.org", "scope": "Cluster",
				"names":    map[string]any{"kind": "IPPool", "plural": "ippools", "singular": "ippool"},
				"versions": []any{map[string]any{"name": "v1", "served": true, "storage": true}}}})
	f.Add("crd.projectcalico.org", "v1", "networkpolicies", "NetworkPolicy", true, map[string]any{
		"metadata": Meta("deny", "default", "cnp-1"), "spec": map[string]any{"selector": "role == 'POLICY-RULE-TEXT'", "types": []any{"Ingress"}}})
	f.Add("crd.projectcalico.org", "v1", "ippools", "IPPool", false, map[string]any{
		"metadata": Meta("default-ipv4-ippool", "", "pool-1"), "spec": map[string]any{"cidr": "10.244.0.0/16", "ipipMode": "Always"}})
	return f
}
