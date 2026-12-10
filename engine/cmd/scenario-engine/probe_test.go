package main

import (
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
)

func TestClassifyProbe(t *testing.T) {
	status := func(msg string) []byte {
		raw, _ := json.Marshal(map[string]any{"kind": "Status", "message": msg})
		return raw
	}
	cases := []struct {
		code             int
		body             []byte
		result, deniedBy string
	}{
		{201, []byte(`{}`), observation.ProbeAllowed, ""},
		{403, status(`pods "kubeseek-psa-probe-x" is forbidden: violates PodSecurity "baseline:latest": privileged`), observation.ProbeDenied, "PodSecurity"},
		{403, status(`pods "p" is forbidden: ValidatingAdmissionPolicy 'no-priv' with binding 'b' denied request`), observation.ProbeDenied, "ValidatingAdmissionPolicy"},
		{400, status(`admission webhook "policy.example.com" denied the request: no`), observation.ProbeDenied, "AdmissionWebhook"},
		{400, status(`admission webhook "side.example.com" does not support dry run`), observation.ProbeIndeterminate, ""},
		{403, status(`pods is forbidden: User "x" cannot create resource "pods" in API group "" in the namespace "lab"`), observation.ProbeIndeterminate, ""},
	}
	for _, c := range cases {
		r, d, _ := classifyProbe(c.code, c.body)
		if r != c.result || d != c.deniedBy {
			t.Errorf("%d %s: got %s/%s", c.code, c.body, r, d)
		}
	}
}

// A dry-run probe against a fake API server: the request carries dryRun=All,
// the bearer token and the impersonated user, and the answer is classified.
func TestDryRunProbeRequest(t *testing.T) {
	var seen []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" {
			w.WriteHeader(401)
			return
		}
		switch {
		case r.Method == "GET" && r.URL.Path == "/version":
			io.WriteString(w, `{"gitVersion":"v1.33.4-eks-a1b2c3d"}`)
		case r.Method == "GET" && r.URL.Path == "/api/v1/nodes":
			io.WriteString(w, `{"items":[{"metadata":{"labels":{"eks.amazonaws.com/nodegroup":"ng"}},"spec":{"providerID":"aws:///z/i-1"}}]}`)
		case r.Method == "GET" && r.URL.Path == "/api/v1/namespaces/kube-system/pods":
			io.WriteString(w, `{"items":[]}`)
		case r.Method == "POST" && strings.HasSuffix(r.URL.Path, "/selfsubjectreviews"):
			io.WriteString(w, `{"status":{"userInfo":{"username":"prober"}}}`)
		case r.Method == "GET" && r.URL.Path == "/api/v1/namespaces/lab":
			io.WriteString(w, `{"metadata":{"labels":{"pod-security.kubernetes.io/enforce":"baseline"}}}`)
		case r.Method == "POST" && r.URL.Path == "/api/v1/namespaces/lab/pods":
			if r.URL.Query().Get("dryRun") != "All" {
				t.Error("probe without dryRun=All")
			}
			var pod map[string]any
			json.NewDecoder(r.Body).Decode(&pod)
			seen = append(seen, r.Header.Get("Impersonate-User"))
			if r.Header.Get("Impersonate-User") == "system:serviceaccount:kube-system:replicaset-controller" {
				w.WriteHeader(201)
				io.WriteString(w, `{}`)
				return
			}
			w.WriteHeader(403)
			io.WriteString(w, `{"kind":"Status","message":"pods \"p\" is forbidden: violates PodSecurity \"baseline:latest\": privileged"}`)
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	dir := t.TempDir()
	kc := filepath.Join(dir, "config")
	os.WriteFile(kc, []byte(`apiVersion: v1
kind: Config
current-context: c
contexts:
- name: c
  context: {cluster: k, user: u}
clusters:
- name: k
  cluster:
    server: `+srv.URL+`
    certificate-authority-data: `+base64.StdEncoding.EncodeToString(ca)+`
users:
- name: u
  user: {token: tok}
`), 0o600)
	client, err := loadKubeClient(kc, "", 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	self, err := client.selfUsername()
	if err != nil || self != "prober" {
		t.Fatalf("self: %q %v", self, err)
	}
	if p := client.controlPlaneProfile(); p.Hosting != "MANAGED" || p.Provider != "EKS" {
		t.Fatalf("live control plane: %+v", p)
	}
	if l := client.namespaceEnforceLabel("lab"); l != "baseline" {
		t.Fatalf("label %q", l)
	}
	own := client.dryRunPod(observation.AdmissionProbe{Namespace: "lab", User: "prober"}, self)
	ctrl := client.dryRunPod(observation.AdmissionProbe{Namespace: "lab", User: "system:serviceaccount:kube-system:replicaset-controller"}, self)
	if own["result"] != observation.ProbeDenied || own["denied_by"] != "PodSecurity" || ctrl["result"] != observation.ProbeAllowed {
		t.Fatalf("own %v, controller %v", own, ctrl)
	}
	if len(seen) != 2 || seen[0] != "" || seen[1] != "system:serviceaccount:kube-system:replicaset-controller" {
		t.Fatalf("impersonation headers %v", seen)
	}
}
