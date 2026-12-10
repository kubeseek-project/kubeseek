package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
)

// probe-admission: measure whether Pod Security exempts a
// (namespace, RuntimeClass, user) combination by sending server-side dry-run
// Pod creates (dryRun=All) to the cluster's API server. A dry run runs the
// whole admission chain and persists nothing. The probe Pod is privileged,
// which violates both the baseline and the restricted level, so a Pod Security
// denial proves no exemption and an admission proves one (or Pod Security
// off). Without --execute the command only prints the planned probes.
//
// The requests are real API calls: they need RBAC to create pods (and to
// impersonate the probed users), they are written to the audit log, and
// webhooks with sideEffects other than None reject dry runs (INDETERMINATE).

type probeFlags struct {
	snapshot, supplement, kubeconfig, context, out, selfUser string
	users                                                    multiFlag
	namespaces                                               multiFlag
	serviceAccounts, execute                                 bool
	maxProbes                                                int
	timeout                                                  string
}

func cmdProbeAdmission(args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("probe-admission")
	var f probeFlags
	fs.StringVar(&f.snapshot, "snapshot", "", "")
	fs.StringVar(&f.supplement, "supplement", "", "")
	fs.StringVar(&f.kubeconfig, "kubeconfig", "", "")
	fs.StringVar(&f.context, "context", "", "")
	fs.StringVar(&f.out, "out", "", "")
	fs.StringVar(&f.selfUser, "self-user", "", "")
	fs.Var(&f.users, "user", "")
	fs.Var(&f.namespaces, "namespace", "")
	fs.BoolVar(&f.serviceAccounts, "serviceaccounts", false, "")
	fs.BoolVar(&f.execute, "execute", false, "")
	fs.IntVar(&f.maxProbes, "max-probes", 2000, "")
	fs.StringVar(&f.timeout, "timeout", "10s", "")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected arguments: %v", fs.Args())
	}
	if f.snapshot == "" {
		return errors.New("--snapshot is required")
	}
	if f.execute && f.out == "" {
		return errors.New("--execute requires --out")
	}
	timeout, err := time.ParseDuration(f.timeout)
	if err != nil || timeout <= 0 {
		return errors.New("--timeout must be a positive duration")
	}
	oc, err := observation.LoadContext(f.snapshot, f.supplement)
	if err != nil {
		return err
	}
	var client *kubeClient
	self := f.selfUser
	if f.execute {
		if client, err = loadKubeClient(f.kubeconfig, f.context, timeout); err != nil {
			return err
		}
		if self == "" {
			if self, err = client.selfUsername(); err != nil {
				return fmt.Errorf("cannot learn the prober's username (SelfSubjectReview): %v; pass --self-user", err)
			}
		}
	}
	plan := planProbes(oc, f, self)
	if len(plan) > f.maxProbes {
		return fmt.Errorf("%d probes planned, more than --max-probes %d; narrow with --namespace/--user", len(plan), f.maxProbes)
	}
	snapProfile := facts.ControlPlaneProfileOf(oc)
	if !f.execute {
		fmt.Fprintf(stdout, "control plane (snapshot): %s %s %v\n", snapProfile.Hosting, snapProfile.Provider, snapProfile.Evidence)
		fmt.Fprintf(stdout, "planned %d dry-run probes (add --execute --out <file> to send them):\n", len(plan))
		for _, p := range plan {
			fmt.Fprintf(stdout, "  namespace=%s runtimeClass=%q user=%q\n", p.Namespace, p.RuntimeClass, p.User)
		}
		return nil
	}
	live := client.controlPlaneProfile()
	fmt.Fprintf(stderr, "control plane (live): %s %s %v\n", live.Hosting, live.Provider, live.Evidence)
	labels := map[string]string{}
	var probes []any
	for i, p := range plan {
		if _, ok := labels[p.Namespace]; !ok {
			labels[p.Namespace] = client.namespaceEnforceLabel(p.Namespace)
		}
		res := client.dryRunPod(p, self)
		res["enforce_label"] = labels[p.Namespace]
		probes = append(probes, res)
		fmt.Fprintf(stderr, "probe %d/%d %s/%q as %s: %s %s\n", i+1, len(plan), p.Namespace, p.RuntimeClass, p.User, res["result"], res["denied_by"])
	}
	doc := map[string]any{"format": observation.AdmissionProbesFormat, "cluster_id": oc.Snapshot.ClusterID,
		"generated_at": time.Now().UTC().Format(time.RFC3339), "method": "server-side dry-run Pod create (dryRun=All)",
		"control_plane": map[string]any{"live": live.Wire(), "snapshot": snapProfile.Wire()},
		"probes":        probes}
	if _, err := observation.ParseAdmissionProbes(doc); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(f.out, append(raw, '\n'), 0o600)
}

// planProbes lists the (namespace, RuntimeClass, user) combinations: every
// observed namespace (or --namespace), no RuntimeClass and every observed
// RuntimeClass, and the prober itself, the workload controllers' identities
// (they create the Pods of workloads), --user names and, with
// --serviceaccounts, every observed ServiceAccount.
func planProbes(oc *observation.Context, f probeFlags, self string) []observation.AdmissionProbe {
	ix := facts.IndexOf(oc)
	nss := append([]string{}, f.namespaces...)
	if len(nss) == 0 {
		for _, n := range ix.Kind("Namespace") {
			nss = append(nss, n.Ref.Name)
		}
	}
	rcs := []string{""}
	for _, rc := range ix.Kind("RuntimeClass") {
		rcs = append(rcs, rc.Ref.Name)
	}
	userSet := map[string]bool{}
	if self != "" {
		userSet[self] = true
	}
	env := &facts.Env{Ctx: oc, Index: ix}
	for _, c := range []string{"replicaset-controller", "daemon-set-controller", "statefulset-controller", "job-controller", "replication-controller"} {
		if id := facts.ControllerIdentity(env, c); id != nil {
			userSet[fmt.Sprint(id["username"])] = true
		} else {
			// --use-service-account-credentials not observed: both forms
			userSet["system:serviceaccount:kube-system:"+c] = true
			userSet["system:kube-controller-manager"] = true
		}
	}
	for _, u := range f.users {
		userSet[u] = true
	}
	if f.serviceAccounts {
		for _, sa := range ix.Kind("ServiceAccount") {
			userSet["system:serviceaccount:"+sa.Ref.Namespace+":"+sa.Ref.Name] = true
		}
	}
	var users []string
	for u := range userSet {
		users = append(users, u)
	}
	sort.Strings(users)
	sort.Strings(nss)
	var out []observation.AdmissionProbe
	for _, ns := range nss {
		for _, rc := range rcs {
			for _, u := range users {
				out = append(out, observation.AdmissionProbe{Namespace: ns, RuntimeClass: rc, User: u, Profile: "privileged"})
			}
		}
	}
	return out
}

// kubeClient is a minimal API client from a kubeconfig: bearer token, token
// file, client certificate, or an exec credential plugin.
type kubeClient struct {
	server  string
	http    *http.Client
	token   string
	timeout time.Duration
}

type kubeconfig struct {
	CurrentContext string `yaml:"current-context"`
	Clusters       []struct {
		Name    string `yaml:"name"`
		Cluster struct {
			Server                   string `yaml:"server"`
			CertificateAuthority     string `yaml:"certificate-authority"`
			CertificateAuthorityData string `yaml:"certificate-authority-data"`
			InsecureSkipTLSVerify    bool   `yaml:"insecure-skip-tls-verify"`
			TLSServerName            string `yaml:"tls-server-name"`
		} `yaml:"cluster"`
	} `yaml:"clusters"`
	Contexts []struct {
		Name    string `yaml:"name"`
		Context struct {
			Cluster string `yaml:"cluster"`
			User    string `yaml:"user"`
		} `yaml:"context"`
	} `yaml:"contexts"`
	Users []struct {
		Name string   `yaml:"name"`
		User userAuth `yaml:"user"`
	} `yaml:"users"`
}

type userAuth struct {
	Token                 string `yaml:"token"`
	TokenFile             string `yaml:"tokenFile"`
	ClientCertificate     string `yaml:"client-certificate"`
	ClientCertificateData string `yaml:"client-certificate-data"`
	ClientKey             string `yaml:"client-key"`
	ClientKeyData         string `yaml:"client-key-data"`
	Exec                  *struct {
		APIVersion string   `yaml:"apiVersion"`
		Command    string   `yaml:"command"`
		Args       []string `yaml:"args"`
		Env        []struct {
			Name  string `yaml:"name"`
			Value string `yaml:"value"`
		} `yaml:"env"`
	} `yaml:"exec"`
	AuthProvider any    `yaml:"auth-provider"`
	Username     string `yaml:"username"`
}

func loadKubeClient(path, ctxName string, timeout time.Duration) (*kubeClient, error) {
	if path == "" {
		path = os.Getenv("KUBECONFIG")
		if i := strings.IndexRune(path, os.PathListSeparator); i >= 0 {
			path = path[:i]
		}
	}
	if path == "" {
		home, _ := os.UserHomeDir()
		path = filepath.Join(home, ".kube", "config")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("kubeconfig: %v", err)
	}
	var kc kubeconfig
	if err := yaml.Unmarshal(raw, &kc); err != nil {
		return nil, fmt.Errorf("kubeconfig: %v", err)
	}
	if ctxName == "" {
		ctxName = kc.CurrentContext
	}
	var clusterName, userName string
	for _, c := range kc.Contexts {
		if c.Name == ctxName {
			clusterName, userName = c.Context.Cluster, c.Context.User
		}
	}
	if clusterName == "" {
		return nil, fmt.Errorf("kubeconfig: context %q not found", ctxName)
	}
	base := filepath.Dir(path)
	rel := func(p string) string {
		if p != "" && !filepath.IsAbs(p) {
			return filepath.Join(base, p)
		}
		return p
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	server := ""
	for _, c := range kc.Clusters {
		if c.Name != clusterName {
			continue
		}
		server = strings.TrimRight(c.Cluster.Server, "/")
		tlsCfg.ServerName = c.Cluster.TLSServerName
		tlsCfg.InsecureSkipVerify = c.Cluster.InsecureSkipTLSVerify
		var ca []byte
		switch {
		case c.Cluster.CertificateAuthorityData != "":
			if ca, err = base64.StdEncoding.DecodeString(c.Cluster.CertificateAuthorityData); err != nil {
				return nil, fmt.Errorf("kubeconfig: certificate-authority-data: %v", err)
			}
		case c.Cluster.CertificateAuthority != "":
			if ca, err = os.ReadFile(rel(c.Cluster.CertificateAuthority)); err != nil {
				return nil, fmt.Errorf("kubeconfig: certificate-authority: %v", err)
			}
		}
		if ca != nil {
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(ca) {
				return nil, errors.New("kubeconfig: certificate authority holds no PEM certificate")
			}
			tlsCfg.RootCAs = pool
		}
	}
	if server == "" {
		return nil, fmt.Errorf("kubeconfig: cluster %q not found", clusterName)
	}
	kcl := &kubeClient{server: server, timeout: timeout}
	for _, u := range kc.Users {
		if u.Name != userName {
			continue
		}
		if err := kcl.authenticate(u.User, rel, tlsCfg); err != nil {
			return nil, err
		}
	}
	kcl.http = &http.Client{Timeout: timeout, Transport: &http.Transport{TLSClientConfig: tlsCfg, Proxy: http.ProxyFromEnvironment}}
	return kcl, nil
}

func (k *kubeClient) authenticate(u userAuth, rel func(string) string, tlsCfg *tls.Config) error {
	if u.AuthProvider != nil || u.Username != "" {
		return errors.New("kubeconfig: auth-provider and basic authentication are not supported; use a token, client certificate or exec plugin")
	}
	certPEM, keyPEM := []byte(nil), []byte(nil)
	var err error
	switch {
	case u.Token != "":
		k.token = u.Token
	case u.TokenFile != "":
		raw, err := os.ReadFile(rel(u.TokenFile))
		if err != nil {
			return fmt.Errorf("kubeconfig: tokenFile: %v", err)
		}
		k.token = strings.TrimSpace(string(raw))
	case u.Exec != nil:
		if k.token, certPEM, keyPEM, err = runExecPlugin(u); err != nil {
			return err
		}
	}
	if u.ClientCertificateData != "" {
		if certPEM, err = base64.StdEncoding.DecodeString(u.ClientCertificateData); err != nil {
			return fmt.Errorf("kubeconfig: client-certificate-data: %v", err)
		}
	} else if u.ClientCertificate != "" {
		if certPEM, err = os.ReadFile(rel(u.ClientCertificate)); err != nil {
			return fmt.Errorf("kubeconfig: client-certificate: %v", err)
		}
	}
	if u.ClientKeyData != "" {
		if keyPEM, err = base64.StdEncoding.DecodeString(u.ClientKeyData); err != nil {
			return fmt.Errorf("kubeconfig: client-key-data: %v", err)
		}
	} else if u.ClientKey != "" {
		if keyPEM, err = os.ReadFile(rel(u.ClientKey)); err != nil {
			return fmt.Errorf("kubeconfig: client-key: %v", err)
		}
	}
	if certPEM != nil && keyPEM != nil {
		cert, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			return fmt.Errorf("kubeconfig: client certificate: %v", err)
		}
		tlsCfg.Certificates = []tls.Certificate{cert}
	}
	return nil
}

// runExecPlugin runs a client-go exec credential plugin (for example
// `aws eks get-token`) and reads its ExecCredential status.
func runExecPlugin(u userAuth) (token string, cert, key []byte, err error) {
	api := u.Exec.APIVersion
	if api == "" {
		api = "client.authentication.k8s.io/v1"
	}
	cmd := exec.Command(u.Exec.Command, u.Exec.Args...)
	cmd.Env = os.Environ()
	for _, e := range u.Exec.Env {
		cmd.Env = append(cmd.Env, e.Name+"="+e.Value)
	}
	info, _ := json.Marshal(map[string]any{"apiVersion": api, "kind": "ExecCredential", "spec": map[string]any{"interactive": false}})
	cmd.Env = append(cmd.Env, "KUBERNETES_EXEC_INFO="+string(info))
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		return "", nil, nil, fmt.Errorf("kubeconfig exec plugin %q: %v", u.Exec.Command, err)
	}
	var cred struct {
		Status struct {
			Token                 string `json:"token"`
			ClientCertificateData string `json:"clientCertificateData"`
			ClientKeyData         string `json:"clientKeyData"`
		} `json:"status"`
	}
	if err := json.Unmarshal(out, &cred); err != nil {
		return "", nil, nil, fmt.Errorf("kubeconfig exec plugin output: %v", err)
	}
	if cred.Status.ClientCertificateData != "" {
		cert, key = []byte(cred.Status.ClientCertificateData), []byte(cred.Status.ClientKeyData)
	}
	return cred.Status.Token, cert, key, nil
}

func (k *kubeClient) do(method, path string, body any, headers map[string]string) (int, []byte, error) {
	var rd io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		rd = bytes.NewReader(raw)
	}
	ctx, cancel := context.WithTimeout(context.Background(), k.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, k.server+path, rd)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "kubeseek-probe-admission")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if k.token != "" {
		req.Header.Set("Authorization", "Bearer "+k.token)
	}
	for h, v := range headers {
		req.Header.Set(h, v)
	}
	resp, err := k.http.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, raw, err
}

// selfUsername asks the API server who the prober is (SelfSubjectReview).
func (k *kubeClient) selfUsername() (string, error) {
	for _, v := range []string{"v1", "v1beta1"} {
		code, raw, err := k.do("POST", "/apis/authentication.k8s.io/"+v+"/selfsubjectreviews",
			map[string]any{"apiVersion": "authentication.k8s.io/" + v, "kind": "SelfSubjectReview"}, nil)
		if err != nil {
			return "", err
		}
		if code/100 != 2 {
			continue
		}
		var r struct {
			Status struct {
				UserInfo struct {
					Username string `json:"username"`
				} `json:"userInfo"`
			} `json:"status"`
		}
		if json.Unmarshal(raw, &r) == nil && r.Status.UserInfo.Username != "" {
			return r.Status.UserInfo.Username, nil
		}
	}
	return "", errors.New("SelfSubjectReview not available")
}

// controlPlaneProfile classifies how the live cluster's control plane is
// hosted from /version, the
// nodes and kube-apiserver Pods in kube-system; reads the prober may not do
// (403) simply contribute no evidence.
func (k *kubeClient) controlPlaneProfile() facts.ControlPlaneProfile {
	in := facts.ControlPlaneInputs{}
	if code, raw, err := k.do("GET", "/version", nil, nil); err == nil && code == http.StatusOK {
		var v struct {
			GitVersion string `json:"gitVersion"`
		}
		if json.Unmarshal(raw, &v) == nil {
			in.GitVersion = v.GitVersion
		}
	}
	if code, raw, err := k.do("GET", "/api/v1/nodes?limit=500", nil, nil); err == nil && code == http.StatusOK {
		var l struct {
			Items []struct {
				Metadata struct {
					Labels map[string]string `json:"labels"`
				} `json:"metadata"`
				Spec struct {
					ProviderID string `json:"providerID"`
				} `json:"spec"`
			} `json:"items"`
		}
		if json.Unmarshal(raw, &l) == nil {
			for _, n := range l.Items {
				in.Nodes = append(in.Nodes, facts.ControlPlaneNode{Labels: n.Metadata.Labels, ProviderID: n.Spec.ProviderID})
			}
		}
	}
	if code, raw, err := k.do("GET", "/api/v1/namespaces/kube-system/pods?labelSelector="+url.QueryEscape("component=kube-apiserver")+"&limit=1", nil, nil); err == nil && code == http.StatusOK {
		var l struct {
			Items []any `json:"items"`
		}
		if json.Unmarshal(raw, &l) == nil && len(l.Items) > 0 {
			in.APIServerVisible, in.APIServerSource = true, "pod:component=kube-apiserver"
		}
	}
	return facts.ClassifyControlPlane(in)
}

// namespaceEnforceLabel reads the live enforce label ("" when unset or
// unreadable): the engine uses a probe only for the label it evaluates.
func (k *kubeClient) namespaceEnforceLabel(ns string) string {
	code, raw, err := k.do("GET", "/api/v1/namespaces/"+url.PathEscape(ns), nil, nil)
	if err != nil || code != http.StatusOK {
		return "?unreadable"
	}
	var n struct {
		Metadata struct {
			Labels map[string]string `json:"labels"`
		} `json:"metadata"`
	}
	if json.Unmarshal(raw, &n) != nil {
		return "?unreadable"
	}
	return n.Metadata.Labels["pod-security.kubernetes.io/enforce"]
}

// dryRunPod sends one privileged Pod create with dryRun=All as the probed
// user and classifies the answer.
func (k *kubeClient) dryRunPod(p observation.AdmissionProbe, self string) map[string]any {
	spec := map[string]any{"containers": []any{map[string]any{"name": "probe", "image": "registry.k8s.io/pause:3.10",
		"securityContext": map[string]any{"privileged": true}}}}
	if p.RuntimeClass != "" {
		spec["runtimeClassName"] = p.RuntimeClass
	}
	pod := map[string]any{"apiVersion": "v1", "kind": "Pod", "spec": spec,
		"metadata": map[string]any{"generateName": "kubeseek-psa-probe-", "labels": map[string]any{"kubeseek.io/probe": "pod-security"}}}
	headers := map[string]string{}
	if p.User != self {
		headers["Impersonate-User"] = p.User
	}
	out := map[string]any{"namespace": p.Namespace, "runtime_class": p.RuntimeClass, "user": p.User, "profile": "privileged"}
	code, raw, err := k.do("POST", "/api/v1/namespaces/"+url.PathEscape(p.Namespace)+"/pods?dryRun=All&fieldManager=kubeseek-probe", pod, headers)
	if err != nil {
		out["result"], out["message"] = observation.ProbeIndeterminate, err.Error()
		return out
	}
	result, deniedBy, msg := classifyProbe(code, raw)
	out["result"], out["message"] = result, msg
	if deniedBy != "" {
		out["denied_by"] = deniedBy
	}
	return out
}

// classifyProbe reads an API answer: 2xx admitted; a Pod Security violation,
// a ValidatingAdmissionPolicy or a webhook denial is DENIED by that plugin;
// authorization failures (before admission), dry-run refusals and other
// errors are INDETERMINATE.
func classifyProbe(code int, raw []byte) (result, deniedBy, msg string) {
	if code/100 == 2 {
		return observation.ProbeAllowed, "", ""
	}
	var st struct {
		Message string `json:"message"`
		Reason  string `json:"reason"`
	}
	_ = json.Unmarshal(raw, &st)
	msg = st.Message
	if msg == "" {
		msg = strings.TrimSpace(string(raw))
	}
	switch {
	case strings.Contains(msg, "violates PodSecurity"):
		return observation.ProbeDenied, "PodSecurity", msg
	case strings.Contains(msg, "does not support dry run"):
		return observation.ProbeIndeterminate, "", msg
	case strings.Contains(msg, "ValidatingAdmissionPolicy"):
		return observation.ProbeDenied, "ValidatingAdmissionPolicy", msg
	case strings.Contains(msg, "admission webhook"):
		return observation.ProbeDenied, "AdmissionWebhook", msg
	}
	return observation.ProbeIndeterminate, "", fmt.Sprintf("HTTP %d: %s", code, msg)
}
