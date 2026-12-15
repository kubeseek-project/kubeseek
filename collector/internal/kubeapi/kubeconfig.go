// Package kubeapi is a read-only Kubernetes API client for the collector.
//
// It reads a kubeconfig context, or a Pod's own service account when it
// runs in a Pod without a kubeconfig, and issues GET requests only. It never
// follows redirects, refuses a kubeconfig that disables server certificate
// verification unless the caller allows it explicitly, and keeps
// credentials in memory only (they are never written to output or logs).
// Supported credentials: bearer token, token file, client certificate and
// client-go exec credential plugins (EKS, GKE, AKS kubelogin and others).
// Exec credentials are refreshed when they expire or are rejected; a token
// file (a service account token included) is read again when the server
// rejects the token, since the kubelet rotates projected tokens.
package kubeapi

import (
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"go.yaml.in/yaml/v3"
)

// kubeconfig is the subset of the kubeconfig file format the client reads.
type kubeconfig struct {
	CurrentContext string `yaml:"current-context"`
	Clusters       []struct {
		Name    string      `yaml:"name"`
		Cluster clusterInfo `yaml:"cluster"`
	} `yaml:"clusters"`
	Users []struct {
		Name string   `yaml:"name"`
		User userInfo `yaml:"user"`
	} `yaml:"users"`
	Contexts []struct {
		Name    string `yaml:"name"`
		Context struct {
			Cluster   string `yaml:"cluster"`
			User      string `yaml:"user"`
			Namespace string `yaml:"namespace"`
		} `yaml:"context"`
	} `yaml:"contexts"`
}

type clusterInfo struct {
	Server                   string `yaml:"server"`
	CertificateAuthority     string `yaml:"certificate-authority"`
	CertificateAuthorityData string `yaml:"certificate-authority-data"`
	InsecureSkipTLSVerify    bool   `yaml:"insecure-skip-tls-verify"`
	TLSServerName            string `yaml:"tls-server-name"`
	ProxyURL                 string `yaml:"proxy-url"`
}

type userInfo struct {
	Token                 string         `yaml:"token"`
	TokenFile             string         `yaml:"tokenFile"`
	ClientCertificate     string         `yaml:"client-certificate"`
	ClientCertificateData string         `yaml:"client-certificate-data"`
	ClientKey             string         `yaml:"client-key"`
	ClientKeyData         string         `yaml:"client-key-data"`
	Exec                  *execConfig    `yaml:"exec"`
	AuthProvider          map[string]any `yaml:"auth-provider"`
	Username              string         `yaml:"username"`
	Password              string         `yaml:"password"`
}

type execConfig struct {
	APIVersion string   `yaml:"apiVersion"`
	Command    string   `yaml:"command"`
	Args       []string `yaml:"args"`
	Env        []struct {
		Name  string `yaml:"name"`
		Value string `yaml:"value"`
	} `yaml:"env"`
	ProvideClusterInfo bool   `yaml:"provideClusterInfo"`
	InteractiveMode    string `yaml:"interactiveMode"`
}

// resolved is one kubeconfig context with file references read.
type resolved struct {
	context string
	// namespace is the context's default namespace ("" when it names none;
	// the service account's own namespace in a Pod)
	namespace string
	cluster   clusterInfo
	caPEM     []byte
	user      userInfo
	certPEM   []byte
	keyPEM    []byte
	token     string
	// tokenFile is read again when the server rejects token
	tokenFile string
}

// resolve picks the credentials in controller-runtime's order: the
// --kubeconfig file, the KUBECONFIG list, the Pod's own service account,
// then ~/.kube/config.
func resolve(o Options) (*resolved, error) {
	getenv, dir := o.getenv, o.serviceAccountDir
	if getenv == nil {
		getenv = os.Getenv
	}
	if dir == "" {
		dir = serviceAccountDir
	}
	if o.Kubeconfig == "" && len(envKubeconfigs(getenv)) == 0 {
		r, ok, err := inCluster(getenv, dir)
		if ok {
			if err != nil {
				return nil, err
			}
			if o.Context != "" {
				return nil, errors.New("in-cluster: --context names a kubeconfig context; in a Pod pass --kubeconfig or KUBECONFIG with it")
			}
			return r, nil
		}
	}
	return loadContext(o.Kubeconfig, o.Context, getenv)
}

// envKubeconfigs returns the non-empty entries of KUBECONFIG.
func envKubeconfigs(getenv func(string) string) []string {
	var out []string
	for _, p := range filepath.SplitList(getenv("KUBECONFIG")) {
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

// kubeconfigFiles returns the files to search: the explicit path, else the
// KUBECONFIG list, else ~/.kube/config.
func kubeconfigFiles(path string, getenv func(string) string) []string {
	if path != "" {
		return []string{path}
	}
	if out := envKubeconfigs(getenv); len(out) > 0 {
		return out
	}
	home, _ := os.UserHomeDir()
	return []string{filepath.Join(home, ".kube", "config")}
}

// loadContext finds the context in the kubeconfig files (the first file
// that defines it, or the first file's current-context when name is empty)
// and resolves the cluster and user it names in the same file. Entries are
// not merged across files.
func loadContext(path, name string, getenv func(string) string) (*resolved, error) {
	files := kubeconfigFiles(path, getenv)
	var lastErr error
	for i, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			if path != "" || len(files) == 1 {
				return nil, fmt.Errorf("kubeconfig: %v", err)
			}
			lastErr = err
			continue
		}
		var kc kubeconfig
		if err := yaml.Unmarshal(raw, &kc); err != nil {
			return nil, fmt.Errorf("kubeconfig %s: %v", f, err)
		}
		want := name
		if want == "" {
			if i > 0 || kc.CurrentContext == "" {
				continue
			}
			want = kc.CurrentContext
		}
		for _, c := range kc.Contexts {
			if c.Name == want {
				r, err := resolveIn(&kc, f, want, c.Context.Cluster, c.Context.User)
				if r != nil {
					r.namespace = c.Context.Namespace
				}
				return r, err
			}
		}
	}
	if lastErr != nil {
		return nil, fmt.Errorf("kubeconfig: %v", lastErr)
	}
	if name == "" {
		return nil, errors.New("kubeconfig: no current-context; pass --context")
	}
	return nil, fmt.Errorf("kubeconfig: context %q not found", name)
}

func resolveIn(kc *kubeconfig, file, ctxName, clusterName, userName string) (*resolved, error) {
	base := filepath.Dir(file)
	refPath := func(p string) string {
		if !filepath.IsAbs(p) {
			p = filepath.Join(base, p)
		}
		return p
	}
	readRef := func(what, p string) ([]byte, error) {
		b, err := os.ReadFile(refPath(p))
		if err != nil {
			return nil, fmt.Errorf("kubeconfig: %s: %v", what, err)
		}
		return b, nil
	}
	decode := func(what, s string) ([]byte, error) {
		b, err := base64.StdEncoding.DecodeString(s)
		if err != nil {
			return nil, fmt.Errorf("kubeconfig: %s: %v", what, err)
		}
		return b, nil
	}
	r := &resolved{context: ctxName}
	found := false
	for _, c := range kc.Clusters {
		if c.Name != clusterName {
			continue
		}
		found = true
		r.cluster = c.Cluster
		var err error
		switch {
		case c.Cluster.CertificateAuthorityData != "":
			r.caPEM, err = decode("certificate-authority-data", c.Cluster.CertificateAuthorityData)
		case c.Cluster.CertificateAuthority != "":
			r.caPEM, err = readRef("certificate-authority", c.Cluster.CertificateAuthority)
		}
		if err != nil {
			return nil, err
		}
	}
	if !found || r.cluster.Server == "" {
		return nil, fmt.Errorf("kubeconfig: cluster %q of context %q not found", clusterName, ctxName)
	}
	for _, u := range kc.Users {
		if u.Name != userName {
			continue
		}
		r.user = u.User
		if u.User.AuthProvider != nil || u.User.Username != "" || u.User.Password != "" {
			return nil, errors.New("kubeconfig: auth-provider and basic authentication are not supported; use a token, client certificate or exec plugin")
		}
		var err error
		switch {
		case u.User.Token != "":
			r.token = u.User.Token
		case u.User.TokenFile != "":
			var b []byte
			if b, err = readRef("tokenFile", u.User.TokenFile); err == nil {
				r.token, r.tokenFile = strings.TrimSpace(string(b)), refPath(u.User.TokenFile)
			}
		}
		if err != nil {
			return nil, err
		}
		switch {
		case u.User.ClientCertificateData != "":
			r.certPEM, err = decode("client-certificate-data", u.User.ClientCertificateData)
		case u.User.ClientCertificate != "":
			r.certPEM, err = readRef("client-certificate", u.User.ClientCertificate)
		}
		if err != nil {
			return nil, err
		}
		switch {
		case u.User.ClientKeyData != "":
			r.keyPEM, err = decode("client-key-data", u.User.ClientKeyData)
		case u.User.ClientKey != "":
			r.keyPEM, err = readRef("client-key", u.User.ClientKey)
		}
		if err != nil {
			return nil, err
		}
	}
	return r, nil
}
