package kubeapi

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
	"strings"
	"sync"
	"time"
)

// Options configure a Client.
type Options struct {
	// Kubeconfig is the kubeconfig file; "" uses KUBECONFIG, else the Pod's
	// own service account in a Pod, else ~/.kube/config.
	Kubeconfig string
	Context    string        // context name; "" uses current-context
	Timeout    time.Duration // per request; 0 means 60s
	// AllowInsecureTLS permits a kubeconfig cluster entry that sets
	// insecure-skip-tls-verify. Without it such a context is refused.
	AllowInsecureTLS bool
	// MaxResponseBytes bounds one response body; 0 means 128 MiB.
	MaxResponseBytes int64

	// tests replace the environment and the service account mount
	getenv            func(string) string // nil: os.Getenv
	serviceAccountDir string              // "": the kubelet's mount path
}

// StatusError is a non-200 API response. The body is not kept: it may echo
// request data.
type StatusError struct {
	Code   int
	Reason string // Status.reason when the server sent one
}

func (e *StatusError) Error() string {
	if e.Reason != "" {
		return fmt.Sprintf("http_%d_%s", e.Code, strings.ToLower(e.Reason))
	}
	return fmt.Sprintf("http_%d", e.Code)
}

// Client issues GET requests to one API server.
type Client struct {
	context   string
	namespace string // the context's default namespace
	server    string
	http      *http.Client
	timeout   time.Duration
	maxBytes  int64
	cluster   clusterInfo
	caPEM     []byte
	cred      Credential // what the credential says of itself

	mu         sync.Mutex
	token      string
	tokenFile  string // read again when token is rejected
	execCfg    *execConfig
	execExpiry time.Time // zero: the plugin gave no expiry
	execCert   *tls.Certificate
	staticCert *tls.Certificate
}

// Namespace is the context's default namespace, or the service account's
// own in a Pod; "" when there is none.
func (c *Client) Namespace() string {
	if c == nil {
		return ""
	}
	return c.namespace
}

// New builds a client for the kubeconfig context, or for the Pod's own
// service account (see resolve for the order).
func New(o Options) (*Client, error) {
	r, err := resolve(o)
	if err != nil {
		return nil, err
	}
	u, err := url.Parse(r.cluster.Server)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return nil, fmt.Errorf("kubeconfig: server of context %q is not an http(s) URL", r.context)
	}
	if u.Scheme == "http" && !isLoopback(u.Hostname()) {
		return nil, errors.New("kubeconfig: plain http is accepted only for a loopback server")
	}
	if r.cluster.InsecureSkipTLSVerify && !o.AllowInsecureTLS {
		return nil, errors.New("kubeconfig: insecure-skip-tls-verify is set; refusing to send credentials without server verification (pass --allow-insecure-tls to override)")
	}
	c := &Client{
		context: r.context, namespace: r.namespace, server: strings.TrimRight(r.cluster.Server, "/"), timeout: o.Timeout, maxBytes: o.MaxResponseBytes,
		cluster: r.cluster, caPEM: r.caPEM, cred: describeCredential(r), token: r.token, tokenFile: r.tokenFile, execCfg: r.user.Exec,
	}
	if c.timeout <= 0 {
		c.timeout = 60 * time.Second
	}
	if c.maxBytes <= 0 {
		c.maxBytes = 128 << 20
	}
	if c.execCfg != nil && c.execCfg.InteractiveMode == "Always" {
		return nil, errors.New("kubeconfig: the exec plugin requires interactive login; log in first or use a non-interactive credential")
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: r.cluster.TLSServerName,
		InsecureSkipVerify: r.cluster.InsecureSkipTLSVerify}
	if len(r.caPEM) > 0 {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(r.caPEM) {
			return nil, errors.New("kubeconfig: certificate authority holds no PEM certificate")
		}
		tlsCfg.RootCAs = pool
	}
	if len(r.certPEM) > 0 || len(r.keyPEM) > 0 {
		cert, err := tls.X509KeyPair(r.certPEM, r.keyPEM)
		if err != nil {
			return nil, fmt.Errorf("kubeconfig: client certificate: %v", err)
		}
		c.staticCert = &cert
	}
	tlsCfg.GetClientCertificate = c.clientCertificate
	proxy := http.ProxyFromEnvironment
	if r.cluster.ProxyURL != "" {
		pu, err := url.Parse(r.cluster.ProxyURL)
		if err != nil || pu.Host == "" {
			return nil, errors.New("kubeconfig: proxy-url is not a URL")
		}
		proxy = http.ProxyURL(pu)
	}
	c.http = &http.Client{
		Transport: &http.Transport{TLSClientConfig: tlsCfg, Proxy: proxy, ForceAttemptHTTP2: true,
			MaxIdleConnsPerHost: 4, IdleConnTimeout: 90 * time.Second},
		// a redirect could carry the credential elsewhere: never follow one
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return c, nil
}

// Target is the kubeconfig context ("in-cluster" for the Pod's own service
// account) and the API server the client talks to, for showing the user
// which cluster is read.
func (c *Client) Target() (context, server string) { return c.context, c.server }

func isLoopback(host string) bool {
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}

func (c *Client) clientCertificate(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.execCert != nil {
		return c.execCert, nil
	}
	if c.staticCert != nil {
		return c.staticCert, nil
	}
	return &tls.Certificate{}, nil
}

// Get reads path (an absolute API path with an optional query) and returns
// the body of a 200 response. accept "" means application/json.
func (c *Client) Get(ctx context.Context, path, accept string) ([]byte, error) {
	if !validPath(path) {
		return nil, fmt.Errorf("invalid_request_path")
	}
	if accept == "" {
		accept = "application/json"
	}
	for attempt := 0; ; attempt++ {
		body, err := c.get(ctx, path, accept, attempt > 0)
		var se *StatusError
		if attempt == 0 && errors.As(err, &se) && se.Code == http.StatusUnauthorized && (c.execCfg != nil || c.tokenFile != "") {
			continue // the credential was rejected: refresh it once
		}
		return body, err
	}
}

func validPath(p string) bool {
	if !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") || strings.ContainsAny(p, "#\\\r\n ") {
		return false
	}
	pathPart, _, _ := strings.Cut(p, "?")
	for _, seg := range strings.Split(pathPart, "/") {
		if seg == ".." || seg == "." {
			return false
		}
	}
	return true
}

func (c *Client) get(ctx context.Context, path, accept string, forceRefresh bool) ([]byte, error) {
	token, err := c.credential(ctx, forceRefresh)
	if err != nil {
		return nil, err
	}
	rctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(rctx, http.MethodGet, c.server+path, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", accept)
	req.Header.Set("User-Agent", "kubeseek-collector")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		// url.Error repeats the URL; keep only the cause
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return nil, fmt.Errorf("request_failed: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, c.maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("response_read_failed: %v", err)
	}
	if int64(len(body)) > c.maxBytes {
		return nil, errors.New("response_too_large")
	}
	if resp.StatusCode != http.StatusOK {
		se := &StatusError{Code: resp.StatusCode}
		var st struct {
			Kind   string `json:"kind"`
			Reason string `json:"reason"`
		}
		if json.Unmarshal(body, &st) == nil && st.Kind == "Status" {
			se.Reason = st.Reason
		}
		return nil, se
	}
	return body, nil
}

// credential returns the bearer token to send, running the exec plugin
// when its credential is missing, expiring or was rejected, and reading the
// token file again when its token was rejected.
func (c *Client) credential(ctx context.Context, force bool) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.execCfg == nil {
		if force && c.tokenFile != "" {
			b, err := os.ReadFile(c.tokenFile)
			if err != nil {
				return "", fmt.Errorf("token file: %v", err)
			}
			if t := strings.TrimSpace(string(b)); t != "" {
				c.token = t
			}
		}
		return c.token, nil
	}
	fresh := c.token != "" || c.execCert != nil
	if fresh && !c.execExpiry.IsZero() && time.Until(c.execExpiry) < 30*time.Second {
		fresh = false
	}
	if fresh && !force {
		return c.token, nil
	}
	cred, err := runExecPlugin(ctx, c.execCfg, c.clusterExecInfo())
	if err != nil {
		return "", err
	}
	c.token, c.execExpiry, c.execCert = cred.token, cred.expiry, nil
	if len(cred.certPEM) > 0 {
		cert, err := tls.X509KeyPair(cred.certPEM, cred.keyPEM)
		if err != nil {
			return "", fmt.Errorf("exec plugin client certificate: %v", err)
		}
		c.execCert = &cert
	}
	if c.token == "" && c.execCert == nil {
		return "", errors.New("exec plugin returned no credential")
	}
	return c.token, nil
}

func (c *Client) clusterExecInfo() map[string]any {
	if !c.execCfg.ProvideClusterInfo {
		return nil
	}
	m := map[string]any{"server": c.cluster.Server}
	if c.cluster.TLSServerName != "" {
		m["tls-server-name"] = c.cluster.TLSServerName
	}
	if c.cluster.InsecureSkipTLSVerify {
		m["insecure-skip-tls-verify"] = true
	}
	if len(c.caPEM) > 0 {
		m["certificate-authority-data"] = base64.StdEncoding.EncodeToString(c.caPEM)
	}
	if c.cluster.ProxyURL != "" {
		m["proxy-url"] = c.cluster.ProxyURL
	}
	return m
}

type execCredential struct {
	token           string
	certPEM, keyPEM []byte
	expiry          time.Time
}

// runExecPlugin runs a client-go exec credential plugin non-interactively
// and reads its ExecCredential status. The plugin's stderr goes to ours;
// its stdout (the credential) is never echoed.
func runExecPlugin(ctx context.Context, e *execConfig, cluster map[string]any) (execCredential, error) {
	api := e.APIVersion
	if api == "" {
		api = "client.authentication.k8s.io/v1"
	}
	spec := map[string]any{"interactive": false}
	if cluster != nil {
		spec["cluster"] = cluster
	}
	info, err := json.Marshal(map[string]any{"apiVersion": api, "kind": "ExecCredential", "spec": spec})
	if err != nil {
		return execCredential{}, err
	}
	pctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(pctx, e.Command, e.Args...)
	cmd.Env = os.Environ()
	for _, kv := range e.Env {
		cmd.Env = append(cmd.Env, kv.Name+"="+kv.Value)
	}
	cmd.Env = append(cmd.Env, "KUBERNETES_EXEC_INFO="+string(info))
	cmd.Stdin = nil
	cmd.Stderr = os.Stderr
	var out bytes.Buffer
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		return execCredential{}, fmt.Errorf("exec plugin %q failed: %v", e.Command, err)
	}
	var cred struct {
		APIVersion string `json:"apiVersion"`
		Kind       string `json:"kind"`
		Status     *struct {
			Token                 string `json:"token"`
			ClientCertificateData string `json:"clientCertificateData"`
			ClientKeyData         string `json:"clientKeyData"`
			ExpirationTimestamp   string `json:"expirationTimestamp"`
		} `json:"status"`
	}
	if err := json.Unmarshal(out.Bytes(), &cred); err != nil || cred.Kind != "ExecCredential" || cred.Status == nil {
		return execCredential{}, fmt.Errorf("exec plugin %q returned no ExecCredential", e.Command)
	}
	r := execCredential{token: cred.Status.Token}
	if cred.Status.ClientCertificateData != "" {
		r.certPEM, r.keyPEM = []byte(cred.Status.ClientCertificateData), []byte(cred.Status.ClientKeyData)
	}
	if ts := cred.Status.ExpirationTimestamp; ts != "" {
		t, err := time.Parse(time.RFC3339, ts)
		if err != nil {
			return execCredential{}, fmt.Errorf("exec plugin %q: invalid expirationTimestamp", e.Command)
		}
		r.expiry = t
	}
	return r, nil
}
