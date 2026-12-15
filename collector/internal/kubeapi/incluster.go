package kubeapi

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strings"
)

// inClusterContext is the context name reported for a Pod's own service
// account (kubeseek-collector target prints it).
const inClusterContext = "in-cluster"

// serviceAccountDir is where the kubelet mounts a Pod's service account
// token and the cluster CA.
const serviceAccountDir = "/var/run/secrets/kubernetes.io/serviceaccount"

// inCluster resolves the Pod's own service account the way client-go's
// InClusterConfig does: KUBERNETES_SERVICE_HOST and KUBERNETES_SERVICE_PORT
// name the API server and dir holds token and ca.crt. ok is false outside a
// Pod (either variable empty or no token file); a Pod whose token or CA
// cannot be read is an error, so the token is never sent unverified.
func inCluster(getenv func(string) string, dir string) (r *resolved, ok bool, err error) {
	host, port := getenv("KUBERNETES_SERVICE_HOST"), getenv("KUBERNETES_SERVICE_PORT")
	if host == "" || port == "" {
		return nil, false, nil
	}
	tokenPath := filepath.Join(dir, "token")
	b, err := os.ReadFile(tokenPath)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, true, fmt.Errorf("in-cluster: service account token: %v", err)
	}
	token := strings.TrimSpace(string(b))
	if token == "" {
		return nil, true, errors.New("in-cluster: service account token is empty")
	}
	ca, err := os.ReadFile(filepath.Join(dir, "ca.crt"))
	if err != nil {
		return nil, true, fmt.Errorf("in-cluster: service account CA: %v", err)
	}
	r = &resolved{context: inClusterContext, caPEM: ca, token: token, tokenFile: tokenPath}
	if ns, err := os.ReadFile(filepath.Join(dir, "namespace")); err == nil {
		r.namespace = strings.TrimSpace(string(ns))
	}
	// JoinHostPort brackets an IPv6 service address
	r.cluster.Server = "https://" + net.JoinHostPort(host, port)
	return r, true, nil
}
