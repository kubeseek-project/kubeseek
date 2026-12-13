package kubeapi

import (
	"net/url"
	"path/filepath"
	"strings"
)

// EKSHint carries AWS EKS connection metadata inferred from a kubeconfig
// context's exec plugin and cluster server URL. Credentials are never included.
type EKSHint struct {
	Context     string `json:"context,omitempty"`
	Server      string `json:"server,omitempty"`
	InCluster   bool   `json:"in_cluster,omitempty"`
	ClusterName string `json:"aws_cluster,omitempty"`
	Region      string `json:"aws_region,omitempty"`
	Profile     string `json:"aws_profile,omitempty"`
}

// EKSHint returns EKS hints extracted from this client's resolved context.
func (c *Client) EKSHint() EKSHint {
	if c == nil {
		return EKSHint{}
	}
	return extractEKSHint(c.context, c.server, c.execCfg)
}

// ResolveEKSHint resolves the kubeconfig (or in-cluster) context and extracts
// EKS hints without building an HTTP client or executing any plugin.
func ResolveEKSHint(o Options) (EKSHint, error) {
	r, err := resolve(o)
	if err != nil {
		return EKSHint{}, err
	}
	return extractEKSHint(r.context, strings.TrimRight(r.cluster.Server, "/"), r.user.Exec), nil
}

func extractEKSHint(ctxName, server string, ex *execConfig) EKSHint {
	h := EKSHint{
		Context:   ctxName,
		Server:    server,
		InCluster: ctxName == inClusterContext,
	}
	if h.InCluster {
		return h
	}
	if ex != nil {
		cmd := strings.ToLower(filepath.Base(strings.ReplaceAll(ex.Command, "\\", "/")))
		isAWS := cmd == "aws" || cmd == "aws.exe"
		isAuth := cmd == "aws-iam-authenticator" || cmd == "aws-iam-authenticator.exe"
		if isAWS || isAuth {
			for i := 0; i < len(ex.Args); i++ {
				arg := ex.Args[i]
				next := func() string {
					if i+1 < len(ex.Args) {
						i++
						return ex.Args[i]
					}
					return ""
				}
				switch {
				case arg == "--cluster-name":
					h.ClusterName = next()
				case strings.HasPrefix(arg, "--cluster-name="):
					h.ClusterName = strings.TrimPrefix(arg, "--cluster-name=")
				case isAuth && (arg == "-i" || arg == "--cluster-id"):
					h.ClusterName = next()
				case isAuth && strings.HasPrefix(arg, "--cluster-id="):
					h.ClusterName = strings.TrimPrefix(arg, "--cluster-id=")
				case arg == "--region":
					h.Region = next()
				case strings.HasPrefix(arg, "--region="):
					h.Region = strings.TrimPrefix(arg, "--region=")
				case arg == "--profile":
					h.Profile = next()
				case strings.HasPrefix(arg, "--profile="):
					h.Profile = strings.TrimPrefix(arg, "--profile=")
				}
			}
			for _, ev := range ex.Env {
				switch ev.Name {
				case "AWS_PROFILE":
					if h.Profile == "" && ev.Value != "" {
						h.Profile = ev.Value
					}
				case "AWS_DEFAULT_PROFILE":
					if h.Profile == "" && ev.Value != "" {
						h.Profile = ev.Value
					}
				case "AWS_REGION":
					if h.Region == "" && ev.Value != "" {
						h.Region = ev.Value
					}
				case "AWS_DEFAULT_REGION":
					if h.Region == "" && ev.Value != "" {
						h.Region = ev.Value
					}
				}
			}
		}
	}
	if h.Region == "" {
		h.Region = eksRegionFromServer(server)
	}
	return h
}

// eksRegionFromServer extracts the AWS region from standard EKS endpoint hosts
// such as <id>.<hash>.<region>.eks.amazonaws.com(.cn).
func eksRegionFromServer(server string) string {
	u, err := url.Parse(server)
	if err != nil {
		return ""
	}
	host := strings.ToLower(u.Hostname())
	for _, suffix := range []string{".eks.amazonaws.com", ".eks.amazonaws.com.cn"} {
		if strings.HasSuffix(host, suffix) {
			prefix := strings.TrimSuffix(host, suffix)
			parts := strings.Split(prefix, ".")
			if len(parts) > 0 && parts[len(parts)-1] != "" {
				return parts[len(parts)-1]
			}
		}
	}
	return ""
}
