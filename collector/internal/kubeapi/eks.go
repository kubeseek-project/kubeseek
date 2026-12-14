package kubeapi

import (
	"net/url"
	"path"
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
		cmd := execCommandName(ex.Command)
		isAWS := cmd == "aws"
		isAuth := cmd == "aws-iam-authenticator"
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
			// Arguments beat the environment; within exec.env AWS_PROFILE beats
			// AWS_DEFAULT_PROFILE and AWS_REGION beats AWS_DEFAULT_REGION
			// whatever their order (a repeated name: the last one is used).
			env := map[string]string{}
			for _, ev := range ex.Env {
				switch ev.Name {
				case "AWS_PROFILE", "AWS_DEFAULT_PROFILE", "AWS_REGION", "AWS_DEFAULT_REGION":
					env[ev.Name] = ev.Value
				}
			}
			if h.Profile == "" {
				h.Profile = firstNonEmpty(env["AWS_PROFILE"], env["AWS_DEFAULT_PROFILE"])
			}
			if h.Region == "" {
				h.Region = firstNonEmpty(env["AWS_REGION"], env["AWS_DEFAULT_REGION"])
			}
		}
	}
	if h.Region == "" {
		h.Region = eksRegionFromServer(server)
	}
	return h
}

// execCommandName is the lower-case base name of a kubeconfig exec command
// without a Windows executable extension (.exe, .cmd, .bat), so that
// `C:\Program Files\Amazon\AWSCLIV2\aws.exe` or `aws.cmd` read as "aws".
func execCommandName(command string) string {
	name := strings.ToLower(path.Base(strings.ReplaceAll(strings.TrimSpace(command), "\\", "/")))
	for _, ext := range []string{".exe", ".cmd", ".bat"} {
		if strings.HasSuffix(name, ext) {
			return strings.TrimSuffix(name, ext)
		}
	}
	return name
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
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
