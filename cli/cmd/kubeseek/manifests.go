package main

import (
	"embed"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// The install manifests are copies of deploy/ (a Go module cannot embed
// files outside itself). TestManifestCopies fails when they drift apart;
// KUBESEEK_UPDATE_MANIFESTS=1 go test -run TestManifestCopies copies them
// again. install changes only the values of installSpec in them.

//go:embed manifests/*.yaml
var manifestFS embed.FS

// manifestFiles are the embedded files in apply order (the Namespace
// first) and their place under deploy/.
var manifestFiles = []struct{ name, deploy string }{
	{"rbac.yaml", "rbac/base/rbac.yaml"},
	{"secrets.yaml", "rbac/base/secrets.yaml"},
	{"results-pvc.yaml", "run/results-pvc.yaml"},
	{"networkpolicy.yaml", "run/networkpolicy.yaml"},
	{"cronjob.yaml", "run/cronjob.yaml"},
	{"dashboard.yaml", "dashboard/server.yaml"},
}

// agentlessFiles are deploy/rbac/agentless/: the reader service account and
// the group ClusterRoleBindings (which bind it too).
var agentlessFiles = []struct{ name, deploy string }{
	{"reader.yaml", "rbac/agentless/reader.yaml"},
	{"rbac-group.yaml", "rbac/agentless/rbac-group.yaml"},
	{"secrets-group.yaml", "rbac/agentless/secrets-group.yaml"},
}

// readerFile is the temporary Pod results pull copies results through
// (deploy/README.md step 4); install does not apply it.
var readerFile = struct{ name, deploy string }{"results-reader.yaml", "run/results-reader.yaml"}

// copiedFiles are every embedded copy of deploy/.
func copiedFiles() []struct{ name, deploy string } {
	out := append([]struct{ name, deploy string }{}, manifestFiles...)
	out = append(out, agentlessFiles...)
	return append(out, readerFile)
}

const (
	installNamespace    = "kubeseek"
	scanCronJob         = "kubeseek-scan"
	defaultSchedule     = "0 3 * * *"
	defaultGroup        = "kubeseek-readers"
	readGroupBinding    = "kubeseek-read-group"
	secretsGroupBinding = "kubeseek-secrets-list-group"
	readerSA            = "kubeseek-reader" // the service account of the agentless install (reader.yaml)
	manifestImage       = "kubeseek:dev"    // the image name in deploy/run/cronjob.yaml and deploy/dashboard/server.yaml
	dashboardDeployment = "kubeseek-dashboard"
	dashboardService    = "kubeseek-dashboard"
	dashboardPort       = 8080 // the Service port in deploy/dashboard/server.yaml
)

// installSpec is what install sets in the manifests.
type installSpec struct {
	agentless     bool   // RBAC ClusterRoles, the reader service account and the bindings only (no workloads)
	group         string // Group subject name for --agentless (default kubeseek-readers)
	image         string
	schedule      string            // cron, UTC (the CronJob's timeZone)
	secrets       bool              // secrets.yaml: Secret list (in by default)
	networkPolicy bool              // networkpolicy.yaml (optional, as in deploy/README.md)
	dashboard     bool              // dashboard.yaml: the in-cluster server and dashboard
	excludeSelf   bool              // the scan and the server leave KubeSeek's own objects out
	storageClass  string            // storageClassName of the volumes; "" for the cluster default
	nodeSelector  map[string]string // nodeSelector for scan CronJob and dashboard Deployment
}

var (
	reImage        = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/:@-]*$`)
	reSchedule     = regexp.MustCompile(`^[0-9A-Za-z*/,?@ -]+$`)
	reStorageClass = regexp.MustCompile(`^[a-z0-9]([-a-z0-9.]*[a-z0-9])?$`)
	reGroup        = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:@/-]*$`)
	reLabelPart    = regexp.MustCompile(`^[A-Za-z0-9]([-A-Za-z0-9_.]*[A-Za-z0-9])?$`)
	// EKS CreateAccessEntry rejects kubernetesGroups starting with these prefixes.
	reservedGroupPrefixes = []string{"system:", "eks:", "aws:", "amazon:", "iam:"}
)

func validImage(s string) bool { return len(s) <= 512 && reImage.MatchString(s) }

// validStorageClass: a StorageClass name is a DNS subdomain.
func validStorageClass(s string) bool { return len(s) <= 253 && reStorageClass.MatchString(s) }

// validGroup validates a Kubernetes Group name for --agentless and returns the
// matched reserved prefix when it violates EKS access entry restrictions.
func validGroup(s string) (bool, string) {
	if s == "" || len(s) > 253 || !reGroup.MatchString(s) {
		return false, ""
	}
	lower := strings.ToLower(s)
	for _, p := range reservedGroupPrefixes {
		if strings.HasPrefix(lower, p) {
			return false, p
		}
	}
	return true, ""
}

// validLabelKey checks a Kubernetes label key ([DNS-subdomain/]name).
func validLabelKey(k string) bool {
	if k == "" {
		return false
	}
	name := k
	if prefix, rest, hasSlash := strings.Cut(k, "/"); hasSlash {
		if strings.Contains(rest, "/") || !validStorageClass(prefix) {
			return false
		}
		name = rest
	}
	return len(name) >= 1 && len(name) <= 63 && reLabelPart.MatchString(name)
}

// validLabelValue checks a Kubernetes label value (empty or valid name).
func validLabelValue(v string) bool {
	return v == "" || (len(v) <= 63 && reLabelPart.MatchString(v))
}

// parseNodeSelectors parses KEY=VALUE entries into a validated map.
func parseNodeSelectors(entries []string) (map[string]string, string, bool) {
	if len(entries) == 0 {
		return nil, "", true
	}
	out := make(map[string]string, len(entries))
	for _, e := range entries {
		k, v, ok := strings.Cut(e, "=")
		if !ok || !validLabelKey(k) || !validLabelValue(v) {
			return nil, e, false
		}
		out[k] = v
	}
	return out, "", true
}

func formatNodeSelectorPairs(ns map[string]string) string {
	keys := make([]string, 0, len(ns))
	for k := range ns {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = k + "=" + ns[k]
	}
	return strings.Join(parts, ", ")
}

func formatNodeSelectorYAML(ns map[string]string, indent string) string {
	keys := make([]string, 0, len(ns))
	for k := range ns {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteString(indent + "nodeSelector:\n")
	for _, k := range keys {
		fmt.Fprintf(&b, "%s  %s: %q\n", indent, k, ns[k])
	}
	return b.String()
}

// validSchedule accepts five cron fields or a macro (@daily); the API server
// checks the rest.
func validSchedule(s string) bool {
	if !reSchedule.MatchString(s) {
		return false
	}
	if strings.HasPrefix(s, "@") {
		return len(strings.Fields(s)) == 1
	}
	return len(strings.Fields(s)) == 5 && !strings.Contains(s, "@")
}

func manifest(name string) (string, error) {
	b, err := manifestFS.ReadFile("manifests/" + name)
	return strings.ReplaceAll(string(b), "\r\n", "\n"), err
}

// renderManifests is the YAML install applies (and --dry-run prints).
func renderManifests(s installSpec) (string, error) {
	if s.agentless {
		return renderAgentlessManifests(s)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# KubeSeek install, made by kubeseek %s install (image %s).\n", version, s.image)
	for i, f := range manifestFiles {
		switch {
		case f.name == "secrets.yaml" && !s.secrets, f.name == "networkpolicy.yaml" && !s.networkPolicy,
			f.name == "dashboard.yaml" && !s.dashboard:
			continue
		}
		y, err := manifest(f.name)
		if err != nil {
			return "", err
		}
		var edits [][2]string
		switch f.name {
		case "cronjob.yaml":
			edits = append(edits, [2]string{"image: " + manifestImage + "\n", "image: " + s.image + "\n"},
				[2]string{`schedule: "` + defaultSchedule + `"`, `schedule: "` + s.schedule + `"`})
			if s.excludeSelf {
				edits = append(edits, [2]string{`args: ["scan", "--html"]`, `args: ["scan", "--html", "--exclude-self"]`})
			}
			if len(s.nodeSelector) > 0 {
				edits = append(edits, [2]string{"          serviceAccountName: kubeseek\n", "          serviceAccountName: kubeseek\n" + formatNodeSelectorYAML(s.nodeSelector, "          ")})
			}
		case "dashboard.yaml":
			edits = append(edits, [2]string{"image: " + manifestImage + "\n", "image: " + s.image + "\n"})
			if s.excludeSelf {
				edits = append(edits, [2]string{"            - --collect\n", "            - --collect\n            - --collect-arg=--exclude-self\n"})
			}
			if len(s.nodeSelector) > 0 {
				edits = append(edits, [2]string{"      serviceAccountName: kubeseek\n", "      serviceAccountName: kubeseek\n" + formatNodeSelectorYAML(s.nodeSelector, "      ")})
			}
		}
		if s.storageClass != "" && (f.name == "results-pvc.yaml" || f.name == "dashboard.yaml") {
			edits = append(edits, [2]string{"spec:\n  accessModes:", "spec:\n  storageClassName: " + s.storageClass + "\n  accessModes:"})
		}
		for _, e := range edits {
			if y, err = replaceOnce(y, e[0], e[1]); err != nil {
				return "", err
			}
		}
		if i > 0 {
			b.WriteString("---\n")
		}
		b.WriteString(y)
		if !strings.HasSuffix(y, "\n") {
			b.WriteString("\n")
		}
	}
	return b.String(), nil
}

func replaceOnce(s, old, new string) (string, error) {
	if n := strings.Count(s, old); n != 1 {
		return "", fmt.Errorf("install manifests: %q found %d times (want 1)", old, n)
	}
	return strings.Replace(s, old, new, 1), nil
}

// renderAgentlessManifests renders the reader service account (and its
// namespace), the shared ClusterRoles from deploy/rbac/base and the
// ClusterRoleBindings from deploy/rbac/agentless, which bind the group and
// the service account.
func renderAgentlessManifests(s installSpec) (string, error) {
	group := s.group
	if group == "" {
		group = defaultGroup
	}
	type pair struct{ base, binding string }
	pairs := []pair{{"rbac.yaml", "rbac-group.yaml"}}
	if s.secrets {
		pairs = append(pairs, pair{"secrets.yaml", "secrets-group.yaml"})
	}
	reader, err := manifest("reader.yaml")
	if err != nil {
		return "", err
	}
	docs := []string{reader}
	for _, p := range pairs {
		base, err := manifest(p.base)
		if err != nil {
			return "", err
		}
		role, err := clusterRoleDoc(base)
		if err != nil {
			return "", fmt.Errorf("%s: %w", p.base, err)
		}
		bind, err := manifest(p.binding)
		if err != nil {
			return "", err
		}
		bind, err = replaceOnce(bind, "    name: "+defaultGroup+"\n", "    name: "+group+"\n")
		if err != nil {
			return "", fmt.Errorf("%s: %w", p.binding, err)
		}
		docs = append(docs, role, bind)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# KubeSeek agentless install, made by kubeseek %s install (group %s).\n", version, group)
	for i, d := range docs {
		if i > 0 {
			b.WriteString("---\n")
		}
		b.WriteString(d)
		if !strings.HasSuffix(d, "\n") {
			b.WriteString("\n")
		}
	}
	return b.String(), nil
}

// clusterRoleDoc extracts the single ClusterRole YAML document from a
// multi-document manifest so agentless install shares the exact rules of base.
func clusterRoleDoc(y string) (string, error) {
	var found []string
	var cur []string
	flush := func() {
		doc := strings.TrimLeft(strings.Join(cur, "\n"), "\n")
		cur = nil
		if doc == "" {
			return
		}
		for _, l := range strings.Split(doc, "\n") {
			if l == "kind: ClusterRole" {
				found = append(found, strings.TrimRight(doc, "\n")+"\n")
				return
			}
		}
	}
	for _, l := range strings.Split(y, "\n") {
		if l == "---" {
			flush()
			continue
		}
		cur = append(cur, l)
	}
	flush()
	if len(found) != 1 {
		return "", fmt.Errorf("expected 1 ClusterRole document, found %d", len(found))
	}
	return found[0], nil
}

// resource is one object of the rendered YAML.
type resource struct{ kind, name, namespace string }

// resources lists the objects of the YAML: each document's top-level kind
// and metadata name and namespace (the manifests are plain block YAML).
func resources(yaml string) []resource {
	var out []resource
	var r resource
	inMeta := false
	flush := func() {
		if r.kind != "" {
			out = append(out, r)
		}
		r, inMeta = resource{}, false
	}
	for _, l := range strings.Split(yaml, "\n") {
		switch {
		case l == "---":
			flush()
		case strings.HasPrefix(l, "kind: "):
			r.kind = strings.TrimSpace(strings.TrimPrefix(l, "kind: "))
		case l == "metadata:":
			inMeta = true
		case l != "" && l[0] != ' ' && l[0] != '#':
			inMeta = false
		case inMeta && strings.HasPrefix(l, "  name: "):
			r.name = strings.TrimSpace(strings.TrimPrefix(l, "  name: "))
		case inMeta && strings.HasPrefix(l, "  namespace: "):
			r.namespace = strings.TrimSpace(strings.TrimPrefix(l, "  namespace: "))
		}
	}
	flush()
	return out
}
