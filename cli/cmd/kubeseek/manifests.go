package main

import (
	"embed"
	"fmt"
	"regexp"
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

// readerFile is the temporary Pod results pull copies results through
// (deploy/README.md step 4); install does not apply it.
var readerFile = struct{ name, deploy string }{"results-reader.yaml", "run/results-reader.yaml"}

// copiedFiles are every embedded copy of deploy/.
func copiedFiles() []struct{ name, deploy string } {
	return append(append([]struct{ name, deploy string }{}, manifestFiles...), readerFile)
}

const (
	installNamespace    = "kubeseek"
	scanCronJob         = "kubeseek-scan"
	defaultSchedule     = "0 3 * * *"
	manifestImage       = "kubeseek:dev" // the image name in deploy/run/cronjob.yaml and deploy/dashboard/server.yaml
	dashboardDeployment = "kubeseek-dashboard"
	dashboardService    = "kubeseek-dashboard"
	dashboardPort       = 8080 // the Service port in deploy/dashboard/server.yaml
)

// installSpec is what install sets in the manifests.
type installSpec struct {
	image         string
	schedule      string // cron, UTC (the CronJob's timeZone)
	secrets       bool   // secrets.yaml: Secret list (in by default)
	networkPolicy bool   // networkpolicy.yaml (optional, as in deploy/README.md)
	dashboard     bool   // dashboard.yaml: the in-cluster server and dashboard
	excludeSelf   bool   // the scan and the server leave KubeSeek's own objects out
	storageClass  string // storageClassName of the volumes; "" for the cluster default
}

var (
	reImage        = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/:@-]*$`)
	reSchedule     = regexp.MustCompile(`^[0-9A-Za-z*/,?@ -]+$`)
	reStorageClass = regexp.MustCompile(`^[a-z0-9]([-a-z0-9.]*[a-z0-9])?$`)
)

func validImage(s string) bool { return len(s) <= 512 && reImage.MatchString(s) }

// validStorageClass: a StorageClass name is a DNS subdomain.
func validStorageClass(s string) bool { return len(s) <= 253 && reStorageClass.MatchString(s) }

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
		case "dashboard.yaml":
			edits = append(edits, [2]string{"image: " + manifestImage + "\n", "image: " + s.image + "\n"})
			if s.excludeSelf {
				edits = append(edits, [2]string{"            - --collect\n", "            - --collect\n            - --collect-arg=--exclude-self\n"})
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
