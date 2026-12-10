package facts

import (
	"sort"
	"strings"

	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

// PSAConfig is the PodSecurity admission plugin configuration of the API
// server (PodSecurityConfiguration, pod-security.admission.config.k8s.io):
// the level and version an unlabelled namespace gets, and the exemptions.
type PSAConfig struct {
	DefaultEnforce, DefaultVersion  string
	Usernames, Namespaces, Runtimes []string
}

// PodSecurityConfiguration reads the PodSecurity
// configuration from cluster.admission_configuration: one row per API
// server with the --admission-control-config-file content (and the files
// its plugins reference). ok is false when any instance's content is not
// observed or the instances disagree. A file without a PodSecurity plugin
// entry, or an absent flag, is the default configuration (privileged for
// unlabelled namespaces, no exemptions).
func PodSecurityConfiguration(env *Env) (PSAConfig, bool, string) {
	def := PSAConfig{DefaultEnforce: "privileged", DefaultVersion: "latest"}
	ds, _ := get(env.Ctx.Snapshot.Doc, "datasets", "cluster.admission_configuration").(map[string]any)
	if ds == nil {
		return def, false, "dataset_not_collected"
	}
	items, _ := ds["items"].([]any)
	if len(items) == 0 {
		return def, false, "no_apiserver_observation"
	}
	var out *PSAConfig
	for _, it := range items {
		im, _ := it.(map[string]any)
		if strOf(get(im, "resolution", "status")) != "resolved" {
			return def, false, "admission_configuration_unresolved"
		}
		cfg := def
		switch strOf(get(im, "content", "state")) {
		case "ABSENT":
		case "PRESENT":
			c, ok := psaPluginConfiguration(im)
			if !ok {
				return def, false, "podsecurity_configuration_not_observed"
			}
			if c != nil {
				cfg = parsePSAConfig(c, def)
			}
		default:
			return def, false, "admission_configuration_not_observed"
		}
		if out != nil && !wire.Equal(toAny(*out), toAny(cfg)) {
			return def, false, "apiserver_instances_disagree"
		}
		cp := cfg
		out = &cp
	}
	return *out, true, "admission_configuration_observed"
}

// psaPluginConfiguration finds the PodSecurity plugin's configuration in an
// AdmissionConfiguration (inline, or in a referenced file); nil, true when
// the file has no PodSecurity entry.
func psaPluginConfiguration(row map[string]any) (map[string]any, bool) {
	for _, p := range asAnyList(get(row, "content", "value", "plugins")) {
		pm, _ := p.(map[string]any)
		if strOf(pm["name"]) != "PodSecurity" {
			continue
		}
		if c, ok := pm["configuration"].(map[string]any); ok {
			return c, true
		}
		path := strOf(pm["path"])
		for _, f := range asAnyList(row["referenced_files"]) {
			fm, _ := f.(map[string]any)
			if strOf(fm["plugin"]) != "PodSecurity" || (path != "" && strOf(fm["path"]) != path) {
				continue
			}
			if strOf(get(fm, "content", "state")) != "PRESENT" {
				return nil, false
			}
			c, ok := get(fm, "content", "value").(map[string]any)
			return c, ok
		}
		return nil, false // a referenced file that was not collected
	}
	return nil, true
}

func parsePSAConfig(c map[string]any, def PSAConfig) PSAConfig {
	out := def
	if v := strOf(get(c, "defaults", "enforce")); v != "" {
		out.DefaultEnforce = v
	}
	if v := strOf(get(c, "defaults", "enforce-version")); v != "" {
		out.DefaultVersion = v
	}
	list := func(k string) []string {
		var s []string
		for _, x := range asAnyList(get(c, "exemptions", k)) {
			if v := strings.TrimSpace(strOf(x)); v != "" {
				s = append(s, v)
			}
		}
		sort.Strings(s)
		return s
	}
	out.Usernames, out.Namespaces, out.Runtimes = list("usernames"), list("namespaces"), list("runtimeClasses")
	return out
}

func toAny(c PSAConfig) map[string]any {
	l := func(s []string) []any {
		out := make([]any, len(s))
		for i, x := range s {
			out[i] = x
		}
		return out
	}
	return map[string]any{"e": c.DefaultEnforce, "v": c.DefaultVersion, "u": l(c.Usernames), "n": l(c.Namespaces), "r": l(c.Runtimes)}
}
