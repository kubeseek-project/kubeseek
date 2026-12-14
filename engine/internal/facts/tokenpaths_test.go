package facts

import (
	"strings"
	"testing"
)

func tokenVolume(name, audience, path string) map[string]any {
	return map[string]any{"name": name, "projected": map[string]any{"sources": []any{
		map[string]any{"serviceAccountToken": map[string]any{"audience": audience, "path": path}},
	}}}
}

// A token of another audience leaves the IRSA verdict open only for the
// container that mounts it (the ServiceAccount may set that audience), and
// never for Pod Identity, whose audience is fixed.
func TestTokenPathsOtherAudience(t *testing.T) {
	spec := map[string]any{"volumes": []any{
		tokenVolume("istio-token", "istio-ca", "istio-token"),
		tokenVolume("aws-token", eksIRSADefaultAudience, "token"),
	}}
	app := map[string]any{"name": "app", "volumeMounts": []any{}}
	proxy := map[string]any{"name": "istio-proxy", "volumeMounts": []any{
		map[string]any{"name": "istio-token", "mountPath": "/var/run/secrets/tokens"},
	}}
	irsa := map[string]any{"name": "irsa", "volumeMounts": []any{
		map[string]any{"name": "aws-token", "mountPath": "/var/run/secrets/eks.amazonaws.com/serviceaccount"},
	}}

	for _, c := range []struct {
		name       string
		container  map[string]any
		podID      bool
		paths      string
		unresolved bool
	}{
		{"IRSA, container mounts nothing", app, false, "", false},
		{"IRSA, container mounts only the other audience", proxy, false, "", true},
		{"IRSA, container mounts the sts token", irsa, false, "/var/run/secrets/eks.amazonaws.com/serviceaccount/token", false},
		{"Pod Identity, container mounts only the other audience", proxy, true, "", false},
	} {
		var paths []string
		var unresolved bool
		if c.podID {
			paths, unresolved = containerPodIdentityTokenPaths(spec, c.container)
		} else {
			paths, unresolved = containerWebIdentityTokenPaths(spec, c.container, eksIRSADefaultAudience)
		}
		if strings.Join(paths, ",") != c.paths || unresolved != c.unresolved {
			t.Errorf("%s: paths %v unresolved %v, want %q %v", c.name, paths, unresolved, c.paths, c.unresolved)
		}
	}
}
