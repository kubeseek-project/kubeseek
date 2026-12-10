package facts

import (
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
)

// A Docker Hub image matches its catalog repository however the reference
// spells the implicit docker.io registry.
func TestPodRunsCatalogImageDockerHub(t *testing.T) {
	pod := func(image string) *observation.Resource {
		return &observation.Resource{Properties: map[string]any{
			"spec": map[string]any{"nodeName": "n1", "containers": []any{map[string]any{"name": "op", "image": image}}},
			"status": map[string]any{"phase": "Running", "containerStatuses": []any{map[string]any{"name": "op",
				"state": map[string]any{"running": map[string]any{}}}}},
		}}
	}
	entry := func(repo string) observation.CatalogEntry {
		return observation.CatalogEntry{ImageRepository: repo, Versions: []observation.VersionRange{{MinInclusive: "0.31.0", MaxExclusive: "0.37.0"}}}
	}
	for _, c := range []struct {
		image, repo string
		want        bool
	}{
		{"aivenoy/aiven-operator:v0.36.0", "aivenoy/aiven-operator", true},
		{"docker.io/aivenoy/aiven-operator:v0.36.0", "aivenoy/aiven-operator", true},
		{"index.docker.io/aivenoy/aiven-operator:v0.36.0", "aivenoy/aiven-operator", true},
		{"aivenoy/aiven-operator:v0.36.0", "docker.io/aivenoy/aiven-operator", true},
		{"aivenoy/aiven-operator:v0.37.0", "aivenoy/aiven-operator", false},
		{"quay.io/aivenoy/aiven-operator:v0.36.0", "aivenoy/aiven-operator", false},
	} {
		if hit, _, _ := podRunsCatalogImage(pod(c.image), entry(c.repo)); hit != c.want {
			t.Errorf("%s against %s: hit %v, want %v", c.image, c.repo, hit, c.want)
		}
	}
}
