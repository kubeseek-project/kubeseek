package operators

import (
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
)

// TestCloudTokenFileMode: an observed Pod whose projected token volume keeps
// others from reading the file leaves the read undecided unless the
// container's process is root, the file's owner (one runAsUser for every
// container) or in its fsGroup group. A path-created Pod is not affected.
func TestCloudTokenFileMode(t *testing.T) {
	node := &observation.Resource{Ref: observation.ResourceRef{ClusterID: "k8s:eks", APIVersion: "v1", Kind: "Node", Name: "node-1", UID: "n-1"}}
	const aud = "sts.amazonaws.com"
	mkPod := func(mode any, psc map[string]any, containers ...map[string]any) *observation.Resource {
		proj := map[string]any{"sources": []any{map[string]any{"serviceAccountToken": map[string]any{"audience": aud, "path": "token"}}}}
		if mode != nil {
			proj["defaultMode"] = mode
		}
		cs := []any{}
		for _, c := range containers {
			c["volumeMounts"] = []any{map[string]any{"name": "aws-iam-token", "mountPath": "/var/run/secrets/eks.amazonaws.com/serviceaccount"}}
			cs = append(cs, c)
		}
		spec := map[string]any{"nodeName": "node-1", "containers": cs,
			"volumes": []any{map[string]any{"name": "aws-iam-token", "projected": proj}}}
		if psc != nil {
			spec["securityContext"] = psc
		}
		return &observation.Resource{
			Ref:        observation.ResourceRef{ClusterID: "k8s:eks", APIVersion: "v1", Kind: "Pod", Namespace: "app", Name: "web", UID: "pod-web"},
			Properties: map[string]any{"spec": spec},
		}
	}
	cred := func(hypothetical bool) map[string]any {
		c := map[string]any{
			"kind": "CLOUD_WEB_IDENTITY_TOKEN", "audience": aud, "cloud_identity": "arn:aws:iam::123456789012:role/app",
			"location": map[string]any{"execution_ref": map[string]any{"kind": "Pod", "namespace": "app", "name": "web"}, "container_name": "app"},
			"authentication": map[string]any{"state": "OBSERVED",
				"source_pod_ref": map[string]any{"kind": "Pod", "namespace": "app", "name": "web"}},
		}
		if hypothetical {
			c["hypothetical"] = true
		}
		return c
	}
	user := func(name string, uid any) map[string]any {
		c := map[string]any{"name": name}
		if uid != nil {
			c["securityContext"] = map[string]any{"runAsUser": uid}
		}
		return c
	}
	exec := map[string]any{"kind": "Pod", "namespace": "app", "name": "web"}
	for _, c := range []struct {
		why  string
		pod  *observation.Resource
		hyp  bool
		want evaluate.Value
	}{
		{"default mode", mkPod(nil, nil, user("app", int64(1000))), false, evaluate.True},
		{"0644 explicit", mkPod(int64(0o644), nil, user("app", int64(1000))), false, evaluate.True},
		{"0400, image user unknown", mkPod(int64(0o400), nil, user("app", nil)), false, evaluate.Unknown},
		{"0400, non-root, other container differs", mkPod(int64(0o400), nil, user("app", int64(1000)), user("side", int64(2000))), false, evaluate.Unknown},
		{"0400, one runAsUser for all", mkPod(int64(0o400), map[string]any{"runAsUser": int64(1000)}, user("app", nil), user("side", nil)), false, evaluate.True},
		{"0400, fsGroup", mkPod(int64(0o400), map[string]any{"fsGroup": int64(2000)}, user("app", int64(1000)), user("side", int64(3000))), false, evaluate.True},
		{"0400, root", mkPod(int64(0o400), nil, user("app", int64(0)), user("side", int64(1000))), false, evaluate.True},
		{"0400, path-created token", mkPod(int64(0o400), nil, user("app", nil)), true, evaluate.True},
	} {
		r := cloudWebIdentityTokenReadable(testEnv{imdsTestContext(c.pod, node)}, map[string]any{"credential": cred(c.hyp), "execution": exec})
		if r.Value != c.want {
			t.Errorf("%s: got %s (%s %v), want %s", c.why, r.Value.Letter(), r.Reason, r.Details, c.want.Letter())
		}
		if c.want == evaluate.Unknown && r.Reason != "token_file_mode_may_block_read" {
			t.Errorf("%s: reason %s", c.why, r.Reason)
		}
	}
}
