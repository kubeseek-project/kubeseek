package cel

import (
	"strings"
	"testing"
)

func TestValidateFieldsAllowedAndRejected(t *testing.T) {
	allowed := []struct {
		kind        string
		expr        string
		wantPosture bool
	}{
		{"Pod", `has(object.metadata.labels) && ("team" in object.metadata.labels)`, false},
		{"Pod", `object.spec.containers.all(c, c.image.startsWith("registry.internal/"))`, false},
		{"Pod", `object.spec.containers.filter(c, c.name != "istio").all(c, has(c.securityContext) && has(c.securityContext.readOnlyRootFilesystem))`, false},
		{"Pod", `object.spec.containers.all(c, !has(c.env) || c.env.all(e, e.name != "AWS_SECRET_ACCESS_KEY"))`, false},
		{"Pod", `!has(object.spec.volumes) || object.spec.volumes.all(v, !has(v.emptyDir))`, true},
		{"Pod", `object.spec.containers.all(c, !has(c.ports) || c.ports.all(p, !has(p.hostPort) || p.hostPort == 0))`, true},
		{"Pod", `has(object.spec.os) && object.spec.os.name == "linux"`, true},
		{"ServiceAccount", `"eks.amazonaws.com/role-arn" in object.metadata.annotations && object.metadata.annotations["eks.amazonaws.com/role-arn"].startsWith("arn:aws:iam::")`, false},
		{"Service", `"service.beta.kubernetes.io/aws-load-balancer-internal" in object.metadata.annotations`, false},
		{"Service", `object.spec.ports.all(p, p.port != 80)`, false},
		{"Role", `object.rules.all(r, !("secrets" in r.resources))`, false},
		{"Deployment", `has(object.spec.replicas) && object.spec.replicas >= 2`, false},
		{"CronJob", `has(object.spec.jobTemplate.spec.template.metadata.labels)`, false},
		{"NetworkPolicy", `has(object.spec.podSelector)`, false},
	}
	for _, tc := range allowed {
		p, err := Parse(tc.expr)
		if err != nil {
			t.Fatalf("Parse(%q): %v", tc.expr, err)
		}
		posture, err := p.ValidateFields(tc.kind)
		if err != nil {
			t.Errorf("ValidateFields(%s, %q) failed unexpectedly: %v", tc.kind, tc.expr, err)
		}
		if posture != tc.wantPosture {
			t.Errorf("ValidateFields(%s, %q) posture=%v, want %v", tc.kind, tc.expr, posture, tc.wantPosture)
		}
	}

	rejected := []struct {
		kind string
		expr string
		want string
	}{
		// Uncollected container env.value (security false-negative case!)
		{"Pod", `object.spec.containers.all(c, !has(c.env) || c.env.all(e, !has(e.value)))`, "spec.containers.env.value"},
		// Uncollected container command / args
		{"Pod", `object.spec.containers.all(c, !has(c.command))`, "spec.containers.command"},
		// Uncollected Pod annotations and status (not on templates)
		{"Pod", `has(object.metadata.annotations)`, "metadata.annotations"},
		{"Pod", `has(object.status.podIP)`, "status"},
		// Presence-only volume subfield
		{"Pod", `object.spec.volumes.all(v, !has(v.emptyDir) || !has(v.emptyDir.medium))`, "presence only"},
		// Partially collected Service annotations: whole map or uncollected key rejected
		{"Service", `has(object.metadata.annotations)`, "partially collected"},
		{"Service", `"custom.io/foo" in object.metadata.annotations`, "not collected"},
		{"Service", `object.metadata.annotations["custom.io/foo"] == "bar"`, "not collected"},
		{"Service", `object.metadata.annotations.size() == 0`, "partially collected"},
		{"Service", `object.metadata.annotations == null`, "partially collected"},
		// Uncollected ConfigMap / Ingress kinds
		{"ConfigMap", `!has(object.data)`, "not supported"},
		{"Ingress", `has(object.spec.tls)`, "not supported"},
		// Dynamic key or size() on partially collected struct
		{"Pod", `object.spec.size() > 0`, "partially collected"},
		{"Pod", `object.spec.containers.all(c, c.size() > 0)`, "partially collected"},
		// List wrapping object schema cannot smuggle uncollected index access
		{"Pod", `[object.spec][0]["uncollected"] == "x"`, "cannot index"},
		// Conditional mixing incompatible schemas cannot smuggle uncollected index access
		{"Pod", `(true ? object.spec : object.metadata)["uncollected"] == "x"`, "cannot index"},
		// Unknown identifier
		{"Pod", `foo == "bar"`, "unknown identifier"},
	}
	for _, tc := range rejected {
		p, err := Parse(tc.expr)
		if err != nil {
			t.Fatalf("Parse(%q): %v", tc.expr, err)
		}
		_, err = p.ValidateFields(tc.kind)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("ValidateFields(%s, %q) err=%v, want containing %q", tc.kind, tc.expr, err, tc.want)
		}
	}
}
