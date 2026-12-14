package siem_test

import (
	"strings"
	"testing"

	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/catalog"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/compile"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/definition"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/fields"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/generate"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/ir"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/profiles"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/sigma"
)

// eks-custom reads every audit field below the whole event JSON kept in the
// custom table's AuditEvent column; AzureDiagnostics does the same with log_s.
func TestRawEventProfileFields(t *testing.T) {
	const eks = "parse_json(tostring(AuditEvent))"
	for _, tc := range []struct {
		profile, table, field, want string
	}{
		{"eks-custom", "EKSAudit_CL", "verb", "tostring(" + eks + ".verb)"},
		{"eks-custom", "EKSAudit_CL", "objectRef.subresource", "tostring(" + eks + ".objectRef.subresource)"},
		{"eks-custom", "EKSAudit_CL", "user.groups", eks + ".user.groups"},
		{"eks-custom", "EKSAudit_CL", "responseStatus.code", "toint(" + eks + ".responseStatus.code)"},
		{"eks-custom", "EKSAudit_CL", "requestObject.spec.containers.securityContext.privileged", "tobool(" + eks + ".requestObject.spec.containers.securityContext.privileged)"},
		{"azure-diagnostics-legacy", "AzureDiagnostics", "verb", "tostring(parse_json(log_s).verb)"},
		{"azure-diagnostics-legacy", "AzureDiagnostics", "requestObject.spec.hostPID", "tobool(parse_json(log_s).requestObject.spec.hostPID)"},
	} {
		p, err := profiles.Get("sentinel", tc.profile)
		if err != nil {
			t.Fatal(err)
		}
		if p.Verified || p.Source["table"] != tc.table || p.RawEvent == "" {
			t.Fatalf("%s: verified=%v table=%q raw=%q", tc.profile, p.Verified, p.Source["table"], p.RawEvent)
		}
		f, ok := fields.Lookup(tc.field)
		if !ok {
			t.Fatalf("unknown field %s", tc.field)
		}
		if got := p.Field(f); got != tc.want {
			t.Errorf("%s %s: got %s, want %s", tc.profile, tc.field, got, tc.want)
		}
	}
}

// The EKS cloud identity paths compile for eks-custom, and their create
// rules carry no request-body condition: the ServiceAccount and the pod spec
// are not implied by the path (a pod running as "default" does not name its
// ServiceAccount; IMDS is reachable without hostNetwork), so the rules match
// every create of the resource and offer a namespace scope instead.
func TestEKSCloudIdentityRules(t *testing.T) {
	cat := catalog.Builtin()
	src := definition.Builtin()
	creates := map[string]bool{
		"create_pod_with_cloud_sa": true, "create_controller_with_cloud_sa": true,
		"create_pod_with_pod_identity_sa": true, "create_controller_with_pod_identity_sa": true,
		"create_pod_with_new_pod_identity_sa": true, "create_controller_with_new_pod_identity_sa": true, "create_serviceaccount_for_pod_identity": true,
		"create_pod_for_imds": true, "create_controller_for_imds": true,
		"create_serviceaccount_for_irsa_trust": true, "create_pod_with_new_cloud_sa": true, "create_controller_with_new_cloud_sa": true,
	}
	seen := map[string]bool{}
	for _, id := range []string{"KubeSeek-072", "KubeSeek-073", "KubeSeek-074", "KubeSeek-075"} {
		d, err := src.Get(id)
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range d.Paths {
			x, err := ir.Extract(cat, d, p.ID, ir.Options{})
			if err != nil {
				t.Fatalf("%s/%s: %v", id, p.ID, err)
			}
			for _, g := range x.CoverageGaps {
				if g.Observability == catalog.Unmapped {
					t.Errorf("%s/%s: %s is unmapped: %s", id, p.ID, g.Action, g.Reason)
				}
			}
			for _, s := range x.Signals {
				if !creates[s.Action] {
					continue
				}
				seen[s.Action] = true
				if len(s.AnyOfM) > 0 || s.AuditLevelRequired != "Metadata" {
					t.Errorf("%s: body conditions %v, audit level %s", s.Action, s.AnyOf, s.AuditLevelRequired)
				}
				for _, m := range append(append([]sigma.FieldMatch(nil), s.Match...), s.AltM...) {
					if strings.HasPrefix(m.Field, "requestObject.") {
						t.Errorf("%s: selection reads %s", s.Action, m.Field)
					}
				}
				hint := false
				for _, h := range s.TuningHints {
					hint = hint || (h.ID == "scope-by-namespace" && h.SuggestedOp == "apply_scope" && h.Field == "objectRef.namespace")
				}
				if !hint {
					t.Errorf("%s: no namespace scope hint", s.Action)
				}
				if s.Action == "create_controller_for_imds" && !strings.Contains(strings.Join(s.Resources, ","), "cronjobs") {
					t.Errorf("create_controller_for_imds resources %v", s.Resources)
				}
			}
			if len(x.Signals) == 0 {
				continue
			}
			b, err := generate.Draft(x, generate.Request{RuleDate: "2026-12-14"})
			if err != nil {
				t.Fatalf("%s/%s: %v", id, p.ID, err)
			}
			for _, br := range b.Rules {
				r, issues := sigma.Parse([]byte(br.SigmaYAML))
				if r == nil {
					t.Fatalf("%s/%s: %v", id, p.ID, issues)
				}
				q, err := compile.Compile(r, "sentinel", "eks-custom", "kql", nil)
				if err != nil {
					t.Fatalf("%s/%s: %v", id, p.ID, err)
				}
				if !strings.HasPrefix(q.Query, "EKSAudit_CL") || !strings.Contains(q.Query, "parse_json(tostring(AuditEvent)).objectRef.resource") {
					t.Errorf("%s/%s: eks-custom query:\n%s", id, p.ID, q.Query)
				}
				for _, col := range []string{"ObjectRef.", "RequestObject.", "User.", "ResponseStatus."} {
					if strings.Contains(q.Query, col) {
						t.Errorf("%s/%s: eks-custom query reads the AKSAudit column %s:\n%s", id, p.ID, col, q.Query)
					}
				}
			}
		}
	}
	for a := range creates {
		if !seen[a] {
			t.Errorf("no path of 072-074 uses %s", a)
		}
	}
}

// The aws-auth edit rule selects the one object by name and namespace (both
// in the audit URL); the create rule is scoped to kube-system only.
func TestEKSAwsAuthEditRules(t *testing.T) {
	d, err := definition.Builtin().Get("KubeSeek-075")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]map[string]string{
		"edit_aws_auth_configmap":   {"objectRef.namespace": "kube-system", "objectRef.name": "aws-auth", "objectRef.resource": "configmaps"},
		"create_aws_auth_configmap": {"objectRef.namespace": "kube-system", "objectRef.resource": "configmaps"},
		// the delete names the object in its URL; the create that follows does not
		"delete_aws_auth_configmap":   {"objectRef.namespace": "kube-system", "objectRef.name": "aws-auth", "objectRef.resource": "configmaps"},
		"recreate_aws_auth_configmap": {"objectRef.namespace": "kube-system", "objectRef.resource": "configmaps"},
	}
	seen := map[string]bool{}
	for _, p := range d.Paths {
		x, err := ir.Extract(catalog.Builtin(), d, p.ID, ir.Options{})
		if err != nil {
			t.Fatalf("%s: %v", p.ID, err)
		}
		for _, s := range x.Signals {
			w, ok := want[s.Action]
			if !ok {
				continue
			}
			seen[s.Action] = true
			got := map[string]string{}
			for _, m := range s.Match {
				if len(m.Values) == 1 && len(m.Modifiers) == 0 {
					got[m.Field] = m.Values[0].Str()
				}
			}
			for f, v := range w {
				if got[f] != v {
					t.Errorf("%s: %s = %q, want %q (%v)", s.Action, f, got[f], v, got)
				}
			}
			if s.Action == "create_aws_auth_configmap" && got["objectRef.name"] != "" {
				t.Errorf("create rule names the object: %v", got)
			}
		}
	}
	for a := range want {
		if !seen[a] {
			t.Errorf("no signal for %s", a)
		}
	}
}
