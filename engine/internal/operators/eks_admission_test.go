package operators

import (
	"testing"

	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
	"github.com/kubeseek-project/kubeseek/engine/internal/facts"
)

// An EKS API server whose admission options are not observed runs the
// admission controllers AWS documents for its minor version, only under
// EKS_ADMISSION_PLUGINS_DEFAULT in assumption models.
func TestEKSAdmissionPluginsDefault(t *testing.T) {
	read := func(ps pluginState) *evaluate.Result {
		if !ps.known {
			return evaluate.Unresolved(evaluate.StatusInputMissing, "plugin_not_observed", nil)
		}
		return evaluate.Decided(ps.on, "plugin_state", nil)
	}
	cases := []struct {
		name, git, minor, model, plugin string
		eks                             bool
		want                            evaluate.Value
	}{
		{"NodeRestriction 1.34 GENERAL", "v1.34.2-eks-1234567", "34", "GENERAL", "NodeRestriction", true, evaluate.True},
		{"NodeRestriction 1.34 VULNERABLE", "v1.34.2-eks-1234567", "34", "VULNERABLE", "NodeRestriction", true, evaluate.True},
		{"NodeRestriction 1.34 NONE", "v1.34.2-eks-1234567", "34", "NONE", "NodeRestriction", true, evaluate.Unknown},
		{"CertificateSubjectRestriction 1.32", "v1.32.3-eks-4096722", "32", "GENERAL", "CertificateSubjectRestriction", true, evaluate.True},
		{"MutatingAdmissionPolicy 1.35", "v1.35.1-eks-1234567", "35", "GENERAL", "MutatingAdmissionPolicy", true, evaluate.False},
		{"MutatingAdmissionPolicy 1.36", "v1.36.1-eks-1234567", "36", "GENERAL", "MutatingAdmissionPolicy", true, evaluate.True},
		{"PodTolerationRestriction 1.37", "v1.37.1-eks-1234567", "37", "GENERAL", "PodTolerationRestriction", true, evaluate.False},
		{"ImagePolicyWebhook 1.34", "v1.34.2-eks-1234567", "34", "GENERAL", "ImagePolicyWebhook", true, evaluate.False},
		{"version not documented", "v1.31.6-eks-1234567", "31", "GENERAL", "NodeRestriction", true, evaluate.Unknown},
		{"not EKS", "v1.34.2", "34", "GENERAL", "NodeRestriction", false, evaluate.Unknown},
	}
	for _, c := range cases {
		oc := hiddenContext(t)
		if c.eks {
			oc = eksAuthzContext(t, "API", nil, nil, true)
		}
		withAPIServerVersion(oc, c.git, c.minor)
		r := withAdmissionPlugin(eksModelEnv{testEnv{oc}, c.model}, oc, c.plugin, false, read)
		if r.Value != c.want {
			t.Errorf("%s: got %s (%s), want %s", c.name, r.Value.Letter(), r.Reason, c.want.Letter())
			continue
		}
		assumed := len(r.Assumptions) == 1 && r.Assumptions[0] == EKSAdmissionPluginsDefault
		if (c.want != evaluate.Unknown) != assumed {
			t.Errorf("%s: assumptions %v", c.name, r.Assumptions)
		}
	}

	// a result the plugin state does not decide is left as it is
	oc := eksAuthzContext(t, "API", nil, nil, true)
	withAPIServerVersion(oc, "v1.34.2-eks-1234567", "34")
	env := eksModelEnv{testEnv{oc}, "GENERAL"}
	r := withAdmissionPlugin(env, oc, "NodeRestriction", false, func(pluginState) *evaluate.Result {
		return evaluate.Decided(true, "not_about_the_plugin", nil)
	})
	if r.Value != evaluate.True || len(r.Assumptions) != 0 {
		t.Errorf("undependent result: got %s %v", r.Value.Letter(), r.Assumptions)
	}

	// NodeRestriction itself: a node may not cordon another node
	req := map[string]any{"verb": "patch", "api_group": "", "resource": "nodes", "name": "other",
		"body": map[string]any{"spec": map[string]any{"unschedulable": true}}}
	r = nodeRestriction(env, oc, facts.IndexOf(oc), "ip-10-0-1-10.ec2.internal", req)
	if r.Value != evaluate.False || r.Reason != "node_restriction_other_node" || !has(r.Assumptions, EKSAdmissionPluginsDefault) {
		t.Errorf("NodeRestriction on EKS 1.34: got %s (%s, %v)", r.Value.Letter(), r.Reason, r.Assumptions)
	}
	if r = nodeRestriction(eksModelEnv{testEnv{oc}, "NONE"}, oc, facts.IndexOf(oc), "ip-10-0-1-10.ec2.internal", req); r.Value != evaluate.Unknown {
		t.Errorf("NodeRestriction on EKS NONE: got %s (%s)", r.Value.Letter(), r.Reason)
	}
}

// AWS documents Node authorization for every worker node: an EKS cluster
// whose authorization modes are not observed runs the Node authorizer under
// EKS_AUTHORIZER_CHAIN_DEFAULT in assumption models.
func TestEKSNodeAuthorizerDefault(t *testing.T) {
	oc := eksAuthzContext(t, "API", nil, nil, true)
	r := nodeAuthorizerMode(eksModelEnv{testEnv{oc}, "GENERAL"}, nil)
	if r.Value != evaluate.True || len(r.Assumptions) != 1 || r.Assumptions[0] != EKSAuthorizerChainDefault {
		t.Errorf("GENERAL: got %s (%s, %v)", r.Value.Letter(), r.Reason, r.Assumptions)
	}
	if r = nodeAuthorizerMode(eksModelEnv{testEnv{oc}, "NONE"}, nil); r.Value != evaluate.Unknown {
		t.Errorf("NONE: got %s (%s)", r.Value.Letter(), r.Reason)
	}
}
