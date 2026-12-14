package engine

import (
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
)

// withOIDCProvider records the cluster's IAM OIDC provider with its client
// IDs (section COMPLETE).
func withOIDCProvider(oc *observation.Context, clientIDs ...string) *observation.Context {
	oc.AWSSupplement.Collections[observation.AWSSectionOIDCProviders] = observation.AWSCollectionStatus{Status: observation.AWSStatusComplete}
	oc.AWSSupplement.OIDCProviders = []observation.AWSOIDCProvider{{
		ARN: trustOnlyFedARN, Exists: true, URL: "oidc.eks.us-east-1.amazonaws.com/id/EXAMPLED123", ClientIDList: clientIDs,
	}}
	return oc
}

// audienceRole: the role irsa-sa names, trusting irsa-sa with audience aud.
func audienceRole(aud string) observation.AWSIAMRole {
	r := irsaTrustRole(testIRSARoleARN, "StringEquals", "system:serviceaccount:app:irsa-sa")
	cond := r.AssumeRolePolicyDocument["Statement"].([]any)[0].(map[string]any)["Condition"].(map[string]any)
	cond["StringEquals"].(map[string]any)[trustOnlyAudKey] = aud
	return r
}

// TestKubeSeek072AttackerAudience: a token the attacker makes (TokenRequest,
// its own Pod) may carry any audience; STS accepts one the role's OIDC
// provider lists and the trust policy allows, not only sts.amazonaws.com.
func TestKubeSeek072AttackerAudience(t *testing.T) {
	mint := roleGrant("mint-token", "", "serviceaccounts/token", "create")
	pods := roleGrant("create-pods", "", "pods", "create")

	// the provider lists my-aud only and the policy asks for it -> TRUE
	oc := withOIDCProvider(attachIRSARoles(eksIRSACluster(t, mint...), audienceRole("my-aud")), "my-aud")
	pr := runPathAll(t, oc, "KubeSeek-072", "p002")
	if pr.Result.Value != evaluate.True {
		t.Fatalf("p002 with a custom audience: got %s (%v)", pr.Result.Value.Letter(), stepOutcomes(pr))
	}
	oc = withOIDCProvider(attachIRSARoles(eksIRSACluster(t, pods...), audienceRole("my-aud")), "my-aud")
	if pr := runPathAll(t, oc, "KubeSeek-072", "p003"); pr.Result.Value != evaluate.True {
		t.Fatalf("p003 with a custom audience: got %s (%v)", pr.Result.Value.Letter(), stepOutcomes(pr))
	}

	// the provider lists my-aud but the policy asks for sts.amazonaws.com,
	// which the provider does not list -> FALSE
	oc = withOIDCProvider(attachIRSARoles(eksIRSACluster(t, mint...), audienceRole("sts.amazonaws.com")), "my-aud")
	if pr := runPathAll(t, oc, "KubeSeek-072", "p002"); pr.Result.Value != evaluate.False {
		t.Fatalf("p002 with the policy audience unregistered: got %s (%v)", pr.Result.Value.Letter(), stepOutcomes(pr))
	}

	// the provider not looked up: sts.amazonaws.com only, as before -> the
	// policy asking for my-aud denies it
	oc = attachIRSARoles(eksIRSACluster(t, mint...), audienceRole("my-aud"))
	if pr := runPathAll(t, oc, "KubeSeek-072", "p002"); pr.Result.Value != evaluate.False {
		t.Fatalf("p002 without the provider: got %s (%v)", pr.Result.Value.Letter(), stepOutcomes(pr))
	}
}
