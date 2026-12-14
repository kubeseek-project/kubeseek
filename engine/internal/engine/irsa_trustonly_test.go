package engine

import (
	"sort"
	"strings"
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
)

const (
	trustOnlyIssuer  = "https://oidc.eks.us-east-1.amazonaws.com/id/EXAMPLED123"
	trustOnlyFedARN  = "arn:aws:iam::123456789012:oidc-provider/oidc.eks.us-east-1.amazonaws.com/id/EXAMPLED123"
	trustOnlySubKey  = "oidc.eks.us-east-1.amazonaws.com/id/EXAMPLED123:sub"
	trustOnlyAudKey  = "oidc.eks.us-east-1.amazonaws.com/id/EXAMPLED123:aud"
	trustOnlyWideARN = "arn:aws:iam::123456789012:role/eks-wide-role"
)

// irsaTrustRole is an IRSA role whose trust policy allows this cluster's
// OIDC provider with the audience and a sub condition (op StringEquals or
// StringLike); an empty op leaves the sub condition out.
func irsaTrustRole(arn, op, sub string) observation.AWSIAMRole {
	cond := map[string]any{"StringEquals": map[string]any{trustOnlyAudKey: "sts.amazonaws.com"}}
	if op != "" {
		block, _ := cond[op].(map[string]any)
		if block == nil {
			block = map[string]any{}
			cond[op] = block
		}
		block[trustOnlySubKey] = sub
	}
	return observation.AWSIAMRole{
		RoleName: arn[strings.LastIndex(arn, "/")+1:],
		ARN:      arn,
		AssumeRolePolicyDocument: map[string]any{
			"Version": "2012-10-17",
			"Statement": []any{map[string]any{
				"Effect":    "Allow",
				"Principal": map[string]any{"Federated": trustOnlyFedARN},
				"Action":    "sts:AssumeRoleWithWebIdentity",
				"Condition": cond,
			}},
		},
	}
}

func attachIRSARoles(oc *observation.Context, roles ...observation.AWSIAMRole) *observation.Context {
	oc.AttachAWSSupplement(&observation.AWSSupplement{
		ClusterID:        oc.Snapshot.ClusterID,
		SHA256:           "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		CollectionSource: observation.AWSSourceCLI,
		Collections: map[string]observation.AWSCollectionStatus{
			observation.AWSSectionCluster:       {Status: observation.AWSStatusComplete},
			observation.AWSSectionAccessEntries: {Status: observation.AWSStatusComplete},
			observation.AWSSectionIAMRoles:      {Status: observation.AWSStatusComplete},
		},
		Cluster:  &observation.AWSClusterInfo{Name: "eks-test", OIDCIssuer: trustOnlyIssuer},
		IAMRoles: roles,
	})
	return oc
}

// unannotatedIRSACluster is eksIRSACluster where no ServiceAccount names a
// role (irsa-sa loses its annotation).
func unannotatedIRSACluster(t *testing.T, extra ...any) *observation.Context {
	t.Helper()
	oc := eksIRSACluster(t, extra...)
	for _, r := range oc.Snapshot.Resources {
		if r.Ref.Kind == "ServiceAccount" && r.Ref.Name == "irsa-sa" {
			if md, _ := r.Properties["metadata"].(map[string]any); md != nil {
				delete(md, "annotations")
			}
		}
	}
	return oc
}

// witnessPairs lists the (ServiceAccount, role) pairs of a path's witnesses
// from a choice that carries subject or resource ref and cloud_identity.
func witnessPairs(pr *PathRun, choice string) []string {
	seen := map[string]bool{}
	for _, mr := range pr.Models {
		for _, c := range mr.Candidates {
			if !c.Witness() {
				continue
			}
			row, _ := c.Choices[choice].(map[string]any)
			sa, _ := row["subject_ref"].(map[string]any)
			if sa == nil {
				sa, _ = row["resource_ref"].(map[string]any)
			}
			seen[str(sa["name"])+" -> "+str(row["cloud_identity"])] = true
		}
	}
	var out []string
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// TestKubeSeek072TrustOnlyServiceAccounts: STS reads only the trust
// policy, so a ServiceAccount that does not name a role still assumes it
// when the role's trust policy allows its token.
func TestKubeSeek072TrustOnlyServiceAccounts(t *testing.T) {
	grant := roleGrant("create-pods", "", "pods", "create")

	// no AWS supplement: no ServiceAccount names a role -> FALSE (as before)
	pr := runPathAll(t, unannotatedIRSACluster(t, grant...), "KubeSeek-072", "p003")
	if pr.Result.Value != evaluate.False {
		t.Fatalf("p003 without supplement: got %s (%v)", pr.Result.Value.Letter(), stepOutcomes(pr))
	}

	// the trust policy allows only a ServiceAccount that does not exist -> FALSE
	pr = runPathAll(t, attachIRSARoles(unannotatedIRSACluster(t, grant...),
		irsaTrustRole(trustOnlyWideARN, "StringEquals", "system:serviceaccount:app:other")), "KubeSeek-072", "p003")
	if pr.Result.Value != evaluate.False {
		t.Fatalf("p003 exact sub of another SA: got %s (%v)", pr.Result.Value.Letter(), stepOutcomes(pr))
	}

	// sub wildcard over the namespace -> TRUE through both ServiceAccounts
	pr = runPathAll(t, attachIRSARoles(unannotatedIRSACluster(t, grant...),
		irsaTrustRole(trustOnlyWideARN, "StringLike", "system:serviceaccount:app:*")), "KubeSeek-072", "p003")
	if pr.Result.Value != evaluate.True {
		t.Fatalf("p003 wildcard sub: got %s (%v)", pr.Result.Value.Letter(), stepOutcomes(pr))
	}
	got := strings.Join(witnessPairs(pr, "s02.target"), ", ")
	want := "attacker-sa -> " + trustOnlyWideARN + ", irsa-sa -> " + trustOnlyWideARN
	if got != want {
		t.Fatalf("p003 wildcard sub pairs = %s, want %s", got, want)
	}

	// no sub condition at all -> TRUE
	pr = runPathAll(t, attachIRSARoles(unannotatedIRSACluster(t, grant...),
		irsaTrustRole(trustOnlyWideARN, "", "")), "KubeSeek-072", "p003")
	if pr.Result.Value != evaluate.True {
		t.Fatalf("p003 without sub condition: got %s (%v)", pr.Result.Value.Letter(), stepOutcomes(pr))
	}

	// a wildcard over another namespace -> FALSE
	pr = runPathAll(t, attachIRSARoles(unannotatedIRSACluster(t, grant...),
		irsaTrustRole(trustOnlyWideARN, "StringLike", "system:serviceaccount:other:*")), "KubeSeek-072", "p003")
	if pr.Result.Value != evaluate.False {
		t.Fatalf("p003 wildcard over another namespace: got %s (%v)", pr.Result.Value.Letter(), stepOutcomes(pr))
	}

	// an undecided trust policy binds no ServiceAccount that does not name
	// the role -> FALSE (as before)
	ocU := attachIRSARoles(unannotatedIRSACluster(t, grant...),
		irsaTrustRole(trustOnlyWideARN, "StringLike", "system:serviceaccount:app:*"))
	stmt := ocU.AWSSupplement.IAMRoles[0].AssumeRolePolicyDocument["Statement"].([]any)[0].(map[string]any)
	stmt["Condition"].(map[string]any)["IpAddress"] = map[string]any{"aws:SourceIp": "10.0.0.0/8"}
	pr = runPathAll(t, ocU, "KubeSeek-072", "p003")
	if pr.Result.Value != evaluate.False {
		t.Fatalf("p003 undecided trust policy: got %s (%v)", pr.Result.Value.Letter(), stepOutcomes(pr))
	}
}

// TestKubeSeek072TrustOnlyFixPoint: a witness that reaches a role only
// through its trust policy rests on that policy (narrowing it to the
// ServiceAccounts that name the role cuts the witness); a witness through
// a ServiceAccount that names the role does not.
func TestKubeSeek072TrustOnlyFixPoint(t *testing.T) {
	bSA := synObj("v1", "ServiceAccount", "app", "b-sa", map[string]any{
		"metadata": map[string]any{"annotations": map[string]any{"eks.amazonaws.com/role-arn": trustOnlyWideARN}},
	}, nil)
	extra := append([]any{bSA}, roleGrant("create-pods", "", "pods", "create")...)
	oc := attachIRSARoles(eksIRSACluster(t, extra...),
		irsaTrustRole(testIRSARoleARN, "StringEquals", "system:serviceaccount:app:irsa-sa"),
		irsaTrustRole(trustOnlyWideARN, "StringLike", "system:serviceaccount:app:*"))
	pr := runBuiltin(t, oc, "KubeSeek-072", "p003")
	if pr.Result.Value != evaluate.True {
		t.Fatalf("p003: got %s", pr.Result.Value.Letter())
	}
	if pr.Fixes == nil {
		t.Fatal("no fix plan")
	}
	var trust *evaluate.Enabler
	var reqs []string
	for _, p := range pr.Fixes.Points {
		for _, a := range p.Alternatives {
			if a.Kind != "CLOUD_IAM_TRUST" {
				continue
			}
			if a.Key != "CLOUD_IAM_TRUST|"+trustOnlyWideARN {
				t.Fatalf("trust point for a role a ServiceAccount names only: %s", a.Key)
			}
			trust, reqs = a, p.Requests[a.Key]
			if p.CoversTotal != 2 {
				t.Fatalf("trust point covers %d witnesses, want 2 (irsa-sa and attacker-sa through the wide role)", p.CoversTotal)
			}
		}
	}
	if trust == nil {
		t.Fatalf("no CLOUD_IAM_TRUST point: %+v", pr.Fixes.Points)
	}
	if trust.Fix != "narrow_iam_trust_policy" || len(trust.Objects) != 1 || trust.Objects[0]["kind"] != "IAMRole" ||
		trust.Detail["oidc_provider_arn"] != trustOnlyFedARN || trust.Detail["audience"] != "sts.amazonaws.com" {
		t.Fatalf("trust point: %+v", trust)
	}
	if subs, _ := trust.Detail["intended_subjects"].([]any); len(subs) != 1 || subs[0] != "system:serviceaccount:app:b-sa" {
		t.Fatalf("intended subjects = %v", trust.Detail["intended_subjects"])
	}
	want := []string{
		"sts:AssumeRoleWithWebIdentity system:serviceaccount:app:attacker-sa -> " + trustOnlyWideARN,
		"sts:AssumeRoleWithWebIdentity system:serviceaccount:app:irsa-sa -> " + trustOnlyWideARN,
	}
	if strings.Join(reqs, "|") != strings.Join(want, "|") {
		t.Fatalf("requests = %v, want %v", reqs, want)
	}
}

// TestKubeSeek072TrustOnlyTokenRequestPairs: one TokenRequest serves every
// role of its ServiceAccount, and each witness pairs a ServiceAccount with
// one of its own roles.
func TestKubeSeek072TrustOnlyTokenRequestPairs(t *testing.T) {
	oc := attachIRSARoles(eksIRSACluster(t, roleGrant("mint-token", "", "serviceaccounts/token", "create")...),
		irsaTrustRole(testIRSARoleARN, "StringEquals", "system:serviceaccount:app:irsa-sa"),
		irsaTrustRole(trustOnlyWideARN, "StringLike", "system:serviceaccount:app:*"))
	pr := runPathAll(t, oc, "KubeSeek-072", "p002")
	if pr.Result.Value != evaluate.True {
		t.Fatalf("p002: got %s (%v)", pr.Result.Value.Letter(), stepOutcomes(pr))
	}
	for _, mr := range pr.Models {
		for _, c := range mr.Candidates {
			if !c.Witness() {
				continue
			}
			tgt, _ := c.Choices["s01.target"].(map[string]any)
			tok, _ := c.Choices["s01.issued_token"].(map[string]any)
			if str(tgt["cloud_identity"]) != str(tok["cloud_identity"]) {
				t.Fatalf("p002 witness pairs target %v with token %v", tgt["cloud_identity"], tok["cloud_identity"])
			}
		}
	}
	got := strings.Join(witnessPairs(pr, "s01.issued_token"), ", ")
	want := "attacker-sa -> " + trustOnlyWideARN + ", irsa-sa -> " + testIRSARoleARN + ", irsa-sa -> " + trustOnlyWideARN
	if got != want {
		t.Fatalf("p002 pairs = %s, want %s", got, want)
	}
}
