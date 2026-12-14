package engine

import (
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
)

// irsaAbsentGrants: attacker-sa may create ServiceAccounts and Pods in app.
func irsaAbsentGrants(extra ...any) []any {
	g := append(roleGrant("create-sas", "", "serviceaccounts", "create"), roleGrant("create-pods", "", "pods", "create")...)
	return append(g, extra...)
}

// absentSAWitness: the created ServiceAccount, its proposal's subject
// source, and whether the read token is bound by the trust policy only.
func absentSAWitness(t *testing.T, pr *PathRun) (name, source string, trustOnly bool) {
	t.Helper()
	for _, mr := range pr.Models {
		for _, c := range mr.Candidates {
			if !c.Witness() {
				continue
			}
			p, _ := c.Choices["s01.proposal"].(map[string]any)
			tok, _ := c.Choices["s03.target"].(map[string]any)
			return str(p["name"]), str(p["subject_source"]), tok["trust_only"] == true
		}
	}
	t.Fatal("no witness")
	return "", "", false
}

// TestKubeSeek072AbsentServiceAccount: a trust policy that allows a
// ServiceAccount name nobody has created lets whoever may create
// ServiceAccounts and Pods in that namespace create it and assume the role
// (STS does not ask whether the ServiceAccount exists).
func TestKubeSeek072AbsentServiceAccount(t *testing.T) {
	const role = trustOnlyWideARN
	run := func(path, op, sub string, extra ...any) *PathRun {
		t.Helper()
		return runPathAll(t, attachIRSARoles(unannotatedIRSACluster(t, extra...), irsaTrustRole(role, op, sub)), "KubeSeek-072", path)
	}

	// a deleted ServiceAccount's name left in the policy -> TRUE
	pr := run("p006", "StringEquals", "system:serviceaccount:app:old-worker", irsaAbsentGrants()...)
	if pr.Result.Value != evaluate.True {
		t.Fatalf("p006 exact absent name: got %s (%v)", pr.Result.Value.Letter(), stepOutcomes(pr))
	}
	if name, src, only := absentSAWitness(t, pr); name != "old-worker" || src != "exact" || !only {
		t.Fatalf("p006 exact witness: name %s source %s trust_only %v", name, src, only)
	}
	trustPoint, rbacPoint := false, false
	for _, p := range pr.Fixes.Points {
		for _, a := range p.Alternatives {
			trustPoint = trustPoint || a.Key == "CLOUD_IAM_TRUST|"+role
			rbacPoint = rbacPoint || a.Kind == "RBAC_GRANT"
		}
	}
	if !trustPoint || !rbacPoint {
		t.Fatalf("p006 fix points: trust %v rbac %v (%+v)", trustPoint, rbacPoint, pr.Fixes.Points)
	}
	assertStage4Projection(t, pr, "CLOUD_WEB_IDENTITY_TOKEN_OBTAINED", "eks_irsa", role)

	// a name pattern no ServiceAccount matches -> TRUE with the fixed fill
	pr = run("p006", "StringLike", "system:serviceaccount:app:runner-*", irsaAbsentGrants()...)
	if pr.Result.Value != evaluate.True {
		t.Fatalf("p006 pattern: got %s (%v)", pr.Result.Value.Letter(), stepOutcomes(pr))
	}
	if name, src, _ := absentSAWitness(t, pr); name != "runner-kubeseek" || src != "pattern" {
		t.Fatalf("p006 pattern witness: name %s source %s", name, src)
	}

	// a namespace pattern covers the attacker's namespace: STS compares
	// the sub string only
	for _, sub := range []string{"system:serviceaccount:*:old-worker", "system:serviceaccount:a*:deployer"} {
		if pr := run("p006", "StringLike", sub, irsaAbsentGrants()...); pr.Result.Value != evaluate.True {
			t.Errorf("p006 %s: got %s (%v)", sub, pr.Result.Value.Letter(), stepOutcomes(pr))
		}
	}
	// a namespace pattern that covers no namespace the attacker can use
	if pr := run("p006", "StringLike", "system:serviceaccount:team-*:deployer", irsaAbsentGrants()...); pr.Result.Value != evaluate.False {
		t.Errorf("p006 team-*: got %s (%v)", pr.Result.Value.Letter(), stepOutcomes(pr))
	}

	// the controller path
	pr = run("p007", "StringEquals", "system:serviceaccount:app:old-worker",
		irsaAbsentGrants(roleGrant("create-deploy", "apps", "deployments", "create")...)...)
	if pr.Result.Value != evaluate.True {
		t.Fatalf("p007 exact absent name: got %s (%v)", pr.Result.Value.Letter(), stepOutcomes(pr))
	}

	for _, c := range []struct {
		why, op, sub string
		extra        []any
	}{
		{"no ServiceAccount create", "StringEquals", "system:serviceaccount:app:old-worker", roleGrant("create-pods", "", "pods", "create")},
		{"an observed ServiceAccount matches the pattern", "StringLike", "system:serviceaccount:app:*", irsaAbsentGrants()},
		{"the name exists", "StringEquals", "system:serviceaccount:app:irsa-sa", irsaAbsentGrants()},
		{"another namespace", "StringEquals", "system:serviceaccount:other:old-worker", irsaAbsentGrants()},
		{"not a valid name", "StringEquals", "system:serviceaccount:app:Old_Worker", irsaAbsentGrants()},
	} {
		if pr := run("p006", c.op, c.sub, c.extra...); pr.Result.Value != evaluate.False {
			t.Errorf("p006 %s: got %s (%v)", c.why, pr.Result.Value.Letter(), stepOutcomes(pr))
		}
	}

	// a Deny statement for the name
	oc := attachIRSARoles(unannotatedIRSACluster(t, irsaAbsentGrants()...), irsaTrustRole(role, "StringEquals", "system:serviceaccount:app:old-worker"))
	doc := oc.AWSSupplement.IAMRoles[0].AssumeRolePolicyDocument
	doc["Statement"] = append(doc["Statement"].([]any), map[string]any{
		"Effect": "Deny", "Principal": map[string]any{"Federated": trustOnlyFedARN}, "Action": "sts:AssumeRoleWithWebIdentity",
		"Condition": map[string]any{"StringEquals": map[string]any{trustOnlySubKey: "system:serviceaccount:app:old-worker"}},
	})
	if pr := runPathAll(t, oc, "KubeSeek-072", "p006"); pr.Result.Value != evaluate.False {
		t.Errorf("p006 denied name: got %s (%v)", pr.Result.Value.Letter(), stepOutcomes(pr))
	}

	// no AWS supplement: no role is known -> FALSE, as for the
	// ServiceAccounts only a trust policy binds
	if pr := runPathAll(t, unannotatedIRSACluster(t, irsaAbsentGrants()...), "KubeSeek-072", "p006"); pr.Result.Value != evaluate.False {
		t.Errorf("p006 without supplement: got %s (%v)", pr.Result.Value.Letter(), stepOutcomes(pr))
	}

	// the trust policy of the role irsa-sa names was not read (iam_roles
	// PARTIAL): that policy may allow an absent name -> not FALSE; once it
	// is read and names only irsa-sa -> FALSE
	oc = attachIRSARoles(eksIRSACluster(t, irsaAbsentGrants()...))
	oc.AWSSupplement.Collections[observation.AWSSectionIAMRoles] = observation.AWSCollectionStatus{Status: observation.AWSStatusPartial, Reason: "forbidden"}
	if pr := runPathAll(t, oc, "KubeSeek-072", "p006"); pr.Result.Value == evaluate.False {
		t.Errorf("p006 with the named role not read: F (%v)", stepOutcomes(pr))
	}
	oc = attachIRSARoles(eksIRSACluster(t, irsaAbsentGrants()...), irsaTrustRole(testIRSARoleARN, "StringEquals", "system:serviceaccount:app:irsa-sa"))
	oc.AWSSupplement.Collections[observation.AWSSectionIAMRoles] = observation.AWSCollectionStatus{Status: observation.AWSStatusPartial, Reason: "forbidden"}
	if pr := runPathAll(t, oc, "KubeSeek-072", "p006"); pr.Result.Value != evaluate.False {
		t.Errorf("p006 with the named role read: got %s (%v)", pr.Result.Value.Letter(), stepOutcomes(pr))
	}

	// ServiceAccounts not all collected: the name may be taken -> not FALSE
	oc = attachIRSARoles(unannotatedIRSACluster(t, irsaAbsentGrants()...), irsaTrustRole(role, "StringEquals", "system:serviceaccount:app:old-worker"))
	oc.Snapshot.Collections["K8S::ServiceAccount"] = &observation.Collection{Key: "K8S::ServiceAccount", Status: observation.CollectionPartialSelector}
	if pr := runPathAll(t, oc, "KubeSeek-072", "p006"); pr.Result.Value == evaluate.False {
		t.Errorf("p006 with ServiceAccounts partly collected: F (%v)", stepOutcomes(pr))
	}
}
