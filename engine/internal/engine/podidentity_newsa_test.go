package engine

import (
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/schema"
	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
)

const ghostAssociationID = "a-22222222"

func podIdentityAllowTrust() map[string]any {
	return map[string]any{
		"Version": "2012-10-17",
		"Statement": []any{map[string]any{
			"Effect":    "Allow",
			"Principal": map[string]any{"Service": "pods.eks.amazonaws.com"},
			"Action":    []any{"sts:AssumeRole", "sts:TagSession"},
		}},
	}
}

// ghostSupplement: the Pod Identity supplement plus an association that
// names ServiceAccount ns/ghost-sa, which the cluster does not have (EKS
// creates associations by name without checking).
func ghostSupplement(ns string) *observation.AWSSupplement {
	sup := podIdentitySupplement(podIdentityAllowTrust())
	sup.PodIdentityAssociations = append(sup.PodIdentityAssociations, observation.AWSPodIdentityAssociation{
		AssociationID:  ghostAssociationID,
		Namespace:      ns,
		ServiceAccount: "ghost-sa",
		RoleARN:        testPodIdentityRoleARN,
	})
	return sup
}

func grants(gs ...[]any) []any {
	var out []any
	for _, g := range gs {
		out = append(out, g...)
	}
	return out
}

// unusedAssociationPoint returns the CLOUD_POD_IDENTITY_ASSOCIATION
// alternatives of a path's fix plan.
func unusedAssociationPoints(pr *PathRun) []string {
	var keys []string
	if pr.Fixes == nil {
		return nil
	}
	for _, p := range pr.Fixes.Points {
		for _, a := range p.Alternatives {
			if a.Kind == "CLOUD_POD_IDENTITY_ASSOCIATION" {
				keys = append(keys, a.Key)
			}
		}
	}
	return keys
}

// checkFixPlanAlternatives validates every alternative of a path's fix plan,
// shaped as the report writes it (report.fixPointWire), against
// contracts/report/fix-points-v1.json.
func checkFixPlanAlternatives(t *testing.T, pr *PathRun) {
	t.Helper()
	dim := map[string]any{"count": int64(1), "examples": []any{"x"}, "more": false}
	for _, p := range pr.Fixes.Points {
		for _, a := range p.Alternatives {
			objs := []any{}
			for _, o := range a.Objects {
				objs = append(objs, o)
			}
			reqs := []any{}
			for _, r := range p.Requests[a.Key] {
				reqs = append(reqs, r)
			}
			alt := map[string]any{"kind": a.Kind, "key": a.Key, "objects": objs, "detail": a.Detail, "requests": reqs, "fix": a.Fix}
			fp := map[string]any{"basis": "OBSERVED_WITNESSES", "witnesses": int64(1), "untraced_witnesses": int64(0), "cut_points": int64(1),
				"omitted_points": int64(0), "without_enabler": nil,
				"points": []any{map[string]any{"covers": int64(1), "covers_total": int64(1), "cut_order": int64(1), "alternatives": []any{alt},
					"starts": dim, "attacker_choices": map[string]any{}, "example_lineage": nil}}}
			if err := schema.Validate(schema.SchemaFixPoints, fp); err != nil {
				t.Errorf("%s outside the fix points contract: %v", a.Key, err)
			}
		}
	}
}

// TestKubeSeek073CreateServiceAccountForAssociation: an association whose
// ServiceAccount does not exist gives its role to whoever can create that
// ServiceAccount and then a Pod (p005) or a controller (p006) running as it.
func TestKubeSeek073CreateServiceAccountForAssociation(t *testing.T) {
	saCreate := roleGrant("create-sas", "", "serviceaccounts", "create")
	podCreate := roleGrant("create-pods", "", "pods", "create")
	deployCreate := roleGrant("create-deploys", "apps", "deployments", "create")

	run := func(sup *observation.AWSSupplement, path string, extra ...any) *PathRun {
		t.Helper()
		return runPathAll(t, eksStage4Cluster(t, sup, extra...), "KubeSeek-073", path)
	}
	want := func(pr *PathRun, v evaluate.Value, what string) {
		t.Helper()
		if pr.Result.Value != v {
			t.Fatalf("%s: got %s, want %s (%v)", what, pr.Result.Value.Letter(), v.Letter(), stepOutcomes(pr))
		}
	}

	// both creates allowed: the role is obtained, and the unused association
	// is a fix point
	pr := run(ghostSupplement("app"), "p005", grants(saCreate, podCreate)...)
	want(pr, evaluate.True, "p005 with serviceaccounts and pods create")
	assertStage4Projection(t, pr, "CLOUD_POD_IDENTITY_OBTAINED", "eks_pod_identity", testPodIdentityRoleARN)
	if keys := unusedAssociationPoints(pr); len(keys) != 1 || keys[0] != "CLOUD_POD_IDENTITY_ASSOCIATION|"+ghostAssociationID {
		t.Fatalf("p005 unused association points = %v", keys)
	}
	checkFixPlanAlternatives(t, pr)
	pr = run(ghostSupplement("app"), "p006", grants(saCreate, deployCreate)...)
	want(pr, evaluate.True, "p006 with serviceaccounts and deployments create")
	if keys := unusedAssociationPoints(pr); len(keys) != 1 {
		t.Fatalf("p006 unused association points = %v", keys)
	}

	// either create alone is not enough: the Pod must run as the new
	// ServiceAccount (an existing associated one is p002's)
	want(run(ghostSupplement("app"), "p005", podCreate...), evaluate.False, "p005 with pods create only")
	want(run(ghostSupplement("app"), "p005", saCreate...), evaluate.False, "p005 with serviceaccounts create only")
	want(run(ghostSupplement("app"), "p006", grants(saCreate, podCreate)...), evaluate.False, "p006 without a controller grant")

	// every association names an existing ServiceAccount: nothing to create
	want(run(podIdentitySupplement(podIdentityAllowTrust()), "p005", grants(saCreate, podCreate)...), evaluate.False, "p005 without an unused association")
	// the association's namespace does not exist either: out of this path
	want(run(ghostSupplement("ghost-ns"), "p005", grants(saCreate, podCreate)...), evaluate.False, "p005 with the namespace missing")

	// associations not completely collected: a name may be missing
	partial := ghostSupplement("app")
	partial.Collections[observation.AWSSectionPodIdentityAssociations] = observation.AWSCollectionStatus{Status: observation.AWSStatusPartial}
	pr = run(partial, "p005", grants(saCreate, podCreate)...)
	if pr.Result.Value == evaluate.False {
		t.Fatalf("p005 with partial associations: got F, want T or U (%v)", stepOutcomes(pr))
	}

	// an association whose ServiceAccount exists is no unused-association fix
	// point on p002
	pr = run(ghostSupplement("app"), "p002", podCreate...)
	want(pr, evaluate.True, "p002 with pods create")
	if keys := unusedAssociationPoints(pr); len(keys) != 0 {
		t.Fatalf("p002 unused association points = %v", keys)
	}
}
