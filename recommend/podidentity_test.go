package recommend

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
	"github.com/kubeseek-project/kubeseek/recommend/adapter"
	"github.com/kubeseek-project/kubeseek/recommend/candidate"
	"github.com/kubeseek-project/kubeseek/recommend/criteria"
	"github.com/kubeseek-project/kubeseek/recommend/policy"
)

// TestUnusedPodIdentityAssociationRecommendation: a
// CLOUD_POD_IDENTITY_ASSOCIATION fix point (an association naming a
// ServiceAccount the cluster does not have) becomes a cloud.pod_identity
// candidate that deletes the association; no observed Pod runs as that
// ServiceAccount.
func TestUnusedPodIdentityAssociationRecommendation(t *testing.T) {
	const roleARN = "arn:aws:iam::123456789012:role/eks-pod-identity-role"
	build := func(podStatus string) *Output {
		assocAlt := settingAlt("CLOUD_POD_IDENTITY_ASSOCIATION", "delete_unused_pod_identity_association",
			map[string]any{"kind": "PodIdentityAssociation", "name": "a-22222222"},
			map[string]any{"association_id": "a-22222222", "namespace": "app", "service_account": "ghost-sa", "role_arn": roleARN},
			"eks-auth:AssumeRoleForPodIdentity system:serviceaccount:app:ghost-sa -> "+roleARN)
		assocAlt["key"] = "CLOUD_POD_IDENTITY_ASSOCIATION|a-22222222"
		doc := map[string]any{
			"format": "kubeseek.scenario-report.v1", "snapshot_sha256": snapSHA, "supplement_sha256": nil,
			"results": []any{
				map[string]any{"id": "KubeSeek-073", "definition_ref": "builtin:KubeSeek-073", "scenario_sha256": "h-pi",
					// current fix points shape: the adapter validates it against the contract
					"paths": []any{v1Path("p005", 1, 1, v1Point(1, 1, 1, assocAlt))}},
			},
		}
		raw, err := wire.Canonical(doc)
		if err != nil {
			t.Fatal(err)
		}
		v, err := wire.Decode(raw, wire.Limits{})
		if err != nil {
			t.Fatal(err)
		}
		rep, err := adapter.Parse(v.(map[string]any))
		if err != nil {
			t.Fatal(err)
		}
		rep.SHA256 = wire.SHA256Hex(raw)
		proc, err := policy.LoadProcedures("")
		if err != nil {
			t.Fatal(err)
		}
		imp := loadImpact(t, `format: kubeseek.recommend.impact.v1
policy_version: test/1
status: APPROVED
classes:
  - {key: cluster_control, score: 9, severity: CRITICAL, label: "x"}
  - {key: workload_execution, score: 7, severity: HIGH, label: "y"}
  - {key: node_control, score: 9, severity: CRITICAL, label: "n"}
  - {key: credential_access, score: 7, severity: HIGH, label: "c"}
  - {key: service_control, score: 7, severity: HIGH, label: "s"}
  - {key: limited_read, score: 5, severity: MEDIUM, label: "l"}
  - {key: evidence_deletion, score: 4, severity: MEDIUM, label: "e"}
  - {key: internal_reach, score: 2, severity: LOW, label: "i"}
scenarios:
  - {id: KubeSeek-073, definition_ref: "builtin:KubeSeek-073", scenario_sha256: "h-pi", class: credential_access, score: 7, basis: "b"}
`)
		ctx := &observation.Context{Snapshot: imdsSnapshot(podStatus), SnapshotSHA: snapSHA}
		o, err := Build(Inputs{Report: rep, Context: ctx, Impact: imp, Procedures: proc, clusterScope: true})
		if err != nil {
			t.Fatal(err)
		}
		return o
	}

	o := build(observation.CollectionComplete)
	if len(o.Candidates) != 1 {
		t.Fatalf("candidates = %d, want 1", len(o.Candidates))
	}
	c := o.Candidates[0]
	if c.Family != candidate.FamilyPodIdentity || len(c.Changes) != 1 || c.Changes[0].Mode != candidate.ModePodIdentityAssociation || !c.Changes[0].Observed {
		t.Fatalf("unexpected candidate: %+v", c)
	}
	want := "eks_pod_identity_association: delete a-22222222 (app/ghost-sa -> " + roleARN + ", ServiceAccount not found)"
	if len(c.Changes[0].Settings) != 1 || c.Changes[0].Settings[0] != want {
		t.Fatalf("settings = %v, want %q", c.Changes[0].Settings, want)
	}
	if !strings.Contains(c.Description, "Pod Identity 연결 삭제") {
		t.Fatalf("unexpected description: %q", c.Description)
	}
	// classified as credential_access (7, C-02)
	if rm := c.Metrics[criteria.Risk]; rm["setting_score"] != 7 || rm["setting_class"] != "credential_access" {
		t.Fatalf("risk metrics = %v, want setting_score=7 credential_access", rm)
	}
	// no observed Pod runs as the absent ServiceAccount: zero, measured
	sm := c.Metrics[criteria.ServiceImpact]
	if sm == nil || sm["pods"] != 0 || sm["workloads"] != 0 || sm["restarted_pods"] != 0 {
		t.Fatalf("service metrics = %v, want zero Pods and workloads", sm)
	}
	for _, l := range []string{candidate.LimitEKSAssociationAPI, candidate.LimitPreprovisionedAssociation} {
		if !has(c.Limitations, l) || o.Limitations[l] == "" {
			t.Fatalf("limitation %s: candidate %v, note %q", l, c.Limitations, o.Limitations[l])
		}
	}
	if em := c.Metrics[criteria.Ease]; em["grade"] != "COMPLEX" {
		t.Fatalf("ease metrics = %v, want COMPLEX", em)
	}
	if err := CheckReferences(o); err != nil {
		t.Fatal(err)
	}
	outRaw, err := json.Marshal(o)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateJSON(outRaw); err != nil {
		t.Fatalf("output schema validation failed: %v", err)
	}

	// the Pods are not known without a complete Pod collection: UNKNOWN
	partial := build(observation.CollectionPartialSelector)
	if _, ok := partial.Candidates[0].Metrics[criteria.ServiceImpact]; ok {
		t.Fatalf("partial Pod collection has service metrics %v", partial.Candidates[0].Metrics[criteria.ServiceImpact])
	}
	unknown := criterion(partial, criteria.ServiceImpact).Unknown
	if len(unknown) != 1 || unknown[0].Reason != criteria.ReasonAssociationPodsNotObserved || partial.Limitations[criteria.ReasonAssociationPodsNotObserved] == "" {
		t.Fatalf("partial unknown = %v", unknown)
	}
}
