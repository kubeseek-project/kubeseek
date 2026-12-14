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

// TestIAMTrustNarrowingRecommendation: a CLOUD_IAM_TRUST fix point (a
// role whose trust policy lets ServiceAccounts that do not name it assume
// it) becomes a cloud.iam_trust candidate that narrows the policy to the
// subjects meant to use the role.
func TestIAMTrustNarrowingRecommendation(t *testing.T) {
	const roleARN = "arn:aws:iam::123456789012:role/eks-wide-role"
	const provider = "arn:aws:iam::123456789012:oidc-provider/oidc.eks.us-east-1.amazonaws.com/id/EXAMPLED123"
	build := func(intended ...string) *Output {
		subs := make([]any, len(intended))
		for i, s := range intended {
			subs[i] = s
		}
		trustAlt := settingAlt("CLOUD_IAM_TRUST", "narrow_iam_trust_policy", map[string]any{"kind": "IAMRole", "name": roleARN},
			map[string]any{"oidc_provider_arn": provider, "audience": "sts.amazonaws.com", "intended_subjects": subs},
			"sts:AssumeRoleWithWebIdentity system:serviceaccount:app:attacker-sa -> "+roleARN)
		trustAlt["key"] = "CLOUD_IAM_TRUST|" + roleARN
		doc := map[string]any{
			"format": "kubeseek.scenario-report.v1", "snapshot_sha256": snapSHA, "supplement_sha256": nil,
			"results": []any{
				map[string]any{"id": "KubeSeek-072", "definition_ref": "builtin:KubeSeek-072", "scenario_sha256": "h-irsa",
					// current fix points shape: the adapter validates it against the contract
					"paths": []any{v1Path("p003", 2, 1, v1Point(2, 2, 1, trustAlt))}},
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
  - {id: KubeSeek-072, definition_ref: "builtin:KubeSeek-072", scenario_sha256: "h-irsa", class: credential_access, score: 7, basis: "b"}
`)
		ctx := &observation.Context{Snapshot: imdsSnapshot(observation.CollectionComplete), SnapshotSHA: snapSHA}
		o, err := Build(Inputs{Report: rep, Context: ctx, Impact: imp, Procedures: proc, clusterScope: true})
		if err != nil {
			t.Fatal(err)
		}
		return o
	}

	o := build("system:serviceaccount:app:irsa-sa")
	if len(o.Candidates) != 1 {
		t.Fatalf("candidates = %d, want 1", len(o.Candidates))
	}
	c := o.Candidates[0]
	if c.Family != candidate.FamilyIAMTrust || len(c.Changes) != 1 || c.Changes[0].Mode != candidate.ModeIAMTrustPolicy || !c.Changes[0].Observed {
		t.Fatalf("unexpected candidate: %+v", c)
	}
	want := []string{"iam_trust_policy_sub: StringEquals system:serviceaccount:app:irsa-sa", "iam_trust_policy_aud: StringEquals sts.amazonaws.com"}
	if strings.Join(c.Changes[0].Settings, "|") != strings.Join(want, "|") {
		t.Fatalf("settings = %v, want %v", c.Changes[0].Settings, want)
	}
	if !strings.Contains(c.Description, "신뢰 정책") {
		t.Fatalf("unexpected description: %q", c.Description)
	}
	// classified as credential_access (7, C-01)
	if rm := c.Metrics[criteria.Risk]; rm["setting_score"] != 7 || rm["setting_class"] != "credential_access" {
		t.Fatalf("risk metrics = %v, want setting_score=7 credential_access", rm)
	}
	// which workloads assume the role is not in the snapshot: UNKNOWN, never zero
	if _, ok := c.Metrics[criteria.ServiceImpact]; ok {
		t.Fatalf("service metrics %v, want none", c.Metrics[criteria.ServiceImpact])
	}
	unknown := criterion(o, criteria.ServiceImpact).Unknown
	if len(unknown) != 1 || unknown[0].Reason != criteria.ReasonCloudRoleUseNotObserved || o.Limitations[criteria.ReasonCloudRoleUseNotObserved] == "" {
		t.Fatalf("service unknown = %v", unknown)
	}
	for _, l := range []string{candidate.LimitCloudIAMPolicy, candidate.LimitUnnamedSubjectsLose, candidate.LimitIssuedSessionsRemain} {
		if !has(c.Limitations, l) || o.Limitations[l] == "" {
			t.Fatalf("limitation %s: candidate %v, note %q", l, c.Limitations, o.Limitations[l])
		}
	}
	// a cloud API change is not a one-field API update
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

	// no ServiceAccount names the role: the statement trusting the cluster goes
	o = build()
	if s := o.Candidates[0].Changes[0].Settings; len(s) != 1 || !strings.Contains(s[0], "remove the statement trusting "+provider) {
		t.Fatalf("settings without intended subjects = %v", s)
	}
}
