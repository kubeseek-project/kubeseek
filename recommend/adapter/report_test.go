package adapter

import (
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

func TestParseRequest(t *testing.T) {
	cases := map[string]Request{
		"update apps/deployments in demo":             {Verb: "update", APIGroup: "apps", Resource: "deployments", Namespace: "demo"},
		"create pods/exec in demo":                    {Verb: "create", Resource: "pods/exec", Namespace: "demo"},
		"get secrets in x":                            {Verb: "get", Resource: "secrets", Namespace: "x"},
		"patch apps/deployments/scale in s":           {Verb: "patch", APIGroup: "apps", Resource: "deployments/scale", Namespace: "s"},
		"bind rbac.authorization.k8s.io/clusterroles": {Verb: "bind", APIGroup: "rbac.authorization.k8s.io", Resource: "clusterroles"},
		"create batch/cronjobs in b":                  {Verb: "create", APIGroup: "batch", Resource: "cronjobs", Namespace: "b"},
		"get /metrics":                                {Verb: "get", NonResourcePath: "/metrics"},
	}
	for in, want := range cases {
		got, ok := ParseRequest(in)
		if !ok || got != want {
			t.Errorf("ParseRequest(%q) = %+v %v, want %+v", in, got, ok, want)
		}
	}
	if _, ok := ParseRequest("get"); ok {
		t.Error("a verb alone must not parse")
	}
}

const reportDoc = `{
 "format": "kubeseek.scenario-report.v1", "snapshot_sha256": "s1", "supplement_sha256": null,
 "results": [
  {"id": "A", "definition_ref": "builtin:A", "scenario_sha256": "ha", "paths": [
   {"id": "p001", "enumeration_complete": false, "result": {"value": true},
    "witness_coverage": {"fix_points": {"basis": "OBSERVED_WITNESSES", "witnesses": 5, "untraced_witnesses": 1,
     "omitted_points": 0, "without_enabler": {"witnesses": 2},
     "points": [{"covers": 2, "alternatives": [{"kind": "RBAC_GRANT", "fix": "remove_or_narrow_bindings",
       "objects": [{"kind": "RoleBinding", "namespace": "n", "name": "b", "uid": "u1"}],
       "requests": ["get secrets in n"], "detail": {"subject": "system:serviceaccount:n:sa",
       "grants": [{"binding": {"kind": "RoleBinding", "namespace": "n", "name": "b", "uid": "u1"},
                   "role": {"kind": "Role", "namespace": "n", "name": "r", "uid": "u2"},
                   "rule": {"apiGroups": [""], "resources": ["secrets"], "verbs": ["get"]}}]}}]}]}}},
   {"id": "p002", "result": {"value": false}},
   {"id": "p003", "result": {"value": true}, "enumeration_complete": true}
  ]}
 ]}`

func TestParseKeepsTPathsAndResidual(t *testing.T) {
	v, err := wire.Decode([]byte(reportDoc), wire.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	rep, err := Parse(v.(map[string]any))
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Paths) != 2 {
		t.Fatalf("T paths = %d, want 2 (F path skipped)", len(rep.Paths))
	}
	p := rep.Paths[0]
	if p.ID != "A/p001" || p.Witnesses != 5 || p.Untraced != 1 || p.WithoutEnabler != 2 || len(p.Points) != 1 {
		t.Fatalf("path = %+v", p)
	}
	alt := p.Points[0].Alternatives[0]
	if alt.Subject != "system:serviceaccount:n:sa" || len(alt.Grants) != 1 || alt.Grants[0].Role.Name != "r" {
		t.Fatalf("alternative = %+v", alt)
	}
	res := p.Residual()
	want := []string{"enumeration_incomplete", "untraced_witnesses", "witnesses_without_enabler"}
	if len(res) != len(want) {
		t.Fatalf("residual = %v", res)
	}
	for i := range want {
		if res[i] != want[i] {
			t.Fatalf("residual = %v", res)
		}
	}
	if len(rep.TPathsWithoutFixPoints) != 1 || rep.TPathsWithoutFixPoints[0] != "A/p003" {
		t.Fatalf("without fix points = %v", rep.TPathsWithoutFixPoints)
	}
}

func TestParseRejectsOtherFormat(t *testing.T) {
	if _, err := Parse(map[string]any{"format": "x"}); err == nil {
		t.Fatal("want error")
	}
}
