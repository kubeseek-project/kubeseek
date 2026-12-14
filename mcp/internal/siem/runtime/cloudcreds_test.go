package runtime

import (
	"strings"
	"testing"
)

// The cloud credential endpoints (KubeSeek-073 Pod Identity Agent, KubeSeek-074
// node IMDS) have runtime rules: a connection from a hand-typed tool in a
// container to the endpoint address on port 80. Node agents that query IMDS
// under their own process names stay out; a dropped binary is a known miss.
func TestCloudCredentialEndpointRules(t *testing.T) {
	c := Builtin()
	want := map[string]string{
		"query_cloud_imds":          "169.254.169.254",
		"obtain_cloud_pod_identity": "169.254.170.23",
	}
	var cov []StepCoverage
	for act := range want {
		e := c.Actions[act]
		if e == nil || e.SameAs != "" || e.Category != "network_connection" {
			t.Fatalf("%s: want an own network_connection entry, got %+v", act, e)
		}
		if _, ok := c.NotObservable[act]; ok {
			t.Fatalf("%s is both a rule and not observable", act)
		}
		cov = append(cov, StepCoverage{ScenarioID: "KubeSeek-T", PathID: "p001", StepID: "s-" + act, Action: act, Telemetry: CoveredRuntime, RuleKey: e.Key(), Status: "TRUE"})
	}
	res, err := Run(c, cov, Options{BuildOptions: BuildOptions{Date: "2026-12-14", Targets: []string{"splunk", "elastic", "sentinel"}}})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Rules) != len(want) {
		t.Fatalf("want %d rules, got %d", len(want), len(res.Rules))
	}
	for _, r := range res.Rules {
		ip := want[r.Key]
		if !r.Valid || len(r.Queries) != 3 {
			t.Fatalf("%s: valid=%v errors=%v queries=%d", r.Key, r.Valid, r.Errors, len(r.Queries))
		}
		for _, s := range []string{"fd.sip", ip, "fd.sport=80", "proc.name in (", "container.id"} {
			if !strings.Contains(r.Falco.Condition, s) {
				t.Errorf("%s: falco condition lacks %q: %s", r.Key, s, r.Falco.Condition)
			}
		}
		for _, q := range r.Queries {
			if !strings.Contains(q.Query, ip) {
				t.Errorf("%s %s query lacks %s:\n%s", r.Key, q.Target, ip, q.Query)
			}
		}
		if len(r.Score.Missed) != 1 || !strings.HasPrefix(r.Score.Missed[0], "a dropped binary") {
			t.Errorf("%s: missed variants %v, want only the dropped binary", r.Key, r.Score.Missed)
		}
		if r.Score.Detected == 0 || r.Score.Detected != r.Score.AttackEvents-1 {
			t.Errorf("%s: detected %d of %d attack events", r.Key, r.Score.Detected, r.Score.AttackEvents)
		}
	}
	for _, r := range res.Rules {
		switch r.Key {
		case "query_cloud_imds":
			// aws-k8s-agent, the EBS CSI driver and cluster-autoscaler query IMDS all day
			if r.Score.NoisePerDay != 0 {
				t.Errorf("IMDS rule fires on node agents: %.0f/day", r.Score.NoisePerDay)
			}
		case "obtain_cloud_pod_identity":
			// a Python SDK refreshing Pod Identity credentials is the same connection
			if r.Score.NoisePerDay == 0 {
				t.Errorf("Pod Identity rule should count SDK refreshes as noise")
			}
		}
	}
}
