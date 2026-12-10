package operators

import "testing"

// A template change replaces no Pods for a Deployment scaled to
// zero, a StatefulSet whose RollingUpdate partition covers every replica, or
// a suspended CronJob; an absent field takes its API default only when the
// spec is observed.
func TestRecreationPossibleFields(t *testing.T) {
	cases := []struct {
		name string
		w    map[string]any
		want string
	}{
		{"deployment default replicas", map[string]any{"kind": "Deployment", "spec_observed": true}, "T"},
		{"deployment scaled to zero", map[string]any{"kind": "Deployment", "replicas": 0.0, "spec_observed": true}, "F"},
		{"deployment projection without replicas", map[string]any{"kind": "Deployment", "spec_observed": false}, "U"},
		{"statefulset partition covers all", map[string]any{"kind": "StatefulSet", "replicas": 3.0, "partition": 3.0, "spec_observed": true}, "F"},
		{"statefulset partition below replicas", map[string]any{"kind": "StatefulSet", "replicas": 3.0, "partition": 2.0, "spec_observed": true}, "T"},
		{"cronjob suspended", map[string]any{"kind": "CronJob", "suspend": true, "spec_observed": true}, "F"},
		{"cronjob default", map[string]any{"kind": "CronJob", "spec_observed": true}, "T"},
		{"cronjob projection", map[string]any{"kind": "CronJob", "spec_observed": false}, "U"},
	}
	for _, c := range cases {
		r := recreationPossible(nil, map[string]any{"workload": c.w})
		if r.Value.Letter() != c.want {
			t.Errorf("%s: got %s %s", c.name, r.Value.Letter(), r.Reason)
		}
	}
}

// The template change request decides the effective suspend: a patch
// that resumes a suspended CronJob runs the next Job; one that does not
// name the field keeps it; a full update without it resumes (API default).
func TestRecreationCronJobSuspendAfterRequest(t *testing.T) {
	suspended := map[string]any{"kind": "CronJob", "suspend": true, "spec_observed": true}
	cases := []struct {
		name string
		req  map[string]any
		want string
	}{
		{"patch resumes", map[string]any{"verb": "patch", "body": map[string]any{"spec": map[string]any{"suspend": false}}}, "T"},
		{"patch keeps", map[string]any{"verb": "patch", "body": map[string]any{"spec": map[string]any{"jobTemplate": map[string]any{}}}}, "F"},
		{"update without field", map[string]any{"verb": "update", "body": map[string]any{"spec": map[string]any{}}}, "T"},
		{"update suspends", map[string]any{"verb": "update", "body": map[string]any{"spec": map[string]any{"suspend": true}}}, "F"},
	}
	for _, c := range cases {
		r := recreationPossible(nil, map[string]any{"workload": suspended, "request": c.req})
		if r.Value.Letter() != c.want {
			t.Errorf("%s: got %s %s", c.name, r.Value.Letter(), r.Reason)
		}
	}
	// an unobserved suspend is decided by a request that sets it
	proj := map[string]any{"kind": "CronJob", "spec_observed": false}
	if r := recreationPossible(nil, map[string]any{"workload": proj, "request": cases[0].req}); r.Value.Letter() != "T" {
		t.Errorf("unobserved suspend, patch resumes: %s", r.Reason)
	}
}
