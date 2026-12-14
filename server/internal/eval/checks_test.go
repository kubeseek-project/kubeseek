package eval

import (
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/checks"
)

// An object failing several checks counts once; only failing objects of
// failing checks count, and one without a uid is told apart by its name.
func TestFailObjects(t *testing.T) {
	ns := "shop"
	obj := func(uid, name, result string) checks.Object {
		return checks.Object{UID: uid, Kind: "Deployment", Namespace: &ns, Name: name, Result: result}
	}
	res := &checks.Results{Checks: []checks.Check{
		{ID: "a", Result: checks.Fail, Objects: []checks.Object{obj("u1", "web", checks.Fail), obj("u2", "api", checks.Pass)}},
		{ID: "b", Result: checks.Fail, Objects: []checks.Object{obj("u1", "web", checks.Fail), obj("", "batch", checks.Fail), obj("", "cron", checks.Fail)}},
		{ID: "c", Result: checks.Unknown, Objects: []checks.Object{obj("u3", "db", checks.Fail)}},
		{ID: "d", Result: checks.Pass, Objects: []checks.Object{obj("u4", "cache", checks.Pass)}},
	}}
	if got := FailObjects(res); got != 3 {
		t.Errorf("FailObjects = %d, want 3 (web once, batch, cron)", got)
	}
	if s := SummarizeChecks(res); s.FailObjects != 3 {
		t.Errorf("summary fail_objects = %d, want 3", s.FailObjects)
	}
}
