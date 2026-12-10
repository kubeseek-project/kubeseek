package candidate

import (
	"testing"

	"github.com/kubeseek-project/kubeseek/recommend/adapter"
)

func TestRuleAllows(t *testing.T) {
	req := func(s string) adapter.Request {
		r, ok := adapter.ParseRequest(s)
		if !ok {
			t.Fatalf("parse %q", s)
		}
		return r
	}
	cases := []struct {
		rule adapter.Rule
		req  string
		want bool
	}{
		{adapter.Rule{APIGroups: []string{"apps"}, Resources: []string{"deployments"}, Verbs: []string{"update"}}, "update apps/deployments in a", true},
		{adapter.Rule{APIGroups: []string{""}, Resources: []string{"deployments"}, Verbs: []string{"update"}}, "update apps/deployments in a", false},
		{adapter.Rule{APIGroups: []string{""}, Resources: []string{"pods"}, Verbs: []string{"create"}}, "create pods/exec in a", false},
		{adapter.Rule{APIGroups: []string{""}, Resources: []string{"pods/exec"}, Verbs: []string{"create"}}, "create pods/exec in a", true},
		{adapter.Rule{APIGroups: []string{""}, Resources: []string{"pods/*"}, Verbs: []string{"create"}}, "create pods/exec in a", true},
		{adapter.Rule{APIGroups: []string{"*"}, Resources: []string{"*"}, Verbs: []string{"*"}}, "delete apps/deployments in a", true},
		{adapter.Rule{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"list"}}, "get secrets in a", false},
		{adapter.Rule{NonResourceURLs: []string{"/metrics*"}, Verbs: []string{"get"}}, "get /metrics/cadvisor", true},
	}
	for _, c := range cases {
		if got := RuleAllows(c.rule, req(c.req)); got != c.want {
			t.Errorf("RuleAllows(%+v, %s) = %v, want %v", c.rule, c.req, got, c.want)
		}
	}
}
