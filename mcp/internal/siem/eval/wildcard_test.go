package eval

import "testing"

func TestWildcardCached(t *testing.T) {
	cases := []struct {
		pattern, s string
		want       bool
	}{
		{"kubectl", "KubeCtl", true},
		{"kubectl", "kubectl2", false},
		{"", "", true},
		{"", "x", false},
		{"*", "", true},
		{"*token*", "/var/run/secrets/kubernetes.io/serviceaccount/TOKEN", true},
		{"/var/run/*/token", "/var/run/secrets/token", true},
		{"/var/run/*/token", "/var/run/secrets/token2", false},
		{"web-?", "web-0", true},
		{"web-?", "web-", false},
		{`a\*b`, "a*b", true},
		{`a\*b`, "axb", false},
		{`a\?b`, "a?b", true},
		{"*ü*", "MÜNCHEN", true},
	}
	for round := 0; round < 2; round++ { // second round hits the cache
		for _, c := range cases {
			if got := wildcard(c.pattern, c.s); got != c.want {
				t.Errorf("round %d: wildcard(%q, %q) = %v, want %v", round, c.pattern, c.s, got, c.want)
			}
		}
	}
}
