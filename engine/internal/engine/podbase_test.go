package engine

import (
	"regexp"
	"testing"
)

// podBase is the regular expression ^(.*)-[0-9a-f]{8}$ the renamer used.
func TestPodBaseMatchesTheExpression(t *testing.T) {
	re := regexp.MustCompile(`^(.*)-[0-9a-f]{8}$`)
	for _, s := range []string{"", "-", "abcdef01", "-abcdef01", "x-abcdef01", "kubeseek-pod-0123abcd",
		"kubeseek-pod-0123ABCD", "kubeseek-pod-0123abcg", "a-b-01234567", "a--01234567", "a-0123456", "a-012345678",
		"web-6d4cf56db6-abcde", "x-abcdef01-", "日本-abcdef01"} {
		m := re.FindStringSubmatch(s)
		b, ok := podBase(s)
		if ok != (m != nil) || ok && b != m[1] {
			t.Errorf("%q: podBase (%q, %v), expression %v", s, b, ok, m)
		}
	}
}
