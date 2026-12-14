package facts

import (
	"strings"
	"testing"
)

// TestIRSASubjectNameLongPattern: '*' is filled with a short word, or with
// nothing when the word would make the name longer than an object name may
// be; either way the name matches the pattern.
func TestIRSASubjectNameLongPattern(t *testing.T) {
	long := strings.Repeat("a", 56)
	for _, c := range []struct {
		subject IRSATrustSubject
		want    string
	}{
		{IRSATrustSubject{Name: "app-*", Pattern: true}, "app-" + irsaPatternStar},
		{IRSATrustSubject{Name: long + "*x", Pattern: true}, long + "x"},
		{IRSATrustSubject{Name: long + "*" + "?", Pattern: true}, long + irsaPatternOne},
		{IRSATrustSubject{Name: "deployer"}, "deployer"},
	} {
		got := irsaSubjectName(c.subject)
		if got != c.want {
			t.Errorf("%s: got %s, want %s", c.subject.Name, got, c.want)
		}
		if !validObjectName(got) || (c.subject.Pattern && !iamGlob(c.subject.Name, got)) {
			t.Errorf("%s: %s is not a valid matching name", c.subject.Name, got)
		}
	}
}
