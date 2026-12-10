package cluster

import "testing"

func TestSubjectMatches(t *testing.T) {
	sa := "system:serviceaccount:app:web"
	cases := []struct {
		s    Subject
		id   string
		want bool
	}{
		{Subject{Kind: "ServiceAccount", Namespace: "app", Name: "web"}, sa, true},
		{Subject{Kind: "ServiceAccount", Namespace: "other", Name: "web"}, sa, false},
		{Subject{Kind: "Group", Name: "system:serviceaccounts:app"}, sa, true},
		{Subject{Kind: "Group", Name: "system:serviceaccounts:other"}, sa, false},
		{Subject{Kind: "Group", Name: "system:serviceaccounts"}, sa, true},
		{Subject{Kind: "Group", Name: "system:authenticated"}, sa, true},
		{Subject{Kind: "Group", Name: "system:authenticated"}, "system:anonymous", false},
		{Subject{Kind: "Group", Name: "system:unauthenticated"}, "system:anonymous", true},
		{Subject{Kind: "User", Name: "system:anonymous"}, "system:anonymous", true},
		{Subject{Kind: "Group", Name: "developers"}, sa, false},
	}
	for _, c := range cases {
		if got := SubjectMatches(c.s, c.id); got != c.want {
			t.Errorf("SubjectMatches(%+v, %s) = %v, want %v", c.s, c.id, got, c.want)
		}
	}
}
