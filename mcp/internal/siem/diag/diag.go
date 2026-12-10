// Package diag holds the validation issue type shared by every SIEM package.
package diag

import (
	"sort"
	"strings"
)

// Issue is one validation finding. Codes starting with "E-" block
// compilation; "W-" codes are reported only.
type Issue struct {
	Code       string `json:"code"`
	RuleID     string `json:"rule_id,omitempty"`
	Path       string `json:"path,omitempty"`
	Message    string `json:"message"`
	Suggestion string `json:"suggestion,omitempty"`
}

// IsError reports whether the issue blocks compilation.
func (i Issue) IsError() bool { return strings.HasPrefix(i.Code, "E-") }

// Split separates errors and warnings, each sorted for stable output.
func Split(issues []Issue) (errs, warns []Issue) {
	errs, warns = []Issue{}, []Issue{}
	for _, i := range issues {
		if i.IsError() {
			errs = append(errs, i)
		} else {
			warns = append(warns, i)
		}
	}
	sortIssues(errs)
	sortIssues(warns)
	return errs, warns
}

func sortIssues(s []Issue) {
	sort.SliceStable(s, func(a, b int) bool {
		if s[a].RuleID != s[b].RuleID {
			return s[a].RuleID < s[b].RuleID
		}
		if s[a].Code != s[b].Code {
			return s[a].Code < s[b].Code
		}
		return s[a].Path < s[b].Path
	})
}
