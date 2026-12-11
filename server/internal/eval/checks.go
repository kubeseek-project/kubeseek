package eval

import (
	"fmt"
	"sort"

	"github.com/kubeseek-project/kubeseek/contracts/checks"
	"github.com/kubeseek-project/kubeseek/server/internal/store"
)

// checksBound checks that a checks file was computed from the evaluation's
// sealed input and linked to the uploaded report. The runner always gives
// the engine the report, so a file without report_sha256 is as wrong as one
// with another report's hash: one bundle that disagrees with itself is a
// defect of the runner or the engine, and the whole result is refused
// (server/docs/design.md 12.2).
func checksBound(c *checks.Results, e *store.Evaluation, reportSHA256 string) error {
	if c.SnapshotSHA256 != e.SnapshotSHA256 {
		return fmt.Errorf("snapshot_sha256 %q is not the evaluation's snapshot %s", c.SnapshotSHA256, e.SnapshotSHA256)
	}
	switch {
	case e.SupplementSHA256 == "" && c.SupplementSHA256 != nil:
		return fmt.Errorf("supplement_sha256 is set but the evaluation has no supplement")
	case e.SupplementSHA256 != "" && (c.SupplementSHA256 == nil || *c.SupplementSHA256 != e.SupplementSHA256):
		return fmt.Errorf("supplement_sha256 is not the evaluation's supplement %s", e.SupplementSHA256)
	}
	if c.ReportSHA256 == nil || *c.ReportSHA256 != reportSHA256 {
		return fmt.Errorf("report_sha256 is not the uploaded report's %s", reportSHA256)
	}
	return nil
}

// ChecksSummary is what the evaluation list and the home screen show of
// the posture checks without opening the file. The server only copies and
// counts the engine's results; it decides none.
type ChecksSummary struct {
	Checks  checks.CheckTally  `json:"checks"`
	Objects checks.ObjectTally `json:"objects"`
	// FailBySeverity counts failing checks by severity (HIGH, MEDIUM, LOW).
	FailBySeverity map[string]int `json:"fail_by_severity"`
	// Linked counts failing checks with a failing object on a TRUE path.
	Linked         int                `json:"linked"`
	Groups         []GroupTally       `json:"groups"`
	Frameworks     []FrameworkSummary `json:"frameworks"`
	ClusterVersion *string            `json:"cluster_version"`
	PSSVersion     *string            `json:"pss_version"`
	CatalogSHA256  string             `json:"catalog_sha256"`
}

// GroupTally counts the checks of one group by result.
type GroupTally struct {
	ID string `json:"id"`
	checks.CheckTally
}

// FrameworkSummary is the engine's control counts of one framework.
type FrameworkSummary struct {
	ID      string                `json:"id"`
	Version string                `json:"version"`
	Summary checks.FrameworkTally `json:"summary"`
}

// SummarizeChecks counts a checks file for the evaluation summary.
func SummarizeChecks(c *checks.Results) *ChecksSummary {
	s := &ChecksSummary{
		Checks: c.Summary.Checks, Objects: c.Summary.Objects,
		FailBySeverity: map[string]int{}, Groups: []GroupTally{}, Frameworks: []FrameworkSummary{},
		ClusterVersion: c.ClusterVersion, PSSVersion: c.PSSVersion, CatalogSHA256: c.CatalogSHA256,
	}
	groups := map[string]*GroupTally{}
	for i := range c.Checks {
		k := &c.Checks[i]
		g := groups[k.Group]
		if g == nil {
			g = &GroupTally{ID: k.Group}
			groups[k.Group] = g
		}
		switch k.Result {
		case checks.Pass:
			g.Pass++
		case checks.Fail:
			g.Fail++
			s.FailBySeverity[k.Severity]++
			if Linked(k) {
				s.Linked++
			}
		case checks.Unknown:
			g.Unknown++
		case checks.NotApplicable:
			g.NotApplicable++
		}
	}
	for _, g := range groups {
		s.Groups = append(s.Groups, *g)
	}
	sort.Slice(s.Groups, func(i, j int) bool { return s.Groups[i].ID < s.Groups[j].ID })
	for _, f := range c.Frameworks {
		s.Frameworks = append(s.Frameworks, FrameworkSummary{ID: f.ID, Version: f.Version, Summary: f.Summary})
	}
	return s
}

// Linked reports whether a failing object of the check lies on a TRUE path.
func Linked(c *checks.Check) bool {
	for _, o := range c.Objects {
		if len(o.Paths) > 0 {
			return true
		}
	}
	return false
}
