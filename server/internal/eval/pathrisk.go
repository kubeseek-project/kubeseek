package eval

import (
	"encoding/json"
	"path/filepath"
	"strings"

	"github.com/kubeseek-project/kubeseek/server/internal/bundle"
	"github.com/kubeseek-project/kubeseek/server/internal/store"
)

// PathSeverities are the impact severities the action recommendation gives a
// path, highest first; NONE counts a TRUE path it gave none of them.
var PathSeverities = []string{"CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"}

// recommendedPaths is the part of action-recommendations.json counted here.
type recommendedPaths struct {
	Format      string `json:"format"`
	PathResults []struct {
		PathID string `json:"path_id"`
		Impact *struct {
			Severity string `json:"severity"`
		} `json:"impact"`
	} `json:"path_results"`
}

// pathsBySeverity counts the digest's TRUE paths by the impact severity the
// recommendation gave each (keyed scenario/path). The counts add up to the
// TRUE paths: one the recommendation did not grade, or graded outside the
// four severities, counts as NONE. Nothing is decided here; the severities
// are the recommendation's.
func pathsBySeverity(d *Digest, rec []byte) (map[string]int, error) {
	var r recommendedPaths
	if err := json.Unmarshal(rec, &r); err != nil {
		return nil, err
	}
	sev := map[string]string{}
	for _, p := range r.PathResults {
		if p.Impact != nil {
			sev[strings.ToLower(p.PathID)] = strings.ToUpper(p.Impact.Severity)
		}
	}
	out := map[string]int{}
	for _, s := range PathSeverities {
		out[s] = 0
	}
	for _, p := range d.Paths {
		if p.Value != "TRUE" {
			continue
		}
		s := sev[strings.ToLower(p.Scenario+"/"+p.Path)]
		if _, ok := out[s]; !ok {
			s = "NONE"
		}
		out[s]++
	}
	return out, nil
}

// fillPathsBySeverity adds paths_by_severity to the stored summaries of
// evaluations finished before the server counted it, from their digest and
// recommendation. One without a recommendation, or whose files do not read,
// keeps its summary as it was (the dashboard shows no record, not zero).
func (m *Manager) fillPathsBySeverity() {
	before := ""
	for {
		page, err := m.st.List(500, before)
		if err != nil || len(page) == 0 {
			return
		}
		for _, e := range page {
			if e.State != store.Succeeded || len(e.Summary) == 0 {
				continue
			}
			var sum map[string]json.RawMessage
			if json.Unmarshal(e.Summary, &sum) != nil {
				continue
			}
			if _, ok := sum["paths_by_severity"]; ok || string(sum["recommendations"]) != "true" {
				continue
			}
			dir := m.st.Dir(e.ID)
			rec, err := readLimited(filepath.Join(dir, bundle.Recommendations), m.limits.MaxFileBytes)
			if err != nil {
				m.log.Printf("evaluation %s: paths_by_severity not counted: %v", e.ID, err)
				continue
			}
			dg, err := readDigest(filepath.Join(dir, bundle.Digest), m.limits.MaxFileBytes)
			if err != nil {
				m.log.Printf("evaluation %s: paths_by_severity not counted: %v", e.ID, err)
				continue
			}
			counts, err := pathsBySeverity(dg, rec)
			if err != nil {
				m.log.Printf("evaluation %s: paths_by_severity not counted: %v", e.ID, err)
				continue
			}
			sum["paths_by_severity"], _ = json.Marshal(counts)
			e.Summary, _ = json.Marshal(sum)
			if err := m.st.Update(e); err != nil {
				m.log.Printf("evaluation %s: paths_by_severity not stored: %v", e.ID, err)
			}
		}
		before = page[len(page)-1].ID
	}
}
