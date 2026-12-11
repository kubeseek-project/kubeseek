package exceptions

import (
	"fmt"
	"sort"
	"time"

	"github.com/kubeseek-project/kubeseek/contracts/checks"
)

// CheckNames maps every posture check ID and alias to the check's ID.
type CheckNames map[string]string

// NamesOf are the check IDs and aliases of a checks file.
func NamesOf(r *checks.Results) CheckNames {
	n := CheckNames{}
	for _, c := range r.Checks {
		n[c.ID] = c.ID
		for _, a := range c.Aliases {
			n[a] = c.ID
		}
	}
	return n
}

// UnknownCheckError is a check exception naming no known check.
type UnknownCheckError struct {
	Exception string
	Check     string
}

func (e *UnknownCheckError) Error() string {
	return fmt.Sprintf("exception %s: no check %q", e.Exception, e.Check)
}

// Renamed is a check exception that names its check by an alias.
type Renamed struct {
	Exception string
	Alias     string
	Check     string
}

// ResolveChecks checks that every check exception names a check of n. It
// returns the exceptions written with an alias, to warn about, or an
// *UnknownCheckError for the first exception whose check n does not have.
func (s *Set) ResolveChecks(n CheckNames) ([]Renamed, error) {
	var out []Renamed
	for _, e := range s.Exceptions {
		if !e.IsCheck() {
			continue
		}
		id, ok := n[e.Check]
		if !ok {
			return nil, &UnknownCheckError{Exception: e.ID, Check: e.Check}
		}
		if id != e.Check {
			out = append(out, Renamed{Exception: e.ID, Alias: e.Check, Check: id})
		}
	}
	return out, nil
}

// CheckResult is one check with failing objects after the exceptions.
type CheckResult struct {
	Check string `json:"check"`
	// State: Open when no failing object is accepted, Accepted when all
	// are, PartiallyAccepted when some are
	State State `json:"state"`
	// Fail, Accepted: the failing objects and those an exception covers
	Fail     int `json:"fail"`
	Accepted int `json:"accepted"`
	// Exceptions are the ids that cover a failing object of the check
	Exceptions []string `json:"exceptions,omitempty"`
	// Objects maps the uid of each accepted object to the exception ids
	// that cover it
	Objects map[string][]string `json:"objects,omitempty"`
}

// ChecksResult is the check exceptions applied to a checks file. Only
// failing objects can be accepted: a passing object needs nothing and an
// unknown one cannot be accepted, since it is not known what is accepted.
// Framework control results are the engine's and stay as they are.
type ChecksResult struct {
	// Checks are the checks that have failing objects, in file order
	Checks []CheckResult `json:"checks"`
	// Objects counts the accepted check × object pairs
	Objects int `json:"objects"`
	// Accepted, Partial count the checks in those states
	Accepted int `json:"accepted"`
	Partial  int `json:"partially_accepted"`
	// WholeCheck: in force and without a match, so covering every object
	// of their check. Shown apart so a broad exception is seen.
	WholeCheck []string `json:"whole_check,omitempty"`
	// Expired: past their expiry, not applied
	Expired []string `json:"expired,omitempty"`
	// OtherCluster: written for another cluster, not applied
	OtherCluster []string `json:"other_cluster,omitempty"`
	// Unknown: naming a check the file does not have, not applied
	Unknown []string `json:"unknown,omitempty"`
	// Unused: in force but covering no failing object
	Unused []string `json:"unused,omitempty"`
	// SHA256 of the exceptions file
	SHA256 string `json:"sha256"`
}

// Check returns the result of one check, or nil when it has no failing
// object.
func (r *ChecksResult) Check(id string) *CheckResult {
	for i := range r.Checks {
		if r.Checks[i].Check == id {
			return &r.Checks[i]
		}
	}
	return nil
}

// ObjectExceptions are the exception ids that accept one object of a
// check, nil when it is not accepted.
func (r *ChecksResult) ObjectExceptions(check, uid string) []string {
	if c := r.Check(check); c != nil {
		return c.Objects[uid]
	}
	return nil
}

// ApplyChecks marks the failing objects of a checks file that check
// exceptions cover. clusterID is the snapshot's cluster: an exception
// written for another cluster is not applied. It reads the results and
// changes none. now decides which exceptions have expired.
func ApplyChecks(s *Set, f *checks.Results, clusterID string, now time.Time) *ChecksResult {
	res := &ChecksResult{Checks: []CheckResult{}}
	if s == nil {
		s = &Set{}
	}
	res.SHA256 = s.SHA256
	names := NamesOf(f)
	live := map[string][]*Exception{}
	var order []*Exception
	for i := range s.Exceptions {
		e := &s.Exceptions[i]
		if !e.IsCheck() {
			continue
		}
		id, known := names[e.Check]
		switch {
		case !now.Before(e.expiry):
			res.Expired = append(res.Expired, e.ID)
		case e.Cluster != "" && e.Cluster != clusterID:
			res.OtherCluster = append(res.OtherCluster, e.ID)
		case !known:
			res.Unknown = append(res.Unknown, e.ID)
		default:
			live[id] = append(live[id], e)
			order = append(order, e)
			if e.Object == nil {
				res.WholeCheck = append(res.WholeCheck, e.ID)
			}
		}
	}
	used := map[string]bool{}
	for _, c := range f.Checks {
		if c.Counts.Fail == 0 {
			continue
		}
		cr := CheckResult{Check: c.ID, State: Open, Fail: c.Counts.Fail}
		ids := map[string]bool{}
		for _, o := range c.Objects {
			if o.Result != checks.Fail {
				continue
			}
			n := objectName(o)
			var hit []string
			for _, e := range live[c.ID] {
				if e.Object == nil || e.Object.meets(n) {
					hit = append(hit, e.ID)
				}
			}
			if len(hit) == 0 {
				continue
			}
			sort.Strings(hit)
			if cr.Objects == nil {
				cr.Objects = map[string][]string{}
			}
			cr.Objects[o.UID] = hit
			cr.Accepted++
			for _, id := range hit {
				ids[id], used[id] = true, true
			}
		}
		cr.Exceptions = sortedKeys(ids)
		if len(cr.Exceptions) == 0 {
			cr.Exceptions = nil
		}
		switch {
		case cr.Accepted == 0:
		case cr.Accepted == cr.Fail:
			cr.State = Accepted
			res.Accepted++
		default:
			cr.State = PartiallyAccepted
			res.Partial++
		}
		res.Objects += cr.Accepted
		res.Checks = append(res.Checks, cr)
	}
	for _, e := range order {
		if !used[e.ID] {
			res.Unused = append(res.Unused, e.ID)
		}
	}
	return res
}

func objectName(o checks.Object) *Name {
	n := &Name{Kind: o.Kind, Name: o.Name}
	if o.Namespace != nil {
		n.Namespace = *o.Namespace
	}
	return n
}

// Tally counts checks or objects for the pass rate and the coverage with
// the accepted taken out of the failures (posture checks design 8.2, 8.5).
type Tally struct {
	Pass     int `json:"pass"`
	Fail     int `json:"fail"`
	Unknown  int `json:"unknown"`
	Accepted int `json:"accepted"`
}

// PassRate is pass ÷ (pass + fail); accepted are in neither. den 0: no rate.
func (t Tally) PassRate() (num, den int) { return t.Pass, t.Pass + t.Fail }

// Coverage is (pass + fail + accepted) ÷ (pass + fail + accepted +
// unknown): an accepted failure was judged. den 0: no coverage.
func (t Tally) Coverage() (num, den int) {
	judged := t.Pass + t.Fail + t.Accepted
	return judged, judged + t.Unknown
}

// Tallies count the checks (a check whose failing objects are all accepted
// counts as accepted; one partly accepted stays failing) and the check ×
// object pairs of f with r applied. r nil: no exceptions, the file's
// summary.
func Tallies(f *checks.Results, r *ChecksResult) (byCheck, byObject Tally) {
	byCheck = Tally{Pass: f.Summary.Checks.Pass, Fail: f.Summary.Checks.Fail, Unknown: f.Summary.Checks.Unknown}
	byObject = Tally{Pass: f.Summary.Objects.Pass, Fail: f.Summary.Objects.Fail, Unknown: f.Summary.Objects.Unknown}
	if r == nil {
		return
	}
	byCheck.Fail -= r.Accepted
	byCheck.Accepted = r.Accepted
	byObject.Fail -= r.Objects
	byObject.Accepted = r.Objects
	return
}
