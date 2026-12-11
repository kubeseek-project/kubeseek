package api

import (
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/kubeseek-project/kubeseek/contracts/checks"
	"github.com/kubeseek-project/kubeseek/contracts/exceptions"
	"github.com/kubeseek-project/kubeseek/server/internal/bundle"
	"github.com/kubeseek-project/kubeseek/server/internal/eval"
	"github.com/kubeseek-project/kubeseek/server/internal/snapshot"
	"github.com/kubeseek-project/kubeseek/server/internal/store"
)

// Posture checks (server/docs/design.md 12.4). The engine judged them;
// these handlers read checks.json, page and filter it, and never decide or
// recount a result. The approved check exceptions are applied when read by
// the code the CLI uses (contracts/exceptions ApplyChecks, Tallies): they
// mark failing objects as accepted and change no result (12.7).

// checkFiles keeps the last few checks files read: the screen asks for the
// list, then the items, of the same evaluation.
type checkFiles struct {
	mu    sync.Mutex
	order []string
	byID  map[string]*checks.Results
}

const checkCache = 3

func (c *checkFiles) get(id, path string) (*checks.Results, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if r, ok := c.byID[id]; ok {
		return r, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	r, err := checks.Parse(b)
	if err != nil {
		return nil, err
	}
	if c.byID == nil {
		c.byID = map[string]*checks.Results{}
	}
	c.byID[id] = r
	c.order = append(c.order, id)
	if len(c.order) > checkCache {
		delete(c.byID, c.order[0])
		c.order = c.order[1:]
	}
	return r, nil
}

func (c *checkFiles) drop(id string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.byID, id)
	for i, x := range c.order {
		if x == id {
			c.order = append(c.order[:i], c.order[i+1:]...)
			break
		}
	}
}

// checksOf reads the checks of a succeeded evaluation; 404 no_checks when
// it has none (an older evaluation, checks switched off or failed).
func (s *server) checksOf(w http.ResponseWriter, r *http.Request) (*store.Evaluation, *checks.Results, bool) {
	e, ok := s.succeeded(w, r)
	if !ok {
		return nil, nil, false
	}
	res, err := s.loadChecks(e)
	if os.IsNotExist(err) {
		writeError(w, http.StatusNotFound, "no_checks", "the evaluation has no posture check results")
		return nil, nil, false
	}
	if err != nil {
		s.fail(w, err)
		return nil, nil, false
	}
	return e, res, true
}

func (s *server) loadChecks(e *store.Evaluation) (*checks.Results, error) {
	p := filepath.Join(s.Store.Dir(e.ID), bundle.Checks)
	if _, err := os.Stat(p); err != nil {
		return nil, err
	}
	return s.chks.get(e.ID, p)
}

// checkRow is one check of the list: everything but its objects.
type checkRow struct {
	ID          string              `json:"id"`
	Aliases     []string            `json:"aliases"`
	Title       checks.Text         `json:"title"`
	Description checks.Text         `json:"description"`
	Remediation checks.Text         `json:"remediation"`
	Group       string              `json:"group"`
	Level       *string             `json:"level"`
	Severity    string              `json:"severity"`
	Basis       []checks.Basis      `json:"basis"`
	Result      string              `json:"result"`
	Reason      *string             `json:"reason"`
	Counts      checks.ObjectTally  `json:"counts"`
	Mappings    map[string][]string `json:"mappings"`
	// Paths are the TRUE paths a failing object lies on, without repeats.
	Paths []string `json:"paths"`
	// Infrastructure counts failing objects the engine marked as node
	// infrastructure (DaemonSets with host access, the control plane).
	Infrastructure int `json:"infrastructure"`
	// Acceptance: set when an approved exception covers a failing object
	Acceptance *checkAccepted `json:"acceptance,omitempty"`
}

// checkAccepted is what the exceptions do to one check's failing objects.
type checkAccepted struct {
	State      exceptions.State `json:"state"`
	Fail       int              `json:"fail"`
	Accepted   int              `json:"accepted"`
	Exceptions []string         `json:"exceptions"`
}

// checkAcceptance applies the approved check exceptions to the checks of e.
// The store's exceptions have no cluster, so the evaluation's is given.
func (s *server) checkAcceptance(e *store.Evaluation, res *checks.Results) (*exceptions.ChecksResult, error) {
	set, _, err := s.approved()
	if err != nil {
		return nil, err
	}
	return exceptions.ApplyChecks(set, res, e.ClusterID, s.Now()), nil
}

// accepted is the row entry of check id, nil when no failing object is accepted.
func accepted(acc *exceptions.ChecksResult, id string) *checkAccepted {
	c := acc.Check(id)
	if c == nil || c.Accepted == 0 {
		return nil
	}
	return &checkAccepted{State: c.State, Fail: c.Fail, Accepted: c.Accepted, Exceptions: c.Exceptions}
}

// acceptanceHead is the exceptions part of the check list.
func acceptanceHead(acc *exceptions.ChecksResult) map[string]any {
	list := func(v []string) []string {
		if v == nil {
			return []string{}
		}
		return v
	}
	return map[string]any{
		"accepted":           acc.Accepted,
		"partially_accepted": acc.Partial,
		"objects":            acc.Objects,
		"whole_check":        list(acc.WholeCheck),
		"unknown":            list(acc.Unknown),
		"unused":             list(acc.Unused),
	}
}

func rowOf(c *checks.Check) checkRow {
	row := checkRow{ID: c.ID, Aliases: c.Aliases, Title: c.Title, Description: c.Description, Remediation: c.Remediation,
		Group: c.Group, Level: c.Level, Severity: c.Severity, Basis: c.Basis, Result: c.Result, Reason: c.Reason,
		Counts: c.Counts, Mappings: c.Mappings, Paths: []string{}}
	if row.Aliases == nil {
		row.Aliases = []string{}
	}
	if row.Mappings == nil {
		row.Mappings = map[string][]string{}
	}
	seen := map[string]bool{}
	for _, o := range c.Objects {
		for _, p := range o.Paths {
			if !seen[p] {
				seen[p] = true
				row.Paths = append(row.Paths, p)
			}
		}
		if o.Result == checks.Fail && o.Infrastructure != nil {
			row.Infrastructure++
		}
	}
	sort.Strings(row.Paths)
	return row
}

// meta is the head of a checks file.
func meta(e *store.Evaluation, res *checks.Results) map[string]any {
	return map[string]any{
		"evaluation":      e.ID,
		"engine_version":  res.EngineVersion,
		"cluster_version": res.ClusterVersion,
		"pss_version":     res.PSSVersion,
		"catalog_sha256":  res.CatalogSHA256,
		"labels":          res.Labels,
	}
}

// listChecks is the checks of an evaluation without their objects, the
// summary, the group counts and the frameworks the engine decided.
func (s *server) listChecks(w http.ResponseWriter, r *http.Request) {
	e, res, ok := s.checksOf(w, r)
	if !ok {
		return
	}
	acc, err := s.checkAcceptance(e, res)
	if err != nil {
		s.fail(w, err)
		return
	}
	rows := make([]checkRow, 0, len(res.Checks))
	for i := range res.Checks {
		row := rowOf(&res.Checks[i])
		row.Acceptance = accepted(acc, row.ID)
		rows = append(rows, row)
	}
	byCheck, byObject := exceptions.Tallies(res, acc)
	fws := []map[string]any{}
	for _, f := range res.Frameworks {
		fws = append(fws, map[string]any{"id": f.ID, "version": f.Version, "title": f.Title, "summary": f.Summary})
	}
	out := meta(e, res)
	out["summary"] = eval.SummarizeChecks(res)
	// the pass rate and coverage counts with the accepted taken out, as the CLI counts them
	out["tallies"] = map[string]exceptions.Tally{"checks": byCheck, "objects": byObject}
	out["acceptance"] = acceptanceHead(acc)
	out["checks"] = rows
	out["frameworks"] = fws
	writeJSON(w, http.StatusOK, out)
}

// findCheck finds a check by its id or one of its aliases (an id the check
// had before a rename).
func findCheck(res *checks.Results, id string) *checks.Check {
	for i := range res.Checks {
		if res.Checks[i].ID == id {
			return &res.Checks[i]
		}
	}
	for i := range res.Checks {
		for _, a := range res.Checks[i].Aliases {
			if a == id {
				return &res.Checks[i]
			}
		}
	}
	return nil
}

// getCheck is one check and a page of its objects, filtered by result,
// namespace and a text in the kind, namespace or name.
func (s *server) getCheck(w http.ResponseWriter, r *http.Request) {
	e, res, ok := s.checksOf(w, r)
	if !ok {
		return
	}
	c := findCheck(res, r.PathValue("check"))
	if c == nil {
		writeError(w, http.StatusNotFound, "not_found", "no such check in the evaluation")
		return
	}
	acc, err := s.checkAcceptance(e, res)
	if err != nil {
		s.fail(w, err)
		return
	}
	q := r.URL.Query()
	result := strings.ToUpper(q.Get("result"))
	switch result {
	case "", checks.Pass, checks.Fail, checks.Unknown:
	default:
		badRequest(w, "result must be PASS, FAIL or UNKNOWN")
		return
	}
	limit, offset := 100, 0
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 1000 {
			badRequest(w, "limit must be between 1 and 1000")
			return
		}
		limit = n
	}
	if v := q.Get("offset"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			badRequest(w, "offset must be 0 or more")
			return
		}
		offset = n
	}
	_, nsGiven := q["ns"]
	ns, text := q.Get("ns"), strings.ToLower(q.Get("q"))
	matched := []checks.Object{}
	for _, o := range c.Objects {
		if result != "" && o.Result != result {
			continue
		}
		if nsGiven && (o.Namespace == nil && ns != "" || o.Namespace != nil && *o.Namespace != ns) {
			continue
		}
		if text != "" {
			hay := strings.ToLower(o.Kind + " " + o.Name)
			if o.Namespace != nil {
				hay += " " + strings.ToLower(*o.Namespace)
			}
			if !strings.Contains(hay, text) {
				continue
			}
		}
		matched = append(matched, o)
	}
	// failing objects first, then unknown, then passing; on a path first
	order := map[string]int{checks.Fail: 0, checks.Unknown: 1, checks.Pass: 2}
	sort.SliceStable(matched, func(i, j int) bool {
		a, b := matched[i], matched[j]
		if order[a.Result] != order[b.Result] {
			return order[a.Result] < order[b.Result]
		}
		if (len(a.Paths) > 0) != (len(b.Paths) > 0) {
			return len(a.Paths) > 0
		}
		return objectKey(a) < objectKey(b)
	})
	total := len(matched)
	page := []checkObject{}
	if offset < total {
		for _, o := range matched[offset:min(total, offset+limit)] {
			if o.Evidence == nil {
				o.Evidence = []checks.Evidence{}
			}
			if o.Paths == nil {
				o.Paths = []string{}
			}
			page = append(page, checkObject{Object: o, Exceptions: acc.ObjectExceptions(c.ID, o.UID)})
		}
	}
	namespaces := map[string]bool{}
	for _, o := range c.Objects {
		if o.Namespace != nil {
			namespaces[*o.Namespace] = true
		}
	}
	nsList := make([]string, 0, len(namespaces))
	for n := range namespaces {
		nsList = append(nsList, n)
	}
	sort.Strings(nsList)
	controls := map[string][]map[string]any{}
	for _, f := range res.Frameworks {
		for _, ctl := range f.Controls {
			for _, id := range ctl.Checks {
				if id == c.ID {
					controls[f.ID] = append(controls[f.ID], map[string]any{"id": ctl.ID, "title": ctl.Title, "result": ctl.Result})
				}
			}
		}
	}
	out := meta(e, res)
	row := rowOf(c)
	row.Acceptance = accepted(acc, c.ID)
	out["check"] = row
	out["objects"] = page
	out["total"] = total
	out["offset"] = offset
	out["namespaces"] = nsList
	out["controls"] = controls
	writeJSON(w, http.StatusOK, out)
}

// checkObject is an object of a check with the exceptions that accept it.
type checkObject struct {
	checks.Object
	Exceptions []string `json:"exceptions,omitempty"`
}

func objectKey(o checks.Object) string {
	ns := ""
	if o.Namespace != nil {
		ns = *o.Namespace
	}
	return ns + "/" + o.Kind + "/" + o.Name
}

// framework is one framework's control results as the engine decided them,
// with the title and result of every check they link to.
func (s *server) framework(w http.ResponseWriter, r *http.Request) {
	e, res, ok := s.checksOf(w, r)
	if !ok {
		return
	}
	fid := r.PathValue("fid")
	for i := range res.Frameworks {
		f := &res.Frameworks[i]
		if f.ID != fid {
			continue
		}
		linked := map[string]map[string]any{}
		for _, ctl := range f.Controls {
			for _, id := range ctl.Checks {
				if _, done := linked[id]; done {
					continue
				}
				if c := findCheck(res, id); c != nil {
					linked[id] = map[string]any{"title": c.Title, "result": c.Result, "severity": c.Severity, "group": c.Group}
				}
			}
		}
		out := meta(e, res)
		out["framework"] = f
		out["checks"] = linked
		writeJSON(w, http.StatusOK, out)
		return
	}
	writeError(w, http.StatusNotFound, "no_framework", "the engine decided no controls of that framework for this evaluation")
}

// checkFailure is a check an asset fails or could not be judged on.
type checkFailure struct {
	ID       string      `json:"id"`
	Title    checks.Text `json:"title"`
	Severity string      `json:"severity"`
	Group    string      `json:"group"`
	Result   string      `json:"result"`
	Paths    int         `json:"paths"`
	// Exceptions accept the failure (a failing object only)
	Exceptions []string `json:"exceptions,omitempty"`
	// Via is the owner the check judged, when it is not the asset itself
	// (a Pod's Deployment, say).
	Via *owner `json:"via,omitempty"`
}

// owner is the object a check judged in place of the asset.
type owner struct {
	UID       string  `json:"uid"`
	Kind      string  `json:"kind"`
	Namespace *string `json:"namespace"`
	Name      string  `json:"name"`
}

// checkFailures lists the failing and unknown checks of an asset or of
// the top-level owner the engine judged it under.
func checkFailures(res *checks.Results, snap *snapshot.Snapshot, uid string, acc *exceptions.ChecksResult) []checkFailure {
	byUID := map[string]*snapshot.Asset{}
	for _, a := range snap.Assets {
		byUID[a.UID] = a
	}
	// the asset and its controllers up the owner chain
	chain := map[string]bool{uid: true}
	cur := byUID[uid]
	for depth := 0; cur != nil && depth < 8; depth++ {
		var next *snapshot.Asset
		for _, o := range cur.Owners {
			if o.Controller || len(cur.Owners) == 1 {
				chain[o.UID] = true
				next = byUID[o.UID]
				break
			}
		}
		cur = next
	}
	out := []checkFailure{}
	for i := range res.Checks {
		c := &res.Checks[i]
		for j := range c.Objects {
			o := &c.Objects[j]
			if !chain[o.UID] || (o.Result != checks.Fail && o.Result != checks.Unknown) {
				continue
			}
			f := checkFailure{ID: c.ID, Title: c.Title, Severity: c.Severity, Group: c.Group, Result: o.Result, Paths: len(o.Paths),
				Exceptions: acc.ObjectExceptions(c.ID, o.UID)}
			if o.UID != uid {
				f.Via = &owner{UID: o.UID, Kind: o.Kind, Namespace: o.Namespace, Name: o.Name}
			}
			out = append(out, f)
			break
		}
	}
	sev := map[string]int{"HIGH": 0, "MEDIUM": 1, "LOW": 2}
	sort.SliceStable(out, func(i, j int) bool {
		if (out[i].Result == checks.Fail) != (out[j].Result == checks.Fail) {
			return out[i].Result == checks.Fail
		}
		if (out[i].Paths > 0) != (out[j].Paths > 0) {
			return out[i].Paths > 0
		}
		return sev[out[i].Severity] < sev[out[j].Severity]
	})
	return out
}
