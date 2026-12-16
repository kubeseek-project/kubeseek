package api

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"

	"github.com/kubeseek-project/kubeseek/contracts/checks"
	"github.com/kubeseek-project/kubeseek/server/internal/snapshot"
	"github.com/kubeseek-project/kubeseek/server/internal/source"
	"github.com/kubeseek-project/kubeseek/server/internal/store"
)

// snapshotLimit bounds the snapshot the server reads back (the upload
// limit of one file).
const snapshotLimit = 1 << 30

// snapshots keeps the last few snapshots read, since a dashboard view asks
// for the same evaluation's assets several times.
type snapshots struct {
	mu    sync.Mutex
	order []string
	byID  map[string]*snapshot.Snapshot
}

const snapshotCache = 3

func (c *snapshots) get(id, path string) (*snapshot.Snapshot, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if s, ok := c.byID[id]; ok {
		return s, nil
	}
	s, err := snapshot.Read(path, snapshotLimit)
	if err != nil {
		return nil, err
	}
	if c.byID == nil {
		c.byID = map[string]*snapshot.Snapshot{}
	}
	c.byID[id] = s
	c.order = append(c.order, id)
	if len(c.order) > snapshotCache {
		delete(c.byID, c.order[0])
		c.order = c.order[1:]
	}
	return s, nil
}

func (c *snapshots) drop(id string) {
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

// snapshotOf reads the sealed snapshot of an evaluation that has one.
func (s *server) snapshotOf(w http.ResponseWriter, e *store.Evaluation) (*snapshot.Snapshot, bool) {
	p := filepath.Join(s.Store.Dir(e.ID), source.SnapshotFile)
	if _, err := os.Stat(p); err != nil {
		writeError(w, http.StatusNotFound, "no_snapshot", "the evaluation has no sealed snapshot")
		return nil, false
	}
	snap, err := s.snaps.get(e.ID, p)
	if err != nil {
		s.fail(w, err)
		return nil, false
	}
	return snap, true
}

// assets lists the objects of an evaluation's snapshot: identities,
// labels, owners and placement, not their settings (those are the
// snapshot's content).
func (s *server) assets(w http.ResponseWriter, r *http.Request) {
	e, ok := s.evaluation(w, r)
	if !ok {
		return
	}
	snap, ok := s.snapshotOf(w, e)
	if !ok {
		return
	}
	assets := snap.Assets
	if assets == nil {
		assets = []*snapshot.Asset{}
	}
	kinds := snap.Kinds
	if kinds == nil {
		kinds = []snapshot.Kind{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"evaluation":         e.ID,
		"cluster_id":         snap.ClusterID,
		"collected_at":       snap.CollectedAt,
		"settings_available": s.AllowSnapshotDownload,
		"kinds":              kinds,
		"assets":             assets,
		"external_endpoints": snap.ExternalEndpoints,
	})
}

// asset is one object; its projected settings only when snapshot download
// is on, since they are the snapshot's content.
func (s *server) asset(w http.ResponseWriter, r *http.Request) {
	e, ok := s.evaluation(w, r)
	if !ok {
		return
	}
	snap, ok := s.snapshotOf(w, e)
	if !ok {
		return
	}
	uid := r.PathValue("uid")
	for _, a := range snap.Assets {
		if a.UID == uid {
			out := map[string]any{"evaluation": e.ID, "asset": a, "settings_available": s.AllowSnapshotDownload}
			if s.AllowSnapshotDownload {
				out["properties"] = a.Properties()
			}
			// the posture checks it fails, when the evaluation has them
			if e.State == store.Succeeded {
				if res, err := s.loadChecks(e); err == nil {
					acc, err := s.checkAcceptance(e, res)
					if err != nil {
						s.fail(w, err)
						return
					}
					out["check_failures"] = checkFailures(res, snap, a.UID, acc)
				} else if !os.IsNotExist(err) {
					s.Log.Printf("checks of %s: %v", e.ID, err)
				}
			}
			writeJSON(w, http.StatusOK, out)
			return
		}
	}
	writeError(w, http.StatusNotFound, "not_found", "no such object in the evaluation's snapshot")
}

// ---- comparison ----

type digestPath struct {
	Scenario      string `json:"scenario"`
	DefinitionRef string `json:"definition_ref"`
	Name          string `json:"name"`
	Path          string `json:"path"`
	Value         string `json:"value"`
	Effect        string `json:"effect"`
	Connections   []struct {
		Effect string   `json:"effect"`
		Source endpoint `json:"source"`
		Via    []string `json:"via"`
		Target endpoint `json:"target"`
	} `json:"connections"`
}

type objName struct {
	Kind      string  `json:"kind"`
	Name      string  `json:"name"`
	Namespace *string `json:"namespace"`
}

type comparedDigest struct {
	names map[string]objName
	paths map[string]*digestPath
}

func (s *server) comparedDigest(e *store.Evaluation) (*comparedDigest, error) {
	d, err := s.readDigest(e)
	if err != nil {
		return nil, err
	}
	out := &comparedDigest{names: map[string]objName{}, paths: map[string]*digestPath{}}
	for k, v := range d.Names {
		var n objName
		if json.Unmarshal(v, &n) == nil {
			out.names[k] = n
		}
	}
	for _, raw := range d.Paths {
		var p digestPath
		if json.Unmarshal(raw, &p) == nil {
			out.paths[p.Scenario+"/"+p.Path] = &p
		}
	}
	return out, nil
}

// name turns a uid into a name; a uid the snapshot did not name stays a uid
// (shown as name unknown).
func (d *comparedDigest) name(uid string) string {
	n, ok := d.names[uid]
	if !ok {
		return "uid:" + uid
	}
	ns := ""
	if n.Namespace != nil {
		ns = *n.Namespace
	}
	return n.Kind + "/" + ns + "/" + n.Name
}

// endpoint is a connection's source or target as the digest gives it. Its
// shape depends on its kind: a Kubernetes object carries a uid; a user, a
// host file, a service endpoint, a node client start, a receiver, the
// external network or a generated role carry other fields, some of them
// references to objects (node_uid, service_ref, backend_ref, identity).
type endpoint map[string]any

// endpointKey names an endpoint so the same one compares equal across two
// evaluations, an object recreated under a new uid included: a uid becomes
// the object's name; an endpoint without one is its kind and every field,
// uids in them named the same way.
func (d *comparedDigest) endpointKey(e endpoint) string {
	if e == nil {
		return ""
	}
	if id, _ := e["id"].(string); e["kind"] == "CloudIdentity" && id != "" {
		return "CloudIdentity/" + id
	}
	if uid, _ := e["uid"].(string); uid != "" {
		c, _ := e["container"].(string)
		return d.name(uid) + "[" + c + "]"
	}
	return d.canon("", map[string]any(e))
}

// canon writes a value with its keys in order; a uid, or a field named
// *_uid, is written as the object's name.
func (d *comparedDigest) canon(key string, v any) string {
	switch x := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var b strings.Builder
		b.WriteString("{")
		for i, k := range keys {
			if i > 0 {
				b.WriteString(",")
			}
			b.WriteString(k + "=" + d.canon(k, x[k]))
		}
		b.WriteString("}")
		return b.String()
	case []any:
		parts := make([]string, len(x))
		for i, item := range x {
			parts[i] = d.canon(key, item)
		}
		sort.Strings(parts)
		return "[" + strings.Join(parts, ",") + "]"
	case string:
		if x != "" && (key == "uid" || strings.HasSuffix(key, "_uid")) {
			return d.name(x)
		}
		return x
	case nil:
		return "-"
	default:
		raw, _ := json.Marshal(x)
		return string(raw)
	}
}

// connections is a path's connections by name, so the same connection to
// a recreated object compares equal.
func (d *comparedDigest) connections(p *digestPath) []string {
	var out []string
	for _, c := range p.Connections {
		var b strings.Builder
		b.WriteString(c.Effect)
		if c.Source != nil {
			b.WriteString("|" + d.endpointKey(c.Source))
		}
		for _, v := range c.Via {
			b.WriteString(">" + d.name(v))
		}
		if c.Target != nil {
			b.WriteString("|" + d.endpointKey(c.Target))
		}
		out = append(out, b.String())
	}
	sort.Strings(out)
	return out
}

// uids is every object a path's connections name: the endpoints' own uids,
// the uids their fields refer to (a node, a service, a backend, a service
// account, a namespace) and the via objects.
func (d *comparedDigest) uids(p *digestPath) []string {
	var out []string
	for _, c := range p.Connections {
		out = collectUIDs("", map[string]any(c.Source), out)
		out = append(out, c.Via...)
		out = collectUIDs("", map[string]any(c.Target), out)
	}
	return out
}

func collectUIDs(key string, v any, out []string) []string {
	switch x := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			out = collectUIDs(k, x[k], out)
		}
	case []any:
		for _, item := range x {
			out = collectUIDs(key, item, out)
		}
	case string:
		if x != "" && (key == "uid" || strings.HasSuffix(key, "_uid")) {
			out = append(out, x)
		}
	}
	return out
}

// Path result changes from base to head.
const (
	changeResolved      = "RESOLVED"       // T → F
	changeNew           = "NEW"            // F → T
	changeKept          = "KEPT"           // T → T
	changeDecided       = "DECIDED"        // U → T, U → F
	changeBecameUnknown = "BECAME_UNKNOWN" // T → U, F → U
	changeUnchanged     = "UNCHANGED"      // F → F, U → U
	changeOutOfScope    = "OUT_OF_SCOPE"   // on one side only
)

func classify(base, head string) string {
	switch {
	case base == head && base == "TRUE":
		return changeKept
	case base == head:
		return changeUnchanged
	case base == "TRUE" && head == "FALSE":
		return changeResolved
	case base == "FALSE" && head == "TRUE":
		return changeNew
	case base == "UNKNOWN":
		return changeDecided
	default:
		return changeBecameUnknown
	}
}

// Asset changes between the two snapshots.
const (
	assetAdded     = "ADDED"
	assetRemoved   = "REMOVED"
	assetChanged   = "CHANGED"
	assetRecreated = "RECREATED" // same kind, namespace and name, another uid
)

type assetChange struct {
	Change    string   `json:"change"`
	Kind      string   `json:"kind"`
	Namespace string   `json:"namespace,omitempty"`
	Name      string   `json:"name"`
	UID       string   `json:"uid"`
	BaseUID   string   `json:"base_uid,omitempty"`
	Fields    []string `json:"fields,omitempty"`
}

func identity(a *snapshot.Asset) string { return a.Type + "/" + a.Namespace + "/" + a.Name }

// changedFields names the parts of two objects that differ, two levels
// deep, leaving out status (it changes without anyone changing the object).
func changedFields(a, b *snapshot.Asset) []string {
	var out []string
	if !reflect.DeepEqual(a.Labels, b.Labels) {
		out = append(out, "labels")
	}
	if !reflect.DeepEqual(a.Owners, b.Owners) {
		out = append(out, "owners")
	}
	var pa, pb map[string]any
	_ = json.Unmarshal(a.Properties(), &pa)
	_ = json.Unmarshal(b.Properties(), &pb)
	keys := map[string]bool{}
	for k := range pa {
		keys[k] = true
	}
	for k := range pb {
		keys[k] = true
	}
	for k := range keys {
		if k == "status" {
			continue
		}
		ma, okA := pa[k].(map[string]any)
		mb, okB := pb[k].(map[string]any)
		if !okA || !okB {
			if !reflect.DeepEqual(pa[k], pb[k]) {
				out = append(out, k)
			}
			continue
		}
		sub := map[string]bool{}
		for x := range ma {
			sub[x] = true
		}
		for x := range mb {
			sub[x] = true
		}
		for x := range sub {
			if !reflect.DeepEqual(ma[x], mb[x]) {
				out = append(out, k+"."+x)
			}
		}
	}
	sort.Strings(out)
	return out
}

func compareAssets(base, head *snapshot.Snapshot) []assetChange {
	baseByUID, headByUID := map[string]*snapshot.Asset{}, map[string]*snapshot.Asset{}
	for _, a := range base.Assets {
		baseByUID[a.UID] = a
	}
	for _, a := range head.Assets {
		headByUID[a.UID] = a
	}
	removedByID := map[string]*snapshot.Asset{}
	for _, a := range base.Assets {
		if headByUID[a.UID] == nil {
			removedByID[identity(a)] = a
		}
	}
	var out []assetChange
	for _, a := range head.Assets {
		b := baseByUID[a.UID]
		switch {
		case b == nil && removedByID[identity(a)] != nil:
			old := removedByID[identity(a)]
			delete(removedByID, identity(a))
			out = append(out, assetChange{Change: assetRecreated, Kind: a.Kind, Namespace: a.Namespace, Name: a.Name, UID: a.UID, BaseUID: old.UID})
		case b == nil:
			out = append(out, assetChange{Change: assetAdded, Kind: a.Kind, Namespace: a.Namespace, Name: a.Name, UID: a.UID})
		default:
			if f := changedFields(b, a); len(f) > 0 {
				out = append(out, assetChange{Change: assetChanged, Kind: a.Kind, Namespace: a.Namespace, Name: a.Name, UID: a.UID, Fields: f})
			}
		}
	}
	for _, a := range removedByID {
		out = append(out, assetChange{Change: assetRemoved, Kind: a.Kind, Namespace: a.Namespace, Name: a.Name, UID: a.UID})
	}
	sort.Slice(out, func(i, j int) bool {
		x, y := out[i], out[j]
		if x.Change != y.Change {
			return x.Change < y.Change
		}
		if x.Kind != y.Kind {
			return x.Kind < y.Kind
		}
		if x.Namespace != y.Namespace {
			return x.Namespace < y.Namespace
		}
		return x.Name < y.Name
	})
	return out
}

func incomplete(s *snapshot.Snapshot) []string {
	var out []string
	for _, k := range s.Kinds {
		if k.Status != "COMPLETE" {
			out = append(out, k.Type+"="+k.Status)
		}
	}
	return out
}

type pathChange struct {
	Key                string        `json:"key"`
	Scenario           string        `json:"scenario"`
	Path               string        `json:"path"`
	Name               string        `json:"name,omitempty"`
	Base               *string       `json:"base"`
	Head               *string       `json:"head"`
	Change             string        `json:"change"`
	ConnectionsChanged bool          `json:"connections_changed,omitempty"`
	ChangedObjects     []assetChange `json:"changed_objects,omitempty"`
}

// comparison compares two successful evaluations of the same cluster:
// path results by scenario and path, and the objects of the two
// snapshots.
func (s *server) comparison(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	ids := [2]string{q.Get("base"), q.Get("head")}
	var evs [2]*store.Evaluation
	for i, id := range ids {
		if !store.ValidID(id) {
			badRequest(w, "base and head must be evaluation ids")
			return
		}
		e, err := s.Store.Get(id)
		if err != nil {
			s.fail(w, err)
			return
		}
		if e.State != store.Succeeded {
			writeError(w, http.StatusConflict, "no_result", "evaluation "+id+" has no result ("+e.State+")")
			return
		}
		evs[i] = e
	}
	if ids[0] == ids[1] {
		badRequest(w, "base and head are the same evaluation")
		return
	}
	if evs[0].ClusterID != evs[1].ClusterID {
		badRequest(w, "the evaluations are of different clusters")
		return
	}
	var digests [2]*comparedDigest
	var snaps [2]*snapshot.Snapshot
	for i, e := range evs {
		d, err := s.comparedDigest(e)
		if err != nil {
			s.fail(w, err)
			return
		}
		digests[i] = d
		snap, ok := s.snapshotOf(w, e)
		if !ok {
			return
		}
		snaps[i] = snap
	}

	assetChanges := compareAssets(snaps[0], snaps[1])
	byUID := map[string]assetChange{}
	for _, c := range assetChanges {
		byUID[c.UID] = c
		if c.BaseUID != "" {
			byUID[c.BaseUID] = c
		}
	}
	assetCounts := map[string]int{assetAdded: 0, assetRemoved: 0, assetChanged: 0, assetRecreated: 0}
	for _, c := range assetChanges {
		assetCounts[c.Change]++
	}

	keys := map[string]bool{}
	for k := range digests[0].paths {
		keys[k] = true
	}
	for k := range digests[1].paths {
		keys[k] = true
	}
	counts := map[string]int{}
	for _, c := range []string{changeResolved, changeNew, changeKept, changeDecided, changeBecameUnknown, changeUnchanged, changeOutOfScope} {
		counts[c] = 0
	}
	rows := []pathChange{}
	for k := range keys {
		b, h := digests[0].paths[k], digests[1].paths[k]
		row := pathChange{Key: k}
		for _, p := range []*digestPath{h, b} {
			if p != nil {
				row.Scenario, row.Path, row.Name = p.Scenario, p.Path, p.Name
				break
			}
		}
		if b != nil {
			row.Base = &b.Value
		}
		if h != nil {
			row.Head = &h.Value
		}
		if b == nil || h == nil {
			row.Change = changeOutOfScope
		} else {
			row.Change = classify(b.Value, h.Value)
			if row.Change == changeKept {
				row.ConnectionsChanged = !reflect.DeepEqual(digests[0].connections(b), digests[1].connections(h))
			}
		}
		counts[row.Change]++
		if row.Change == changeUnchanged {
			continue
		}
		// objects of the path's connections that changed between the two
		// snapshots: shown with the change, not a cause
		seen := map[string]bool{}
		for i, p := range []*digestPath{b, h} {
			if p == nil {
				continue
			}
			for _, uid := range digests[i].uids(p) {
				if c, ok := byUID[uid]; ok && !seen[c.UID] {
					seen[c.UID] = true
					row.ChangedObjects = append(row.ChangedObjects, c)
				}
			}
		}
		rows = append(rows, row)
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].Change != rows[j].Change {
			return rows[i].Change < rows[j].Change
		}
		return rows[i].Key < rows[j].Key
	})

	warnings := []string{}
	for i, label := range []string{"base", "head"} {
		if inc := incomplete(snaps[i]); len(inc) > 0 {
			warnings = append(warnings, label+" snapshot has incomplete kinds: "+strings.Join(inc, ", "))
		}
	}
	if assetChanges == nil {
		assetChanges = []assetChange{}
	}
	// posture checks: compared by the code the CLI diff uses, exceptions left out
	var checkChanges *checksComparison
	var chk [2]*checks.Results
	for i, e := range evs {
		res, err := s.loadChecks(e)
		if err != nil && !os.IsNotExist(err) {
			s.fail(w, err)
			return
		}
		chk[i] = res
	}
	switch {
	case chk[0] != nil && chk[1] != nil:
		checkChanges = compareChecks(chk[0], chk[1])
		if checkChanges.CatalogChanged {
			warnings = append(warnings, "the posture check catalogs differ: a check change may come from a changed check, not from the cluster")
		}
		if !reflect.DeepEqual(chk[0].PSSVersion, chk[1].PSSVersion) {
			warnings = append(warnings, "the Pod Security Standards versions differ: a check change may come from the version")
		}
	case chk[0] != nil || chk[1] != nil:
		warnings = append(warnings, "one of the evaluations has no posture check results: checks not compared")
	}
	side := func(e *store.Evaluation) map[string]any {
		return map[string]any{"id": e.ID, "collected_at": e.CollectedAt, "finished_at": e.FinishedAt}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"base":     side(evs[0]),
		"head":     side(evs[1]),
		"counts":   counts,
		"paths":    rows,
		"assets":   map[string]any{"counts": assetCounts, "changes": assetChanges},
		"checks":   checkChanges,
		"warnings": warnings,
	})
}

// checksComparison is checks.Compare of two evaluations with the counts of
// each group and the titles of the checks it names.
type checksComparison struct {
	*checks.Comparison
	Counts map[string]int         `json:"counts"`
	Titles map[string]checks.Text `json:"titles"`
}

func compareChecks(older, newer *checks.Results) *checksComparison {
	c := checks.Compare(older, newer)
	out := &checksComparison{Comparison: c, Titles: map[string]checks.Text{}, Counts: map[string]int{
		"newly_failing": len(c.NewlyFailing), "resolved": len(c.Resolved), "decided": len(c.Decided),
		"became_unknown": len(c.BecameUnknown), "gone": len(c.Gone)}}
	for _, r := range []*checks.Results{older, newer} { // the newer title wins
		for _, ch := range r.Checks {
			out.Titles[ch.ID] = ch.Title
		}
	}
	return out
}
