package main

// Read-only commands for the kubeseek CLI. kubeseek runs this binary as a
// process (the cli module imports no engine package), so the views it shows
// of a definition and of a stored report come from here:
//
//	scenario-engine show --id ID [--scenarios DIR]...
//	    one definition as JSON: names, file, overview, start conditions and
//	    each path's steps, and whether the default selection holds it
//	scenario-engine html --report FILE --out FILE [--snapshot FILE]
//	    [--definition ID]... [--scenarios DIR]...
//	    the self-contained HTML report; prints {"paths","connections","nodes",
//	    "object_names"} on stdout
//	scenario-engine digest --report FILE [--snapshot FILE] [--scenarios DIR]...
//	    what the terminal summary shows, as JSON: every path's value, the
//	    connections of the paths that hold (source and target), the reasons
//	    a path stayed undetermined, the assumptions a path's value and each
//	    connection rest on (an end whose existence one supplies says so in
//	    "assumed"), and the names of the objects involved;
//	    with a snapshot that names KubeSeek's own identity (collector.self)
//	    also "self" and, per connection that starts from it, "self": true
//
// None of them evaluates anything.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	ch "github.com/kubeseek-project/kubeseek/contracts/checks"
	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
	"github.com/kubeseek-project/kubeseek/engine/internal/catalog"
	"github.com/kubeseek-project/kubeseek/engine/internal/connection"
	"github.com/kubeseek-project/kubeseek/engine/internal/engine"
	"github.com/kubeseek-project/kubeseek/engine/internal/htmlreport"
	"github.com/kubeseek-project/kubeseek/engine/internal/report"
	"github.com/kubeseek-project/kubeseek/engine/internal/selfmark"
)

func cmdShow(args []string, stdout io.Writer) error {
	fs := newFlagSet("show")
	id := fs.String("id", "", "scenario id or definition ref")
	var dirs multiFlag
	fs.Var(&dirs, "scenarios", "user scenario directory (repeatable)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *id == "" {
		return fmt.Errorf("--id is required")
	}
	cat, err := catalog.Load(scenarioDirs(dirs))
	if err != nil {
		return err
	}
	var d *catalog.Definition
	for _, x := range cat.Definitions {
		if strings.EqualFold(x.ID, *id) || x.Ref == *id {
			d = x
			break
		}
	}
	if d == nil {
		return fmt.Errorf("scenario_not_found: %s", *id)
	}
	inDefault := map[string]bool{}
	for _, k := range cat.Default {
		if k.DefinitionRef == d.Ref {
			inDefault[k.PathID] = true
		}
	}
	inCloud := map[string]bool{}
	for _, e := range cat.CloudDefault {
		if e.Key.DefinitionRef == d.Ref {
			inCloud[e.Key.PathID] = true
		}
	}
	info, _ := d.Doc["info"].(map[string]any)
	actions, _ := d.Doc["actions"].(map[string]any)
	paths := []any{}
	for _, p := range d.Paths {
		steps := []any{}
		raw, _ := p.Doc["steps"].([]any)
		for _, s := range raw {
			sm, _ := s.(map[string]any)
			use, _ := sm["use"].(string)
			name := use
			if am, ok := actions[use].(map[string]any); ok {
				if n, _ := am["name"].(string); n != "" {
					name = n
				}
			}
			steps = append(steps, map[string]any{"use": use, "name": name})
		}
		// a user definition is evaluated whole: every path is in its default
		prow := map[string]any{"id": p.ID, "steps": steps,
			"default_selected": d.Namespace != "builtin" || inDefault[p.ID]}
		if inCloud[p.ID] {
			prow["cloud_default"] = true
		}
		paths = append(paths, prow)
	}
	out := map[string]any{"format": "kubeseek.scenario-definition.v1", "definition_ref": d.Ref, "namespace": d.Namespace,
		"id": d.ID, "name": d.Name, "file": d.File, "overview": info["overview"], "start": info["start"], "paths": paths}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(out); err != nil {
		return err
	}
	_, err = stdout.Write(buf.Bytes())
	return err
}

func cmdHTML(args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("html")
	reportPath := fs.String("report", "", "report file")
	snapshotPath := fs.String("snapshot", "", "snapshot the report was computed from (object names)")
	out := fs.String("out", "", "output file")
	checksPath := fs.String("checks", "", "posture check results of the same snapshot (scenario-engine check; adds the chapter)")
	var dirs, only multiFlag
	fs.Var(&dirs, "scenarios", "user scenario directory (repeatable)")
	fs.Var(&only, "definition", "show only this scenario id (repeatable)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *reportPath == "" || *out == "" {
		return fmt.Errorf("--report and --out are required")
	}
	stored, err := report.Read(*reportPath)
	if err != nil {
		return err
	}
	cat, err := catalog.Load(scenarioDirs(dirs))
	if err != nil {
		return err
	}
	proj := projectReport(stored.Doc, cat)
	proj["report_file_sha256"] = wire.SHA256Hex(stored.Raw)
	if len(only) > 0 {
		paths, _ := proj["paths"].(map[string]any)
		for k := range paths {
			id, _, _ := strings.Cut(k, "/")
			keep := false
			for _, o := range only {
				keep = keep || strings.EqualFold(id, o)
			}
			if !keep {
				delete(paths, k)
			}
		}
	}
	in := htmlreport.Input{Projection: proj, Catalog: cat, Generated: time.Now()}
	if *checksPath != "" {
		res, err := readChecks(*checksPath, stored.Doc)
		if err != nil {
			return err
		}
		in.Checks = res
	}
	if *snapshotPath != "" {
		snap, err := observation.LoadSnapshot(*snapshotPath)
		if err != nil {
			return err
		}
		in.Snapshot, in.SnapshotSHA = snap.Doc, snap.SHA256
	}
	var buf bytes.Buffer
	st, err := htmlreport.Render(&buf, in)
	if err != nil {
		return err
	}
	if err := report.WriteAtomic(*out, buf.Bytes(), 0o600); err != nil {
		return err
	}
	b, _ := json.Marshal(map[string]any{"paths": st.Paths, "connections": st.Connections, "nodes": st.Nodes,
		"object_names": in.Snapshot != nil})
	_, err = fmt.Fprintln(stdout, string(b))
	return err
}

// digestPath is one path in `digest`.
type digestPath struct {
	Scenario string `json:"scenario"`
	Ref      string `json:"definition_ref"`
	Name     string `json:"name"`
	Path     string `json:"path"`
	Value    string `json:"value"` // TRUE, FALSE or UNKNOWN
	// Assumptions are the approved assumptions a decided path's value rests
	// on (the stored path's assumptions: for a path that holds, those of
	// the model that decided it), each with its category
	Assumptions []digestAssumption `json:"assumptions,omitempty"`
	Effect      string             `json:"effect,omitempty"`
	Connections []digestConn       `json:"connections,omitempty"`
	Reasons     []string           `json:"reasons,omitempty"`
	// FixPoints is the path's witness_coverage.fix_points as stored (the
	// settings whose change cuts the observed witnesses), for a path that
	// holds
	FixPoints map[string]any `json:"fix_points,omitempty"`
	// Relations is the path's witness_coverage.relations (every start and
	// target with a true witness), for a path that holds, with points as
	// cutRelations makes them
	Relations map[string]any `json:"relations,omitempty"`
	// Retention says whether Connections stand for every way the path
	// holds, for a path that holds (risk acceptance: an exception on some
	// connections accepts the path only when they do)
	Retention *digestRetention `json:"witness_retention,omitempty"`
	refs      []map[string]any // objects to name
}

// digestRetention is read from the stored path: witness_coverage.status,
// enumeration_complete, stopped_on_witness and fix_points.untraced_witnesses
// as the report has them (absent stays absent), and the projections of the
// retained witnesses that could not be rebuilt as a connection.
type digestRetention struct {
	Status              string `json:"status"`
	EnumerationComplete *bool  `json:"enumeration_complete"`
	StoppedOnWitness    *bool  `json:"stopped_on_witness"`
	Untraced            *int64 `json:"untraced_witnesses"`
	Unprojected         int64  `json:"unprojected_witnesses"`
}

func witnessRetention(p, wc, pp map[string]any) *digestRetention {
	r := &digestRetention{}
	r.Status, _ = wc["status"].(string)
	if b, ok := p["enumeration_complete"].(bool); ok {
		r.EnumerationComplete = &b
	}
	if b, ok := p["stopped_on_witness"].(bool); ok {
		r.StoppedOnWitness = &b
	}
	if fp, ok := wc["fix_points"].(map[string]any); ok {
		if n, ok := wireInt(fp["untraced_witnesses"]); ok {
			r.Untraced = &n
		}
	}
	models, _ := pp["models"].(map[string]any)
	for _, m := range models {
		mm, _ := m.(map[string]any)
		unv, _ := mm["unverifiable"].([]any)
		r.Unprojected += int64(len(unv))
	}
	return r
}

// wireInt reads an integer of a stored report (report.Read decodes numbers
// as wire.Int).
func wireInt(v any) (int64, bool) {
	switch x := v.(type) {
	case wire.Int:
		return x.Int64()
	case int64:
		return x, true
	case int:
		return int64(x), true
	}
	return 0, false
}

// digestConn is one retained connection of a path that holds: where it
// starts, the ServiceAccounts it goes through and what it reaches.
type digestConn struct {
	Effect string         `json:"effect"`
	Source map[string]any `json:"source"`
	Via    []string       `json:"via,omitempty"`
	Target map[string]any `json:"target,omitempty"`
	// Assumptions are the approved assumptions the connection's witnesses
	// used (their assumption_uses, over every witness), sorted
	Assumptions []string `json:"assumptions,omitempty"`
	// Self: the connection starts from the identity KubeSeek itself ran as
	// (snapshot collector.self); it still holds
	Self bool `json:"self,omitempty"`
}

// digestAssumption is one assumption of a path and its category
// (engine.ModelPlan.AssumptionCategory).
type digestAssumption struct {
	Name     string `json:"name"`
	Category string `json:"category"`
}

// pathAssumptions are the stored path's assumptions (a set), sorted, with
// their categories, for a decided path: an undetermined one rests on no
// model's decision (its stored set merges what its models met on the way).
func pathAssumptions(p map[string]any, plan *engine.ModelPlan) []digestAssumption {
	res, _ := p["result"].(map[string]any)
	if _, decided := res["value"].(bool); !decided {
		return nil
	}
	set, _ := p["assumptions"].(map[string]any)
	names := make([]string, 0, len(set))
	for n, v := range set {
		if v == true {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	var out []digestAssumption
	for _, n := range names {
		out = append(out, digestAssumption{Name: n, Category: plan.AssumptionCategory(n)})
	}
	return out
}

// markAssumed copies a connection end and marks it with the assumption that
// supplies its existence (connection.AssumedBy); an observed end is
// returned as it is.
func markAssumed(end map[string]any, used []string) map[string]any {
	a := connection.AssumedBy(end, used)
	if a == "" {
		return end
	}
	out := make(map[string]any, len(end)+1)
	for k, v := range end {
		out[k] = v
	}
	out["assumed"] = a
	return out
}

// digestSelf is the snapshot's collector.self as `digest` shows it, and
// marks the connections that start from it.
func digestSelf(s *selfmark.Self, paths []*digestPath) map[string]any {
	n := 0
	for _, p := range paths {
		for i := range p.Connections {
			if s.Starts(p.Connections[i].Source, p.Connections[i].Via) {
				p.Connections[i].Self = true
				n++
			}
		}
	}
	out := map[string]any{"namespace": s.Namespace, "service_account": s.ServiceAccount, "handling": s.Handling,
		"connections": n}
	if len(s.Excluded) > 0 {
		ex := map[string]any{}
		for _, kc := range s.ExcludedKinds() {
			ex[kc.Kind] = kc.Count
		}
		out["excluded"] = ex
	}
	return out
}

func cmdDigest(args []string, stdout io.Writer) error {
	fs := newFlagSet("digest")
	reportPath := fs.String("report", "", "report file")
	snapshotPath := fs.String("snapshot", "", "snapshot the report was computed from (object names)")
	var dirs multiFlag
	fs.Var(&dirs, "scenarios", "user scenario directory (repeatable)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *reportPath == "" {
		return fmt.Errorf("--report is required")
	}
	stored, err := report.Read(*reportPath)
	if err != nil {
		return err
	}
	cat, err := catalog.Load(scenarioDirs(dirs))
	if err != nil {
		return err
	}
	// the categories come from the plan this binary embeds; without it only
	// the engine's own assumptions have one
	plan, _ := engine.LoadModelPlan()
	proj, uses := projectWithUses(stored.Doc, cat)
	projPaths, _ := proj["paths"].(map[string]any)

	var paths []*digestPath
	results, _ := stored.Doc["results"].([]any)
	for _, r := range results {
		row, _ := r.(map[string]any)
		id, _ := row["id"].(string)
		ref, _ := row["definition_ref"].(string)
		name, _ := row["name"].(string)
		rowPaths, _ := row["paths"].([]any)
		for _, x := range rowPaths {
			p, _ := x.(map[string]any)
			pid := fmt.Sprint(p["id"])
			res, _ := p["result"].(map[string]any)
			dp := &digestPath{Scenario: id, Ref: ref, Name: name, Path: pid, Value: "UNKNOWN"}
			switch res["value"] {
			case true:
				dp.Value = "TRUE"
			case false:
				dp.Value = "FALSE"
			}
			dp.Assumptions = pathAssumptions(p, plan)
			switch dp.Value {
			case "TRUE":
				pp, _ := projPaths[id+"/"+pid].(map[string]any)
				dp.Effect, _ = pp["effect_key"].(string)
				dp.Connections, dp.refs = digestConnections(pp, uses[id+"/"+pid])
				wc, _ := p["witness_coverage"].(map[string]any)
				dp.FixPoints = cutFixPoints(wc["fix_points"])
				dp.Relations = cutRelations(wc["relations"], wc["fix_points"])
				dp.Retention = witnessRetention(p, wc, pp)
			case "UNKNOWN":
				dp.Reasons = undeterminedReasons(p, res)
			}
			paths = append(paths, dp)
		}
	}

	out := map[string]any{"format": "kubeseek.report-digest.v1", "object_names": false}
	if cp, ok := stored.Doc["control_plane"].(map[string]any); ok {
		if cl, ok := cp["cloud_paths"].(map[string]any); ok {
			out["cloud_paths"] = cl
		}
		if awsSup, ok := cp["aws_supplement"].(map[string]any); ok {
			out["aws_supplement"] = awsSup
		}
	}
	if *snapshotPath != "" {
		snap, err := observation.LoadSnapshot(*snapshotPath)
		if err != nil {
			return err
		}
		out["cluster_id"], out["collected_at"] = snap.Doc["cluster_id"], snap.Doc["collected_at"]
		if want, _ := stored.Doc["snapshot_sha256"].(string); want != snap.SHA256 {
			out["snapshot_mismatch"] = true
		} else {
			out["object_names"] = true
			out["names"] = objectNames(snap.Doc, paths)
			if s := selfmark.Read(snap.Doc); s != nil {
				out["self"] = digestSelf(s, paths)
			}
		}
	}
	out["paths"] = paths
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(out); err != nil {
		return err
	}
	_, err = stdout.Write(buf.Bytes())
	return err
}

// digestConnections are the distinct connections of a projected path, over
// its models, and the object references they hold; used are the
// assumptions of the path's witnesses per connection (projectWithUses).
func digestConnections(pp map[string]any, used map[string][]string) ([]digestConn, []map[string]any) {
	models, _ := pp["models"].(map[string]any)
	byID := map[string]map[string]any{}
	asm := map[string][]string{}
	for model, m := range models {
		mm, _ := m.(map[string]any)
		objs, _ := mm["objects"].(map[string]any)
		for id, o := range objs {
			if om, ok := o.(map[string]any); ok {
				byID[id] = om
				asm[id] = used[id]
			}
		}
		// a witness the projection could not rebuild whole still names
		// where it starts
		unv, _ := mm["unverifiable"].([]any)
		for i, u := range unv {
			um, _ := u.(map[string]any)
			if om, ok := um["object"].(map[string]any); ok {
				byID[fmt.Sprintf("~%06d", i)] = om
				asm[fmt.Sprintf("~%06d", i)] = used[fmt.Sprintf("%s/~%06d", model, i)]
			}
		}
	}
	ids := make([]string, 0, len(byID))
	for id := range byID {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	var conns []digestConn
	var refs []map[string]any
	for _, id := range ids {
		o := byID[id]
		c := digestConn{}
		c.Effect, _ = o["effect"].(string)
		c.Source, _ = o["source"].(map[string]any)
		c.Target, _ = o["target"].(map[string]any)
		if c.Target == nil {
			c.Target, _ = o["data_asset"].(map[string]any)
		}
		if chain, ok := o["identity_chain"].([]any); ok {
			for _, sa := range chain {
				if s, ok := sa.(string); ok {
					c.Via = append(c.Via, s)
					refs = append(refs, map[string]any{"uid": s})
				}
			}
		}
		if c.Source == nil && c.Target == nil {
			continue
		}
		if a := asm[id]; len(a) > 0 {
			c.Assumptions = append([]string(nil), a...)
			sort.Strings(c.Assumptions)
			c.Source = markAssumed(c.Source, c.Assumptions)
			c.Target = markAssumed(c.Target, c.Assumptions)
		}
		refs = append(refs, c.Source, c.Target)
		conns = append(conns, c)
	}
	return conns, refs
}

// cutFixPoints is a path's fix_points as `digest` shows it: only the
// points of the greedy cut (the others are for the action
// recommendation, which reads the report).
func cutFixPoints(v any) map[string]any {
	fp, _ := v.(map[string]any)
	if fp == nil {
		return nil
	}
	out := make(map[string]any, len(fp))
	for k, x := range fp {
		out[k] = x
	}
	pts := report.CutPoints(fp)
	if pts == nil {
		pts = []any{}
	}
	out["points"] = pts
	return out
}

// cutRelations is a path's relations as `digest` shows them: each
// relation's points name positions in the digest's fix_points (the greedy
// cut, cutFixPoints), and its other points are counted in points_omitted.
func cutRelations(v, fpv any) map[string]any {
	rel, _ := v.(map[string]any)
	if rel == nil {
		return nil
	}
	fp, _ := fpv.(map[string]any)
	stored, _ := fp["points"].([]any)
	at := map[int64]int64{} // stored position → digest position
	for i, p := range stored {
		pm, _ := p.(map[string]any)
		if o, ok := pm["cut_order"]; ok && o == nil {
			continue
		}
		at[int64(i)] = int64(len(at))
	}
	out := make(map[string]any, len(rel))
	for k, x := range rel {
		out[k] = x
	}
	items, _ := rel["items"].([]any)
	cut := make([]any, 0, len(items))
	for _, it := range items {
		im, _ := it.(map[string]any)
		c := make(map[string]any, len(im))
		for k, x := range im {
			c[k] = x
		}
		omitted, _ := wire.AsInt64(im["points_omitted"])
		pts := []any{}
		ps, _ := im["points"].([]any)
		for _, p := range ps {
			n, _ := wire.AsInt64(p)
			if d, ok := at[n]; ok {
				pts = append(pts, d)
			} else {
				omitted++
			}
		}
		c["points"], c["points_omitted"] = pts, omitted
		cut = append(cut, c)
	}
	out["items"] = cut
	return out
}

// undeterminedReasons are the distinct reasons the path's unresolved
// candidates give (the result's own reason when there are none).
func undeterminedReasons(p, res map[string]any) []string {
	seen := map[string]bool{}
	var out []string
	add := func(r string) {
		if r != "" && !seen[r] {
			seen[r] = true
			out = append(out, r)
		}
	}
	var cands []any
	switch v := p["unresolved_candidates"].(type) {
	case []any:
		cands = v
	case map[string]any:
		cands = []any{v}
	}
	for _, c := range cands {
		if cm, ok := c.(map[string]any); ok {
			r, _ := cm["reason"].(string)
			add(r)
		}
	}
	if len(out) == 0 {
		r, _ := res["reason"].(string)
		add(r)
	}
	return out
}

// objectNames maps the uids the paths refer to onto kind, namespace and
// name from the snapshot inventory.
func objectNames(snap map[string]any, paths []*digestPath) map[string]any {
	want := map[string]bool{}
	var walk func(v any)
	walk = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			for k, e := range x {
				if s, ok := e.(string); ok && (k == "uid" || k == "node_uid" || k == "service_account_uid") {
					want[s] = true
				}
				walk(e)
			}
		case []any:
			for _, e := range x {
				walk(e)
			}
		}
	}
	for _, p := range paths {
		for _, r := range p.refs {
			if r != nil {
				walk(r)
			}
		}
	}
	names := map[string]any{}
	inv, _ := snap["inventory"].(map[string]any)
	resources, _ := inv["resources"].([]any)
	for _, r := range resources {
		rm, _ := r.(map[string]any)
		uid, _ := rm["uid"].(string)
		if !want[uid] {
			continue
		}
		names[uid] = map[string]any{"kind": rm["kind"], "namespace": rm["namespace"], "name": rm["name"]}
	}
	return names
}

// readChecks reads a checks file for the page and checks that it was made
// from the report's snapshot and supplement.
func readChecks(path string, rep map[string]any) (*ch.Results, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	res, err := ch.Parse(data)
	if err != nil {
		return nil, err
	}
	if want, _ := rep["snapshot_sha256"].(string); res.SnapshotSHA256 != want {
		return nil, fmt.Errorf("the checks are for snapshot %q, the report for %q", res.SnapshotSHA256, want)
	}
	want, _ := rep["supplement_sha256"].(string)
	got := ""
	if res.SupplementSHA256 != nil {
		got = *res.SupplementSHA256
	}
	if got != want {
		return nil, fmt.Errorf("the checks are for supplement %q, the report for %q", got, want)
	}
	return res, nil
}
