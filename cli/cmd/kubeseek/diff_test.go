package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/checks"
)

// TestCompareResults: the verdict changes, connections compared by name
// (a recreated object is the same connection), the object changes and the
// changed objects of a path, as the server's comparison has them.
func TestCompareResults(t *testing.T) {
	conn := func(src, dst string) digestConn {
		return digestConn{Effect: "read", Source: map[string]any{"kind": "Pod", "uid": src}, Target: map[string]any{"kind": "Secret", "uid": dst}}
	}
	path := func(id, value string, conns ...digestConn) digestPath {
		return digestPath{Scenario: "S-1", Name: "secret read", Path: "S-1/" + id, Value: value, Connections: conns}
	}
	names := func(kv ...string) map[string]struct{ Kind, Namespace, Name string } {
		out := map[string]struct{ Kind, Namespace, Name string }{}
		for i := 0; i+3 < len(kv); i += 4 {
			out[kv[i]] = struct{ Kind, Namespace, Name string }{kv[i+1], kv[i+2], kv[i+3]}
		}
		return out
	}
	base := &digestDoc{
		Names: names("pod1", "Pod", "a", "web", "sec1", "Secret", "a", "db", "sec2", "Secret", "a", "old", "sec3", "Secret", "a", "x"),
		Paths: []digestPath{
			path("p1", "TRUE", conn("pod1", "sec1")),
			path("p2", "FALSE"),
			path("p3", "UNKNOWN"),
			path("p4", "TRUE", conn("pod1", "sec1")),
			path("p5", "TRUE", conn("pod1", "sec2")),
			path("p6", "FALSE"),
			path("p8", "TRUE", conn("pod1", "sec3")),
		},
	}
	head := &digestDoc{
		// sec1 recreated as sec1b: same name, so p4 keeps its connection
		Names: names("pod1", "Pod", "a", "web", "sec1b", "Secret", "a", "db", "sec4", "Secret", "a", "new", "sec3", "Secret", "a", "x"),
		Paths: []digestPath{
			path("p1", "FALSE"),
			path("p2", "TRUE", conn("pod1", "sec4")),
			path("p3", "FALSE"),
			path("p4", "TRUE", conn("pod1", "sec1b")),
			path("p5", "TRUE", conn("pod1", "sec4")),
			path("p7", "TRUE"),
			path("p8", "UNKNOWN"),
		},
	}
	ns := func(s string) *string { return &s }
	asset := func(uid, typ, name string, labels map[string]string, props string) *snapAsset {
		return &snapAsset{UID: uid, Type: typ, Kind: typ[strings.LastIndex(typ, ":")+1:], Namespace: ns("a"), Name: name,
			Labels: labels, Owners: []snapOwner{}, Props: json.RawMessage(props)}
	}
	snap := func(complete bool, as ...*snapAsset) *snapDoc {
		s := &snapDoc{}
		s.Inventory.Resources = as
		s.Inventory.Collections = map[string]struct {
			Status string `json:"status"`
		}{"K8S::core::Pod": {"COMPLETE"}}
		if !complete {
			s.Inventory.Collections["K8S::core::Secret"] = struct {
				Status string `json:"status"`
			}{"PARTIAL"}
		}
		return s
	}
	const pod, secret = "K8S::core::Pod", "K8S::core::Secret"
	bs := snap(true,
		asset("pod1", pod, "web", map[string]string{"app": "web"}, `{"spec":{"serviceAccountName":"default"},"status":{"phase":"Running"}}`),
		asset("sec1", secret, "db", nil, `{"type":"Opaque"}`),
		asset("sec2", secret, "old", nil, `{}`),
		asset("sec3", secret, "x", nil, `{"status":{"a":1}}`),
	)
	for _, a := range bs.Inventory.Resources {
		if a.Labels == nil {
			a.Labels = map[string]string{}
		}
	}
	hs := snap(false,
		asset("pod1", pod, "web", map[string]string{"app": "web2"}, `{"spec":{"serviceAccountName":"admin"},"status":{"phase":"Pending"}}`),
		asset("sec1b", secret, "db", map[string]string{}, `{"type":"Opaque"}`),
		asset("sec4", secret, "new", map[string]string{}, `{}`),
		asset("sec3", secret, "x", map[string]string{}, `{"status":{"a":2}}`),
	)
	doc := compareResults(base, head, [2]*snapDoc{bs, hs})

	want := map[string]int{changeResolved: 1, changeNew: 1, changeKept: 2, changeDecided: 1, changeBecameUnknown: 1, changeUnchanged: 0, changeOutOfScope: 2}
	if !reflect.DeepEqual(doc.Counts, want) {
		t.Errorf("counts %v, want %v", doc.Counts, want)
	}
	byKey := map[string]pathChange{}
	for _, p := range doc.Paths {
		byKey[p.Path] = p
	}
	for id, ch := range map[string]string{"S-1/p1": changeResolved, "S-1/p2": changeNew, "S-1/p3": changeDecided, "S-1/p4": changeKept,
		"S-1/p5": changeKept, "S-1/p6": changeOutOfScope, "S-1/p7": changeOutOfScope, "S-1/p8": changeBecameUnknown} {
		if byKey[id].Change != ch {
			t.Errorf("%s: %s, want %s", id, byKey[id].Change, ch)
		}
	}
	if byKey["S-1/p4"].ConnectionsChanged || !byKey["S-1/p5"].ConnectionsChanged {
		t.Errorf("connections changed: p4 %v (recreated, same name), p5 %v (another Secret)", byKey["S-1/p4"].ConnectionsChanged, byKey["S-1/p5"].ConnectionsChanged)
	}

	// objects: pod1 changed (labels, spec, not status), sec1 recreated,
	// sec2 removed, sec4 added, sec3 only its status: no change
	if doc.Assets == nil {
		t.Fatal("assets not compared")
	}
	got := map[string]string{}
	for _, c := range doc.Assets.Changes {
		got[c.Name] = c.Change + strings.Join(c.Fields, ",")
	}
	wantAssets := map[string]string{"web": "CHANGEDlabels,spec.serviceAccountName", "db": "RECREATED", "old": "REMOVED", "new": "ADDED"}
	if !reflect.DeepEqual(got, wantAssets) {
		t.Errorf("asset changes %v, want %v", got, wantAssets)
	}
	// p1 resolved: its objects that changed are pod1 and the recreated sec1
	var objs []string
	for _, o := range byKey["S-1/p1"].ChangedObjects {
		objs = append(objs, o.Change+" "+o.Name)
	}
	if strings.Join(objs, ";") != "CHANGED web;RECREATED db" {
		t.Errorf("p1 changed objects %v", objs)
	}
	if len(doc.Warnings) != 1 || !strings.Contains(doc.Warnings[0], "head snapshot has incomplete kinds: K8S::core::Secret=PARTIAL") {
		t.Errorf("warnings %v", doc.Warnings)
	}
	for _, p := range doc.Paths {
		if p.Change == changeUnchanged {
			t.Errorf("unchanged path %s listed", p.Key)
		}
	}

	// the text names each section
	a := &app{lang: "en"}
	var b strings.Builder
	a.writeDiff(&b, doc, false)
	for _, s := range []string{"KubeSeek scan comparison", "Cut", "Newly holds", "Still holds, connections changed", "Became undetermined",
		"Pod a/web → Secret a/new", "changed objects: changed Pod a/web (labels, spec.serviceAccountName)", "added 1 · removed 1 · changed 1 · recreated 1",
		"The NEW snapshot was not collected completely"} {
		if !strings.Contains(b.String(), s) {
			t.Errorf("text lacks %q:\n%s", s, b.String())
		}
	}
}

// TestReadSnapshot reads the testdata snapshot as diff does and finds a
// label changed in a copy of it (a sealed snapshot cannot be changed on
// disk: the engine checks its integrity).
func TestReadSnapshot(t *testing.T) {
	s, err := readSnapshot(filepath.Join(testdata, snapshotFile))
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Inventory.Resources) == 0 || s.ClusterID == "" {
		t.Fatalf("snapshot read: %d objects, cluster %q", len(s.Inventory.Resources), s.ClusterID)
	}
	for _, r := range s.Inventory.Resources {
		if r.UID == "" || r.Type == "" || r.Labels == nil || r.Owners == nil || strings.HasSuffix(r.Type, "::Event") {
			t.Fatalf("object read as %+v", r)
		}
	}
	if ch := compareAssets(s, s); len(ch) != 0 {
		t.Errorf("a snapshot against itself: %v", ch)
	}
	c, _ := readSnapshot(filepath.Join(testdata, snapshotFile))
	c.Inventory.Resources[0].Labels = map[string]string{"kubeseek-test": "changed"}
	c.Inventory.Resources = c.Inventory.Resources[:len(c.Inventory.Resources)-1]
	got := compareAssets(s, c)
	if len(got) != 2 || got[0].Change != assetChanged || got[0].Fields[0] != "labels" || got[1].Change != assetRemoved {
		t.Errorf("changes %+v", got)
	}
}

// TestDiff runs diff on two results of the testdata collection.
func TestDiff(t *testing.T) {
	old := filepath.Join(t.TempDir(), "old")
	if r := runApp(t, "", "scan", "-o", old, "--scenario", recScenario); r.code != exitOK && r.code != exitPaths {
		t.Fatalf("scan: exit %d\n%s", r.code, r.stderr)
	}
	cur := filepath.Join(t.TempDir(), "new")
	if r := runApp(t, "", "scan", "-o", cur, "--scenario", recScenario); r.code != exitOK && r.code != exitPaths {
		t.Fatalf("scan: exit %d\n%s", r.code, r.stderr)
	}

	r := runApp(t, "", "diff", old, cur)
	if r.code != exitOK || !strings.Contains(r.stdout, "KubeSeek scan comparison") || !strings.Contains(r.stdout, "added 0 · removed 0 · changed 0 · recreated 0") ||
		!strings.Contains(r.stdout, "Still holds") || !strings.Contains(r.stdout, "Posture check changes  Newly failing 0 · Resolved 0") ||
		!strings.Contains(r.stdout, "No object's check result changed.") {
		t.Errorf("diff: exit %d\n%s\n%s", r.code, r.stdout, r.stderr)
	}
	r = runApp(t, "", "diff", old, filepath.Join(cur, reportFile), "--format", "json", "--fail-on-new")
	var doc diffDoc
	if err := json.Unmarshal([]byte(r.stdout), &doc); err != nil || r.code != exitOK {
		t.Fatalf("diff --format json: exit %d, %v\n%s", r.code, err, r.stderr)
	}
	if doc.Counts[changeNew] != 0 || doc.Counts[changeResolved] != 0 || doc.Counts[changeKept] == 0 || doc.Assets == nil ||
		len(doc.Assets.Changes) != 0 || doc.Base.Dir != old || doc.Head.Dir != cur || doc.Base.ClusterID == "" ||
		doc.Checks == nil || len(doc.Checks.NewlyFailing)+len(doc.Checks.Resolved) != 0 {
		t.Errorf("diff json: %+v", doc)
	}

	// a report without its snapshot: paths only
	alone := filepath.Join(t.TempDir(), "alone")
	if r := runApp(t, "", "scan", old, "-o", alone, "--scenario", recScenario); r.code != exitOK && r.code != exitPaths {
		t.Fatalf("scan DIR -o: exit %d\n%s", r.code, r.stderr)
	}
	if r := runApp(t, "", "diff", old, alone); r.code != exitOK || !strings.Contains(r.stdout, "Assets not compared: "+alone) {
		t.Errorf("diff against a report alone: exit %d\n%s\n%s", r.code, r.stdout, r.stderr)
	}
	// a side without checks.json: no check comparison, said so
	os.Remove(filepath.Join(alone, checksFile))
	if r := runApp(t, "", "diff", old, alone); r.code != exitOK || !strings.Contains(r.stdout, "Posture check changes  not compared: "+alone+" has no checks.json") {
		t.Errorf("diff against a result without checks: exit %d\n%s\n%s", r.code, r.stdout, r.stderr)
	}
	r = runApp(t, "", "diff", old, alone, "--format", "json")
	doc = diffDoc{}
	if err := json.Unmarshal([]byte(r.stdout), &doc); err != nil || doc.Checks != nil || !strings.Contains(strings.Join(doc.Warnings, "\n"), "checks not compared") {
		t.Errorf("diff json without checks: %v %+v", err, doc)
	}

	for _, c := range []struct {
		args []string
		code int
		want string
	}{
		{[]string{"diff", old}, exitUsage, "OLD then NEW"},
		{[]string{"diff", old, old}, exitUsage, "the same result"},
		{[]string{"diff", old, cur, "--format", "html"}, exitUsage, `unknown --format "html"`},
		{[]string{"diff", old, filepath.Join(t.TempDir(), "none")}, exitRuntime, "does not exist"},
	} {
		if r := runApp(t, "", c.args...); r.code != c.code || !strings.Contains(r.stderr, c.want) {
			t.Errorf("%v: exit %d, want %d and %q\n%s", c.args, r.code, c.code, c.want, r.stderr)
		}
	}

	// without arguments: the two newest results of one cluster
	t.Chdir(t.TempDir())
	if r := runApp(t, "", "diff"); r.code != exitUsage || !strings.Contains(r.stderr, "no two results of one cluster") {
		t.Errorf("diff with no results: exit %d\n%s", r.code, r.stderr)
	}
	for name, from := range map[string]string{"c-20261206-101500": old, "c-20261207-101500": cur, "c-20261207-101500-2": old, "other-20261208-101500": cur} {
		dst := filepath.Join(resultsBase, name)
		if err := os.MkdirAll(dst, 0o700); err != nil {
			t.Fatal(err)
		}
		for _, f := range []string{reportFile, snapshotFile, supplementFile} {
			if b, err := os.ReadFile(filepath.Join(from, f)); err == nil {
				os.WriteFile(filepath.Join(dst, f), b, 0o600)
			}
		}
	}
	// the newest is other-...; it has no earlier result of its own cluster,
	// so nothing to compare
	if r := runApp(t, "", "diff"); r.code != exitUsage {
		t.Errorf("diff with the newest result alone in its cluster: exit %d\n%s", r.code, r.stderr)
	}
	os.RemoveAll(filepath.Join(resultsBase, "other-20261208-101500"))
	r = runApp(t, "", "diff", "--format", "json")
	doc = diffDoc{}
	if err := json.Unmarshal([]byte(r.stdout), &doc); err != nil {
		t.Fatalf("diff (newest two): exit %d %v\n%s", r.code, err, r.stderr)
	}
	if doc.Base.Dir != filepath.Join(resultsBase, "c-20261207-101500") || doc.Head.Dir != filepath.Join(resultsBase, "c-20261207-101500-2") {
		t.Errorf("diff picked %s and %s", doc.Base.Dir, doc.Head.Dir)
	}
}

// TestDiffChecks: the check comparison as the text shows it.
func TestDiffChecks(t *testing.T) {
	dir := exampleChecks(t)
	older, err := readChecks(filepath.Join(dir, checksFile))
	if err != nil {
		t.Fatal(err)
	}
	newer, _ := readChecks(filepath.Join(dir, checksFile))
	for i := range newer.Checks {
		c := &newer.Checks[i]
		if c.ID != "pod.privileged" {
			continue
		}
		for j := range c.Objects {
			switch o := &c.Objects[j]; o.Name {
			case "web":
				o.Result = checks.Fail
			case "api":
				o.Result = checks.Pass
			}
		}
	}
	newer.CatalogSHA256 = "other"
	doc := &diffDoc{Checks: checks.Compare(older, newer)}
	var b bytes.Buffer
	a := &app{lang: "en"}
	a.writeDiffChecks(&b, doc, func(_, s string) string { return s })
	wantIn(t, "check changes", b.String(), "Newly failing 1 · Resolved 1 · Decided 0 · Became undetermined 0 · Gone 0",
		"Newly failing  pod.privileged  Deployment shop/web  Pass → Fail", "Resolved       pod.privileged  Deployment shop/api  Fail → Pass")
	if !doc.Checks.CatalogChanged {
		t.Error("catalog change not seen")
	}
}
