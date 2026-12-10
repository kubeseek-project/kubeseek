package observation

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

// repo is the repository root seen from this package
const repo = "../.."

func fixturePath(t *testing.T, rel string) string {
	p := filepath.Join(repo, rel)
	if _, err := os.Stat(p); err != nil {
		t.Skipf("fixture %s not available", rel)
	}
	return p
}

func sealed(doc map[string]any) map[string]any {
	if _, err := wire.Seal(doc); err != nil {
		panic(err)
	}
	return doc
}

func baseSnapshot() map[string]any {
	return map[string]any{
		"format": "kubeseek.snapshot.v1", "schema_version": "1", "snapshot_id": "s1",
		"cluster_id": "c1", "collected_at": "2026-01-01T00:00:00Z", "sources": map[string]any{},
		"resources": map[string]any{}, "datasets": map[string]any{},
		"inventory": map[string]any{"collections": map[string]any{}, "resources": []any{}},
	}
}

func row(uid, name string) map[string]any {
	return map[string]any{
		"api_version": "v1", "kind": "Pod", "namespace": "ns", "name": name, "uid": uid, "resource_version": "7",
		"id": "k8s://c1/" + uid, "type": "K8S::core::Pod", "properties": map[string]any{}, "source_refs": []any{"api:v1/pods"},
		"snapshot_id": "s1", "execution_verified": false, "labels": map[string]any{}, "owner_references": []any{},
		"observation_status": "KNOWN",
	}
}

func TestSampleSnapshot(t *testing.T) {
	ctx, err := LoadContext(fixturePath(t, "validation/sample/snapshot.json"), "")
	if err != nil {
		t.Fatal(err)
	}
	if ctx.SnapshotSHA != "aa7f4b1ec83042e7bb0e76eda9c9e5584ab6fa57d85bdd029086ad853cac454f" || ctx.ContextSHA != ctx.SnapshotSHA {
		t.Fatalf("unexpected digests %s %s", ctx.SnapshotSHA, ctx.ContextSHA)
	}
	if ctx.SupplementSHAValue() != nil {
		t.Fatal("supplement digest must be null when absent")
	}
}

// A collected snapshot and supplement (the CLI's fixture) load, bind and
// give the context digest of both.
func TestCollectedContext(t *testing.T) {
	ctx, err := LoadContext(fixturePath(t, cliFixture+"/snapshot.json"), fixturePath(t, cliFixture+"/supplement.json"))
	if err != nil {
		t.Fatal(err)
	}
	want := wire.MustDigest(map[string]any{"snapshot": ctx.SnapshotSHA, "supplement": ctx.SupplementSHA})
	if ctx.ContextSHA != want || !strings.HasPrefix(ctx.InitialStateID(), "current:") {
		t.Fatal("context digest mismatch")
	}
	bound := 0
	for _, r := range ctx.Snapshot.Resources {
		if r.Supplement != nil {
			bound++
		}
	}
	if bound == 0 {
		t.Fatal("no supplement item bound")
	}
}

const cliFixture = "cli/cmd/kubeseek/testdata"

// withNodeItem writes the fixture's supplement with an item for its Node n1
// (a declared-features capture bound to the Node) and returns its path.
func withNodeItem(t *testing.T) string {
	raw, err := os.ReadFile(fixturePath(t, cliFixture+"/supplement.json"))
	if err != nil {
		t.Fatal(err)
	}
	v, err := wire.Decode(raw, wire.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	doc := v.(map[string]any)
	doc["format"] = "kubeseek.scenario-supplement.v3" // declared features are a v3 capture
	doc["items"] = append(doc["items"].([]any), map[string]any{
		"api_key": "v1/nodes", "observed_at": "2026-12-06T08:36:13.6080549Z", "resource_version": "7",
		"resource_ref": map[string]any{"apiVersion": "v1", "cluster_id": doc["cluster_id"], "kind": "Node", "name": "n1", "namespace": "", "uid": "node-1"},
		"fields": map[string]any{"scenarioNodeDeclaredFeaturesPublic": map[string]any{"state": "PRESENT", "value": map[string]any{
			"profile": "node-declared-features-public/v1", "state": "PRESENT", "declaredFeatures": []any{},
			"binding": map[string]any{"name": "n1", "uid": "node-1", "resourceVersion": "7"}}}},
	})
	if _, err := wire.Seal(doc); err != nil {
		t.Fatal(err)
	}
	b, err := wire.Canonical(doc)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "supplement.json")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// A captured field read from another Node (inner binding UID differs)
// must be rejected even though the item's outer reference matches.
func TestInnerFieldBindingMismatch(t *testing.T) {
	ctx, err := LoadContext(fixturePath(t, cliFixture+"/snapshot.json"), withNodeItem(t))
	if err != nil {
		t.Fatal(err)
	}
	var node *SupplementItem
	for _, it := range ctx.Supplement.Items {
		if it.Ref.Kind == "Node" && node == nil {
			node = it
		}
	}
	if node == nil {
		t.Fatal("fixture must carry a Node item")
	}
	orig := node.Fields
	defer func() { node.Fields = orig }()
	feature := func(uid string) map[string]any {
		fields := map[string]any{}
		for k, v := range orig {
			fields[k] = v
		}
		fields["scenarioNodeDeclaredFeaturesPublic"] = map[string]any{"state": "PRESENT", "value": map[string]any{
			"profile": "node-declared-features-public/v1", "state": "PRESENT", "declaredFeatures": []any{},
			"binding": map[string]any{"name": node.Ref.Name, "uid": uid, "resourceVersion": node.ResourceVersion}}}
		return fields
	}
	node.Fields = feature("00000000-0000-0000-0000-000000000000")
	if err := Bind(ctx.Snapshot, ctx.Supplement); err == nil || !strings.Contains(err.Error(), "scenarioNodeDeclaredFeaturesPublic") {
		t.Fatalf("wrong inner Node uid must be rejected: %v", err)
	}
	node.Fields = feature(node.Ref.UID)
	if err := Bind(ctx.Snapshot, ctx.Supplement); err != nil {
		t.Fatalf("matching inner binding must pass: %v", err)
	}
}

func TestSnapshotErrors(t *testing.T) {
	// tampered seal
	doc := sealed(baseSnapshot())
	doc["snapshot_id"] = "other"
	if _, err := ParseSnapshot(doc); err == nil || !strings.Contains(err.Error(), "integrity") {
		t.Fatalf("tampered seal: %v", err)
	}
	// profile without version
	doc = baseSnapshot()
	delete(doc, "schema_version")
	doc["schema_profile"] = "controller-public-v1"
	if _, err := ParseSnapshot(sealed(doc)); err == nil {
		t.Fatal("profile without schema_version accepted")
	}
	// wrong version must not fall back to the legacy path
	doc = baseSnapshot()
	doc["schema_version"] = "2"
	if _, err := ParseSnapshot(sealed(doc)); err == nil {
		t.Fatal("wrong schema_version accepted")
	}
	// duplicate uid / duplicate name
	doc = baseSnapshot()
	doc["inventory"].(map[string]any)["resources"] = []any{row("u1", "a"), row("u1", "b")}
	if _, err := ParseSnapshot(sealed(doc)); err == nil {
		t.Fatal("duplicate uid accepted")
	}
	doc = baseSnapshot()
	doc["inventory"].(map[string]any)["resources"] = []any{row("u1", "a"), row("u2", "a")}
	if _, err := ParseSnapshot(sealed(doc)); err == nil {
		t.Fatal("duplicate object name accepted")
	}
	// legacy unversioned snapshot is accepted through semantic checks only
	doc = baseSnapshot()
	delete(doc, "schema_version")
	if _, err := ParseSnapshot(sealed(doc)); err != nil {
		t.Fatalf("legacy snapshot rejected: %v", err)
	}
}

func TestSupplementBinding(t *testing.T) {
	doc := baseSnapshot()
	doc["raw_bundle_sha256"] = strings.Repeat("a", 64)
	doc["inventory"].(map[string]any)["resources"] = []any{row("u1", "a")}
	snap, err := ParseSnapshot(sealed(doc))
	if err != nil {
		t.Fatal(err)
	}
	mk := func(uid, rv string) *Supplement {
		sup := sealed(map[string]any{
			"format": "kubeseek.scenario-supplement.v1", "cluster_id": "c1", "raw_bundle_sha256": strings.Repeat("a", 64),
			"items": []any{map[string]any{
				"api_key": "v1/pods", "fields": map[string]any{}, "observed_at": "2026-01-01T00:00:00Z", "resource_version": rv,
				"resource_ref": map[string]any{"apiVersion": "v1", "cluster_id": "c1", "kind": "Pod", "name": "a", "namespace": "ns", "uid": uid},
			}},
		})
		s, err := ParseSupplement(sup)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	if err := Bind(snap, mk("u1", "7")); err != nil {
		t.Fatalf("valid binding rejected: %v", err)
	}
	if err := Bind(snap, mk("u9", "7")); err == nil {
		t.Fatal("replaced UID accepted")
	}
	if err := Bind(snap, mk("u1", "8")); err == nil {
		t.Fatal("resource_version mismatch accepted")
	}
	// component-source profile: supplement-only objects are accepted for v2+
	snap.Profile = "component-source-v1"
	other := mk("u9", "7")
	other.Format = "kubeseek.scenario-supplement.v4"
	other.Items[0].Ref.Name = "z"
	if err := Bind(snap, other); err != nil || len(other.SupplementOnly) != 1 {
		t.Fatalf("supplement-only object rejected for component-source: %v", err)
	}
	replaced := mk("u9", "7")
	replaced.Format = "kubeseek.scenario-supplement.v4"
	if err := Bind(snap, replaced); err == nil {
		t.Fatal("UID-replaced object with the same name accepted")
	}
}

// One object served under two API groups (core v1 Event and
// events.k8s.io/v1 Event) keeps one inventory row with a type alias and gets
// one supplement item per group: both bind and their fields merge.
func TestSupplementBindingAcrossGroups(t *testing.T) {
	doc := baseSnapshot()
	doc["raw_bundle_sha256"] = strings.Repeat("a", 64)
	ev := row("e1", "ev")
	ev["kind"], ev["api_version"], ev["type"] = "Event", "v1", "K8S::core::Event"
	ev["type_aliases"] = []any{"K8S::events.k8s.io::Event"}
	doc["inventory"].(map[string]any)["resources"] = []any{ev}
	snap, err := ParseSnapshot(sealed(doc))
	if err != nil {
		t.Fatal(err)
	}
	item := func(apiVersion, key string, fields map[string]any) map[string]any {
		return map[string]any{"api_key": key, "fields": fields, "observed_at": "2026-01-01T00:00:00Z", "resource_version": "7",
			"resource_ref": map[string]any{"apiVersion": apiVersion, "cluster_id": "c1", "kind": "Event", "name": "ev", "namespace": "ns", "uid": "e1"}}
	}
	mk := func(items ...any) *Supplement {
		s, err := ParseSupplement(sealed(map[string]any{"format": "kubeseek.scenario-supplement.v1", "cluster_id": "c1",
			"raw_bundle_sha256": strings.Repeat("a", 64), "items": items}))
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	pod := map[string]any{"state": "PRESENT", "value": "Pod"}
	both := mk(item("v1", "v1/events", map[string]any{"involvedObject.kind": pod}),
		item("events.k8s.io/v1", "events.k8s.io/v1/events", map[string]any{"regarding.kind": pod}))
	if err := Bind(snap, both); err != nil {
		t.Fatalf("two API groups of one object rejected: %v", err)
	}
	f := snap.ByUID["e1"].Supplement.Fields
	if f["involvedObject.kind"] == nil || f["regarding.kind"] == nil {
		t.Fatalf("fields not merged: %v", f)
	}
	if err := Bind(snap, mk(item("v1", "v1/events", nil), item("v1", "v1/events", nil))); err == nil {
		t.Fatal("two items of the same group accepted")
	}
	if err := Bind(snap, mk(item("other.example/v1", "x", nil))); err == nil {
		t.Fatal("a group the row is not served under accepted")
	}
}
