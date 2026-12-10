package metamorph

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
	"github.com/kubeseek-project/kubeseek/engine/internal/catalog"
	"github.com/kubeseek-project/kubeseek/engine/internal/engine"
)

const sample = "../../../validation/sample"

// cluster is the CLI's fixture: a collected snapshot and supplement
const cluster = "../../../cli/cmd/kubeseek/testdata"

func write(t *testing.T, dir string, d *Docs) (string, string) {
	t.Helper()
	sp := filepath.Join(dir, "snapshot.json")
	b, err := wire.Canonical(d.Snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sp, b, 0o600); err != nil {
		t.Fatal(err)
	}
	pp := ""
	if d.Supplement != nil {
		pp = filepath.Join(dir, "supplement.json")
		b, err := wire.Canonical(d.Supplement)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(pp, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return sp, pp
}

// userCases registers small user definitions over the sample snapshot (the
// engine tests' CUSTOM-900 template with a configured object).
func userCases(t *testing.T) (*catalog.Catalog, *catalog.Selection) {
	t.Helper()
	base, err := os.ReadFile(filepath.Join(sample, "cases", "CUSTOM-900.yaml"))
	if err != nil {
		t.Skip("validation/sample not available")
	}
	dir := t.TempDir()
	cases := map[string]string{
		"CUSTOM-910": "        object:\n          configured: true\n",
		"CUSTOM-911": "        object:\n          configured: false\n",
		"CUSTOM-912": "        object: {}\n",
	}
	var keys []string
	for id, object := range cases {
		body := strings.ReplaceAll(string(base), "CUSTOM-900", id)
		body = strings.Replace(body, "        object:\n          configured: true\n", object, 1)
		if err := os.WriteFile(filepath.Join(dir, id+".yaml"), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		keys = append(keys, `{"definition_ref":"user:`+id+`:user","path_id":"p001"}`)
	}
	cat, err := catalog.Load([]string{dir})
	if err != nil {
		t.Fatal(err)
	}
	sp := filepath.Join(dir, "sel.json")
	_ = os.WriteFile(sp, []byte(`{"mode":"KEYS","keys":[`+strings.Join(keys, ",")+`]}`), 0o600)
	sel, err := cat.ResolveSelection(sp)
	if err != nil {
		t.Fatal(err)
	}
	return cat, sel
}

func verdicts(t *testing.T, snap, sup string, cat *catalog.Catalog, sel *catalog.Selection) map[string]string {
	t.Helper()
	oc, err := observation.LoadContext(snap, sup)
	if err != nil {
		t.Fatal(err)
	}
	r, err := engine.Execute(context.Background(), oc, cat, sel, engine.Options{
		Models: []engine.ModelProfile{{ID: "none", Kind: "NONE"}}, MaxCandidates: 8, Started: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, d := range r.Definitions {
		for _, p := range d.Paths {
			out[d.Selected.Definition.ID+"/"+p.Decl.ID] = p.Result.Value.Letter() + " " + p.Result.Status
		}
	}
	return out
}

// Renaming and reordering the sample cluster leave every verdict as it is.
func TestRenameShuffleKeepVerdicts(t *testing.T) {
	cat, sel := userCases(t)
	d, err := Load(filepath.Join(sample, "snapshot.json"), "", wire.Limits{})
	if err != nil {
		t.Skip("validation/sample not available")
	}
	base := verdicts(t, filepath.Join(sample, "snapshot.json"), "", cat, sel)
	v := d.Clone()
	if _, err := Rename(v, "t1"); err != nil {
		t.Fatal(err)
	}
	if err := Shuffle(v, "t1"); err != nil {
		t.Fatal(err)
	}
	sp, pp := write(t, t.TempDir(), v)
	got := verdicts(t, sp, pp, cat, sel)
	for k, b := range base {
		if got[k] != b {
			t.Errorf("%s: base %s, renamed and shuffled %s", k, b, got[k])
		}
	}
}

// On a collected input the rename changes every inventory UID, keeps
// reserved names (this fixture has only the default and kube-system
// namespaces, so no object name changes), and the result binds and seals.
func TestRenameBinds(t *testing.T) {
	snap, sup := filepath.Join(cluster, "snapshot.json"), filepath.Join(cluster, "supplement.json")
	d, err := Load(snap, sup, wire.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	m, err := Rename(d, "t2")
	if err != nil {
		t.Fatal(err)
	}
	if len(m.UIDs) == 0 {
		t.Fatal("no uid renamed")
	}
	for name := range m.Names {
		if reservedNamespaces[name] || reservedName(name) {
			t.Fatalf("reserved name %q renamed", name)
		}
	}
	for _, r := range inventoryRows(d.Snapshot) {
		if _, old := m.UIDs[str(r, "uid")]; old {
			t.Fatalf("uid %s kept", str(r, "uid"))
		}
		if ns := str(r, "namespace"); ns == "kube-system" && m.Names[str(r, "name")] != "" {
			t.Fatalf("kube-system object %s renamed", str(r, "name"))
		}
	}
	sp, pp := write(t, t.TempDir(), d)
	if _, err := observation.LoadContext(sp, pp); err != nil {
		t.Fatalf("renamed input must load and bind: %v", err)
	}
	// the inverse restores the original documents
	orig, _ := Load(snap, sup, wire.Limits{})
	back := m.Inverse().Apply(d.Snapshot).(map[string]any)
	delete(back, "integrity")
	o := wire.Clone(orig.Snapshot).(map[string]any)
	delete(o, "integrity")
	if !wire.Equal(back, o) {
		t.Fatal("inverse mapping must restore the snapshot")
	}
}

// Partial collection only marks the collection.
func TestPartialMarksCollection(t *testing.T) {
	d, err := Load(filepath.Join(cluster, "snapshot.json"), "", wire.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	key := "K8S::rbac.authorization.k8s.io::RoleBinding"
	if err := Partial(d, key); err != nil {
		t.Fatal(err)
	}
	s, err := observation.ParseSnapshot(d.Snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if c := s.Collections[key]; c == nil || c.Status != "UNKNOWN" {
		t.Fatal("collection must be marked incomplete")
	}
	if err := Partial(d, "no-such"); err == nil {
		t.Fatal("unknown collection")
	}
}

// The relations: same verdicts, partial only decided->U, NONE decides only
// what the model decides.
func TestCompareRelations(t *testing.T) {
	base := Verdicts{"A/p1|path": {Value: "F"}, "A/p2|path": {Value: "T"}, "A/p3|path": {Value: "U"}}
	if len(CompareSame(base, base, nil)) != 0 {
		t.Fatal("identical runs")
	}
	part := Verdicts{"A/p1|path": {Value: "U"}, "A/p2|path": {Value: "U"}, "A/p3|path": {Value: "U"}}
	if len(ComparePartial(base, part)) != 0 {
		t.Fatal("decided->U is allowed")
	}
	bad := Verdicts{"A/p1|path": {Value: "T"}, "A/p2|path": {Value: "T"}, "A/p3|path": {Value: "F"}}
	if f := ComparePartial(base, bad); len(f) != 2 {
		t.Fatalf("F->T and U->F are violations: %+v", f)
	}
	model := Verdicts{"A/p1|general-v1": {Value: "F"}, "A/p2|general-v1": {Value: "U"}}
	none := Verdicts{"A/p1|none": {Value: "T"}, "A/p2|none": {Value: "F"}}
	f := CompareNoModel(model, none, "general-v1")
	if len(f) != 2 || f[0].Review || !f[1].Review {
		t.Fatalf("flip is a violation, model U is for review: %+v", f)
	}
}

// Synthetic version inputs: only the version observations change.
func TestVersionRewritesObservations(t *testing.T) {
	d := &Docs{
		Snapshot: map[string]any{"format": "kubeseek.snapshot.v1", "inventory": map[string]any{"resources": []any{
			map[string]any{"kind": "Node", "name": "n1", "properties": map[string]any{"status": map[string]any{"nodeInfo": map[string]any{
				"kubeletVersion": "v1.36.6", "kubeProxyVersion": "", "osImage": "v1.36.6-looking text"}}}}}}},
		Supplement: map[string]any{"format": "kubeseek.supplement.v1", "api_metadata": map[string]any{"kubernetes_version": map[string]any{
			"state": "PRESENT", "value": map[string]any{"gitVersion": "v1.36.6", "emulationMajor": "1", "emulationMinor": "36"}}}},
	}
	n, err := Version(d, "v1.35.10")
	if err != nil {
		t.Fatal(err)
	}
	node := d.Snapshot["inventory"].(map[string]any)["resources"].([]any)[0].(map[string]any)
	info := node["properties"].(map[string]any)["status"].(map[string]any)["nodeInfo"].(map[string]any)
	kv := d.Supplement["api_metadata"].(map[string]any)["kubernetes_version"].(map[string]any)["value"].(map[string]any)
	if n != 3 || info["kubeletVersion"] != "v1.35.10" || info["kubeProxyVersion"] != "" || info["osImage"] != "v1.36.6-looking text" ||
		kv["gitVersion"] != "v1.35.10" || kv["emulationMinor"] != "35" {
		t.Fatalf("got %d fields: %v %v", n, info, kv)
	}
	if _, err := Version(d, "1.35"); err == nil {
		t.Fatal("a version without a patch must be refused")
	}
}
