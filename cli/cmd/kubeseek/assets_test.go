package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const sampleAssetsSnapshot = `{
  "format": "kubeseek.snapshot.v1",
  "cluster_id": "k8s:assets-test",
  "collected_at": "2026-12-12T10:00:00Z",
  "inventory": {
    "collections": {
      "K8S::core::Pod": {"count": 1, "status": "COMPLETE", "selected": {"api_version": "v1", "namespaced": true}},
      "K8S::apps::Deployment": {"count": 1, "status": "COMPLETE", "selected": {"api_version": "apps/v1", "namespaced": true}},
      "K8S::core::Secret": {"count": 0, "status": "FAILED", "reason": "forbidden", "selected": {"api_version": "v1", "namespaced": true}},
      "K8S::core::Node": {"count": 1, "status": "COMPLETE", "selected": {"api_version": "v1", "namespaced": false}},
      "K8S::core::Event": {"count": 1, "status": "COMPLETE", "selected": {"api_version": "v1", "namespaced": true}}
    },
    "resources": [
      {"uid": "u-pod", "type": "K8S::core::Pod", "kind": "Pod", "api_version": "v1", "namespace": "shop", "name": "web-0", "labels": {"app": "web", "tier": "fe"}, "owner_references": [{"kind": "Deployment", "name": "web", "uid": "u-dep", "controller": true}]},
      {"uid": "u-dep", "type": "K8S::apps::Deployment", "kind": "Deployment", "api_version": "apps/v1", "namespace": "shop", "name": "web", "labels": {"app": "web"}},
      {"uid": "u-node", "type": "K8S::core::Node", "kind": "Node", "api_version": "v1", "namespace": null, "name": "=worker-1", "labels": {}},
      {"uid": "u-ev", "type": "K8S::core::Event", "kind": "Event", "api_version": "v1", "namespace": "shop", "name": "ev-1", "labels": {}}
    ]
  }
}`

func writeSampleAssetsDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, snapshotFile), []byte(sampleAssetsSnapshot), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestAssetsTextFilterCSVAndJSON(t *testing.T) {
	dir := writeSampleAssetsDir(t)

	// Default text: lists 3 non-event objects and notes incomplete Secret collection
	r := runApp(t, "", "assets", dir)
	if r.code != exitOK {
		t.Fatalf("assets text: exit %d\n%s", r.code, r.stderr)
	}
	wantIn(t, "assets text", r.stdout, "3 objects", "Incomplete collection: Secret (forbidden)", "Pod", "Deployment", "Node", "Deployment/web")
	wantNot(t, "assets text excludes Event", r.stdout, "ev-1")

	// Filter by kind and namespace
	r = runApp(t, "", "assets", dir, "--kind", "pod", "-n", "shop")
	if r.code != exitOK {
		t.Fatalf("assets filtered: exit %d\n%s", r.code, r.stderr)
	}
	wantIn(t, "assets filtered", r.stdout, "1/3 objects", "web-0")
	wantNot(t, "assets filtered", r.stdout, "=worker-1")

	// Cluster-scoped filter (-n -)
	r = runApp(t, "", "assets", dir, "-n", "-")
	if r.code != exitOK {
		t.Fatalf("assets cluster-scoped: exit %d\n%s", r.code, r.stderr)
	}
	wantIn(t, "assets cluster-scoped", r.stdout, "1/3 objects", "=worker-1")
	wantNot(t, "assets cluster-scoped", r.stdout, "web-0")

	// Search by label
	r = runApp(t, "", "assets", dir, "--search", "tier=fe")
	if r.code != exitOK {
		t.Fatalf("assets search: exit %d\n%s", r.code, r.stderr)
	}
	wantIn(t, "assets search", r.stdout, "web-0")
	wantNot(t, "assets search", r.stdout, "=worker-1")

	// CSV to stdout (no BOM) and to file (with BOM and formula neutralization)
	r = runApp(t, "", "assets", dir, "--format", "csv")
	if r.code != exitOK {
		t.Fatalf("assets csv: exit %d\n%s", r.code, r.stderr)
	}
	if strings.HasPrefix(r.stdout, "\uFEFF") {
		t.Errorf("stdout csv should not have BOM")
	}
	wantIn(t, "assets csv", r.stdout,
		`"kind","namespace","name","uid","api_version","labels","owners","collection_status"`,
		`"Pod","shop","web-0","u-pod","v1","app=web;tier=fe","Deployment/web","COMPLETE"`,
		`"Node","","'=worker-1","u-node","v1","","","COMPLETE"`,
	)

	csvFile := filepath.Join(t.TempDir(), "assets.csv")
	r = runApp(t, "", "assets", dir, "--format", "csv", "-o", csvFile)
	if r.code != exitOK {
		t.Fatalf("assets csv -o: exit %d\n%s", r.code, r.stderr)
	}
	b, err := os.ReadFile(csvFile)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(b), "\uFEFF") {
		t.Errorf("file csv should start with UTF-8 BOM")
	}

	// JSON output
	r = runApp(t, "", "assets", dir, "--format", "json", "--kind", "Deployment")
	if r.code != exitOK {
		t.Fatalf("assets json: exit %d\n%s", r.code, r.stderr)
	}
	var doc struct {
		Format string      `json:"format"`
		Assets []assetItem `json:"assets"`
	}
	if err := json.Unmarshal([]byte(r.stdout), &doc); err != nil || doc.Format != "kubeseek.assets.v1" || len(doc.Assets) != 1 || doc.Assets[0].Name != "web" {
		t.Errorf("assets json: %v %+v\n%s", err, doc, r.stdout)
	}

	// Bad format
	if r := runApp(t, "", "assets", dir, "--format", "xml"); r.code != exitUsage {
		t.Errorf("bad format: exit %d, want 2", r.code)
	}

	// Non-snapshot JSON file must be rejected (not silently treated as 0 objects)
	notSnap := filepath.Join(t.TempDir(), "report.json")
	if err := os.WriteFile(notSnap, []byte(`{"format":"kubeseek.report.v1"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if r := runApp(t, "", "assets", notSnap); r.code != exitRuntime || !strings.Contains(r.stderr, "unsupported snapshot format") {
		t.Errorf("non-snapshot file: exit %d, stderr=%s", r.code, r.stderr)
	}

	// Empty snapshot JSON must emit [] (not null) for kinds and assets
	emptySnap := filepath.Join(t.TempDir(), snapshotFile)
	if err := os.WriteFile(emptySnap, []byte(`{"format":"kubeseek.snapshot.v1","inventory":{"collections":{},"resources":[]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	r = runApp(t, "", "assets", emptySnap, "--format", "json")
	if r.code != exitOK || !strings.Contains(r.stdout, `"kinds": []`) || !strings.Contains(r.stdout, `"assets": []`) {
		t.Errorf("empty snapshot json: exit %d\n%s\n%s", r.code, r.stdout, r.stderr)
	}
}
