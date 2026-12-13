package catalog

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestApplyCloudPaths(t *testing.T) {
	c, err := Load(nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.CloudDefault) != 12 {
		t.Fatalf("CloudDefault len = %d, want 12", len(c.CloudDefault))
	}

	// auto + EKS -> APPLIED (+12 paths -> 394)
	sel, err := c.ResolveSelection("")
	if err != nil {
		t.Fatal(err)
	}
	dec, err := c.ApplyCloudPaths(sel, CloudPathsAuto, "EKS", "aws")
	if err != nil {
		t.Fatalf("auto+EKS: %v", err)
	}
	if dec.Status != "APPLIED" || dec.Reason != "aws_evidence_detected" || dec.PathsAdded != 12 || !dec.Unverified {
		t.Fatalf("auto+EKS decision = %+v", dec)
	}
	if len(sel.Keys) != 394 {
		t.Fatalf("auto+EKS keys = %d, want 394", len(sel.Keys))
	}

	// auto + aws providerID only -> APPLIED
	sel, _ = c.ResolveSelection("")
	dec, err = c.ApplyCloudPaths(sel, CloudPathsAuto, "", "aws")
	if err != nil || dec.Status != "APPLIED" || len(sel.Keys) != 394 {
		t.Fatalf("auto+aws: dec=%+v len=%d err=%v", dec, len(sel.Keys), err)
	}

	// auto + on-prem (no cloud evidence) -> NOT_APPLICABLE (382 unchanged)
	sel, _ = c.ResolveSelection("")
	dec, err = c.ApplyCloudPaths(sel, CloudPathsAuto, "", "")
	if err != nil {
		t.Fatalf("auto+onprem: %v", err)
	}
	if dec.Status != "NOT_APPLICABLE" || dec.Reason != "no_cloud_evidence" || dec.PathsAdded != 0 || len(sel.Keys) != 382 {
		t.Fatalf("auto+onprem: dec=%+v len=%d", dec, len(sel.Keys))
	}

	// auto + GKE/gce / AKS/azure -> NOT_APPLICABLE adapter_not_implemented
	for _, tc := range []struct{ prov, cloud, want string }{
		{"GKE", "gce", "GKE"},
		{"", "gce", "gce"},
		{"AKS", "azure", "AKS"},
		{"", "azure", "azure"},
	} {
		sel, _ = c.ResolveSelection("")
		dec, err = c.ApplyCloudPaths(sel, CloudPathsAuto, tc.prov, tc.cloud)
		if err != nil || dec.Status != "NOT_APPLICABLE" || dec.Reason != "adapter_not_implemented" || dec.Provider != tc.want || len(sel.Keys) != 382 {
			t.Fatalf("auto+%s/%s: dec=%+v len=%d err=%v", tc.prov, tc.cloud, dec, len(sel.Keys), err)
		}
	}

	// on + on-prem -> APPLIED (forced_on)
	sel, _ = c.ResolveSelection("")
	dec, err = c.ApplyCloudPaths(sel, CloudPathsOn, "", "")
	if err != nil || dec.Status != "APPLIED" || dec.Reason != "forced_on" || len(sel.Keys) != 394 {
		t.Fatalf("on+onprem: dec=%+v len=%d err=%v", dec, len(sel.Keys), err)
	}

	// off + EKS -> NOT_APPLICABLE (forced_off)
	sel, _ = c.ResolveSelection("")
	dec, err = c.ApplyCloudPaths(sel, CloudPathsOff, "EKS", "aws")
	if err != nil || dec.Status != "NOT_APPLICABLE" || dec.Reason != "forced_off" || len(sel.Keys) != 382 {
		t.Fatalf("off+EKS: dec=%+v len=%d err=%v", dec, len(sel.Keys), err)
	}

	// explicit KEYS with KubeSeek-072 + auto -> honored
	dir := t.TempDir()
	keyFile := filepath.Join(dir, "keys.json")
	if err := os.WriteFile(keyFile, []byte(`{"mode":"KEYS","keys":[{"definition_ref":"builtin:KubeSeek-072","path_id":"p001"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	sel, err = c.ResolveSelection(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	dec, err = c.ApplyCloudPaths(sel, CloudPathsAuto, "", "")
	if err != nil || dec.Status != "APPLIED" || dec.Reason != "explicit_selection" || dec.PathsAdded != 1 || len(sel.Keys) != 1 {
		t.Fatalf("keys+auto: dec=%+v len=%d err=%v", dec, len(sel.Keys), err)
	}

	// explicit KEYS with KubeSeek-072 + off -> error
	sel, _ = c.ResolveSelection(keyFile)
	if _, err := c.ApplyCloudPaths(sel, CloudPathsOff, "EKS", "aws"); err == nil || !strings.Contains(err.Error(), "cloud_paths_conflict") {
		t.Fatalf("keys+off: want cloud_paths_conflict, got %v", err)
	}

	// invalid mode -> error
	sel, _ = c.ResolveSelection("")
	if _, err := c.ApplyCloudPaths(sel, "bogus", "EKS", "aws"); err == nil || !strings.Contains(err.Error(), "cloud_paths_invalid") {
		t.Fatalf("invalid mode: got %v", err)
	}
}
