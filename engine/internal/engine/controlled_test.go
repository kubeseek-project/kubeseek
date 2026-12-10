package engine

import "testing"

// KubeSeek-004: a ServiceAccount entering without a held carrier (a start
// hypothesis) is a controlled identity only in the lineage that starts as
// it; held identities are controlled in every lineage.
func TestOwnHypotheticalIdentities(t *testing.T) {
	sa := func(ns, name, evidence string) map[string]any {
		return map[string]any{"resource_ref": map[string]any{"kind": "ServiceAccount", "namespace": ns, "name": name},
			"authentication": map[string]any{"evidence": evidence}}
	}
	held := sa("app", "web", "projected_serviceaccount_token_volume")
	self := sa("demo-delivery", "role-editor", "serviceaccount_carrier_not_observed")
	other := sa("demo-delivery", "tenant-provisioner", "serviceaccount_carrier_not_observed")
	rows := []map[string]any{held, self, other}
	c := &candidateRun{choices: map[string]any{"entry": map[string]any{"operator": self}}}
	got := c.ownHypotheticalIdentities(rows)
	if len(got) != 2 || got[0]["resource_ref"].(map[string]any)["name"] != "web" || got[1]["resource_ref"].(map[string]any)["name"] != "role-editor" {
		t.Fatalf("entry role-editor: %v", got)
	}
	c = &candidateRun{choices: map[string]any{"entry": map[string]any{"operator": held}}}
	if got := c.ownHypotheticalIdentities(rows); len(got) != 1 {
		t.Fatalf("a held entry controls no hypothetical identity: %v", got)
	}
	c = &candidateRun{choices: map[string]any{}}
	if got := c.ownHypotheticalIdentities(rows); len(got) != 3 {
		t.Fatalf("before the entry is chosen nothing is dropped: %v", got)
	}
}
