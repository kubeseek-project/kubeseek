package engine

import (
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

// KubeSeek-011: two lineages create ServiceAccounts under different names.
// A generic name is fresh and renamed, so two generic names digest alike;
// a name an observed binding or resourceNames rule names (name_referenced)
// stays concrete and keeps its lineage apart from the generic one.
func TestReferencedCreatedNameStaysConcrete(t *testing.T) {
	sa := func(name string, referenced bool) map[string]any {
		row := map[string]any{"kind": "ServiceAccount", "attacker_defined": true, "hypothetical": true, "request_fingerprint": "fp-" + name,
			"resource_ref": map[string]any{"kind": "ServiceAccount", "namespace": "app", "name": name, "uid": ""}}
		if referenced {
			row["name_referenced"] = true
		}
		return row
	}
	digest := func(v any) string {
		r := &renamer{}
		w := abstractWire(v)
		r.collectRows(w)
		return wire.MustDigest(r.canon(w, ""))
	}
	if digest(sa("kubeseek-sa", false)) != digest(sa("kubeseek-sa-2", false)) {
		t.Fatal("generic fresh names are equivalent")
	}
	if digest(sa("report-client", true)) == digest(sa("kubeseek-sa", false)) {
		t.Fatal("a referenced name must not merge with a generic one")
	}
	if digest(sa("report-client", true)) == digest(sa("token-target", true)) {
		t.Fatal("two referenced names stay distinct")
	}
}
