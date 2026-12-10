package runtime

import "testing"

func TestBuiltinCatalogLoads(t *testing.T) {
	c := Builtin()
	if len(c.Actions) < 15 {
		t.Fatalf("want the full catalog, got %d entries", len(c.Actions))
	}
	v := c.Actions["verify_scc_host_control"]
	if v == nil || v.Title != c.Actions["obtain_host_control"].Title || v.Action != "verify_scc_host_control" {
		t.Fatalf("same_as not resolved: %+v", v)
	}
	if got := c.Actions["use_token_for_api"].Attack[0].Fields["fd.sport"]; got != int64(443) {
		t.Fatalf("typed field value: %#v", got)
	}
	if len(c.Benign) < 10 {
		t.Fatalf("benign templates missing")
	}
}
