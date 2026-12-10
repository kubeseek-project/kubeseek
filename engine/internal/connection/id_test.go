package connection

import (
	"os"
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

func TestSpecVector(t *testing.T) {
	obj := map[string]any{"effect": "EXAMPLE", "identity_chain": []any{},
		"source": map[string]any{"kind": "Example", "uid": "A"}, "target": map[string]any{"kind": "Example", "uid": "B"}}
	id, err := ID(obj)
	if err != nil || id != "C0b313c13fe5b3092" {
		t.Fatalf("spec vector id %s err %v", id, err)
	}
}

func TestSyntheticVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/synthetic-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	doc, err := wire.Decode(raw, wire.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	vecs := doc.(map[string]any)["vectors"].([]any)
	if len(vecs) != 6 {
		t.Fatalf("want 6 vectors, got %d", len(vecs))
	}
	for _, e := range vecs {
		v := e.(map[string]any)
		in := v["input"].(map[string]any)
		c, err := Canonical(in)
		if err != nil {
			t.Fatal(err)
		}
		if string(c) != v["canonical_utf8"].(string) {
			t.Errorf("%s: canonical\n got %s\nwant %s", v["id"], c, v["canonical_utf8"])
		}
		if got := wire.SHA256Hex(c); got != v["sha256"].(string) {
			t.Errorf("%s: sha %s", v["id"], got)
		}
		if id, _ := ID(in); id != v["connection_id"].(string) {
			t.Errorf("%s: id %s want %s", v["id"], id, v["connection_id"])
		}
	}
}

func TestFieldDigestsSkipAbsent(t *testing.T) {
	d, err := FieldDigests(map[string]any{"effect": "X", "intermediate_assets": nil})
	if err != nil {
		t.Fatal(err)
	}
	if len(d) != 2 || d["effect"] != wire.MustDigest("X") || d["intermediate_assets"] != wire.MustDigest(nil) {
		t.Fatalf("field digests %v", d)
	}
}
