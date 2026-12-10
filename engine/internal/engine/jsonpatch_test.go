package engine

import (
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

func TestApplyJSONPatch(t *testing.T) {
	doc := map[string]any{"spec": map[string]any{"containers": []any{map[string]any{"name": "a"}}, "x~/y": "v"}}
	out, err := applyJSONPatch(doc, []any{
		map[string]any{"op": "add", "path": "/spec/containers/-", "value": map[string]any{"name": "b"}},
		map[string]any{"op": "add", "path": "/spec/containers/0", "value": map[string]any{"name": "first"}},
		map[string]any{"op": "replace", "path": "/spec/x~0~1y", "value": "w"},
		map[string]any{"op": "add", "path": "/spec/volumes", "value": []any{}},
		map[string]any{"op": "test", "path": "/spec/containers/1/name", "value": "a"},
		map[string]any{"op": "remove", "path": "/spec/containers/1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"spec": map[string]any{"containers": []any{map[string]any{"name": "first"}, map[string]any{"name": "b"}},
		"x~/y": "w", "volumes": []any{}}}
	if !wire.Equal(toWire(out), toWire(want)) {
		t.Fatalf("got %v", out)
	}
	if len(doc["spec"].(map[string]any)["containers"].([]any)) != 1 {
		t.Fatal("the input document must not change")
	}
	for name, p := range map[string][]any{
		"missing parent":  {map[string]any{"op": "add", "path": "/spec/none/x", "value": 1.0}},
		"replace absent":  {map[string]any{"op": "replace", "path": "/spec/none", "value": 1.0}},
		"index too large": {map[string]any{"op": "add", "path": "/spec/containers/5", "value": 1.0}},
		"failed test":     {map[string]any{"op": "test", "path": "/spec/x~0~1y", "value": "other"}},
		"unsupported op":  {map[string]any{"op": "move", "from": "/a", "path": "/b"}},
	} {
		if _, err := applyJSONPatch(doc, p); err == nil {
			t.Errorf("%s: the patch must fail", name)
		}
	}
}
