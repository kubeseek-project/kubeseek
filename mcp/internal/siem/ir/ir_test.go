package ir

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/catalog"
	"github.com/kubeseek-project/kubeseek/mcp/internal/siem/definition"
)

const defDir = "../definition/testdata/definitions"

func TestExtractRealDefinitions(t *testing.T) {
	cat := catalog.Builtin()
	src := definition.NewDir(defDir)
	d6, err := src.Get("KubeSeek-006")
	if err != nil {
		t.Fatal(err)
	}
	x, err := Extract(cat, d6, "p001", Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(x.Signals) != 2 || len(x.CoverageGaps) != 0 {
		b, _ := json.MarshalIndent(x, "", "  ")
		t.Fatalf("KubeSeek-006: %s", b)
	}
	d22, err := src.Get("KubeSeek-022")
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"p001", "p002", "p005"} {
		x, err := Extract(cat, d22, p, Options{})
		if err != nil {
			t.Fatal(err)
		}
		b, _ := json.MarshalIndent(x, "", "  ")
		if os.Getenv("DUMP") != "" {
			t.Logf("%s", b)
		}
	}
}
