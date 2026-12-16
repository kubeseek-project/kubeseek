package api_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/kubeseek-project/kubeseek/server/internal/store"
	"github.com/kubeseek-project/kubeseek/server/internal/tools"
)

// /identity-chains copies the report's identity_chains as written and says
// no_identity_chains when the report has none.
func TestIdentityChains(t *testing.T) {
	e := newEnv(t, "ok", tools.Finder{}, "", "")
	id := e.start()
	ev := e.wait(id, time.Minute)
	if ev.State != store.Succeeded {
		t.Fatalf("state %s: %s", ev.State, ev.Error)
	}
	url := "/api/v1/evaluations/" + id + "/identity-chains"
	if resp, b := e.do("GET", url, nil); resp.StatusCode != 404 || !bytes.Contains(b, []byte(`"no_identity_chains"`)) {
		t.Fatalf("report without chains: %d %s", resp.StatusCode, b)
	}

	chains := `{"complete":true,"incomplete_reasons":[],"states":[{"id":"admin","kind":"Admin","label":"cluster admin","uid":null}],"edges":[],"reach":[]}`
	report := `{"format":"x","results":[{"a":[1,2,{"b":"}"}]}],"identity_chains":` + chains + `,"tail":{"c":null}}`
	if err := os.WriteFile(filepath.Join(e.st.Dir(id), "report.json"), []byte(report), 0o600); err != nil {
		t.Fatal(err)
	}
	resp, b := e.do("GET", url, nil)
	if resp.StatusCode != 200 {
		t.Fatalf("status %d: %s", resp.StatusCode, b)
	}
	var got any
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	if g, _ := json.Marshal(got); string(g) != mustCompact(t, chains) {
		t.Fatalf("got %s, want %s", g, chains)
	}

	// a null member is the same as none
	if err := os.WriteFile(filepath.Join(e.st.Dir(id), "report.json"), []byte(`{"identity_chains":null,"results":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if resp, b := e.do("GET", url, nil); resp.StatusCode != 404 {
		t.Fatalf("null chains: %d %s", resp.StatusCode, b)
	}
}

func mustCompact(t *testing.T, s string) string {
	t.Helper()
	var v any
	if err := json.Unmarshal([]byte(s), &v); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(v)
	return string(b)
}
