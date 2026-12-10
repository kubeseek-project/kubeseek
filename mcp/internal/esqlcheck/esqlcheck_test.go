package esqlcheck

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A fake Elasticsearch: accepts the index/bulk/refresh calls and answers
// _query from a table, so the comparison and classification logic is tested.
func TestRunClassifies(t *testing.T) {
	dir := t.TempDir()
	must := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.MkdirAll(filepath.Join(dir, "corpus"), 0o755))
	must(os.MkdirAll(filepath.Join(dir, "esql"), 0o755))
	ev := func(id, user string) string {
		b, _ := json.Marshal(map[string]any{"audit_id": id, "kind": "primary", "event": map[string]any{"auditID": id, "requestReceivedTimestamp": "2026-01-01T00:00:00.000000Z", "user": map[string]any{"username": user}}})
		return string(b)
	}
	must(os.WriteFile(filepath.Join(dir, "corpus", "attack.ndjson"), []byte(ev("a1", "Mallory")+"\n"+ev("a2", "mallory")+"\n"), 0o644))
	must(os.WriteFile(filepath.Join(dir, "corpus", "benign.ndjson"), []byte(ev("b1", "alice")+"\n"), 0o644))
	cases := []Case{
		{RuleID: "ok", Kind: "detection", Query: "Q-OK", Expect: []string{"a1", "a2"}},
		{RuleID: "bad", Kind: "detection", Query: "Q-BAD", Expect: []string{"a1"}},
		{RuleID: "mv", Kind: "detection", Query: "Q-MV", Expect: []string{"a1"}, Warnings: []string{"multi-valued"}},
		{RuleID: "seq", Kind: "correlation", Query: "Q-SEQ", GroupBy: []string{"user.username"}, Expect: []string{"mallory"}},
		{RuleID: "err", Kind: "detection", Query: "Q-ERR", Expect: []string{}},
	}
	b, _ := json.Marshal(cases)
	must(os.WriteFile(filepath.Join(dir, "esql", "cases.json"), b, 0o644))

	docs := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/" && r.Method == "GET":
			w.Write([]byte(`{"version":{"number":"8.17.0"}}`))
		case r.URL.Path == "/_bulk":
			sc := bufio.NewScanner(r.Body)
			sc.Buffer(make([]byte, 1<<20), 1<<20)
			for sc.Scan() {
				if !strings.HasPrefix(sc.Text(), `{"index"`) {
					docs++
				}
			}
			w.Write([]byte(`{"errors":false,"items":[]}`))
		case r.URL.Path == "/_query":
			var q struct{ Query string }
			json.NewDecoder(r.Body).Decode(&q)
			col := `[{"name":"kubernetes.audit.auditID","type":"keyword"}]`
			switch q.Query {
			case "Q-OK":
				w.Write([]byte(`{"columns":` + col + `,"values":[["a1"],["a2"]]}`))
			case "Q-BAD", "Q-MV":
				w.Write([]byte(`{"columns":` + col + `,"values":[["b1"]]}`))
			case "Q-SEQ":
				w.Write([]byte(`{"columns":[{"name":"ks_first1"},{"name":"kubernetes.audit.user.username"}],"values":[["2026-01-01T00:00:00Z","Mallory"]]}`))
			default:
				w.WriteHeader(400)
				w.Write([]byte(`{"error":{"type":"verification_exception"}}`))
			}
		default:
			w.Write([]byte(`{"acknowledged":true}`))
		}
	}))
	defer srv.Close()
	o := Options{URL: srv.URL, Dir: dir}
	if err := WaitReady(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	rep, err := Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if docs != 3 || rep.Documents != 3 {
		t.Fatalf("loaded %d docs (report %d)", docs, rep.Documents)
	}
	if rep.Passed != 2 || rep.Failed != 1 || rep.Divergent != 1 || rep.Errors != 1 {
		t.Fatalf("classification: %+v", rep)
	}
	if rep.OK(false) {
		t.Fatal("a mismatch without a warning must fail the check")
	}
	if !strings.Contains(Markdown(rep), "known divergence") {
		t.Fatal("markdown misses the divergence")
	}
}

func TestRuntimeDocShape(t *testing.T) {
	d, err := runtimeDoc([]byte(`{"id":"rt-1","kind":"primary","timestamp":"2026-01-01T02:00:00Z","event":{"fd":{"sport":443},"proc":{"name":"curl"}}}`))
	if err != nil {
		t.Fatal(err)
	}
	of, _ := d["output_fields"].(map[string]any)
	if d["kubeseek_event_id"] != "rt-1" || d["@timestamp"] != "2026-01-01T02:00:00Z" || of == nil {
		t.Fatalf("doc: %#v", d)
	}
	if mustJSON(of["fd"]) != `{"sport":443}` {
		t.Fatalf("numbers must stay numbers: %s", mustJSON(of["fd"]))
	}
}

func TestChainCases(t *testing.T) {
	dir := t.TempDir()
	write := func(rel, s string) {
		p := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("corpus/attack.ndjson", `{"event":{"auditID":"a1","requestReceivedTimestamp":"2026-01-01T00:00:00Z"}}`+"\n")
	write("corpus/benign.ndjson", "")
	write("chains/corpus/audit/attack.ndjson", `{"id":"c1","event":{"auditID":"c1","requestReceivedTimestamp":"2026-01-04T00:00:00Z"}}`+"\n")
	write("chains/corpus/runtime/attack.ndjson", `{"id":"c2","timestamp":"2026-01-04T00:01:00Z","event":{"k8s":{"ns":{"name":"ks-chain-0"}}}}`+"\n")
	b, _ := json.Marshal([]Case{{RuleID: "ch", Kind: "correlation", Telemetry: "chain", Query: "Q-CH", GroupBy: []string{"ks_entity"}, Expect: []string{"ks-chain-0/web"}}})
	write("esql/cases.json", string(b))
	indices := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/" && r.Method == "GET":
			w.Write([]byte(`{"version":{"number":"8.17.0"}}`))
		case r.URL.Path == "/_bulk":
			sc := bufio.NewScanner(r.Body)
			for sc.Scan() {
				var h struct {
					Index struct {
						Index string `json:"_index"`
					} `json:"index"`
				}
				if json.Unmarshal(sc.Bytes(), &h) == nil && h.Index.Index != "" {
					indices[h.Index.Index]++
				}
			}
			w.Write([]byte(`{"errors":false,"items":[]}`))
		case r.URL.Path == "/_query":
			w.Write([]byte(`{"columns":[{"name":"ks_first1"},{"name":"ks_entity"}],"values":[["2026-01-04T00:00:00Z","KS-CHAIN-0/web"]]}`))
		default:
			w.Write([]byte(`{"acknowledged":true}`))
		}
	}))
	defer srv.Close()
	rep, err := Run(context.Background(), Options{URL: srv.URL, Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	if indices["kubeseek-ci-chain-audit"] != 1 || indices["kubeseek-ci-chain-falco"] != 1 || rep.ChainDocuments != 2 {
		t.Fatalf("chain corpus not loaded: %v %+v", indices, rep)
	}
	if rep.ChainCases != 1 || rep.ChainPassed != 1 || !rep.OK(true) {
		t.Fatalf("chain case: %+v", rep)
	}
	if !strings.Contains(Markdown(rep), "Workload chains: 1 of 1") {
		t.Fatal("markdown lacks the chain line")
	}
}
