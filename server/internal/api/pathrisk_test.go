package api_test

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/kubeseek-project/kubeseek/server/internal/eval"
	"github.com/kubeseek-project/kubeseek/server/internal/store"
	"github.com/kubeseek-project/kubeseek/server/internal/tools"
)

// The summary counts the TRUE paths by the recommendation's severity, and a
// summary stored before it was counted gets it when the server starts.
func TestPathsBySeverity(t *testing.T) {
	e := newEnv(t, "ok", tools.Finder{}, "", "")
	id := e.start()
	ev := e.wait(id, time.Minute)
	if ev.State != store.Succeeded {
		t.Fatalf("state %s: %s", ev.State, ev.Error)
	}
	want := map[string]int{"CRITICAL": 0, "HIGH": 1, "MEDIUM": 0, "LOW": 0, "NONE": 0}
	check := func(raw json.RawMessage, when string) {
		t.Helper()
		var sum eval.Summary
		if err := json.Unmarshal(raw, &sum); err != nil {
			t.Fatal(err)
		}
		if len(sum.PathsBySeverity) != len(want) {
			t.Fatalf("%s: paths_by_severity %v, want %v", when, sum.PathsBySeverity, want)
		}
		for k, n := range want {
			if sum.PathsBySeverity[k] != n {
				t.Errorf("%s: paths_by_severity %v, want %v", when, sum.PathsBySeverity, want)
			}
		}
	}
	check(ev.Summary, "on completion")

	// an evaluation stored before the count: the field is gone until a start
	stored, err := e.st.Get(id)
	if err != nil {
		t.Fatal(err)
	}
	var sum map[string]json.RawMessage
	if err := json.Unmarshal(stored.Summary, &sum); err != nil {
		t.Fatal(err)
	}
	delete(sum, "paths_by_severity")
	stored.Summary, _ = json.Marshal(sum)
	if err := e.st.Update(stored); err != nil {
		t.Fatal(err)
	}
	m, err := eval.New(eval.Config{Store: e.st})
	if err != nil {
		t.Fatal(err)
	}
	m.Close()
	filled, err := e.st.Get(id)
	if err != nil {
		t.Fatal(err)
	}
	check(filled.Summary, "after a start")
}
