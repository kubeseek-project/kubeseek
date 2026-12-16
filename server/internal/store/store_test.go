package store

import (
	"encoding/json"
	"os"
	"testing"
	"time"
)

var (
	t0  = time.Date(2026, 12, 7, 8, 0, 0, 0, time.UTC)
	ids = []string{"20261207T080000Z-000001", "20261207T080100Z-000002", "20261207T080200Z-000003"}
)

func open(t *testing.T, dir string) *Store {
	t.Helper()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// An evaluation takes its place by when its input was collected: a report
// imported late, of an older scan, is not the newest.
func TestOrderByCollection(t *testing.T) {
	s := open(t, t.TempDir())
	defer s.Close()
	for i, id := range ids {
		if err := s.Create(&Evaluation{ID: id, State: Queued, Trigger: Manual, CreatedAt: t0.Add(time.Duration(i) * time.Minute)}); err != nil {
			t.Fatal(err)
		}
	}
	// the last made holds a scan from the day before, written with an offset
	late, _ := s.Get(ids[2])
	late.State, late.Trigger, late.CollectedAt = Succeeded, Import, "2026-12-06T17:00:00+09:00"
	if err := s.Update(late); err != nil {
		t.Fatal(err)
	}
	// the first made collected after it was made
	first, _ := s.Get(ids[0])
	first.State, first.CollectedAt = Succeeded, t0.Add(30*time.Second).Format(time.RFC3339)
	if err := s.Update(first); err != nil {
		t.Fatal(err)
	}
	order := func(list []*Evaluation) []string {
		out := []string{}
		for _, e := range list {
			out = append(out, e.ID)
		}
		return out
	}
	list, _ := s.List(10, "")
	if got := order(list); len(got) != 3 || got[0] != ids[1] || got[1] != ids[0] || got[2] != ids[2] {
		t.Errorf("order: %v", got)
	}
	// paging follows the same order
	list, _ = s.List(1, ids[0])
	if got := order(list); len(got) != 1 || got[0] != ids[2] {
		t.Errorf("after %s: %v", ids[0], got)
	}
	if list, _ := s.List(10, "20261207T000000Z-ffffff"); len(list) != 0 {
		t.Errorf("before an unknown id: %v", order(list))
	}
	if last, _ := s.LastFinished(); last == nil || last.ID != ids[0] {
		t.Errorf("last finished: %v", last)
	}
	// a collection time that does not parse keeps the place it had
	first.CollectedAt = "unknown"
	if err := s.Update(first); err != nil {
		t.Fatal(err)
	}
	if list, _ := s.List(10, ""); order(list)[1] != ids[0] {
		t.Errorf("unparsed collection time moved it: %v", order(list))
	}
}

// A store from before the order column gets it, filled from each row.
func TestOrderFilledOnOpen(t *testing.T) {
	dir := t.TempDir()
	s := open(t, dir)
	for i, id := range ids[:2] {
		if err := s.Create(&Evaluation{ID: id, State: Queued, Trigger: Manual, CreatedAt: t0.Add(time.Duration(i) * time.Minute)}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.db.Exec(`UPDATE evaluations SET collected_at=? WHERE id=?`, "2026-12-01T00:00:00Z", ids[1]); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`DROP INDEX evaluations_sort`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`ALTER TABLE evaluations DROP COLUMN sort_at`); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s = open(t, dir)
	defer s.Close()
	list, _ := s.List(10, "")
	if len(list) != 2 || list[0].ID != ids[0] || list[1].ID != ids[1] {
		t.Errorf("filled order: %v %v", list[0].ID, list[1].ID)
	}
}

func TestEvaluations(t *testing.T) {
	dir := t.TempDir()
	s := open(t, dir)
	defer s.Close()
	for i, id := range ids {
		if err := s.Create(&Evaluation{ID: id, State: Queued, Trigger: Manual, CreatedAt: t0.Add(time.Duration(i) * time.Minute)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Create(&Evaluation{ID: "../x", State: Queued}); err == nil {
		t.Error("an id outside the form was accepted")
	}
	e, err := s.Get(ids[1])
	if err != nil {
		t.Fatal(err)
	}
	fin := t0.Add(time.Hour)
	e.State, e.FinishedAt, e.Summary, e.Warnings = Succeeded, &fin, json.RawMessage(`{"paths":{"TRUE":1}}`), []string{"w"}
	if err := s.Update(e); err != nil {
		t.Fatal(err)
	}
	got, _ := s.Get(ids[1])
	if got.State != Succeeded || !got.FinishedAt.Equal(fin) || string(got.Summary) != `{"paths":{"TRUE":1}}` || len(got.Warnings) != 1 {
		t.Errorf("round trip: %+v", got)
	}
	list, _ := s.List(2, "")
	if len(list) != 2 || list[0].ID != ids[2] || list[1].ID != ids[1] {
		t.Errorf("newest first: %v", list)
	}
	list, _ = s.List(10, ids[1])
	if len(list) != 1 || list[0].ID != ids[0] {
		t.Errorf("before: %v", list)
	}
	if un, _ := s.Unfinished(); len(un) != 2 {
		t.Errorf("unfinished: %d", len(un))
	}
	if last, _ := s.LastFinished(); last == nil || last.ID != ids[1] {
		t.Errorf("last finished: %v", last)
	}
	if err := s.Delete(ids[1]); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(s.Dir(ids[1])); !os.IsNotExist(err) {
		t.Errorf("directory left: %v", err)
	}
	if _, err := s.Get(ids[1]); err != ErrNotFound {
		t.Errorf("after delete: %v", err)
	}
	s.Close()
	s2 := open(t, dir)
	defer s2.Close()
	if e, err := s2.Get(ids[0]); err != nil || e.State != Queued {
		t.Errorf("after reopen: %v %v", e, err)
	}
}

func TestAuditAndSettings(t *testing.T) {
	s := open(t, t.TempDir())
	defer s.Close()
	for i := 0; i < 3; i++ {
		if err := s.Audit(AuditRecord{At: t0, Action: "a", Target: ids[0]}); err != nil {
			t.Fatal(err)
		}
	}
	if recs, _ := s.AuditList(2, 0); len(recs) != 2 || recs[0].Seq != 3 {
		t.Errorf("audit: %+v", recs)
	}
	if recs, _ := s.AuditList(10, 2); len(recs) != 1 || recs[0].Seq != 1 {
		t.Errorf("audit before: %+v", recs)
	}
	var v struct{ A int }
	if ok, _ := s.Setting("k", &v); ok {
		t.Error("unset setting found")
	}
	_ = s.SetSetting("k", struct{ A int }{7})
	_ = s.SetSetting("k", struct{ A int }{8})
	if ok, _ := s.Setting("k", &v); !ok || v.A != 8 {
		t.Errorf("setting: %v %v", ok, v)
	}
}
