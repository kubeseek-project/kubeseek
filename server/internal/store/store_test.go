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
