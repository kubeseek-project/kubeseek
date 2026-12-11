package store

import (
	"database/sql"
	"path/filepath"
	"testing"

	"github.com/kubeseek-project/kubeseek/contracts/exceptions"
)

// TestExceptionMatch: an exception keeps its connection conditions, and a
// store made before the conditions existed gets the column and keeps its
// exceptions as whole-path ones.
func TestExceptionMatch(t *testing.T) {
	dir := t.TempDir()
	// a store from before match_json
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(filepath.Join(dir, "kubeseek.db")))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE exceptions (id TEXT PRIMARY KEY, path_key TEXT NOT NULL, label TEXT NOT NULL DEFAULT '',
		reason TEXT NOT NULL, expires_at TEXT NOT NULL, status TEXT NOT NULL, created_at TEXT NOT NULL, decided_at TEXT);
		INSERT INTO exceptions (id, path_key, reason, expires_at, status, created_at) VALUES ('0123456789ab', 'KubeSeek-001/1', 'old', '2027-01-01T00:00:00Z', 'APPROVED', '2026-12-01T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	db.Close()

	s := open(t, dir)
	defer s.Close()
	m := &exceptions.Match{Source: &exceptions.Ref{Kind: "ServiceAccount", Namespace: "ci", Name: "ci-bot"}}
	if _, err := s.AddException(Exception{PathKey: "KubeSeek-022/p001", Reason: "r", ExpiresAt: t0.AddDate(1, 0, 0), Match: m}, t0); err != nil {
		t.Fatal(err)
	}
	list, err := s.Exceptions(t0)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 || list[0].Check != "" || list[1].Check != "" {
		t.Fatalf("exceptions: %+v", list)
	}
	for _, e := range list {
		switch e.PathKey {
		case "KubeSeek-001/1":
			if e.Match != nil || e.EffectiveStatus != ExceptionApproved {
				t.Errorf("old exception: %+v", e)
			}
		case "KubeSeek-022/p001":
			if e.Match == nil || *e.Match.Source != *m.Source || e.Match.Target != nil {
				t.Errorf("match not kept: %+v", e.Match)
			}
		}
	}
	// opening again does not add the column twice
	s.Close()
	s2 := open(t, dir)
	s2.Close()
}

// TestCheckException: a check exception keeps its check and object, and
// one without an object stays one for the whole check.
func TestCheckException(t *testing.T) {
	s := open(t, t.TempDir())
	defer s.Close()
	o := &exceptions.Ref{Kind: "DaemonSet", Namespace: "monitoring", Name: "node-exporter"}
	if _, err := s.AddException(Exception{Check: "pod.host-namespaces", Object: o, Reason: "r", ExpiresAt: t0.AddDate(1, 0, 0)}, t0); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddException(Exception{Check: "pod.resource-limits", Reason: "whole", ExpiresAt: t0.AddDate(1, 0, 0)}, t0.Add(1)); err != nil {
		t.Fatal(err)
	}
	list, err := s.Exceptions(t0)
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]Exception{}
	for _, e := range list {
		by[e.Check] = e
	}
	if e := by["pod.host-namespaces"]; e.Object == nil || *e.Object != *o || e.PathKey != "" || e.Match != nil {
		t.Errorf("object not kept: %+v", e)
	}
	if e := by["pod.resource-limits"]; e.Object != nil || e.Reason != "whole" {
		t.Errorf("whole-check exception: %+v", e)
	}
}
