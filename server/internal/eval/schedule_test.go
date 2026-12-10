package eval

import (
	"testing"
	"time"
)

// TestDue: the automatic evaluation waits for the quiet period after the
// last change and for the minimum interval after the last start.
func TestDue(t *testing.T) {
	now := time.Date(2026, 12, 7, 9, 0, 0, 0, time.UTC)
	m := &Manager{settings: DefaultSettings, now: func() time.Time { return now }}
	s := &scheduler{m: m}
	if !s.due().IsZero() {
		t.Error("due without changes")
	}
	s.pending, s.lastChange = 2, now
	if got, want := s.due(), now.Add(60*time.Second); !got.Equal(want) {
		t.Errorf("quiet period: %v, want %v", got, want)
	}
	s.lastStart = now.Add(-5 * time.Minute)
	if got, want := s.due(), now.Add(10*time.Minute); !got.Equal(want) {
		t.Errorf("minimum interval: %v, want %v", got, want)
	}
	m.settings.Auto = false
	if !s.due().IsZero() {
		t.Error("due with automatic evaluation off")
	}
}
