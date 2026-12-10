package eval

import (
	"errors"
	"time"

	"github.com/kubeseek-project/kubeseek/server/internal/store"
)

// scheduler decides when to evaluate on its own: after the cluster
// changed, once it has been quiet for the quiet period, and not sooner
// than the minimum interval after the last evaluation started. Changes
// that arrive while an evaluation runs wait for the next one. All fields
// are guarded by Manager.mu.
type scheduler struct {
	m          *Manager
	pending    int       // changes not yet evaluated
	lastChange time.Time // when the last change arrived
	lastStart  time.Time // when the last evaluation started
	timer      *time.Timer
	stopped    bool
	afterFunc  func(time.Duration, func()) *time.Timer // tests replace it
}

// Notify records changes the collector observed (n of them, at the
// server's clock) and plans an automatic evaluation.
func (m *Manager) Notify(n int) {
	if n <= 0 {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sched.pending += n
	m.sched.lastChange = m.now()
	m.sched.replan()
}

// Pending returns the number of changes no evaluation has seen yet and
// when the next automatic evaluation is due (zero when none is planned).
func (m *Manager) Pending() (int, time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.sched.pending, m.sched.due()
}

// due is when the next automatic evaluation may start, or zero.
func (s *scheduler) due() time.Time {
	set := s.m.settings
	if s.pending == 0 || !set.Auto || s.stopped {
		return time.Time{}
	}
	at := s.lastChange.Add(time.Duration(set.QuietPeriodSeconds) * time.Second)
	if !s.lastStart.IsZero() {
		if min := s.lastStart.Add(time.Duration(set.MinIntervalSeconds) * time.Second); min.After(at) {
			at = min
		}
	}
	return at
}

// replan resets the timer to the due time. A running evaluation re-plans
// when it finishes.
func (s *scheduler) replan() {
	if s.timer != nil {
		s.timer.Stop()
		s.timer = nil
	}
	at := s.due()
	if at.IsZero() || s.m.current != nil {
		return
	}
	d := at.Sub(s.m.now())
	if d < 0 {
		d = 0
	}
	af := s.afterFunc
	if af == nil {
		af = time.AfterFunc
	}
	s.timer = af(d, s.fire)
}

func (s *scheduler) fire() {
	m := s.m
	m.mu.Lock()
	at := s.due()
	ready := !at.IsZero() && !m.now().Before(at) && m.current == nil && !m.closed
	if !ready {
		s.replan()
		m.mu.Unlock()
		return
	}
	m.mu.Unlock()
	if _, err := m.Start(store.Auto); err != nil && !errors.Is(err, ErrBusy) {
		m.log.Printf("automatic evaluation: %v", err)
	}
}

// started is called with Manager.mu held when any evaluation starts: it
// covers every change seen so far.
func (s *scheduler) started(at time.Time) {
	s.pending = 0
	s.lastStart = at
	if s.timer != nil {
		s.timer.Stop()
		s.timer = nil
	}
}

// finished is called with Manager.mu held when an evaluation ends.
func (s *scheduler) finished() { s.replan() }

func (s *scheduler) stop() {
	s.stopped = true
	if s.timer != nil {
		s.timer.Stop()
		s.timer = nil
	}
}
